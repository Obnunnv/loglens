import { SEVERITY_RANK } from '../../util.js';
import {
  isAuthSuccess, isExternalIp, isAdminAccount, makeFinding, toArrayConfig, DEFAULT_ADMIN_ACCOUNTS,
} from '../helpers.js';

function isAfterHours(tsMs, start, end) {
  const hour = new Date(tsMs).getUTCHours();
  if (start === end) return false;
  if (start < end) return hour < start || hour >= end;
  return hour < start && hour >= end; // business window wraps midnight
}

export default {
  id: 'unusual-admin-activity',
  name: 'Unusual activity involving administrative accounts',
  description: 'Flags successful authentications to administrative accounts (for example root, Administrator, admin, or custom high-value accounts) from external addresses or outside configured business hours (UTC). Remote or after-hours administration is sometimes legitimate, so findings are scored as leads that require confirmation of change windows, VPN/jump-host use, and on-call duties.',
  severity: 'high',
  confidence: 65,
  category: 'Initial Access / Valid Accounts',
  mitre: 'T1078.002 – Valid Accounts: Domain Accounts; T1078.003 – Local Accounts',
  defaultConfig: {
    admin_accounts: DEFAULT_ADMIN_ACCOUNTS,
    flag_external_logons: true,
    flag_after_hours: true,
    business_start_hour: 8,
    business_end_hour: 18,
  },
  configSchema: [
    { key: 'admin_accounts', label: 'Administrative accounts', type: 'list', help: 'Comma-separated account names treated as administrative for this investigation.' },
    { key: 'flag_external_logons', label: 'Flag logins from external (non-private) IP addresses', type: 'boolean' },
    { key: 'flag_after_hours', label: 'Flag logins outside business hours', type: 'boolean' },
    { key: 'business_start_hour', label: 'Business hours start (UTC hour, 0–23)', type: 'number', min: 0, max: 23 },
    { key: 'business_end_hour', label: 'Business hours end (UTC hour, 0–24)', type: 'number', min: 0, max: 24 },
  ],
  run({ events, config }) {
    const findings = [];
    const adminList = toArrayConfig(config.admin_accounts, DEFAULT_ADMIN_ACCOUNTS);
    const adminConfig = { admin_accounts: adminList.length ? adminList : DEFAULT_ADMIN_ACCOUNTS };
    const start = Math.min(23, Math.max(0, Number(config.business_start_hour ?? 8)));
    const end = Math.min(24, Math.max(0, Number(config.business_end_hour ?? 18)));
    const flagExternal = config.flag_external_logons !== false;
    const flagAfterHours = config.flag_after_hours !== false;

    for (const e of events) {
      if (!isAuthSuccess(e)) continue;
      if (!isAdminAccount(e.username, adminConfig)) continue;
      const external = Boolean(e.source_ip) && isExternalIp(e.source_ip);
      // Disabling the after-hours flag removes both standalone after-hours findings and the
      // after-hours context/bonus that otherwise applies to external findings.
      const afterHours = flagAfterHours && isAfterHours(e.ts_ms, start, end);
      const hour = String(new Date(e.ts_ms).getUTCHours()).padStart(2, '0');
      const logonDesc = e.logon_type
        ? `logon type ${e.logon_type}${e.fields?.logon_type_name ? ` (${e.fields.logon_type_name})` : ''}`
        : 'authentication (logon type not recorded)';
      const isRoot = String(e.username).toLowerCase() === 'root';
      const host = e.hostname || 'an unknown host';
      const source = e.source_ip || 'an unidentified source';
      const sourceKind = external ? 'external' : 'internal/private';

      if (external && flagExternal) {
        const delta = 4 + (afterHours ? 6 : 0) + (isRoot ? 4 : 0) + (e.logon_type === '10' ? 2 : 0);
        const finding = makeFinding(this, config, {
          title: `External authentication to administrative account '${e.username}'`,
          explanation: `A successful authentication for administrative account '${e.username}' occurred at ${e.timestamp} on ${host} from external address ${source} (${logonDesc}${e.logon_type === '10' ? ', RemoteInteractive/RDP' : ''})${afterHours ? `, outside configured business hours (${String(start).padStart(2, '0')}:00–${String(end).padStart(2, '0')}:00 UTC)` : ''}. ${isRoot ? 'Direct remote authentication as root is especially sensitive because root is a built-in superuser account. ' : ''}External logons to administrative accounts can be legitimate when routed through approved VPN, bastion, or remote-support arrangements, but they are also a common objective after credential theft. Verify the authentication path, MFA/VPN logs, and change records, and examine preceding failures or privilege events for this account.`,
          evidenceSummary: `Successful ${logonDesc} for administrative account '${e.username}' from external address ${source}${afterHours ? ' outside business hours' : ''}.`,
          confidenceDelta: delta,
          events: [e],
        });
        if (finding) findings.push(finding);
      } else if (afterHours) {
        const finding = makeFinding(this, config, {
          title: `After-hours authentication to administrative account '${e.username}'`,
          explanation: `Administrative account '${e.username}' authenticated successfully at ${e.timestamp} (${hour}:00 UTC) on ${host} from ${sourceKind} address ${source} (${logonDesc}). This falls outside the configured business hours of ${String(start).padStart(2, '0')}:00–${String(end).padStart(2, '0')}:00 UTC. Business hours are evaluated in UTC and may not match the account owner's local time zone; on-call work, maintenance windows, and automated jobs commonly produce after-hours logons. Confirm with the account owner or on-call schedule before escalating.`,
          evidenceSummary: `After-hours (${hour}:00 UTC) ${logonDesc} for administrative account '${e.username}' from ${source}.`,
          confidenceDelta: -10,
          severity: SEVERITY_RANK[config.severity] > SEVERITY_RANK.medium ? 'medium' : config.severity,
          events: [e],
        });
        if (finding) findings.push(finding);
      }
    }
    return findings;
  },
};
