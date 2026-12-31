import {
  isAuthFailure, isMachineAccount, isExternalIp, isAdminAccount, clusterByGap, makeFinding, windowLabel,
} from '../helpers.js';

export default {
  id: 'auth-bruteforce',
  name: 'Repeated failed authentication attempts',
  description: 'Flags an account or source address that produces repeated failed authentication events inside a configurable time window. The pattern is consistent with password guessing or brute force, but can also be caused by mistyped credentials or a misconfigured client.',
  severity: 'medium',
  confidence: 65,
  category: 'Credential Access',
  mitre: 'T1110 – Brute Force',
  defaultConfig: {
    threshold: 5,
    window_minutes: 10,
    ignore_machine_accounts: true,
  },
  configSchema: [
    { key: 'threshold', label: 'Failure threshold', type: 'number', min: 2, max: 1000, help: 'Number of canonical failed authentication events required.' },
    { key: 'window_minutes', label: 'Time window (minutes)', type: 'number', min: 1, max: 1440, help: 'Maximum gap between consecutive failures in one cluster.' },
    { key: 'ignore_machine_accounts', label: 'Ignore machine accounts (ending in $)', type: 'boolean' },
  ],
  run({ events, config }) {
    const threshold = Math.max(2, Number(config.threshold) || 5);
    const windowMinutes = Math.max(1, Number(config.window_minutes) || 10);
    const windowMs = windowMinutes * 60000;
    const ignoreMachine = config.ignore_machine_accounts !== false;

    const failures = events.filter((e) => {
      if (!isAuthFailure(e)) return false;
      if (ignoreMachine && (isMachineAccount(e.username) || isMachineAccount(e.actor))) return false;
      return Boolean(e.username || e.source_ip);
    });

    const groups = new Map();
    for (const e of failures) {
      const key = `${(e.username || '*').toLowerCase()}|${e.source_ip || '*'}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(e);
    }

    const findings = [];
    for (const group of groups.values()) {
      for (const cluster of clusterByGap(group, windowMs)) {
        if (cluster.length < threshold) continue;
        const first = cluster[0];
        const last = cluster[cluster.length - 1];
        const username = first.username || null;
        const sourceIp = first.source_ip || null;
        const external = isExternalIp(sourceIp);
        const admin = isAdminAccount(username, config);
        const spreadMinutes = Math.max(0, Math.round((last.ts_ms - first.ts_ms) / 60000));
        const confidenceDelta = Math.min(15, 5 + Math.floor((cluster.length - threshold) * 1.5))
          + (external ? 8 : 0) + (admin ? 4 : 0);
        const accountLabel = username ? `'${username}'` : 'an unknown account';
        const sourceLabel = sourceIp || 'an unidentified source';
        const ipContext = sourceIp
          ? (external ? 'The source address is outside private/loopback ranges.' : 'The source address is private, loopback, or link-local, which is more consistent with internal mistakes or a local client.')
          : 'No source IP address was present in the evidence, so confidence is limited.';

        const finding = makeFinding(this, config, {
          title: `Repeated failed logins for ${accountLabel} from ${sourceLabel}`,
          explanation: `${cluster.length} failed authentication events for ${accountLabel} from ${sourceLabel} occurred between ${first.timestamp} and ${last.timestamp} (a span of about ${spreadMinutes} minute(s); configured threshold ${threshold} within ${windowLabel(windowMinutes)}). ${ipContext} This is an automated behavioral signal that is consistent with password guessing, but it does not by itself confirm an attack; verify whether the account owner or an automated client caused the failures.`,
          evidenceSummary: `${cluster.length} failed authentication events for ${accountLabel} from ${sourceLabel} between ${first.timestamp} and ${last.timestamp}.`,
          confidenceDelta,
          events: cluster,
        });
        if (finding) findings.push(finding);
      }
    }
    return findings;
  },
};
