import {
  isAuthFailure, isAuthSuccess, isMachineAccount, isExternalIp, isAdminAccount,
  makeFinding, windowLabel, binarySearchFirstAtOrAfter,
} from '../helpers.js';

export default {
  id: 'auth-success-after-failures',
  name: 'Successful authentication after repeated failures',
  description: 'Flags a successful authentication that follows a cluster of failed attempts for the same account (and, when available, the same source IP) inside a configurable lookback window. This pattern can indicate a successful password guess or credential stuffing attempt, or simply a user who mistyped a password before succeeding.',
  severity: 'high',
  confidence: 82,
  category: 'Credential Access',
  mitre: 'T1110 – Brute Force; T1078 – Valid Accounts',
  defaultConfig: {
    failures_threshold: 5,
    window_minutes: 15,
    require_same_source: true,
    ignore_machine_accounts: true,
  },
  configSchema: [
    { key: 'failures_threshold', label: 'Preceding failures required', type: 'number', min: 2, max: 1000 },
    { key: 'window_minutes', label: 'Lookback window (minutes)', type: 'number', min: 1, max: 1440 },
    { key: 'require_same_source', label: 'Require the same source IP when present', type: 'boolean' },
    { key: 'ignore_machine_accounts', label: 'Ignore machine accounts (ending in $)', type: 'boolean' },
  ],
  run({ events, config }) {
    const threshold = Math.max(2, Number(config.failures_threshold) || 5);
    const windowMinutes = Math.max(1, Number(config.window_minutes) || 15);
    const windowMs = windowMinutes * 60000;
    const requireSameSource = config.require_same_source !== false;
    const ignoreMachine = config.ignore_machine_accounts !== false;

    const failures = events.filter((e) => {
      if (!isAuthFailure(e)) return false;
      if (!e.username) return false;
      if (ignoreMachine && (isMachineAccount(e.username) || isMachineAccount(e.actor))) return false;
      return true;
    });
    const successes = events.filter((e) => {
      if (!isAuthSuccess(e)) return false;
      if (!e.username) return false;
      if (ignoreMachine && isMachineAccount(e.username)) return false;
      return true;
    });
    if (!failures.length || !successes.length) return [];

    const failuresByUser = new Map();
    for (const e of failures) {
      const key = e.username.toLowerCase();
      if (!failuresByUser.has(key)) failuresByUser.set(key, []);
      failuresByUser.get(key).push(e);
    }
    for (const list of failuresByUser.values()) list.sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);

    const findings = [];
    for (const success of successes) {
      const list = failuresByUser.get(success.username.toLowerCase());
      if (!list) continue;
      const startIdx = binarySearchFirstAtOrAfter(list, success.ts_ms - windowMs);
      const matched = [];
      for (let i = startIdx; i < list.length; i++) {
        const f = list[i];
        if (f.ts_ms > success.ts_ms) break;
        if (f.id === success.id) continue;
        if (requireSameSource) {
          if (success.source_ip || f.source_ip) {
            if (!success.source_ip || !f.source_ip || success.source_ip !== f.source_ip) continue;
          }
        }
        matched.push(f);
      }
      if (matched.length < threshold) continue;
      const evidence = [...matched, success];
      const first = matched[0];
      const external = isExternalIp(success.source_ip);
      const admin = isAdminAccount(success.username, config);
      const confidenceDelta = 4 + Math.min(6, Math.floor((matched.length - threshold) / 2))
        + (admin ? 5 : 0) + (external ? 3 : 0);
      const sourceLabel = success.source_ip || 'an unidentified source';
      const ipNote = success.source_ip
        ? (external ? 'The successful login came from an address outside private/loopback ranges.' : 'The successful login came from a private, loopback, or link-local address.')
        : 'No source IP was recorded for the successful authentication.';
      const adminNote = admin ? ` '${success.username}' is treated as an administrative account by this rule.` : '';
      const logonType = success.logon_type ? ` (logon type ${success.logon_type}${success.fields?.logon_type_name ? ` – ${success.fields.logon_type_name}` : ''})` : '';

      const finding = makeFinding(this, config, {
        title: `Successful login for '${success.username}' after ${matched.length} failures from ${sourceLabel}`,
        explanation: `Between ${first.timestamp} and ${success.timestamp}, ${matched.length} failed authentication events for '${success.username}' were followed by a successful authentication${logonType} from ${sourceLabel}. All failures occurred inside the ${windowLabel(windowMinutes)} lookback window and ${requireSameSource ? 'matched the successful login source when source addresses were present' : 'were matched by account name only'}. ${ipNote}${adminNote} This sequence can indicate that a password was guessed or that valid credentials were used after credential stuffing, but it can also be a legitimate user recovering from typos or a service retrying after a credential rotation. Treat it as an investigation lead, not a confirmed compromise.`,
        evidenceSummary: `${matched.length} failed attempts followed by a successful login for '${success.username}' from ${sourceLabel} within ${windowLabel(windowMinutes)}.`,
        confidenceDelta,
        events: evidence,
      });
      if (finding) findings.push(finding);
    }
    return findings;
  },
};
