import { SEVERITY_RANK } from '../../util.js';
import {
  isAuthSuccess, isExternalIp, isPrivilegedGroup, clusterByGap, makeFinding, windowLabel,
} from '../helpers.js';

const CREATE_ACTIONS = new Set(['user_created', 'windows_account_created', 'account_created', 'user_added', 'account_added', 'new_user']);
const DELETE_ACTIONS = new Set(['user_deleted', 'windows_account_deleted', 'account_deleted', 'user_removed', 'account_removed']);
const GROUP_ADD_ACTIONS = new Set(['group_member_added', 'windows_group_member_added', 'member_added', 'added_to_group', 'group_added']);

function isCreate(e) {
  if (CREATE_ACTIONS.has(e.action)) return true;
  return e.event_type === 'account' && e.outcome === 'success' && /(create|new|add)/.test(e.action || '') && /(user|account)/.test(e.action || '');
}
function isDelete(e) {
  return DELETE_ACTIONS.has(e.action) || (e.event_type === 'account' && e.outcome === 'success' && /(delete|remove)/.test(e.action || '') && /(user|account)/.test(e.action || ''));
}
function isGroupAdd(e) {
  return GROUP_ADD_ACTIONS.has(e.action) || (/(group|member)/.test(e.action || '') && /(add|join)/.test(e.action || '') && e.outcome === 'success');
}
function isAccountLifecycle(e) {
  if (!['account', 'privilege'].includes(e.event_type)) return false;
  if (e.outcome !== 'success') return false;
  return /(user_|account_|password_|group_|member_|enable|disable|unlock|lock)/.test(e.action || '') && !/logon|login|auth/.test(e.action || '');
}
function isAuditClear(e) {
  return ['windows_audit_log_cleared', 'windows_log_cleared', 'audit_log_cleared'].includes(e.action)
    || (e.event_type === 'audit' && /clear|wipe|purge/.test(e.action || ''));
}
function groupOf(e) {
  return e.fields?.group_name || e.fields?.group || (e.target_user && e.event_type === 'privilege' ? e.target_user : null);
}
function maxSeverity(a, b) {
  return (SEVERITY_RANK[b] ?? 0) > (SEVERITY_RANK[a] ?? 0) ? b : a;
}

export default {
  id: 'suspicious-account-activity',
  name: 'Suspicious account activity',
  description: 'Flags high-risk account lifecycle changes: newly created accounts that immediately receive root/administrator privileges or log in from an external address, accounts created and deleted within a short window, bursts of account changes, and audit log clearing. Legitimate provisioning can match these patterns, so each finding requires analyst review.',
  severity: 'high',
  confidence: 75,
  category: 'Persistence / Privilege Escalation',
  mitre: 'T1136 – Create Account; T1098 – Account Manipulation; T1070.001 – Clear Windows Event Logs',
  defaultConfig: {
    window_minutes: 30,
    burst_threshold: 3,
    burst_window_minutes: 15,
    flag_audit_clear: true,
  },
  configSchema: [
    { key: 'window_minutes', label: 'Follow-up window (minutes)', type: 'number', min: 1, max: 1440 },
    { key: 'burst_threshold', label: 'Account changes for burst finding', type: 'number', min: 2, max: 100 },
    { key: 'burst_window_minutes', label: 'Burst window (minutes)', type: 'number', min: 1, max: 1440 },
    { key: 'flag_audit_clear', label: 'Flag audit log clearing', type: 'boolean' },
  ],
  run({ events, config }) {
    const windowMinutes = Math.max(1, Number(config.window_minutes) || 30);
    const windowMs = windowMinutes * 60000;
    const burstThreshold = Math.max(2, Number(config.burst_threshold) || 3);
    const burstWindowMs = Math.max(1, Number(config.burst_window_minutes) || 15) * 60000;
    const findings = [];
    const usedEventIds = new Set();

    const creations = events.filter((e) => isCreate(e) && e.username);
    const deletions = events.filter((e) => isDelete(e) && e.username);
    const groupAdds = events.filter((e) => isGroupAdd(e) && e.username);
    const successes = events.filter(isAuthSuccess);

    for (const created of creations) {
      const userKey = created.username.toLowerCase();
      const end = created.ts_ms + windowMs;
      const uid = Number(created.fields?.uid);
      const uidZero = Number.isFinite(uid) && uid === 0;

      const privileged = groupAdds.filter((g) => {
        if (g.username.toLowerCase() !== userKey) return false;
        if (g.ts_ms < created.ts_ms - 60000 || g.ts_ms > end) return false;
        return isPrivilegedGroup(groupOf(g), config);
      });
      const followUps = successes.filter((s) => {
        if (!s.username || s.username.toLowerCase() !== userKey) return false;
        if (s.ts_ms < created.ts_ms || s.ts_ms > end) return false;
        return isExternalIp(s.source_ip);
      });

      const passwordSets = events.filter((s) => {
        if (!s.username || s.username.toLowerCase() !== userKey || s.id === created.id) return false;
        if (s.ts_ms < created.ts_ms || s.ts_ms > end) return false;
        return /password_(changed|set|reset)/.test(s.action || '');
      });
      const evidence = [created, ...privileged, ...passwordSets, ...followUps].sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
      if (uidZero || privileged.length || followUps.length) {
        const reasons = [];
        if (uidZero) reasons.push(`the new account was created with UID 0 (${created.fields?.shell ? `shell ${created.fields.shell}` : 'root-equivalent'})`);
        if (passwordSets.length) reasons.push(`a password was set or changed for the account at ${passwordSets[0].timestamp}`);
        if (privileged.length) {
          const groups = [...new Set(privileged.map((g) => groupOf(g) || 'privileged group'))];
          reasons.push(`it was added to privileged group(s): ${groups.join(', ')} within ${windowLabel(windowMinutes)}`);
        }
        if (followUps.length) reasons.push(`it authenticated successfully from external address(es) ${[...new Set(followUps.map((s) => s.source_ip))].join(', ')} within ${windowLabel(windowMinutes)}`);
        const elevated = uidZero || privileged.length > 0;
        const confidenceDelta = 6 + (uidZero ? 8 : 0) + (privileged.length ? 4 : 0) + (followUps.length ? 3 : 0);
        const finding = makeFinding(this, config, {
          title: `New account '${created.username}' ${elevated ? 'granted elevated privileges' : 'used from an external address'}`,
          explanation: `Account '${created.username}' was created at ${created.timestamp}${created.actor ? ` by '${created.actor}'` : ''} on ${created.hostname || 'an unknown host'}. Within ${windowLabel(windowMinutes)}, ${reasons.join('; ')}. Creating an account and immediately granting it high privileges or using it remotely is consistent with persistence or backdoor establishment (MITRE ATT&CK T1136/T1098), but it can also be legitimate onboarding. Verify the change against an approved provisioning request and the actor's normal duties.`,
          evidenceSummary: `Account '${created.username}' created at ${created.timestamp}${uidZero ? ' with UID 0' : ''}; ${privileged.length} privileged group addition(s), ${passwordSets.length} password change(s), ${followUps.length} external login(s) followed within ${windowLabel(windowMinutes)}.`,
          confidenceDelta,
          severity: elevated ? maxSeverity(config.severity, 'critical') : config.severity,
          events: evidence,
        });
        if (finding) {
          findings.push(finding);
          for (const e of evidence) usedEventIds.add(e.id);
        }
      }

      const deleted = deletions.find((d) => d.username.toLowerCase() === userKey && d.ts_ms >= created.ts_ms && d.ts_ms <= end);
      if (deleted && !uidZero && !privileged.length && !followUps.length) {
        const finding = makeFinding(this, config, {
          title: `Account '${created.username}' created and deleted within ${windowLabel(windowMinutes)}`,
          explanation: `Account '${created.username}' was created at ${created.timestamp} and deleted at ${deleted.timestamp} on ${created.hostname || deleted.hostname || 'an unknown host'}. Short-lived accounts can be legitimate (temporary contractors, tests), but they can also be used to establish and remove a foothold. This is an automated lead, not proof of malicious activity.`,
          evidenceSummary: `Account '${created.username}' existed for ${Math.max(1, Math.round((deleted.ts_ms - created.ts_ms) / 60000))} minute(s) before deletion.`,
          confidenceDelta: -10,
          severity: SEVERITY_RANK[config.severity] > SEVERITY_RANK.medium ? 'medium' : config.severity,
          events: [created, deleted],
        });
        if (finding) {
          findings.push(finding);
          usedEventIds.add(created.id);
          usedEventIds.add(deleted.id);
        }
      }
    }

    // Burst of account lifecycle changes by the same actor (or on the same host when actor is unknown).
    const lifecycle = events.filter((e) => isAccountLifecycle(e) && !usedEventIds.has(e.id));
    const byActor = new Map();
    for (const e of lifecycle) {
      const key = e.actor ? `actor:${e.actor.toLowerCase()}` : `host:${(e.hostname || 'unknown').toLowerCase()}`;
      if (!byActor.has(key)) byActor.set(key, []);
      byActor.get(key).push(e);
    }
    for (const group of byActor.values()) {
      for (const cluster of clusterByGap(group, burstWindowMs)) {
        if (cluster.length < burstThreshold) continue;
        const actors = [...new Set(cluster.map((e) => e.actor).filter(Boolean))];
        const users = [...new Set(cluster.map((e) => e.username).filter(Boolean))];
        const finding = makeFinding(this, config, {
          title: `Burst of ${cluster.length} account changes${actors.length ? ` by '${actors[0]}'` : ''}`,
          explanation: `${cluster.length} successful account lifecycle changes occurred between ${cluster[0].timestamp} and ${cluster[cluster.length - 1].timestamp} (window ${windowLabel(Math.round(burstWindowMs / 60000))})${actors.length ? ` involving actor '${actors[0]}'` : ' on the same host without actor attribution'}. Affected accounts: ${users.slice(0, 8).join(', ') || 'unknown'}. Bulk account changes can be routine administration (joiner/mover/leaver processing) or an attempt to create or alter multiple accounts. Validate against change records.`,
          evidenceSummary: `${cluster.length} successful account lifecycle changes within ${windowLabel(Math.round(burstWindowMs / 60000))}.`,
          confidenceDelta: -12,
          severity: SEVERITY_RANK[config.severity] > SEVERITY_RANK.medium ? 'medium' : config.severity,
          events: cluster,
        });
        if (finding) findings.push(finding);
      }
    }

    if (config.flag_audit_clear !== false) {
      for (const e of events.filter(isAuditClear)) {
        const finding = makeFinding(this, config, {
          title: `Audit log cleared on ${e.hostname || 'unknown host'}`,
          explanation: `An audit log clearing event (${e.action}${e.event_id ? `, event ID ${e.event_id}` : ''}) was recorded at ${e.timestamp} on ${e.hostname || 'an unknown host'}${e.actor || e.username ? ` by '${e.actor || e.username}'` : ''}. Clearing audit logs can be part of approved maintenance, but it is also a common anti-forensics technique (MITRE ATT&CK T1070.001). Confirm whether the clear was authorized and preserve any external log copies.`,
          evidenceSummary: `Audit log clearing event ${e.action} recorded at ${e.timestamp}.`,
          confidenceDelta: 10,
          severity: maxSeverity(config.severity, e.severity),
          events: [e],
        });
        if (finding) findings.push(finding);
      }
    }

    return findings;
  },
};
