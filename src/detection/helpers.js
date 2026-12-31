import { isPublicIp, clamp, uniqueStrings, priorityFrom } from '../util.js';

export const DEFAULT_ADMIN_ACCOUNTS = [
  'root', 'administrator', 'admin', 'sysadmin', 'superuser', 'domain admin', 'domainadmin',
  'enterprise admin', 'enterpriseadmin', 'schema admins', 'administrators',
];

export const DEFAULT_PRIVILEGED_GROUPS = [
  'administrators', 'domain admins', 'enterprise admins', 'schema admins', 'admin', 'sudo', 'wheel',
  'root', 'docker', 'lxd', 'shadow', 'backup operators', 'account operators', 'server operators',
  'hyper-v administrators', 'remote management users',
];

// Auth lines that accompany a primary credential failure and must not be counted as separate attempts.
const SUPPORT_ONLY_AUTH_FAILURES = new Set([
  'pam_auth_failure', 'ssh_invalid_user', 'sudo_auth_failure', 'windows_account_locked',
]);
const NON_LOGIN_AUTH_SUCCESS = new Set([
  'session_opened', 'ssh_session_opened', 'pam_session_opened', 'windows_logoff', 'ssh_disconnected',
  'windows_explicit_credentials', 'windows_special_privileges', 'su_success',
  'windows_kerberos_tgt', 'windows_kerberos_service_ticket',
]);

export function isAuthFailure(e) {
  if (!e || e.event_type !== 'authentication' || e.outcome !== 'failure') return false;
  if (SUPPORT_ONLY_AUTH_FAILURES.has(e.action)) return false;
  if (e.fields && e.fields.support_only === true) return false;
  return true;
}

export function isAuthSuccess(e) {
  if (!e || e.event_type !== 'authentication' || e.outcome !== 'success') return false;
  if (NON_LOGIN_AUTH_SUCCESS.has(e.action)) return false;
  if (e.fields && e.fields.support_only === true) return false;
  return true;
}

export function isMachineAccount(name) {
  if (!name) return false;
  const low = String(name).toLowerCase();
  return low.endsWith('$') || ['system', 'local service', 'network service', 'anonymous logon', 'nt authority\\system'].includes(low);
}

export function isExternalIp(ip) {
  return Boolean(ip) && isPublicIp(ip);
}

export function lowerSet(values) {
  return new Set((values || []).map((v) => String(v).trim().toLowerCase()).filter(Boolean));
}

export function isAdminAccount(name, config = {}) {
  if (!name) return false;
  const list = Array.isArray(config.admin_accounts) && config.admin_accounts.length
    ? config.admin_accounts
    : DEFAULT_ADMIN_ACCOUNTS;
  const set = lowerSet(list);
  const low = String(name).trim().toLowerCase();
  if (set.has(low)) return true;
  // Common patterns such as "Administrator@CORP" are normalized upstream; also handle "CORP\Administrator".
  const bare = low.includes('\\') ? low.split('\\').pop() : low;
  return set.has(bare);
}

export function isPrivilegedGroup(name, config = {}) {
  if (!name) return false;
  const list = Array.isArray(config.privileged_groups) && config.privileged_groups.length
    ? [...DEFAULT_PRIVILEGED_GROUPS, ...config.privileged_groups]
    : DEFAULT_PRIVILEGED_GROUPS;
  const set = lowerSet(list);
  const low = String(name).trim().toLowerCase();
  return set.has(low) || [...set].some((g) => low === g || low.endsWith(`\\${g}`));
}

export function isServiceAccount(name) {
  if (!name) return false;
  const low = String(name).toLowerCase();
  return /^(www-data|apache2?|nginx|tomcat|postgres|mysql|mariadb|oracle|nobody|daemon|ftp|git|jenkins|docker|redis|mongodb|elasticsearch|svc[_-].*|service[_-].*)$/.test(low);
}

export function clusterByGap(events, windowMs) {
  const sorted = [...events].sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
  const clusters = [];
  let current = [];
  for (const e of sorted) {
    if (!current.length || e.ts_ms - current[current.length - 1].ts_ms <= windowMs) {
      current.push(e);
    } else {
      clusters.push(current);
      current = [e];
    }
  }
  if (current.length) clusters.push(current);
  return clusters;
}

export function collectEntities(events = [], extras = {}) {
  const users = [];
  const ips = [];
  const hosts = [];
  const services = [];
  const processes = [];
  const actions = [];
  for (const e of events) {
    if (e.username) users.push(e.username);
    if (e.actor) users.push(e.actor);
    if (e.target_user) users.push(e.target_user);
    if (e.source_ip) ips.push(e.source_ip);
    if (e.destination_ip) ips.push(e.destination_ip);
    if (e.hostname) hosts.push(e.hostname);
    if (e.service_name) services.push(e.service_name);
    if (e.process_name) processes.push(e.process_name);
    if (e.action) actions.push(e.action);
  }
  for (const [k, v] of Object.entries(extras)) {
    if (Array.isArray(v)) {
      if (k === 'usernames') users.push(...v);
      else if (k === 'ips') ips.push(...v);
      else if (k === 'hosts') hosts.push(...v);
      else if (k === 'services') services.push(...v);
    }
  }
  return {
    usernames: uniqueStrings(users, 25),
    ips: uniqueStrings(ips, 25),
    hosts: uniqueStrings(hosts, 15),
    services: uniqueStrings(services, 15),
    processes: uniqueStrings(processes, 15),
    actions: uniqueStrings(actions, 15),
  };
}

export function makeFinding(rule, config, data) {
  const events = [...(data.events || [])].filter(Boolean).sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
  if (!events.length) return null;
  const severity = data.severity || config.severity || rule.severity;
  const baseConfidence = Number.isFinite(Number(config.confidence)) ? Number(config.confidence) : rule.confidence;
  const confidence = clamp(Math.round(baseConfidence + (data.confidenceDelta || 0)), 5, 99);
  const priority = priorityFrom(severity, confidence);
  const first = events[0];
  const last = events[events.length - 1];
  return {
    rule_id: rule.id,
    rule_name: rule.name,
    severity,
    confidence,
    priority_score: priority.score,
    priority_label: priority.label,
    title: data.title || rule.name,
    description: rule.description,
    explanation: data.explanation || '',
    evidence_summary: data.evidenceSummary || `${events.length} supporting event(s).`,
    entities: data.entities || collectEntities(events),
    first_seen: first.timestamp,
    first_seen_ms: first.ts_ms,
    last_seen: last.timestamp,
    last_seen_ms: last.ts_ms,
    events,
  };
}

export function windowLabel(minutes) {
  if (minutes % 60 === 0) return `${minutes / 60} hour${minutes === 60 ? '' : 's'}`;
  return `${minutes} minute${minutes === 1 ? '' : 's'}`;
}

export function toArrayConfig(value, fallback = []) {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(/[,\n]/).map((v) => v.trim()).filter(Boolean);
  return fallback;
}

export function toNumberArray(value, fallback = []) {
  return toArrayConfig(value, []).map((v) => Number.parseInt(v, 10)).filter((n) => Number.isFinite(n));
}

export function eventTimeRange(events) {
  if (!events.length) return { first: null, last: null };
  const sorted = [...events].sort((a, b) => a.ts_ms - b.ts_ms);
  return { first: sorted[0].timestamp, last: sorted[sorted.length - 1].timestamp };
}

export function binarySearchFirstAtOrAfter(arr, ts) {
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid].ts_ms < ts) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
