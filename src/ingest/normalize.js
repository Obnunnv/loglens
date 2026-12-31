import {
  EVENT_TYPES, OUTCOMES, SOURCE_TYPES, SEVERITY_RANK, cleanString, normalizeIp, normalizeUsername,
  slugify, toInt, isPlainObject,
} from '../util.js';
import { parseTimestamp, isoFromMs } from '../time.js';

const TYPE_ALIASES = {
  auth: 'authentication', authentication: 'authentication', login: 'authentication', logon: 'authentication',
  account: 'account', iam: 'account', user: 'account',
  privilege: 'privilege', privileges: 'privilege', elevation: 'privilege', escalation: 'privilege',
  process: 'process', execution: 'process', command: 'process',
  service: 'service', systemd: 'service',
  network: 'network', firewall: 'network', connection: 'network', netflow: 'network',
  system: 'system', host: 'system',
  audit: 'audit', security: 'audit',
  other: 'other', generic: 'other', unknown: 'other',
};

export const ALIASES = {
  timestamp: [
    'timestamp', '@timestamp', 'time', 'ts', 'datetime', 'date', 'event_time', 'eventTime', 'TimeCreated',
    'TimeGenerated', 'UtcTime', 'created_at', 'occurred_at', 'event.timestamp', 'event.created', 'time.created',
    '_time', 't', 'Timestamp', 'DATE', 'Date', 'DateTime', 'eventTimeISO',
  ],
  hostname: [
    'hostname', 'host', 'host.name', 'computer', 'Computer', 'ComputerName', 'machine', 'machine_name', 'node',
    'agent.hostname', 'host.hostname', 'HostName', 'HOST', 'Host',
  ],
  source: [
    'source', 'service', 'program', 'logger', 'app', 'application', 'channel', 'Channel', 'LogName', 'log_name',
    'provider', 'ProviderName', 'Provider', 'process.name', 'unit', 'facility', 'SourceName', 'Source', 'component',
  ],
  username: [
    'username', 'user_name', 'userName', 'user.name', 'user.username', 'user', 'account', 'account.name', 'account_name',
    'principal', 'subject', 'actor', 'actor.name', 'TargetUserName', 'SubjectUserName', 'UserName', 'target_user',
    'targetUser', 'username_', 'login', 'login_name', 'accountName', 'USER', 'User',
  ],
  actor: ['actor', 'actor.name', 'actor.username', 'initiator', 'operator', 'by', 'subject.name', 'SubjectUserName', 'Actor'],
  target_user: ['target_user', 'targetUser', 'target.username', 'target.name', 'TargetUserName', 'TargetUser', 'target'],
  domain: ['domain', 'user.domain', 'account.domain', 'TargetDomainName', 'SubjectDomainName'],
  source_ip: [
    'source_ip', 'src_ip', 'src', 'src.ip', 'source.ip', 'client_ip', 'client.ip', 'remote_addr', 'remote_ip', 'ip',
    'ip_address', 'ipAddress', 'IpAddress', 'SourceIp', 'SourceNetworkAddress', 'network.src_ip', 'network.source_ip',
    'source.address', 'client.address', 'sip', 'SRC',
  ],
  destination_ip: [
    'destination_ip', 'dest_ip', 'dst_ip', 'dst', 'dst.ip', 'destination.ip', 'destination.address', 'network.dst_ip',
    'network.destination_ip', 'DestIp', 'DestinationIp', 'DestinationAddress', 'dip', 'DST',
  ],
  source_port: ['source_port', 'src_port', 'spt', 'source.port', 'network.src_port', 'SPT'],
  destination_port: ['destination_port', 'dest_port', 'dst_port', 'dpt', 'port', 'destination.port', 'network.dst_port', 'DPT'],
  action: ['action', 'event', 'event_name', 'eventName', 'activity', 'operation', 'event.action', 'event_type_action', 'Action'],
  event_type: ['event_type', 'eventType', 'category', 'event.category', 'EventType', 'log_type', 'kind'],
  outcome: ['outcome', 'result', 'event.outcome', 'Result', 'status_text'],
  status: ['status', 'event.status', 'Status'],
  severity: ['severity', 'level', 'log.level', 'priority', 'sev', 'Severity', 'Level', 'LEVEL'],
  message: ['message', 'msg', 'description', 'summary', 'text', 'event.original', 'body', 'log', 'Message', 'MESSAGE'],
  event_id: ['event_id', 'eventId', 'EventID', 'event_code', 'EventCode', 'code', 'event.code', 'EventId'],
  process_name: ['process_name', 'processName', 'process.name', 'image', 'exe', 'executable', 'NewProcessName', 'ProcessName'],
  command: ['command', 'cmd', 'command_line', 'commandLine', 'CommandLine', 'process.command_line', 'process.command', 'payload'],
  service_name: ['service_name', 'serviceName', 'service.name', 'service', 'unit', 'ServiceName'],
  logon_type: ['logon_type', 'logonType', 'LogonType'],
};

// Make structured text lookups case-insensitive by adding lowercase variants of every alias.
for (const key of Object.keys(ALIASES)) {
  const seen = new Set(ALIASES[key]);
  for (const alias of [...seen]) {
    const lower = alias.toLowerCase();
    if (!seen.has(lower)) { ALIASES[key].push(lower); seen.add(lower); }
  }
}

function getPath(obj, path) {
  let cur = obj;
  for (const part of path.split('.')) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

export function pickRaw(obj, paths) {
  for (const path of paths) {
    const v = getPath(obj, path);
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
}

export function pickScalar(obj, paths) {
  for (const path of paths) {
    const v = getPath(obj, path);
    if (v === undefined || v === null) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (isPlainObject(v)) {
      for (const k of ['name', 'value', 'text', 'username', 'id']) {
        if (typeof v[k] === 'string' || typeof v[k] === 'number') return v[k];
      }
    }
  }
  return undefined;
}

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_FIELD_KEYS = 150;
const MAX_FIELD_STRING = 2048;

function sanitizeFieldValue(v, depth = 0) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'string') return v.length > MAX_FIELD_STRING ? `${v.slice(0, MAX_FIELD_STRING)}…` : v;
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'boolean') return v;
  if (depth >= 3) return cleanString(v, 500);
  if (Array.isArray(v)) return v.slice(0, 30).map((x) => sanitizeFieldValue(x, depth + 1));
  if (isPlainObject(v)) {
    const out = {};
    let count = 0;
    for (const [k, val] of Object.entries(v)) {
      if (count >= 40) break;
      if (DANGEROUS_KEYS.has(k) || k.length > 100) continue;
      out[k] = sanitizeFieldValue(val, depth + 1);
      count++;
    }
    return out;
  }
  return cleanString(v, 500);
}

/** Produce a bounded, prototype-safe object for storage in fields_json. */
export function sanitizeFields(input, maxKeys = MAX_FIELD_KEYS) {
  const out = {};
  if (!isPlainObject(input)) return out;
  let count = 0;
  for (const [k, v] of Object.entries(input)) {
    if (count >= maxKeys) break;
    if (DANGEROUS_KEYS.has(k) || !k || k.length > 120) continue;
    const sv = sanitizeFieldValue(v);
    if (sv === undefined) continue;
    out[k] = sv;
    count++;
  }
  return out;
}

export function flattenFields(obj, prefix = '', depth = 0, out = {}, budget = { count: 0 }) {
  if (!isPlainObject(obj) || depth > 3) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (budget.count >= MAX_FIELD_KEYS) break;
    if (DANGEROUS_KEYS.has(k) || k.length > 100) continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (v === null || v === undefined) continue;
    if (isPlainObject(v) && depth < 2) {
      const nested = flattenFields(v, key, depth + 1, out, budget);
      if (nested !== out) return nested;
      // If the object was empty, store nothing for it.
      if (Object.keys(v).length === 0) continue;
    } else {
      if (key.length > 120) continue;
      out[key] = sanitizeFieldValue(v);
      budget.count++;
    }
  }
  return out;
}

export function mapSeverity(value) {
  if (value === null || value === undefined) return null;
  const s = String(value).trim().toLowerCase();
  if (!s) return null;
  if (/^(critical|crit|fatal|emerg|emergency|alert)$/.test(s)) return 'critical';
  if (/^(high|severe|error|err)$/.test(s) && s !== 'error' && s !== 'err') return 'high';
  if (/^(high|severe)$/.test(s)) return 'high';
  if (/^(error|err|medium|med)$/.test(s)) return 'medium';
  if (/^(warn|warning|low|notice)$/.test(s)) return 'low';
  if (/^(info|informational|information|debug|trace|verbose|none|6|7)$/.test(s)) return 'info';
  const n = Number(s);
  if (Number.isFinite(n)) {
    if (n <= 2) return 'critical';
    if (n === 3) return 'high';
    if (n === 4) return 'medium';
    if (n === 5) return 'low';
    return 'info';
  }
  return null;
}

export function normalizeEventType(value) {
  if (!value) return null;
  const s = String(value).trim().toLowerCase();
  return TYPE_ALIASES[s] || (EVENT_TYPES.includes(s) ? s : null);
}

export function inferEventType(action, message, outcome) {
  const text = `${action || ''} ${message || ''}`.toLowerCase();
  if (!text.trim()) return 'other';
  if (/(audit log clear|log cleared|clear.*event ?log|audit.*clear|tamper.*audit)/.test(text)) return 'audit';
  if (/(sudo|doas|pkexec|privilege|elevat|impersonat|role[_ ]?(assign|grant)|group[_ ]?member|member[_ ]?added|added to group|grant.*role|acl)/.test(text)) return 'privilege';
  if (/(service|systemd|daemon|unit)\b/.test(text) && !/(session|login|logon)/.test(text)) return 'service';
  if (/(process|exec|command|spawn|cron|script|shell|binary|program)/.test(text) && !/(login|logon|ssh)/.test(text)) return 'process';
  if (/(login|logon|logout|logoff|signin|sign-in|signout|auth|ssh|session|credential|kerberos|ntlm|mfa|otp|password|token)/.test(text)) {
    if (/(password (changed|reset)|changed password|reset password|account|user (created|deleted|disabled|enabled|modified|locked))/.test(text) && !/(failed|success|login|logon|auth)/.test(text.replace(/password (changed|reset)/g, ''))) return 'account';
    return 'authentication';
  }
  // Letter-boundary checks keep words like "blocked" from matching "locked".
  if (/(?<![a-z])(account|user|group|locked|disabled|enabled|created|deleted|modified|provision)(?![a-z])/.test(text)) return 'account';
  if (/(network|firewall|connect|connection|flow|dns|http|tcp|udp|packet|blocked|denied|allowed|scan|port)/.test(text)) return 'network';
  if (/(system|host|boot|shutdown|kernel|reboot|mount|disk)/.test(text)) return 'system';
  return 'other';
}

function outcomeFromValue(value) {
  if (value === null || value === undefined) return null;
  const s = String(value).trim().toLowerCase();
  if (!s) return null;
  if (/^(success|succeeded|successful|ok|accepted|allowed|permitted|connected|complete|completed|passed|pass|true|0)$/.test(s)) return 'success';
  if (/^(fail|failed|failure|error|errored|denied|blocked|block|drop|dropped|rejected|reject|invalid|unauthorized|unauthorised|forbidden|refused|locked|timeout|timed_out|false|1)$/.test(s)) return 'failure';
  if (/^(attempt|attempted|trying|try|pending)$/.test(s)) return 'attempt';
  if (/^(info|informational|notice|none|unknown)$/.test(s)) return 'info';
  if (/^[45]\d\d$/.test(s)) return 'failure';
  if (/^2\d\d$/.test(s)) return 'success';
  return null;
}

export function inferOutcome(action, message, explicitOutcome, status) {
  const explicit = outcomeFromValue(explicitOutcome);
  if (explicit) return explicit;
  const st = outcomeFromValue(status);
  if (st) return st;
  const text = `${action || ''} ${message || ''}`.toLowerCase();
  if (/(failed|failure|denied|blocked|block\b|dropped|drop\b|rejected|invalid|unauthori[sz]ed|forbidden|refused|not allowed|locked|error)/.test(text)) return 'failure';
  if (/(success|succeeded|accepted|allowed|permitted|connected|established|completed|logged in|ok\b)/.test(text)) return 'success';
  if (/(attempt|trying)/.test(text)) return 'attempt';
  return 'info';
}

function deriveAction(eventType, outcome) {
  switch (eventType) {
    case 'authentication':
      return outcome === 'failure' ? 'generic_auth_failed' : outcome === 'success' ? 'generic_auth_success' : 'generic_auth_event';
    case 'process': return 'generic_process_created';
    case 'network': return outcome === 'failure' ? 'generic_network_blocked' : 'generic_network_connection';
    case 'account': return 'generic_account_event';
    case 'privilege': return 'generic_privilege_event';
    case 'service': return 'generic_service_event';
    case 'audit': return 'generic_audit_event';
    case 'system': return 'generic_system_event';
    default: return 'generic_event';
  }
}

export function parsePort(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = typeof value === 'number' ? value : Number.parseInt(String(value).trim(), 10);
  return Number.isFinite(n) && n >= 0 && n <= 65535 ? n : null;
}

export function finalizeEvent(partial, ctx = {}) {
  const nowMs = ctx.nowMs ?? Date.now();
  let ms = null;
  let iso = null;
  let rawTs = partial.timestamp_raw;
  if (partial.ts_ms !== undefined && partial.ts_ms !== null) {
    ms = Number(partial.ts_ms);
    iso = partial.timestamp || isoFromMs(ms);
    if (!Number.isFinite(ms) || !iso) throw new Error('Invalid normalized timestamp.');
  } else {
    const source = partial.timestamp ?? partial.timestamp_raw;
    if (source === undefined || source === null || source === '') {
      throw new Error('Missing timestamp: record cannot be time-normalized.');
    }
    const parsed = parseTimestamp(source, { nowMs, allowSyslog: false });
    if (!parsed) throw new Error(`Unparseable timestamp: ${String(source).slice(0, 120)}`);
    ms = parsed.ms;
    iso = parsed.iso;
    if (rawTs === undefined || rawTs === null) rawTs = String(source);
  }

  const sourceType = SOURCE_TYPES.includes(partial.source_type) ? partial.source_type : 'generic_text';
  const eventType = normalizeEventType(partial.event_type) || inferEventType(partial.action, partial.message, partial.outcome);
  const outcome = OUTCOMES.includes(partial.outcome) ? partial.outcome : inferOutcome(partial.action, partial.message, partial.outcome, partial.status);
  let action = cleanString(partial.action, 128);
  action = action ? slugify(action, deriveAction(eventType, outcome)) : deriveAction(eventType, outcome);
  const explicitSeverity = mapSeverity(partial.severity);
  const severity = explicitSeverity || defaultSeverity(eventType, outcome, action);

  const event = {
    timestamp: iso,
    ts_ms: ms,
    timestamp_raw: cleanString(rawTs, 256),
    source_type: sourceType,
    source: cleanString(partial.source, 256) || defaultSource(sourceType),
    hostname: cleanString(partial.hostname, 256),
    username: normalizeUsername(partial.username),
    actor: normalizeUsername(partial.actor) || normalizeUsername(partial.username),
    target_user: normalizeUsername(partial.target_user),
    source_ip: normalizeIp(partial.source_ip),
    destination_ip: normalizeIp(partial.destination_ip),
    source_port: parsePort(partial.source_port),
    destination_port: parsePort(partial.destination_port),
    action,
    outcome,
    event_type: eventType,
    severity,
    event_id: partial.event_id !== undefined && partial.event_id !== null && partial.event_id !== '' ? cleanString(partial.event_id, 64) : null,
    logon_type: partial.logon_type !== undefined && partial.logon_type !== null && partial.logon_type !== '' ? cleanString(partial.logon_type, 32) : null,
    process_name: cleanString(partial.process_name, 512),
    command: cleanString(partial.command, 8192),
    service_name: cleanString(partial.service_name, 256),
    message: cleanString(partial.message, 8192),
    fields: sanitizeFields(partial.fields || {}),
  };
  return event;
}

function defaultSource(sourceType) {
  return {
    linux_auth: 'linux_auth', linux_syslog: 'linux_syslog', windows_event: 'Windows Event Log',
    json: 'json', generic_text: 'generic_text',
  }[sourceType] || 'log';
}

function defaultSeverity(eventType, outcome, action) {
  if (action === 'windows_audit_log_cleared' || action === 'windows_log_cleared') return 'critical';
  if (eventType === 'authentication') return outcome === 'failure' ? 'medium' : 'info';
  if (eventType === 'account') return outcome === 'failure' ? 'medium' : 'low';
  if (eventType === 'privilege') return 'low';
  if (eventType === 'network') return outcome === 'failure' ? 'low' : 'info';
  if (eventType === 'service') return /install/.test(action) ? 'medium' : 'info';
  if (eventType === 'process') return 'info';
  if (eventType === 'audit') return 'medium';
  return 'info';
}

/**
 * Normalize a generic structured record (JSON object or key/value map).
 * Windows-specific records are handled by the Windows parser before reaching this function.
 */
export function normalizeGenericRecord(obj, ctx = {}) {
  if (!isPlainObject(obj)) throw new Error('Record is not a JSON object.');
  const sourceType = ctx.sourceType || 'json';
  const tsValue = pickRaw(obj, ALIASES.timestamp);
  if (tsValue === undefined) throw new Error('Missing timestamp field (looked for timestamp, time, ts, @timestamp, datetime, date, event_time, TimeCreated, TimeGenerated, UtcTime).');

  const actionRaw = pickScalar(obj, ALIASES.action);
  const messageRaw = pickScalar(obj, ALIASES.message);
  const explicitType = normalizeEventType(pickScalar(obj, ALIASES.event_type));
  const outcomeRaw = pickScalar(obj, ALIASES.outcome);
  const statusRaw = pickScalar(obj, ALIASES.status);
  const actionSlug = actionRaw !== undefined ? slugify(actionRaw, '') : '';
  const message = messageRaw !== undefined ? String(messageRaw) : (actionRaw !== undefined ? String(actionRaw) : '');
  const eventType = explicitType || inferEventType(actionSlug, message, outcomeRaw);
  const outcome = inferOutcome(actionSlug, message, outcomeRaw, statusRaw);
  const action = actionSlug || deriveAction(eventType, outcome);
  const severityRaw = pickScalar(obj, ALIASES.severity);

  const fields = flattenFields(obj);
  // Preserve top-level scalar identity fields as well for normalized inspection.
  const extras = {
    ...fields,
    _normalized: {
      inferred_event_type: !explicitType,
      inferred_outcome: outcomeFromValue(outcomeRaw) === null && outcomeFromValue(statusRaw) === null,
    },
  };

  const partial = {
    source_type: sourceType,
    timestamp: tsValue,
    timestamp_raw: typeof tsValue === 'object' ? JSON.stringify(tsValue) : String(tsValue),
    source: pickScalar(obj, ALIASES.source),
    hostname: pickScalar(obj, ALIASES.hostname),
    username: pickScalar(obj, ALIASES.username),
    actor: pickScalar(obj, ALIASES.actor),
    target_user: pickScalar(obj, ALIASES.target_user),
    source_ip: pickScalar(obj, ALIASES.source_ip),
    destination_ip: pickScalar(obj, ALIASES.destination_ip),
    source_port: pickScalar(obj, ALIASES.source_port),
    destination_port: pickScalar(obj, ALIASES.destination_port),
    action,
    outcome,
    event_type: eventType,
    severity: mapSeverity(severityRaw) || undefined,
    event_id: pickScalar(obj, ALIASES.event_id),
    logon_type: pickScalar(obj, ALIASES.logon_type),
    process_name: pickScalar(obj, ALIASES.process_name),
    command: pickScalar(obj, ALIASES.command),
    service_name: pickScalar(obj, ALIASES.service_name),
    message,
    fields: extras,
  };
  if (sourceType === 'json' && !partial.source) partial.source = 'json';
  return finalizeEvent(partial, ctx);
}

export function parseKeyValuePairs(text) {
  const out = {};
  const re = /([A-Za-z_][A-Za-z0-9_.-]*)=("([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|([^\s,]+))/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const key = m[1];
    const val = m[3] !== undefined ? m[3].replace(/\\"/g, '"') : m[4] !== undefined ? m[4] : m[5];
    if (!DANGEROUS_KEYS.has(key)) out[key] = val;
  }
  return out;
}

export { SEVERITY_RANK };
