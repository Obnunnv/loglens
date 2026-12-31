import { parseTimestamp, parseSyslogTimestamp, isoFromMs } from '../../time.js';
import { normalizeIp, toInt } from '../../util.js';
import { finalizeEvent, parseKeyValuePairs, inferEventType, inferOutcome } from '../normalize.js';
import { streamLines } from '../lines.js';

export const AUTH_PROGRAMS = new Set([
  'sshd', 'sshd-session', 'sudo', 'su', 'su-l', 'login', 'systemd-logind', 'useradd', 'usermod', 'userdel',
  'groupadd', 'groupmod', 'groupdel', 'gpasswd', 'passwd', 'chage', 'polkitd', 'pkexec', 'doas', 'auth',
  'pam_unix', 'ssh', 'newgrp', 'chsh', 'chfn',
]);

const AUTH_KEYWORDS = /(sshd|sudo|pam_unix|accepted (password|publickey)|failed (password|publickey)|invalid user|session opened for user|new user:|password changed for|successful su|failed su|authentication failure)/i;

export function looksLikeAuthLine(line) {
  if (!AUTH_KEYWORDS.test(line)) return false;
  const m = /^[A-Z][a-z]{2}\s{1,2}\d{1,2}\s\d{2}:\d{2}:\d{2}\s+\S+\s+([^\s:\[]+)/.exec(line);
  if (m) {
    const prog = m[1].toLowerCase();
    if (AUTH_PROGRAMS.has(prog)) return true;
    if (prog.startsWith('pam_') || prog.includes('sshd')) return true;
  }
  // Also allow ISO/RFC5424 auth lines.
  if (/(sshd|sudo|pam_unix|useradd|usermod|passwd)\b/.test(line)) return true;
  return false;
}

/**
 * Parse RFC 3164, ISO-timestamped syslog, and basic RFC 5424 headers.
 * Throws on syslog-like lines with an invalid timestamp.
 */
export function parseSyslogHeader(line, nowMs = Date.now()) {
  // RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
  let m = /^<(\d{1,3})>(\d{1,2})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/.exec(line);
  if (m) {
    const tsRaw = m[3];
    const parsed = parseTimestamp(tsRaw, { nowMs });
    if (!parsed) throw new Error(`Invalid RFC 5424 timestamp: ${tsRaw}`);
    const pid = /^\d+$/.test(m[6]) ? m[6] : null;
    const program = m[5] === '-' ? 'syslog' : m[5];
    let msg = m[9] || '';
    if (m[8] !== '-') msg = msg.trim();
    return { rfc: '5424', tsMs: parsed.ms, tsIso: parsed.iso, tsRaw, host: m[4] === '-' ? null : m[4], program, pid, message: msg };
  }
  // RFC 3164: Mmm dd HH:mm:ss host program[pid]: message
  m = /^([A-Z][a-z]{2}\s{1,2}\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$/.exec(line);
  if (m) {
    const tsRaw = m[1];
    const ms = parseSyslogTimestamp(tsRaw, nowMs);
    if (ms === null) throw new Error(`Invalid syslog timestamp: ${tsRaw}`);
    return { rfc: '3164', tsMs: ms, tsIso: isoFromMs(ms), tsRaw, host: m[2], program: m[3], pid: m[4] || null, message: m[5] || '' };
  }
  // ISO-timestamped syslog: 2026-12-28T10:00:00Z host program[pid]: message
  m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$/.exec(line);
  if (m) {
    const tsRaw = m[1];
    const parsed = parseTimestamp(tsRaw, { nowMs });
    if (!parsed) throw new Error(`Invalid syslog timestamp: ${tsRaw}`);
    return { rfc: 'iso', tsMs: parsed.ms, tsIso: parsed.iso, tsRaw, host: m[2], program: m[3], pid: m[4] || null, message: m[5] || '' };
  }
  return null;
}

function baseFields(program, pid) {
  const f = { program };
  if (pid) f.pid = String(pid);
  return f;
}

function eventFrom(header, overrides, sourceType) {
  return {
    source_type: sourceType,
    timestamp: header.tsIso,
    ts_ms: header.tsMs,
    timestamp_raw: header.tsRaw,
    hostname: header.host,
    source: header.program,
    fields: { ...baseFields(header.program, header.pid), ...(overrides.fields || {}) },
    ...overrides,
    fields: { ...baseFields(header.program, header.pid), ...(overrides.fields || {}) },
  };
}

/** Parse a Linux auth/syslog program message into normalized event fields. */
export function parseLinuxMessage(header, sourceType = 'linux_auth') {
  const programRaw = header.program || '';
  const prog = programRaw.toLowerCase().replace(/^sshd-session$/, 'sshd');
  const msg = header.message || '';
  const ev = (overrides) => eventFrom(header, overrides, sourceType);
  let m;

  if (prog === 'sshd') {
    m = /^Failed\s+(\S+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      const invalid = Boolean(m[2]);
      return ev({
        action: 'ssh_login_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: m[3], source_ip: m[4], source_port: toInt(m[5]),
        message: msg,
        fields: { auth_method: m[1], invalid_user: invalid, ...(invalid ? { support_hint: 'invalid_user_probe' } : {}) },
      });
    }
    m = /^Invalid user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_invalid_user', event_type: 'authentication', outcome: 'failure', severity: 'low',
        username: m[1], source_ip: m[2], source_port: toInt(m[3]), message: msg,
        fields: { support_only: true, invalid_user: true },
      });
    }
    m = /^Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)(.*)$/i.exec(msg);
    if (m) {
      const rest = m[5] || '';
      const keyMatch = /(?:ED25519|ECDSA|RSA|DSA)\s+SHA256:(\S+)/i.exec(rest);
      return ev({
        action: 'ssh_login_success', event_type: 'authentication', outcome: 'success', severity: 'info',
        username: m[2], source_ip: m[3], source_port: toInt(m[4]), message: msg,
        fields: { auth_method: m[1], ...(keyMatch ? { key_fingerprint: keyMatch[0] } : {}) },
      });
    }
    if (/^pam_unix\(sshd:auth\):\s+authentication failure/i.test(msg)) {
      const kv = parseKeyValuePairs(msg);
      return ev({
        action: 'pam_auth_failure', event_type: 'authentication', outcome: 'failure', severity: 'low',
        username: kv.user || null, source_ip: kv.rhost || null, message: msg,
        fields: { ...kv, support_only: true },
      });
    }
    if (/^pam_unix\(sshd:session\):\s+session (opened|closed) for user\s+([^\s(]+)/i.test(msg)) {
      m = /^pam_unix\(sshd:session\):\s+session (opened|closed) for user\s+([^\s(]+)/i.exec(msg);
      return ev({
        action: m[1].toLowerCase() === 'opened' ? 'session_opened' : 'session_closed',
        event_type: 'authentication', outcome: 'info', severity: 'info', username: m[2], message: msg,
        fields: { support_only: true },
      });
    }
    m = /maximum authentication attempts exceeded for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_max_attempts', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: m[1], source_ip: m[2], source_port: toInt(m[3]), message: msg,
        fields: { support_only: true },
      });
    }
    m = /^(?:Disconnected from|Received disconnect from)\s+(?:authenticating user\s+(\S+)\s+)?(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_disconnected', event_type: 'authentication', outcome: 'info', severity: 'info',
        username: m[1] || null, source_ip: m[2], source_port: toInt(m[3]), message: msg,
        fields: { support_only: true },
      });
    }
    m = /^Connection closed by\s+(?:authenticating user\s+(\S+)\s+)?(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_connection_closed', event_type: 'authentication', outcome: 'info', severity: 'info',
        username: m[1] || null, source_ip: m[2], source_port: toInt(m[3]), message: msg,
        fields: { support_only: true },
      });
    }
    m = /^Connection from\s+(\S+)\s+port\s+(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_connection', event_type: 'network', outcome: 'info', severity: 'info',
        source_ip: m[1], source_port: toInt(m[2]), message: msg, fields: { support_only: true },
      });
    }
    m = /^Did not receive identification string from\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'ssh_no_identification', event_type: 'network', outcome: 'info', severity: 'low',
        source_ip: m[1], message: msg, fields: { support_only: true },
      });
    }
    return ev({ action: 'ssh_other', event_type: 'other', outcome: 'info', severity: 'info', message: msg });
  }

  if (prog === 'sudo') {
    // Denied attempts also contain "USER=... ; COMMAND=..." so they must be classified before accepted commands.
    m = /^(\S+)\s*:\s*.*NOT in sudoers/i.exec(msg);
    if (m) {
      return ev({ action: 'sudo_denied', event_type: 'privilege', outcome: 'failure', severity: 'medium', username: m[1], message: msg });
    }
    m = /^(\S+)\s*:\s*.*command not allowed/i.exec(msg);
    if (m) {
      return ev({ action: 'sudo_denied', event_type: 'privilege', outcome: 'failure', severity: 'medium', username: m[1], message: msg });
    }
    m = /^(\S+)\s*:\s*(.*?)\s*USER=(\S+)\s*;\s*COMMAND=(.*)$/.exec(msg);
    if (m) {
      const tty = /TTY=(\S+)/.exec(msg)?.[1] || null;
      const pwd = /PWD=(.*?)\s*;\s*USER=/.exec(msg)?.[1] || null;
      return ev({
        action: 'sudo_command', event_type: 'privilege', outcome: 'success', severity: 'low',
        username: m[1], actor: m[1], target_user: m[3], command: m[4], message: msg,
        fields: { tty, pwd },
      });
    }
    m = /^pam_unix\(sudo:auth\):\s+authentication failure.*?(?:user=(\S+))?$/i.exec(msg);
    if (m) {
      const kv = parseKeyValuePairs(msg);
      return ev({
        action: 'sudo_auth_failure', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: m[1] || kv.user || null, message: msg, fields: { ...kv, support_only: true },
      });
    }
    m = /^pam_unix\(sudo:session\):\s+session opened for user\s+(\S+)\s+by\s+(\S+?)\(uid=/i.exec(msg);
    if (m) {
      return ev({
        action: 'sudo_session', event_type: 'privilege', outcome: 'info', severity: 'info',
        username: m[2], actor: m[2], target_user: m[1], message: msg, fields: { support_only: true },
      });
    }
    return ev({ action: 'sudo_event', event_type: 'privilege', outcome: inferOutcome('sudo', msg), severity: 'info', message: msg });
  }

  if (prog === 'su' || prog === 'su-l') {
    m = /^Successful su for\s+(\S+)\s+by\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'su_success', event_type: 'privilege', outcome: 'success', severity: 'low',
        username: m[2], actor: m[2], target_user: m[1], message: msg,
      });
    }
    m = /^FAILED SU \(to\s+(\S+)\)\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'su_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: m[2], actor: m[2], target_user: m[1], message: msg,
      });
    }
    m = /^pam_unix\(su(?:-l)?:session\):\s+session opened for user\s+(\S+?)(?:\(uid=\d+\))?\s+by\s+(\S+?)(?:\(uid=\d+\))?\s*$/i.exec(msg);
    if (m) {
      return ev({
        action: 'su_success', event_type: 'privilege', outcome: 'success', severity: 'low',
        username: m[2], actor: m[2], target_user: m[1], message: msg,
      });
    }
    if (/^pam_unix\(su(?:-l)?:auth\):\s+authentication failure/i.test(msg)) {
      const kv = parseKeyValuePairs(msg);
      return ev({
        action: 'su_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: kv.user || null, message: msg, fields: { ...kv },
      });
    }
    return ev({ action: 'su_event', event_type: 'privilege', outcome: inferOutcome('su', msg), severity: 'info', message: msg });
  }

  if (prog === 'useradd' || prog === 'adduser') {
    m = /new user:\s*name=([^,]+),\s*UID=(\d+),\s*GID=(\d+),\s*home=([^,]*),\s*shell=([^,]*)(?:,\s*from=(\S+))?/i.exec(msg);
    if (m) {
      const uid = Number(m[2]);
      return ev({
        action: 'user_created', event_type: 'account', outcome: 'success', severity: uid === 0 ? 'high' : 'low',
        username: m[1].trim(), target_user: m[1].trim(), message: msg,
        fields: { uid, gid: Number(m[3]), home: m[4], shell: m[5], from: m[6] || null },
      });
    }
    m = /failed adding user\s+'?([^',\s]+)'?/i.exec(msg);
    if (m) return ev({ action: 'user_add_failed', event_type: 'account', outcome: 'failure', severity: 'medium', username: m[1], message: msg });
    return ev({ action: 'useradd_event', event_type: 'account', outcome: inferOutcome('useradd', msg), severity: 'low', message: msg });
  }

  if (prog === 'userdel' || prog === 'deluser') {
    m = /(?:delete user|Removing user)\s+'?([^',\s]+)'?/i.exec(msg);
    if (m) return ev({ action: 'user_deleted', event_type: 'account', outcome: 'success', severity: 'low', username: m[1], target_user: m[1], message: msg });
    return ev({ action: 'userdel_event', event_type: 'account', outcome: inferOutcome('userdel', msg), severity: 'low', message: msg });
  }

  if (prog === 'usermod' || prog === 'chage' || prog === 'chsh' || prog === 'chfn') {
    m = /add\s+'([^']+)'\s+to\s+(?:shadow\s+)?group\s+'?([^'\s]+)'?/i.exec(msg);
    if (m) {
      return ev({
        action: 'group_member_added', event_type: 'account', outcome: 'success', severity: 'low',
        username: m[1], target_user: m[2], message: msg, fields: { group: m[2] },
      });
    }
    m = /add\s+'([^']+)'\s+to\s+shadow group/i.exec(msg);
    if (m) {
      return ev({
        action: 'group_member_added', event_type: 'account', outcome: 'success', severity: 'low',
        username: m[1], target_user: 'shadow', message: msg, fields: { group: 'shadow' },
      });
    }
    m = /(?:user|account)\s+'?([^'\s]+)'?/i.exec(msg);
    return ev({
      action: 'user_modified', event_type: 'account', outcome: inferOutcome(prog, msg) === 'failure' ? 'failure' : 'success',
      severity: 'low', username: m ? m[1] : null, target_user: m ? m[1] : null, message: msg,
    });
  }

  if (prog === 'groupadd' || prog === 'groupmod' || prog === 'groupdel') {
    m = /new group:\s*name=([^,]+),\s*GID=(\d+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'group_created', event_type: 'account', outcome: 'success', severity: 'low',
        target_user: m[1].trim(), message: msg, fields: { group_name: m[1].trim(), gid: Number(m[2]) },
      });
    }
    m = /group\s+'?([^'\s]+)'?/i.exec(msg);
    return ev({ action: `${prog}_event`, event_type: 'account', outcome: inferOutcome(prog, msg), severity: 'low', target_user: m ? m[1] : null, message: msg, fields: m ? { group_name: m[1] } : {} });
  }

  if (prog === 'gpasswd') {
    m = /(?:add member|user)\s+(\S+)\s+(?:to|added to)\s+group\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'group_member_added', event_type: 'account', outcome: 'success', severity: 'low',
        username: m[1], target_user: m[2], message: msg, fields: { group: m[2] },
      });
    }
    m = /(?:remove member|user)\s+(\S+)\s+(?:from|removed from)\s+group\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({
        action: 'group_member_removed', event_type: 'account', outcome: 'success', severity: 'low',
        username: m[1], target_user: m[2], message: msg, fields: { group: m[2] },
      });
    }
    return ev({ action: 'gpasswd_event', event_type: 'account', outcome: inferOutcome('gpasswd', msg), severity: 'low', message: msg });
  }

  if (prog === 'passwd' || prog === 'pam_unix') {
    m = /password changed for\s+(\S+)/i.exec(msg);
    if (m) {
      return ev({ action: 'password_changed', event_type: 'account', outcome: 'success', severity: 'low', username: m[1], target_user: m[1], message: msg });
    }
    m = /user\s+'?([^'\s]+)'?\s+does not exist/i.exec(msg);
    if (m) return ev({ action: 'password_change_failed', event_type: 'account', outcome: 'failure', severity: 'low', username: m[1], message: msg });
    if (/authentication failure/i.test(msg) || /permission denied/i.test(msg)) {
      return ev({ action: 'password_change_failed', event_type: 'account', outcome: 'failure', severity: 'low', message: msg });
    }
    return ev({ action: `${prog}_event`, event_type: 'account', outcome: inferOutcome(prog, msg), severity: 'low', message: msg });
  }

  if (prog === 'login' || prog === 'systemd-logind' || prog === 'polkitd') {
    m = /session (opened|closed) for user\s+([^\s(]+)/i.exec(msg);
    if (m) {
      return ev({
        action: m[1].toLowerCase() === 'opened' ? 'session_opened' : 'session_closed',
        event_type: 'authentication', outcome: 'info', severity: 'info', username: m[2], message: msg,
        fields: { support_only: true },
      });
    }
    m = /New session\s+\d+\s+of user\s+(\S+?)\.?$/i.exec(msg);
    if (m) {
      return ev({ action: 'session_opened', event_type: 'authentication', outcome: 'info', severity: 'info', username: m[1], message: msg, fields: { support_only: true } });
    }
    if (/Removed session/i.test(msg)) {
      return ev({ action: 'session_closed', event_type: 'authentication', outcome: 'info', severity: 'info', message: msg, fields: { support_only: true } });
    }
    if (prog === 'polkitd') {
      m = /(?:Registered Authentication Agent for unix-process:\d+ \[[^\]]+\] \(system name ([^)]+)\)|Operator of unix-session)/i.exec(msg);
      return ev({
        action: 'polkit_event', event_type: 'privilege', outcome: inferOutcome('polkit', msg), severity: 'low',
        username: m ? m[1] : null, message: msg, fields: { support_only: true },
      });
    }
    return ev({ action: `${prog.replace(/-/g, '_')}_event`, event_type: 'authentication', outcome: 'info', severity: 'info', message: msg });
  }

  if (prog === 'systemd') {
    m = /^(Started|Stopped|Reloaded|Restarted|Failed to start|Failed to stop)\s+([A-Za-z0-9@_.:\\-]+\.service)(?:\s+-\s+(.*))?$/i.exec(msg);
    if (m) {
      const verb = m[1].toLowerCase();
      const unit = m[2];
      const description = m[3] || null;
      const svc = unit.replace(/\.service$/i, '');
      let action = 'service_started';
      let outcome = 'success';
      let severity = 'info';
      if (verb === 'stopped') action = 'service_stopped';
      else if (verb === 'reloaded') action = 'service_reloaded';
      else if (verb === 'restarted') action = 'service_restarted';
      else if (verb.startsWith('failed')) { action = 'service_failed'; outcome = 'failure'; severity = 'medium'; }
      return ev({
        action, event_type: 'service', outcome, severity, service_name: svc, message: msg,
        fields: { unit, description, ...(action === 'service_failed' ? { service_error: true } : {}) },
      });
    }
    m = /^(Starting|Stopping|Reloading|Restarting)\s+([A-Za-z0-9@_.:\\-]+\.service)(?:\s+-\s+(.*))?$/i.exec(msg);
    if (m) {
      return ev({
        action: 'systemd_unit_transition', event_type: 'system', outcome: 'info', severity: 'info',
        service_name: m[2].replace(/\.service$/i, ''), message: msg,
        fields: { unit: m[2], description: m[3] || null, support_only: true },
      });
    }
    if (/^Failed to (?:start|stop|reload)\b/i.test(msg)) {
      return ev({ action: 'systemd_failed', event_type: 'system', outcome: 'failure', severity: 'medium', message: msg });
    }
    return ev({ action: 'systemd_event', event_type: 'system', outcome: 'info', severity: 'info', message: msg, fields: { support_only: true } });
  }

  if (prog === 'cron' || prog === 'crond') {
    m = /^\(([^)]+)\)\s+CMD\s+\((.*)\)\s*$/.exec(msg);
    if (m) {
      return ev({
        action: 'cron_command', event_type: 'process', outcome: 'info', severity: 'info',
        username: m[1].trim(), actor: m[1].trim(), command: m[2], process_name: 'cron', message: msg,
        fields: { cron_user: m[1].trim() },
      });
    }
    if (/session opened for user\s+(\S+)/i.test(msg)) {
      m = /session opened for user\s+(\S+)/i.exec(msg);
      return ev({ action: 'session_opened', event_type: 'authentication', outcome: 'info', severity: 'info', username: m[1], message: msg, fields: { support_only: true } });
    }
    return ev({ action: 'cron_event', event_type: 'system', outcome: 'info', severity: 'info', message: msg });
  }

  if (prog === 'kernel') {
    const ufw = /\[UFW\s+(BLOCK|ALLOW|LIMIT|DENY|REJECT)\]/i.exec(msg);
    if (ufw) {
      const kv = parseKeyValuePairs(msg);
      const verdict = ufw[1].toUpperCase();
      const failure = ['BLOCK', 'DENY', 'REJECT'].includes(verdict);
      const outcome = verdict === 'ALLOW' ? 'success' : verdict === 'LIMIT' ? 'attempt' : 'failure';
      return ev({
        action: verdict === 'ALLOW' ? 'firewall_allowed' : verdict === 'LIMIT' ? 'firewall_limited' : 'firewall_blocked',
        event_type: 'network', outcome, severity: 'low',
        source_ip: kv.SRC, destination_ip: kv.DST, source_port: toInt(kv.SPT), destination_port: toInt(kv.DPT),
        message: msg,
        fields: { proto: kv.PROTO, in_interface: kv.IN, out_interface: kv.OUT, verdict, ...(failure ? { firewall_action: 'blocked' } : {}) },
      });
    }
    if (/\b(SRC=\S+).*\b(DST=\S+)/.test(msg) && /\b(DROP|REJECT|ACCEPT|BLOCK)\b/i.test(msg)) {
      const kv = parseKeyValuePairs(msg);
      const verdict = (/\b(DROP|REJECT|ACCEPT|BLOCK)\b/i.exec(msg)?.[1] || '').toUpperCase();
      return ev({
        action: verdict === 'ACCEPT' ? 'firewall_allowed' : 'firewall_blocked',
        event_type: 'network', outcome: verdict === 'ACCEPT' ? 'success' : 'failure', severity: 'low',
        source_ip: kv.SRC, destination_ip: kv.DST, source_port: toInt(kv.SPT), destination_port: toInt(kv.DPT),
        message: msg, fields: { proto: kv.PROTO, verdict, ...kv },
      });
    }
    if (/Out of memory:\s*Killed process/i.test(msg)) {
      return ev({ action: 'oom_kill', event_type: 'system', outcome: 'failure', severity: 'high', message: msg });
    }
    return ev({ action: 'kernel_event', event_type: 'system', outcome: 'info', severity: 'info', message: msg });
  }

  if (prog === 'auditd' || prog === 'audit') {
    const kv = parseKeyValuePairs(msg);
    return ev({
      action: 'audit_event', event_type: 'audit', outcome: 'info', severity: 'info', message: msg,
      username: kv.acct || kv.user || null, command: kv.cmd || kv.exe || null, fields: kv,
    });
  }

  // Generic program fallback: preserve the event, infer what we can.
  const action = `${prog.replace(/[^a-z0-9]+/g, '_') || 'program'}_event`;
  const eventType = inferEventType(prog, msg) || 'other';
  const outcome = inferOutcome(action, msg);
  const kv = parseKeyValuePairs(msg);
  return ev({
    action, event_type: eventType, outcome, severity: outcome === 'failure' ? 'medium' : 'info',
    source_ip: kv.src || kv.SRC || kv.rhost || null, destination_ip: kv.dst || kv.DST || null,
    username: kv.user || kv.acct || null, message: msg, fields: { ...kv },
  });
}

export async function* parseLinuxStream(filePath, ctx = {}) {
  const mode = ctx.mode === 'auth' ? 'linux_auth' : 'linux_syslog';
  const nowMs = ctx.nowMs ?? Date.now();
  for await (const { line, lineNumber } of streamLines(filePath)) {
    if (!line.trim()) continue;
    if (ctx.maxRecordBytes && Buffer.byteLength(line, 'utf8') > ctx.maxRecordBytes) {
      yield { malformed: true, raw: line.slice(0, 4096), error: `Record exceeds maximum size of ${ctx.maxRecordBytes} bytes.`, lineNumber };
      continue;
    }
    try {
      const header = parseSyslogHeader(line, nowMs);
      if (!header) throw new Error('Unrecognized syslog header. Expected "Mmm dd HH:mm:ss host program[pid]: message", ISO-timestamped syslog, or RFC 5424.');
      const partial = parseLinuxMessage(header, mode);
      const event = finalizeEvent(partial, { nowMs });
      yield { event, raw: line, lineNumber };
    } catch (err) {
      yield { malformed: true, raw: line, error: err.message, lineNumber };
    }
  }
}
