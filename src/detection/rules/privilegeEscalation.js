import {
  isServiceAccount, isExternalIp, makeFinding, windowLabel, binarySearchFirstAtOrAfter,
} from '../helpers.js';

const PATTERNS = [
  {
    id: 'credential_file_access', tier: 'high', label: 'Access to credential or secret files',
    re: /\b(?:cat|less|more|head|tail|cp|scp|base64|strings|xxd|od|vi|vim|nano|awk|sed|grep|tar|zip)\b[^\n]*?(?:\/etc\/(?:shadow|gshadow|sudoers)|(?:^|[\s/])\.ssh\/|id_rsa\b|authorized_keys|\.kdbx\b|\.pem\b|credentials\b|\/root\/\.|\\windows\\system32\\config\\(?:sam|system|security))/i,
  },
  {
    id: 'reverse_shell', tier: 'high', label: 'Reverse shell or network shell',
    re: /\b(?:nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\b|\/dev\/(?:tcp|udp)\/\d{1,5}\/\d{1,5}\b|\b(?:bash|sh)\s+-i\s+>&|\b(?:python[23]?|perl|ruby|php)\b[^\n]*(?:socket|fsockopen)[^\n]*(?:connect|dup2)/i,
  },
  {
    id: 'download_and_execute', tier: 'high', label: 'Download and execute',
    re: /\b(?:curl|wget)\b[^\n]*(?:\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python[23]?|perl|ruby)\b|;\s*(?:ba|z|da)?sh\s+\/tmp\/)|(?:curl|wget)\b[^\n]*-o\s+\/tmp\/[^\s;&|]+[^\n]*(?:&&|;)[^\n]*chmod\s+\+x/i,
  },
  {
    id: 'encoded_payload', tier: 'high', label: 'Decoded or encoded payload execution',
    re: /\bbase64\s+(?:-d|--decode)\b|\becho\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(?:-d|--decode)\b|\bxxd\s+-r\s+-p\b|\b(?:python[23]?|perl|ruby)\s+-c\b[^\n]*(?:base64|b64decode|exec\()/i,
  },
  {
    id: 'security_tampering', tier: 'high', label: 'Security control tampering',
    re: /\b(?:setenforce\s+0|systemctl\s+(?:stop|disable|mask)\s+(?:auditd|firewalld|ufw|apparmor|fail2ban|rsyslog|syslog(?:-ng)?|iptables)|service\s+(?:auditd|firewalld|ufw|apparmor|fail2ban|rsyslog)\s+stop|ufw\s+disable|iptables\s+(?:-F|--flush)|pkill\s+-9\s+(?:auditd|rsyslogd|syslogd|firewalld)|auditctl\s+-e\s+0)\b/i,
  },
  {
    id: 'account_manipulation', tier: 'high', label: 'Privileged account manipulation',
    re: /\b(?:useradd|adduser|usermod|userdel|deluser|groupadd|gpasswd|visudo|chpasswd|passwd)\b[^\n]*(?:-u\s*0\b|-G\s*(?:sudo|wheel|root|adm|docker)\b|-aG\s*(?:sudo|wheel|root|adm|docker)\b|\/etc\/sudoers|root\b|--system|--uid\s*0\b)|\b(?:usermod|gpasswd)\b[^\n]*(?:sudo|wheel|docker|adm)\b|\bvisudo\b|\bpasswd\s+root\b/i,
  },
  {
    id: 'credential_dumping', tier: 'high', label: 'Credential dumping',
    re: /\b(?:mimikatz|sekurlsa|procdump(?:\.exe)?[^\n]*lsass|lsass\.dmp|comsvcs\.dll[^\n]*minidump|secretsdump|ntdsutil|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)|gsecdump|pwdump)\b/i,
  },
  {
    id: 'destructive_action', tier: 'high', label: 'Destructive disk or data command',
    re: /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+\/(?:\s|$|\*)|\bmkfs(?:\.\w+)?\s+\/dev\/|\bdd\s+if=\/dev\/(?:zero|urandom)\s+of=\/dev\/(?:sd|nvme|hd)|\bshred\s+[^\n]*\/dev\/(?:sd|nvme)|\b(?:wipefs|fdisk)\b[^\n]*\/dev\//i,
  },
  {
    id: 'persistence', tier: 'high', label: 'Persistence mechanism modification',
    re: /(?:^|[\s;|&])(?:crontab\s+(?!-l\b)[^\n]+|\/etc\/cron\b|echo[^\n]*>>?[^\n]*(?:authorized_keys|rc\.local|cron)|\/etc\/systemd\/system\/[^\s]+\.service\b)/i,
  },
  {
    id: 'container_escape', tier: 'high', label: 'Container escape or host mount',
    re: /\b(?:docker|podman)\s+run\b[^\n]*(?:--privileged|--pid[= ]host|--net(?:work)?[= ]host|-v\s+\/:\/)|nsenter\b[^\n]*--target|\bchroot\s+\/|mount\s+-t\s+(?:proc|sysfs|overlay)\b/i,
  },
  {
    id: 'kernel_module', tier: 'high', label: 'Kernel module loading',
    re: /\b(?:insmod|modprobe)\b[^\n]*\.ko\b|\b(?:insmod|modprobe)\b[^\n]*(?:rootkit|backdoor|evil)/i,
  },
  {
    id: 'service_account_shell', tier: 'medium', label: 'Shell or interpreter spawned by a service account',
    re: /(?:\/bin\/)?(?:ba|z|da|k)?sh\b|\bpython[23]?\b|\bperl\b|\bruby\b|\bnc\b|\bsocat\b|\bvi(?:m)?\b|\bless\b/i,
    condition: (e) => isServiceAccount(e.actor || e.username),
  },
];

function normLogonId(value) {
  if (!value) return null;
  let s = String(value).trim().toLowerCase();
  if (!/^0x[0-9a-f]+$/.test(s)) return s || null;
  s = `0x${s.slice(2).replace(/^0+(?=.)/, '')}`;
  return s;
}

function isPrivilegedCommand(e) {
  if (['sudo_command', 'doas_command', 'pkexec_command'].includes(e.action)) return true;
  if (e.event_type === 'privilege' && e.outcome === 'success' && e.command && /(sudo|doas|pkexec|elevat|privilege)/.test(e.action || '')) return true;
  return false;
}

export default {
  id: 'unusual-privilege-escalation',
  name: 'Unusual privilege escalation',
  description: 'Inspects privileged commands (sudo/doas/pkexec) for high-risk behaviors such as credential-file access, reverse shells, download-and-execute chains, security-control tampering, account manipulation, or persistence. It also correlates Windows 4672 "special privileges assigned" events with externally sourced 4624 logons sharing the same logon ID. Heuristics can overlap with legitimate administrative automation.',
  severity: 'high',
  confidence: 75,
  category: 'Privilege Escalation',
  mitre: 'T1548 – Abuse Elevation Control Mechanism; T1059 – Command and Scripting Interpreter; T1134 – Access Token Manipulation',
  defaultConfig: {
    window_minutes: 5,
    include_windows_privileged_logon: true,
    flag_service_account_shells: true,
  },
  configSchema: [
    { key: 'window_minutes', label: 'Windows logon correlation window (minutes)', type: 'number', min: 1, max: 120 },
    { key: 'include_windows_privileged_logon', label: 'Correlate 4672 privileges with external 4624 logons', type: 'boolean' },
    { key: 'flag_service_account_shells', label: 'Flag shells spawned by service/web accounts', type: 'boolean' },
  ],
  run({ events, config }) {
    const findings = [];
    const windowMinutes = Math.max(1, Number(config.window_minutes) || 5);
    const windowMs = windowMinutes * 60000;

    for (const e of events.filter(isPrivilegedCommand)) {
      const command = e.command || e.fields?.command || '';
      if (!command) continue;
      const matched = [];
      for (const p of PATTERNS) {
        if (p.id === 'service_account_shell' && config.flag_service_account_shells === false) continue;
        if (p.condition && !p.condition(e)) continue;
        if (p.re.test(command)) matched.push(p);
      }
      if (!matched.length) continue;
      const highMatches = matched.filter((p) => p.tier === 'high');
      const serviceShell = matched.some((p) => p.id === 'service_account_shell');
      const actor = e.actor || e.username || 'unknown';
      const target = e.target_user || 'unknown';
      const primary = matched[0];
      const confidenceDelta = (highMatches.length ? 4 : -8) + (matched.length > 1 ? 6 : 0) + (serviceShell ? 4 : 0);
      const severity = highMatches.length >= 2 && config.severity !== 'critical' ? 'critical' : config.severity;
      const cmdSnippet = command.length > 500 ? `${command.slice(0, 500)}…` : command;
      const finding = makeFinding(this, config, {
        title: `Suspicious privileged command by '${actor}': ${primary.label}`,
        explanation: `'${actor}' executed a privileged command as '${target}' on ${e.hostname || 'an unknown host'} at ${e.timestamp}. Matched heuristics: ${matched.map((m) => m.label).join('; ')}. Command observed in the log: "${cmdSnippet}". These behaviors are commonly used after privilege escalation to harvest credentials, persist, disable defenses, or move laterally (MITRE ATT&CK T1548/T1059), but administrators may also run similar commands for legitimate troubleshooting or automation. Verify the change ticket, the actor's normal responsibilities, and nearby process/network activity before concluding malicious intent.`,
        evidenceSummary: `Privileged command by '${actor}' matched ${matched.length} heuristic(s): ${matched.map((m) => m.label).join(', ')}.`,
        confidenceDelta,
        severity,
        events: [e],
      });
      if (finding) findings.push(finding);
    }

    if (config.include_windows_privileged_logon !== false) {
      const logons = new Map();
      for (const e of events) {
        if (e.action !== 'windows_logon_success') continue;
        const logonId = normLogonId(e.fields?.target_logon_id);
        if (!logonId || !e.hostname) continue;
        const key = `${e.hostname.toLowerCase()}|${logonId}`;
        if (!logons.has(key)) logons.set(key, []);
        logons.get(key).push(e);
      }
      for (const list of logons.values()) list.sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);

      for (const e of events) {
        if (e.action !== 'windows_special_privileges') continue;
        const logonId = normLogonId(e.fields?.logon_id);
        if (!logonId || !e.hostname) continue;
        const list = logons.get(`${e.hostname.toLowerCase()}|${logonId}`);
        if (!list) continue;
        const start = binarySearchFirstAtOrAfter(list, e.ts_ms - windowMs);
        let matchedLogon = null;
        for (let i = start; i < list.length; i++) {
          const l = list[i];
          if (l.ts_ms > e.ts_ms + 60000) break;
          if (!isExternalIp(l.source_ip)) continue;
          if (e.username && l.username && e.username.toLowerCase() !== l.username.toLowerCase()) continue;
          matchedLogon = l;
        }
        if (!matchedLogon) continue;
        const lt = matchedLogon.logon_type ? ` type ${matchedLogon.logon_type}${matchedLogon.fields?.logon_type_name ? ` (${matchedLogon.fields.logon_type_name})` : ''}` : '';
        const account = e.username || matchedLogon.username || 'unknown';
        const finding = makeFinding(this, config, {
          title: `Special privileges assigned to external logon for '${account}'`,
          explanation: `Windows event 4672 assigned special privileges to logon session ${logonId} for '${account}' on ${e.hostname} at ${e.timestamp}. The session matches Windows event 4624 for the same account and logon ID at ${matchedLogon.timestamp}, which originated from external address ${matchedLogon.source_ip}${lt} inside the ${windowLabel(windowMinutes)} correlation window. Administrative logons legitimately generate 4672, so this finding highlights the combination of high privilege and an external source; confirm whether the logon came through an approved VPN, jump host, or maintenance window.`,
          evidenceSummary: `4672 special privileges for logon ${logonId} correlated with an external 4624 logon from ${matchedLogon.source_ip}.`,
          confidenceDelta: 6 + (matchedLogon.logon_type === '10' ? 3 : 0),
          events: [matchedLogon, e],
        });
        if (finding) findings.push(finding);
      }
    }

    return findings;
  },
};
