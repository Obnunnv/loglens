import { SEVERITY_RANK } from '../../util.js';
import { makeFinding } from '../helpers.js';

const PATTERNS = [
  {
    id: 'encoded_powershell', tier: 'high', label: 'Encoded, hidden, or download-cradle PowerShell',
    re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden\b|-nop\b|-noni\b|-exec(?:utionpolicy)?\s+bypass\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer)/i,
  },
  {
    id: 'certutil_download', tier: 'high', label: 'Certutil download or decode',
    re: /\bcertutil(?:\.exe)?\b[^\n]*(?:urlcache|verifyctl|-decode|-split|-f\s+https?:)/i,
  },
  {
    id: 'bitsadmin_transfer', tier: 'high', label: 'BITS transfer abuse',
    re: /\bbitsadmin(?:\.exe)?\b[^\n]*\/transfer\b/i,
  },
  {
    id: 'mshta_remote', tier: 'high', label: 'MSHTA remote or script execution',
    re: /\bmshta(?:\.exe)?\b[^\n]*(?:https?:|javascript:|vbscript:)/i,
  },
  {
    id: 'regsvr32_remote', tier: 'high', label: 'Regsvr32 remote scriptlet execution',
    re: /\bregsvr32(?:\.exe)?\b[^\n]*(?:\/i:https?:|scrobj\.dll)/i,
  },
  {
    id: 'wmic_remote_create', tier: 'high', label: 'WMIC process creation',
    re: /\bwmic(?:\.exe)?\b[^\n]*process[^\n]*call[^\n]*create/i,
  },
  {
    id: 'shadow_copy_delete', tier: 'high', label: 'Shadow copy or backup destruction',
    re: /\b(?:vssadmin(?:\.exe)?\b[^\n]*delete[^\n]*shadows|wbadmin(?:\.exe)?\b[^\n]*delete[^\n]*catalog|bcdedit(?:\.exe)?\b[^\n]*recoveryenabled\s+no)/i,
  },
  {
    id: 'audit_log_tamper', tier: 'high', label: 'Audit log tampering',
    re: /\b(?:wevtutil(?:\.exe)?\b[^\n]*\bcl\b|clear-eventlog|auditpol(?:\.exe)?\b[^\n]*\/clear)/i,
  },
  {
    id: 'credential_dumping', tier: 'high', label: 'Credential dumping',
    re: /\b(?:mimikatz|sekurlsa|procdump(?:\.exe)?[^\n]*lsass|lsass\.dmp|comsvcs\.dll[^\n]*minidump|secretsdump|ntdsutil|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)|gsecdump|pwdump|vaultcmd|cmdkey(?:\.exe)?\s+\/list)/i,
  },
  {
    id: 'account_manipulation', tier: 'high', label: 'Local or domain account manipulation',
    re: /\bnet(?:\.exe)?\s+user\b[^\n]*\/add\b|\bnet(?:\.exe)?\s+localgroup\s+administrators\b[^\n]*\/add\b|\bnet(?:\.exe)?\s+group\s+"?(?:domain admins|enterprise admins)"?\b[^\n]*\/add\b/i,
  },
  {
    id: 'reverse_shell', tier: 'high', label: 'Reverse shell',
    re: /\b(?:nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\b|\/dev\/(?:tcp|udp)\/\d{1,5}\/\d{1,5}\b|\b(?:bash|sh)\s+-i\s+>&|\b(?:python[23]?|perl|ruby|php)\b[^\n]*(?:socket|fsockopen)[^\n]*(?:connect|dup2)/i,
  },
  {
    id: 'download_and_execute', tier: 'high', label: 'Download and execute',
    re: /\b(?:curl|wget)\b[^\n]*(?:\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python[23]?|perl|ruby)\b)|(?:curl|wget)\b[^\n]*-o\s+\/tmp\/[^\s;&|]+[^\n]*(?:&&|;)[^\n]*chmod\s+\+x/i,
  },
  {
    id: 'base64_pipe', tier: 'high', label: 'Base64-decoded shell payload',
    re: /\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba|z|da|k)?sh\b/i,
  },
  {
    id: 'office_spawns_shell', tier: 'high', label: 'Office application spawning a shell or download utility',
    test: (cmd, e) => {
      const parent = e.fields?.parent_process_name || e.fields?.parentProcessName || e.fields?.parent_process || '';
      return /(winword|excel|powerpnt|outlook|wordpad)(\.exe)?/i.test(parent)
        && /(powershell|pwsh|cmd(\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|curl|wget)/i.test(cmd);
    },
  },
  {
    id: 'scheduled_task_create', tier: 'medium', label: 'Scheduled task creation',
    re: /\bschtasks(?:\.exe)?\b[^\n]*\/create\b|\bregister-scheduledtask\b/i,
  },
  {
    id: 'suspicious_temp_exec', tier: 'medium', label: 'Executable or script running from a temp/user-writable path',
    re: /(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\\users\\public\\|\\appdata\\local\\temp\\|\\windows\\temp\\)[^\s"']+\.(?:sh|py|pl|elf|exe|bat|ps1|vbs|js)\b/i,
  },
];

const PROCESS_ACTIONS = new Set([
  'windows_process_created', 'process_created', 'process_started', 'generic_process_created',
  'process_executed', 'exec', 'command_executed', 'cron_command',
]);

function isProcessEvent(e, config) {
  if (PROCESS_ACTIONS.has(e.action)) {
    if (e.action === 'cron_command' && config.include_linux_cron === false) return false;
    if (['process_created', 'process_started', 'generic_process_created', 'process_executed', 'exec', 'command_executed'].includes(e.action) && config.include_generic_process === false && !['windows_process_created', 'cron_command'].includes(e.action)) return false;
    return Boolean(e.command);
  }
  if (e.event_type === 'process' && /(process|exec|command|spawn)/.test(e.action || '') && e.command) {
    if (config.include_generic_process === false && !['windows_process_created'].includes(e.action)) return false;
    return true;
  }
  return false;
}

export default {
  id: 'suspicious-process-execution',
  name: 'Suspicious process execution',
  description: 'Matches process-creation and command-line evidence (Windows 4688, Linux cron commands, and generic process events) against heuristics for encoded PowerShell, LOLBin downloads, credential dumping, reverse shells, download-and-execute chains, audit tampering, shadow-copy deletion, and similar behaviors. Command-line heuristics are strong leads but can be triggered by legitimate administration and penetration testing.',
  severity: 'high',
  confidence: 80,
  category: 'Execution / Defense Evasion',
  mitre: 'T1059 – Command and Scripting Interpreter; T1105 – Ingress Tool Transfer; T1003 – OS Credential Dumping; T1490 – Inhibit System Recovery',
  defaultConfig: {
    include_linux_cron: true,
    include_generic_process: true,
  },
  configSchema: [
    { key: 'include_linux_cron', label: 'Evaluate Linux cron commands', type: 'boolean' },
    { key: 'include_generic_process', label: 'Evaluate JSON/generic process events', type: 'boolean' },
  ],
  run({ events, config }) {
    const findings = [];
    for (const e of events) {
      if (!isProcessEvent(e, config)) continue;
      const command = e.command || '';
      const matched = [];
      for (const p of PATTERNS) {
        const hit = p.test ? p.test(command, e) : p.re.test(command);
        if (hit) matched.push(p);
      }
      if (!matched.length) continue;
      const highMatches = matched.filter((p) => p.tier === 'high');
      const primary = matched[0];
      const high = highMatches.length > 0;
      const host = e.hostname || 'unknown host';
      const cmdSnippet = command.length > 600 ? `${command.slice(0, 600)}…` : command;
      const parent = e.fields?.parent_process_name || e.fields?.parentProcessName || null;
      const actor = e.username || e.actor || 'unknown';
      const processName = e.process_name || e.fields?.process_name || 'unknown process';
      const confidenceDelta = high ? 4 + (matched.length > 1 ? 6 : 0) : -8;
      const finding = makeFinding(this, config, {
        title: `Suspicious process execution on ${host}: ${primary.label}`,
        explanation: `At ${e.timestamp}, process '${processName}'${parent ? ` (parent: ${parent})` : ''} was executed on ${host} in the context of '${actor}'. Command line: "${cmdSnippet}". Matched heuristics: ${matched.map((m) => m.label).join('; ')}. These command patterns are commonly observed in malware, post-exploitation, or credential theft (MITRE ATT&CK T1059/T1105/T1003/T1490), but administrators, installers, and security testers may use similar commands. Confirm the parent process, signer/hash, user intent, and change history before treating this as malicious.`,
        evidenceSummary: `Process '${processName}' on ${host} matched ${matched.length} command-line heuristic(s): ${matched.map((m) => m.label).join(', ')}.`,
        confidenceDelta,
        severity: high ? config.severity : (SEVERITY_RANK[config.severity] > SEVERITY_RANK.medium ? 'medium' : config.severity),
        events: [e],
      });
      if (finding) findings.push(finding);
    }
    return findings;
  },
};
