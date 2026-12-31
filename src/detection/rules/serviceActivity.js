import { SEVERITY_RANK } from '../../util.js';
import { clusterByGap, makeFinding, windowLabel, toArrayConfig } from '../helpers.js';

const INSTALL_ACTIONS = new Set(['windows_service_installed', 'service_installed', 'generic_service_installed']);
const SUSPICIOUS_NAME_RE = /(backdoor|evil|hack|reverse|shell|persist|miner|xmrig|psexec|temp|test123|malware|rootkit)/i;
const SUSPICIOUS_PATH_RE = /(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|\\downloads\\|\\windows\\tasks\\|\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\/home\/|\/root\/|powershell|pwsh|cmd(?:\.exe)?\s*\/c|wscript|cscript|mshta|rundll32|regsvr32|base64|bitsadmin|certutil)/i;
const DEFAULT_SENSITIVE_SERVICES = ['sshd', 'ssh', 'auditd', 'firewalld', 'ufw', 'iptables', 'apparmor', 'fail2ban', 'rsyslog', 'syslog', 'syslog-ng', 'cron', 'crond', 'systemd-journald', 'nginx', 'apache2', 'httpd', 'mysql', 'postgresql', 'docker'];

function isInstall(e) {
  return INSTALL_ACTIONS.has(e.action) || (e.event_type === 'service' && /install/.test(e.action || ''));
}
function isStateChange(e) {
  if (isInstall(e)) return false;
  if (e.event_type === 'service') return true;
  return /service_(started|stopped|reloaded|failed|restarted|state_changed|start_type_changed)/.test(e.action || '');
}
function baseServiceName(name) {
  return String(name || '').replace(/\.service$/i, '').trim();
}
// Routine starts/reloads of sensitive services are common (patching, configuration reloads)
// and mostly generate noise. Only disruptive or defensive changes deserve a finding.
const DISRUPTIVE_STATE_RE = /(stopped|failed|disabled|start_type|state_changed|removed|uninstalled)/i;
function isDisruptiveState(e, state) {
  return DISRUPTIVE_STATE_RE.test(e.action || '') || /(stopped|failed|disabled)/i.test(state);
}
function stateLabel(action) {
  return String(action || 'changed').replace(/^(windows_|linux_|generic_)?service_/, '').replace(/_/g, ' ') || 'changed';
}
function capSeverity(severity, cap) {
  return SEVERITY_RANK[severity] > SEVERITY_RANK[cap] ? cap : severity;
}

export default {
  id: 'unexpected-service-activity',
  name: 'Unexpected service activity',
  description: 'Flags service installations (especially from suspicious paths or with suspicious names), disruptive state changes (stop, failure, disable) for security-sensitive services, suspicious service names or paths, and bursts of service state changes on one host. Routine starts and reloads of security-sensitive services are deliberately ignored to limit noise. Service changes are common during maintenance, so findings are investigative leads rather than confirmed persistence.',
  severity: 'medium',
  confidence: 65,
  category: 'Persistence / Defense Evasion',
  mitre: 'T1543.003 – Create or Modify System Process: Windows Service; T1562.001 – Impair Defenses',
  defaultConfig: {
    sensitive_services: DEFAULT_SENSITIVE_SERVICES,
    burst_threshold: 5,
    burst_window_minutes: 5,
  },
  configSchema: [
    { key: 'sensitive_services', label: 'Security-sensitive services', type: 'list', help: 'Comma-separated service names (without .service) whose state changes deserve review.' },
    { key: 'burst_threshold', label: 'Service changes for burst finding', type: 'number', min: 2, max: 200 },
    { key: 'burst_window_minutes', label: 'Burst window (minutes)', type: 'number', min: 1, max: 1440 },
  ],
  run({ events, config }) {
    const findings = [];
    const usedIds = new Set();
    const burstThreshold = Math.max(2, Number(config.burst_threshold) || 5);
    const burstWindowMs = Math.max(1, Number(config.burst_window_minutes) || 5) * 60000;
    const sensitiveRaw = toArrayConfig(config.sensitive_services, DEFAULT_SENSITIVE_SERVICES);
    const sensitive = new Set((sensitiveRaw.length ? sensitiveRaw : DEFAULT_SENSITIVE_SERVICES).map((s) => baseServiceName(s).toLowerCase()));

    for (const e of events.filter(isInstall)) {
      const service = e.service_name || e.fields?.service_name || 'unknown-service';
      const image = e.command || e.fields?.image_path || e.fields?.imagePath || e.fields?.ServiceFileName || e.message || '';
      const suspiciousName = SUSPICIOUS_NAME_RE.test(service);
      const suspiciousPath = SUSPICIOUS_PATH_RE.test(image);
      const suspicious = suspiciousName || suspiciousPath;
      const reasons = [];
      if (suspiciousName) reasons.push('the service name matches a suspicious naming pattern');
      if (suspiciousPath) reasons.push('the service binary or command references a suspicious path or interpreter');
      const finding = makeFinding(this, config, {
        title: `${suspicious ? 'Suspicious' : 'New'} service installation: '${service}'${e.hostname ? ` on ${e.hostname}` : ''}`,
        explanation: `A new service '${service}' was installed at ${e.timestamp} on ${e.hostname || 'an unknown host'}${e.actor || e.username ? ` under account '${e.actor || e.username}'` : ''}. ${reasons.length ? `Red flags: ${reasons.join('; ')}.` : 'No obviously suspicious path or name was detected, but newly installed services are a common persistence mechanism.'} Observed binary/command: "${String(image).slice(0, 400)}". Verify the service against approved software deployment and change records; service installation alone is not proof of compromise.`,
        evidenceSummary: `Service '${service}' installed${e.hostname ? ` on ${e.hostname}` : ''}${suspicious ? ' with suspicious indicators' : ''}.`,
        confidenceDelta: suspicious ? 15 : -5,
        severity: suspicious ? (SEVERITY_RANK[config.severity] < SEVERITY_RANK.high ? 'high' : config.severity) : config.severity,
        events: [e],
      });
      if (finding) {
        findings.push(finding);
        usedIds.add(e.id);
      }
    }

    for (const e of events.filter(isStateChange)) {
      const rawName = e.service_name || e.fields?.service_name || '';
      const service = baseServiceName(rawName);
      const state = stateLabel(e.action);
      const host = e.hostname || 'unknown host';
      const message = e.message || e.command || '';
      if (!service) continue;
      const suspiciousName = SUSPICIOUS_NAME_RE.test(service);
      const suspiciousPath = SUSPICIOUS_PATH_RE.test(message) || SUSPICIOUS_PATH_RE.test(e.command || '');
      if (suspiciousName || suspiciousPath) {
        const finding = makeFinding(this, config, {
          title: `Suspicious service activity: '${service}' ${state} on ${host}`,
          explanation: `Service '${service}' on ${host} changed state (${state}) at ${e.timestamp}. ${suspiciousName ? 'The service name matches a suspicious pattern. ' : ''}${suspiciousPath ? 'The service message references a suspicious path or interpreter. ' : ''}Observed log message: "${String(message).slice(0, 400)}". Unexpected or suspiciously named services can indicate persistence or defense evasion (MITRE ATT&CK T1543), but verify against installed packages and maintenance activity.`,
          evidenceSummary: `Service '${service}' ${state} on ${host} with suspicious name or path indicators.`,
          confidenceDelta: 10,
          severity: SEVERITY_RANK[config.severity] < SEVERITY_RANK.high ? 'high' : config.severity,
          events: [e],
        });
        if (finding) {
          findings.push(finding);
          usedIds.add(e.id);
        }
        continue;
      }
      if (sensitive.has(service.toLowerCase()) && isDisruptiveState(e, state)) {
        const finding = makeFinding(this, config, {
          title: `Security-sensitive service '${service}' ${state} on ${host}`,
          explanation: `The security-sensitive service '${service}' on ${host} logged a state change (${state}) at ${e.timestamp}. Attackers sometimes stop or disable logging, firewall, or remote-access services to evade detection (MITRE ATT&CK T1562.001), while administrators also restart these services during patching or configuration changes. Verify the change window and who initiated it. Observed log message: "${String(message).slice(0, 300)}".`,
          evidenceSummary: `Security-sensitive service '${service}' ${state} on ${host}.`,
          confidenceDelta: -8,
          severity: capSeverity(config.severity, 'medium'),
          events: [e],
        });
        if (finding) {
          findings.push(finding);
          usedIds.add(e.id);
        }
      }
    }

    const stateEvents = events.filter((e) => isStateChange(e) && !usedIds.has(e.id));
    const byHost = new Map();
    for (const e of stateEvents) {
      const key = (e.hostname || 'unknown').toLowerCase();
      if (!byHost.has(key)) byHost.set(key, []);
      byHost.get(key).push(e);
    }
    for (const group of byHost.values()) {
      for (const cluster of clusterByGap(group, burstWindowMs)) {
        if (cluster.length < burstThreshold) continue;
        const host = cluster[0].hostname || 'unknown host';
        const services = [...new Set(cluster.map((e) => baseServiceName(e.service_name || e.fields?.service_name || 'unknown')))];
        const finding = makeFinding(this, config, {
          title: `Burst of ${cluster.length} service state changes on ${host}`,
          explanation: `${cluster.length} service state changes occurred on ${host} between ${cluster[0].timestamp} and ${cluster[cluster.length - 1].timestamp} (window ${windowLabel(Math.round(burstWindowMs / 60000))}). Affected services: ${services.slice(0, 8).join(', ')}. A rapid series of service restarts can result from package updates, a reboot, or configuration management, but could also reflect an actor stopping or disabling multiple services. Review the change context.`,
          evidenceSummary: `${cluster.length} service state changes on ${host} within ${windowLabel(Math.round(burstWindowMs / 60000))}.`,
          confidenceDelta: -10,
          severity: capSeverity(config.severity, 'medium'),
          events: cluster,
        });
        if (finding) findings.push(finding);
      }
    }

    return findings;
  },
};
