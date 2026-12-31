import { SEVERITY_RANK } from '../../util.js';
import {
  clusterByGap, makeFinding, windowLabel, toArrayConfig, toNumberArray,
} from '../helpers.js';

const DEFAULT_PORTS = [4444, 1337, 31337, 6667, 9001, 5555, 9050];

function isNetworkEvent(e) {
  if (!e || ['ssh_login_failed', 'ssh_login_success', 'ssh_disconnected', 'windows_logon_success', 'windows_logon_failed'].includes(e.action)) return false;
  if (e.event_type === 'network') return true;
  return /(firewall|network|connection|connect|blocked|allowed|denied)/.test(e.action || '') && Boolean(e.source_ip || e.destination_ip);
}
function isBlocked(e) {
  return e.outcome === 'failure' || /(block|deny|denied|drop|reject)/.test(e.action || '');
}
function raiseSeverity(current, floor) {
  return SEVERITY_RANK[current] < SEVERITY_RANK[floor] ? floor : current;
}

export default {
  id: 'suspicious-network-connections',
  name: 'Potentially suspicious network connections',
  description: 'Analyzes firewall, connection, and flow-style network events for connections to suspicious destination ports, connections involving analyst-watchlisted IP addresses, high volumes of blocked connections from one source, and possible port scans (many destination ports from one source to one destination in a short window). Common services and authorized scanners can trigger these heuristics.',
  severity: 'medium',
  confidence: 65,
  category: 'Command and Control / Discovery',
  mitre: 'T1071 – Application Layer Protocol; T1046 – Network Service Discovery; T1571 – Non-Standard Port',
  defaultConfig: {
    suspicious_ports: DEFAULT_PORTS,
    watchlist_ips: [],
    blocked_threshold: 15,
    port_scan_threshold: 10,
    window_minutes: 5,
  },
  configSchema: [
    { key: 'suspicious_ports', label: 'Suspicious destination ports', type: 'list', help: 'Comma-separated TCP/UDP ports commonly associated with reverse shells, C2, or proxies.' },
    { key: 'watchlist_ips', label: 'Watchlist IP addresses', type: 'list', help: 'Comma-separated IPs considered suspicious for this investigation (threat intel, known-bad lab hosts).' },
    { key: 'blocked_threshold', label: 'Blocked connections for burst finding', type: 'number', min: 3, max: 10000 },
    { key: 'port_scan_threshold', label: 'Distinct destination ports for scan finding', type: 'number', min: 3, max: 5000 },
    { key: 'window_minutes', label: 'Time window (minutes)', type: 'number', min: 1, max: 1440 },
  ],
  run({ events, config }) {
    const findings = [];
    const suspiciousPorts = new Set(toNumberArray(config.suspicious_ports, DEFAULT_PORTS).length
      ? toNumberArray(config.suspicious_ports, DEFAULT_PORTS)
      : DEFAULT_PORTS);
    const watchlist = new Set(toArrayConfig(config.watchlist_ips, []).map((ip) => ip.toLowerCase()));
    const blockedThreshold = Math.max(3, Number(config.blocked_threshold) || 15);
    const scanThreshold = Math.max(3, Number(config.port_scan_threshold) || 10);
    const windowMinutes = Math.max(1, Number(config.window_minutes) || 5);
    const windowMs = windowMinutes * 60000;
    const networkEvents = events.filter(isNetworkEvent);
    const flaggedEventIds = new Set();

    for (const e of networkEvents) {
      const src = e.source_ip || null;
      const dst = e.destination_ip || null;
      const watchHits = [src, dst].filter((ip) => ip && watchlist.has(ip.toLowerCase()));
      if (watchHits.length) {
        const ip = watchHits[0];
        const finding = makeFinding(this, config, {
          title: `Connection involving watchlisted IP ${ip}`,
          explanation: `At ${e.timestamp}, a network event involving watchlisted address ${ip} was observed${src ? ` (source ${src}` : ' ('}${dst ? `, destination ${dst}` : ''}${e.destination_port ? `, port ${e.destination_port}` : ''})${e.hostname ? ` on host ${e.hostname}` : ''}${e.process_name ? ` by process ${e.process_name}` : ''}. The address is on the analyst-configured watchlist, which may reflect threat intelligence or a known-bad lab host. Confirm why the IP is watchlisted and whether the connection succeeded (outcome: ${e.outcome}).`,
          evidenceSummary: `Network event involving watchlisted IP ${ip}${e.destination_port ? ` on port ${e.destination_port}` : ''}.`,
          confidenceDelta: 15,
          severity: raiseSeverity(config.severity, 'high'),
          events: [e],
        });
        if (finding) {
          findings.push(finding);
          flaggedEventIds.add(e.id);
        }
        continue;
      }
      if (e.destination_port && suspiciousPorts.has(Number(e.destination_port)) && dst) {
        const success = e.outcome === 'success';
        const finding = makeFinding(this, config, {
          title: `${success ? 'Potentially suspicious connection' : 'Blocked connection attempt'} to ${dst}:${e.destination_port}`,
          explanation: `At ${e.timestamp}, ${src ? `source ${src}` : 'a host'} attempted or established a connection to ${dst} on port ${e.destination_port} (outcome: ${e.outcome || 'unknown'})${e.hostname ? ` on host ${e.hostname}` : ''}${e.process_name ? ` via process ${e.process_name}` : ''}. Destination port ${e.destination_port} is on the configured list of ports often used by reverse shells, C2 frameworks, proxies, or non-standard services. Port choice alone is not proof of malicious activity; identify the process and service behind the connection.`,
          evidenceSummary: `${success ? 'Connection' : 'Blocked connection attempt'} to suspicious destination port ${e.destination_port} (${dst}).`,
          confidenceDelta: success ? 9 : 3,
          severity: success ? raiseSeverity(config.severity, 'high') : config.severity,
          events: [e],
        });
        if (finding) {
          findings.push(finding);
          flaggedEventIds.add(e.id);
        }
      }
    }

    // High volume of blocked connections from one source address.
    const blockedBySource = new Map();
    for (const e of networkEvents.filter(isBlocked)) {
      if (!e.source_ip) continue;
      const key = e.source_ip.toLowerCase();
      if (!blockedBySource.has(key)) blockedBySource.set(key, []);
      blockedBySource.get(key).push(e);
    }
    for (const group of blockedBySource.values()) {
      for (const cluster of clusterByGap(group, windowMs)) {
        if (cluster.length < blockedThreshold) continue;
        const src = cluster[0].source_ip;
        const dests = [...new Set(cluster.map((e) => e.destination_ip).filter(Boolean))];
        const ports = [...new Set(cluster.map((e) => e.destination_port).filter((p) => p !== null && p !== undefined))];
        const evidence = cluster.slice(0, 250);
        const finding = makeFinding(this, config, {
          title: `High volume of blocked connections from ${src}`,
          explanation: `${cluster.length} blocked or denied network events from ${src} occurred between ${cluster[0].timestamp} and ${cluster[cluster.length - 1].timestamp} (threshold ${blockedThreshold} within ${windowLabel(windowMinutes)}), targeting ${dests.length} destination address(es) and ${ports.length} distinct port(s). Repeated blocked connections can indicate a port scan, brute-force tooling, or a misconfigured client. This is a behavioral heuristic, not proof of an attack.`,
          evidenceSummary: `${cluster.length} blocked connections from ${src} within ${windowLabel(windowMinutes)}${dests.length ? ` toward ${dests.slice(0, 3).join(', ')}${dests.length > 3 ? '…' : ''}` : ''}.`,
          confidenceDelta: 4 + Math.min(8, Math.floor(cluster.length / blockedThreshold) * 2),
          events: evidence,
        });
        if (finding) findings.push(finding);
      }
    }

    // Possible port scan: many distinct destination ports from one source to one destination.
    const pairs = new Map();
    for (const e of networkEvents) {
      if (!e.source_ip || !e.destination_ip || e.destination_port === null || e.destination_port === undefined) continue;
      const key = `${e.source_ip.toLowerCase()}|${e.destination_ip.toLowerCase()}`;
      if (!pairs.has(key)) pairs.set(key, []);
      pairs.get(key).push(e);
    }
    for (const list of pairs.values()) {
      list.sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
      let i = 0;
      while (i < list.length) {
        let j = i;
        const ports = new Set();
        const windowEvents = [];
        while (j < list.length && list[j].ts_ms - list[i].ts_ms <= windowMs) {
          ports.add(Number(list[j].destination_port));
          windowEvents.push(list[j]);
          j++;
        }
        if (ports.size >= scanThreshold) {
          const src = list[i].source_ip;
          const dst = list[i].destination_ip;
          const evidence = windowEvents.slice(0, 200);
          const finding = makeFinding(this, config, {
            title: `Possible port scan from ${src} against ${dst}`,
            explanation: `Between ${windowEvents[0].timestamp} and ${windowEvents[windowEvents.length - 1].timestamp}, ${src} contacted ${dst} on ${ports.size} distinct destination ports (threshold ${scanThreshold} within ${windowLabel(windowMinutes)}). This pattern can indicate service discovery or a port scan (MITRE ATT&CK T1046), but vulnerability scanners, monitoring probes, and load balancers can produce similar traffic. Verify the source host's role and whether a scan was authorized.`,
            evidenceSummary: `${ports.size} distinct destination ports contacted on ${dst} from ${src} within ${windowLabel(windowMinutes)}.`,
            confidenceDelta: 4 + (ports.size >= scanThreshold * 2 ? 4 : 0),
            events: evidence,
          });
          if (finding) findings.push(finding);
          i = j;
        } else {
          i++;
        }
      }
    }

    return findings;
  },
};
