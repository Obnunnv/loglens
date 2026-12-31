# Detection Rules Reference

LogLens includes eight built-in detection rules. All are enabled by default and configurable via the Rules view or API.

## Common Concepts

### Evidence and Findings

Each rule consumes normalized events and emits **findings**. A finding represents a cluster of related events that match the rule's pattern. Findings include:

- **Title** — human-readable summary
- **Severity** — `info` | `low` | `medium` | `high` | `critical`
- **Confidence** — 5–99 (heuristic strength, not probability)
- **Priority** — P1–P4 (derived from severity × confidence)
- **Explanation** — plain-language description with caveats
- **Evidence Summary** — concise evidence description
- **Entities** — usernames, IPs, hostnames involved
- **Events** — evidence event IDs (linked via `detection_events`)

### Triage Status

Detections have a triage lifecycle independent of rule execution:

| Status | Meaning | Included in "Active" |
|--------|---------|---------------------|
| `open` | New, not yet reviewed | ✅ |
| `investigating` | Analyst is reviewing | ✅ |
| `confirmed` | Analyst confirmed as true positive | ✅ |
| `false_positive` | Analyst dismissed | ❌ |
| `closed` | Resolved, no further action | ❌ |

**Status is preserved** across rule re-runs when the finding's rule + evidence signature is unchanged.

### Configuration

Rules are configured via the Rules view or `PUT /api/rules/:id`. Configuration is merged with defaults and validated against the rule's `configSchema`. Unknown settings are rejected.

---

## Rule Details

### 1. Repeated Failed Authentication Attempts (`auth-bruteforce`)

**MITRE**: T1110 — Brute Force  
**Category**: Credential Access  
**Default Severity**: `medium`  
**Default Confidence**: 65

**Logic**: Groups canonical authentication failures by (username, source IP). Within each group, clusters events separated by ≤ `window_minutes`. Flags clusters with ≥ `threshold` events.

**Canonical failures**: SSH failed password, invalid user (if not ignored), sudo auth failure, Windows logon failure (4625). Excludes support-only lines (PAM auth failure, session open/close, invalid user probes) and machine accounts (ending in `$`) when `ignore_machine_accounts=true`.

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `threshold` | number | 5 | 2–1000 | Failures required per cluster |
| `window_minutes` | number | 10 | 1–1440 | Max gap between consecutive failures |
| `ignore_machine_accounts` | boolean | true | — | Skip accounts ending in `$` |

**Confidence modifiers**:
- Base: 5 + min(15, floor((count - threshold) × 1.5))
- +8 if source IP is external (non-RFC1918, non-loopback)
- +4 if target username is administrative

**Evidence summary**: "N failed authentication events for 'user' from IP between T1 and T2."

---

### 2. Successful Login After Failures (`auth-success-after-failures`)

**MITRE**: T1110.001 — Password Guessing  
**Category**: Credential Access  
**Default Severity**: `high`  
**Default Confidence**: 75

**Logic**: For each (username, source IP) pair, finds a successful authentication preceded by ≥ `failures_threshold` failures within `window_minutes`. Requires same source IP when `require_same_source=true`.

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `failures_threshold` | number | 5 | 2–1000 | Failures required before success |
| `window_minutes` | number | 15 | 1–1440 | Time window for failure sequence |
| `require_same_source` | boolean | true | — | Success must come from same IP as failures |
| `ignore_machine_accounts` | boolean | true | — | Skip machine accounts |

**Confidence modifiers**:
- Base: 60 + min(20, (failures - threshold) × 2)
- +8 if source IP is external
- +5 if target is admin account
- -10 if failures span >80% of window (slow attack)

**Evidence summary**: "Successful login for 'user' from IP after N failures between T1 and T2."

---

### 3. Suspicious Account Activity (`suspicious-account-activity`)

**MITRE**: T1098 — Account Manipulation, T1556 — Modify Authentication Process  
**Category**: Persistence  
**Default Severity**: `high`  
**Default Confidence**: 70

**Logic**: Detects three patterns:
1. **Privileged account creation**: User/group add/mod/del where target UID/GID is 0 or username matches admin list
2. **Burst of account changes**: ≥ `burst_threshold` account-management events within `burst_window_minutes`
3. **Audit log clearing**: Windows Event ID 1102 (audit cleared) when `flag_audit_clear=true`

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `window_minutes` | number | 30 | 1–1440 | Window for privilege escalation sequences |
| `burst_threshold` | number | 3 | 1–100 | Account changes to trigger burst finding |
| `burst_window_minutes` | number | 15 | 1–1440 | Window for burst detection |
| `flag_audit_clear` | boolean | true | — | Detect audit log clearing |

**Confidence modifiers**:
- UID 0 target: +25
- Admin username: +15
- Burst: +5 per event over threshold
- Audit clear: +20

**Evidence summary**: Varies by pattern — "Account created with UID 0", "N account changes in M minutes", "Audit log cleared by user".

---

### 4. Unusual Privilege Escalation (`unusual-privilege-escalation`)

**MITRE**: T1068 — Exploitation for Privilege Escalation, T1548 — Abuse Elevation Control Mechanism  
**Category**: Privilege Escalation  
**Default Severity**: `high`  
**Default Confidence**: 75

**Logic**: Detects:
1. **Sudo/su to root**: Successful sudo/su where target user is root (UID 0) or admin account
2. **Windows privileged logon**: Logon type 4 (Batch) or 5 (Service) for non-service accounts when `include_windows_privileged_logon=true`
3. **Service account shell**: Service accounts (names ending in `$` or matching known service patterns) spawning interactive shells when `flag_service_account_shells=true`

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `window_minutes` | number | 5 | 1–1440 | Time window for escalation sequences |
| `include_windows_privileged_logon` | boolean | true | — | Detect batch/service logons |
| `flag_service_account_shells` | boolean | true | — | Detect service accounts getting shells |

**Confidence modifiers**:
- Target UID 0: +20
- Admin target: +15
- Windows privileged logon: +10
- Service account shell: +15

**Evidence summary**: "Sudo to root by user from IP", "Service account spawned shell", "Batch logon for non-service account".

---

### 5. Unexpected Service Activity (`unexpected-service-activity`)

**MITRE**: T1543.002 — Systemd Service, T1543.003 — Windows Service  
**Category**: Persistence  
**Default Severity**: `medium`  
**Default Confidence**: 60

**Logic**: Monitors systemd/Windows service control events (start, stop, restart, enable, disable, install). Flags:
- **Sensitive services**: Any action on services in `sensitive_services` list
- **Disruptive actions**: Stop/disable/uninstall of sensitive services (routine start/reload/restart ignored)
- **Burst**: ≥ `burst_threshold` service events within `burst_window_minutes`

**Default `sensitive_services`**: `sshd`, `ssh`, `systemd-logind`, `polkitd`, `sudo`, `su`, `login`, `cron`, `crond`, `atd`, `systemd-udevd`, `dbus-daemon`, `NetworkManager`, `firewalld`, `ufw`, `iptables`, `nftables`, `auditd`, `rsyslog`, `syslog-ng`, `w3svc`, `TermService`, `WinRM`, `EventLog`, `wuauserv`, `TrustedInstaller`, `VSS`, `SamSs`, `LSASS`, `Netlogon`, `Dnscache`, `Dhcp`, `LanmanServer`, `LanmanWorkstation`, `WinDefend`, `MpsSvc`, `BITS`, `AppInfo`, `ProfSvc`, `UserProfile`, `WmiApSrv`, `WinHttpAutoProxySvc`, `CryptSvc`, `DcomLaunch`, `RpcSs`, `PlugPlay`, `Power`, `UmRdpService`, `SessionEnv`, `RDP`, `RemoteAccess`, `RemoteRegistry`, `SSHD`, `OpenSSH`, `TLS`, `SSL`, `HTTPS`, `HTTP`, `FTPS`, `FTP`, `SMTP`, `IMAP`, `POP3`, `LDAP`, `KERBEROS`, `DNS`, `DHCP`, `NTP`, `SNMP`, `RADIUS`, `TACACS`, `VPN`, `IPSEC`, `IKE`, `WIREGUARD`, `OPENVPN`

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `sensitive_services` | list | (see above) | max 100, 120 chars each | Service names to monitor |
| `burst_threshold` | number | 5 | 1–100 | Events to trigger burst finding |
| `burst_window_minutes` | number | 5 | 1–1440 | Window for burst detection |

**Confidence modifiers**:
- Sensitive service disruptive action: +15
- Service install/enable: +10
- Burst: +3 per event over threshold

**Evidence summary**: "Service 'name' stopped by user", "N service events in M minutes".

---

### 6. Suspicious Process Execution (`suspicious-process-execution`)

**MITRE**: T1059 — Command and Scripting Interpreter, T1053 — Scheduled Task/Job  
**Category**: Execution  
**Default Severity**: `high`  
**Default Confidence**: 65

**Logic**: Detects:
1. **Encoded PowerShell**: `-enc`, `-encodedcommand`, `-e` followed by base64-like string
2. **Suspicious Linux commands**: `curl | sh`, `wget | bash`, `nc -e`, `/dev/tcp/`, `base64 -d`, `perl -e`, `python -c`, `ruby -e`
3. **Cron/anacron entries**: When `include_linux_cron=true`, cron jobs with suspicious commands
4. **Generic process patterns**: When `include_generic_process=true`, processes matching known malicious patterns (mimikatz, bloodhound, sharphound, seatbelt, etc.)

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `include_linux_cron` | boolean | true | — | Scan cron entries |
| `include_generic_process` | boolean | true | — | Scan generic process events |

**Confidence modifiers**:
- Encoded PowerShell: +20
- Known malicious tool: +25
- Reverse shell pattern: +20
- Cron with suspicious command: +15

**Evidence summary**: "Encoded PowerShell executed by user", "Suspicious command: curl | sh", "Cron job with base64 decode".

---

### 7. Suspicious Network Connections (`suspicious-network-connections`)

**MITRE**: T1071 — Application Layer Protocol, T1043 — Commonly Used Port, T1590 — Active Scanning  
**Category**: Command & Control  
**Default Severity**: `high`  
**Default Confidence**: 60

**Logic**: Analyzes network connection events (firewall logs, netflow, Windows 5156/5158, Linux UFW/iptables):
1. **Watchlist IPs**: Connections to/from `watchlist_ips` (immediate flag)
2. **Suspicious ports**: Connections on `suspicious_ports` (default: 4444, 1337, 31337, 6667, 9001, 5555, 9050)
3. **Blocked connection bursts**: ≥ `blocked_threshold` denied connections from same source IP within `window_minutes`
4. **Port scanning**: ≥ `port_scan_threshold` distinct destination ports from same source IP within `window_minutes`

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `suspicious_ports` | list | [4444,1337,31337,6667,9001,5555,9050] | max 100, port numbers | Ports considered suspicious |
| `watchlist_ips` | list | [] | max 100, IP/CIDR | IPs to flag immediately |
| `blocked_threshold` | number | 15 | 1–10000 | Denied connections for burst |
| `port_scan_threshold` | number | 10 | 1–1000 | Distinct ports for scan detection |
| `window_minutes` | number | 5 | 1–1440 | Time window for burst/scan |

**Confidence modifiers**:
- Watchlist IP: +30
- Suspicious port: +15
- Blocked burst: +5 per 5 over threshold
- Port scan: +5 per 5 over threshold
- External IP: +8

**Evidence summary**: "Connection to watchlist IP", "Suspicious port 4444 from IP", "N blocked connections from IP", "Port scan from IP (N ports)".

---

### 8. Unusual Administrative Activity (`unusual-admin-activity`)

**MITRE**: T1078 — Valid Accounts, T1098 — Account Manipulation  
**Category**: Privilege Escalation  
**Default Severity**: `medium`  
**Default Confidence**: 55

**Logic**: Monitors successful authentications for accounts in `admin_accounts` list. Flags:
- **External logons**: Source IP is public/external when `flag_external_logons=true`
- **After-hours logons**: Outside `business_hours_utc` (default 08:00–18:00) when `flag_after_hours=true`
- **Interactive RDP**: Windows logon type 10 (RemoteInteractive) for admin accounts
- **New admin logon**: First time seeing this admin from this source IP

**Default `admin_accounts`**: `Administrator`, `admin`, `root`, `toor`, `administrator`, `Admin`, `ADMIN`, `daemon`, `sysadmin`, `system`, `service`, `svc`, `backup`, `operator`, `it`, `support`, `helpdesk`

**Configuration**:
| Key | Type | Default | Range | Description |
|-----|------|---------|-------|-------------|
| `admin_accounts` | list | (see above) | max 100, 120 chars each | Account names considered administrative |
| `flag_external_logons` | boolean | true | — | Flag logons from external IPs |
| `flag_after_hours` | boolean | true | — | Flag logons outside business hours |
| `business_hours_utc_start` | number | 8 | 0–23 | Business day start (UTC) |
| `business_hours_utc_end` | number | 18 | 0–23 | Business day end (UTC) |

**Confidence modifiers**:
- External logon: +15
- After-hours: +10
- RDP (type 10): +10
- First-seen source for admin: +8
- External + after-hours combined: +5 bonus

**Evidence summary**: "External RDP logon for admin account", "After-hours login for admin", "Admin logon from new source IP".

---

## Rule Management API

```
GET  /api/rules                          # List all rules (with stats if investigation_id)
GET  /api/rules/:id                      # Get rule details
PUT  /api/rules/:id                      # Update rule (enabled, severity, confidence, config)
PATCH /api/rules/:id                     # Same as PUT
POST /api/rules/:id/reset                # Reset to defaults
POST /api/rules/rerun                    # Re-run analysis (all or one investigation)
```

**Update payload**:
```json
{
  "enabled": true,
  "severity": "high",
  "confidence": 80,
  "config": { "threshold": 10, "window_minutes": 15 }
}
```

**Validation**:
- `enabled`: boolean
- `severity`: one of `info|low|medium|high|critical`
- `confidence`: integer 5–99
- `config`: object matching rule's `configSchema` (numbers in range, booleans, lists ≤100 items ≤120 chars)

**Rerun behavior**: By default, `PUT /api/rules/:id` and `POST /api/rules/:id/reset` trigger analysis re-run for the specified investigation (or all if none). Pass `?rerun=0` or `"rerun": false` to defer.

---

## False Positive Guidance

| Rule | Common False Positives | Mitigation |
|------|------------------------|------------|
| `auth-bruteforce` | Automated backup scripts, misconfigured apps, shared accounts | Add source IPs to allowlist, increase threshold, enable `ignore_machine_accounts` |
| `auth-success-after-failures` | User typos followed by correct password | Increase `failures_threshold`, require external IP |
| `suspicious-account-activity` | Legitimate admin provisioning | Adjust `burst_threshold`, narrow `admin_accounts` |
| `unusual-privilege-escalation` | Scheduled sudo jobs, service deployments | Exclude known service accounts, adjust `window_minutes` |
| `unexpected-service-activity` | Routine patching, config management | Refine `sensitive_services`, increase `burst_threshold` |
| `suspicious-process-execution` | Legitimate base64 usage, admin scripts | Disable `include_generic_process`, refine command patterns |
| `suspicious-network-connections` | Legitimate use of non-standard ports | Remove ports from `suspicious_ports`, add to `watchlist_ips` |
| `unusual-admin-activity` | Legitimate after-hours admin work | Adjust `business_hours_utc`, disable `flag_after_hours` |

---

## Adding Custom Rules

1. Create `src/detection/rules/myRule.js` following the rule interface
2. Add to `src/detection/rules/index.js` `BUILTIN_RULES` array
3. Rule will be seeded into `rules` table on next startup
4. Configure via UI or API like built-in rules

**Rule Interface**:
```javascript
export default {
  id: 'my-rule',
  name: 'My Custom Rule',
  description: 'Detects...',
  severity: 'medium',
  confidence: 60,
  category: 'Category',
  mitre: 'TXXXX',
  defaultConfig: { param: value },
  configSchema: [
    { key: 'param', label: 'Parameter', type: 'number', min: 1, max: 100 }
  ],
  run({ events, config, investigation, rule, nowMs }) {
    // Filter, cluster, analyze events
    // Return [{ title, severity, confidence, explanation, evidence_summary, entities, events: [...] }]
  }
}
```