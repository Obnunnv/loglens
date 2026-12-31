# LogLens

LogLens is a lightweight, local-first security log analysis and investigation platform for students, home labs, and security enthusiasts. It ingests logs from Linux, Windows, and generic sources, runs configurable detection rules, correlates events, and provides a polished web UI for investigation, triage, and reporting.

## Features

- **Multi-format log ingestion**: Linux auth logs, Linux syslog, Windows Event Log exports (JSON, XML, EVTX), JSON/JSONL, CSV/TSV, and generic key=value text logs
- **Eight built-in detection rules**: Brute force, success after failures, suspicious account activity, privilege escalation, unexpected service activity, suspicious process execution, suspicious network connections, unusual admin activity
- **Event correlation**: Links events by source IP, destination IP, username, hostname, event type within configurable time windows
- **Investigation dashboard**: Overview, severity distributions, detection statistics, searchable event table, event details, timeline view, correlation graph
- **Rule management**: Enable/disable rules, tune thresholds, reset to defaults, re-run analysis
- **Analyst workflow**: Event review statuses (unreviewed/reviewed/suspicious/false positive), detection triage (open/investigating/confirmed/false positive/closed), notes linked to events/detections/investigations
- **Reports**: HTML and JSON reports distinguishing raw log evidence from automated conclusions
- **Sample datasets**: Bundled realistic lab data covering normal activity, brute force attacks, privilege escalation, backdoor accounts, suspicious services, encoded PowerShell, C2 traffic, and audit log clearing
- **Security-first design**: No command execution from logs, strict CSP, parameterized SQL, input validation, XSS prevention, evidence preservation, duplicate detection

## Quick Start

```bash
# Install dependencies (Node.js 22.5+ required)
npm install

# Generate bundled sample datasets (optional, done automatically on first run)
npm run generate:samples

# Start the server (auto-seeds demo investigation on empty database)
npm start

# Or run with a custom data directory
LOGLENS_DATA_DIR=/path/to/data npm start
```

Then open http://127.0.0.1:3000 in your browser.

### With Access Token

```bash
LOGLENS_AUTH_TOKEN=my-secret-token npm start
```

All API requests (except `/api/health`) then require `Authorization: Bearer my-secret-token` or `X-LogLens-Token: my-secret-token`.

### Reset and Re-seed

```bash
# Remove all runtime data (database, evidence, uploads, reports)
npm run reset

# Explicitly seed the demo investigation
npm run seed
```

## Architecture

```
src/
├── config.js              # Configuration loading
├── db.js                  # SQLite schema, migrations, row hydration
├── server.js              # HTTP server, routing, security headers, static serving
├── util.js                # Shared utilities (ID generation, hashing, validation, priority calculation)
├── time.js                # Timestamp parsing, syslog year inference, range boundaries
├── demo.js                # Bundled demo investigation seeding
├── services.js            # Business logic: investigations, events, detections, rules, notes, timeline, correlation, imports, reports
├── detection/
│   ├── engine.js          # Detection orchestration, signature-based reconciliation
│   ├── helpers.js         # Shared detection utilities
│   └── rules/             # 8 built-in rule implementations
│       ├── bruteForce.js
│       ├── successAfterFailures.js
│       ├── suspiciousAccount.js
│       ├── privilegeEscalation.js
│       ├── serviceActivity.js
│       ├── suspiciousProcess.js
│       ├── suspiciousNetwork.js
│       └── adminActivity.js
├── correlation/
│   └── engine.js          # Time-windowed, indicator-based event correlation
├── ingest/
│   ├── formats.js         # Format sniffing, validation, parser dispatch
│   ├── lines.js           # Line streaming with size limits
│   ├── normalize.js       # Shared normalization (IP, username, event type, outcome)
│   ├── service.js         # Import orchestration, evidence preservation, deduplication
│   └── parsers/           # Format-specific parsers
│       ├── linux.js
│       ├── json.js
│       ├── windows.js
│       └── generic.js
└── reports/
    └── generate.js        # Machine-readable + HTML report generation

public/
├── index.html             # SPA entry point
├── css/app.css            # All styles (dark theme, responsive)
└── js/                    # Vanilla ES modules (no build step)
    ├── api.js             # Authenticated fetch wrapper
    ├── store.js           # Reactive state
    ├── ui.js              # Overlays, drawers, toasts, tables, charts
    ├── charts.js          # Mini SVG charts
    ├── main.js            # App bootstrap, routing
    ├── event-drawer.js
    ├── detection-drawer.js
    ├── imports-shared.js
    └── views/             # One file per dashboard view
        ├── overview.js
        ├── detections.js
        ├── events.js
        ├── timeline.js
        ├── correlations.js
        ├── rules.js
        ├── notes.js
        ├── reports.js
        └── imports.js

test/
├── helpers.js             # Isolated test contexts, temp directories
├── time.test.js
├── parsers.test.js
├── ingest.test.js
├── detections.test.js
├── correlation.test.js
├── reports.test.js
└── api.test.js            # Full HTTP API contract tests

scripts/
├── seed.js                # CLI demo seeding
├── reset.js               # CLI data directory wipe
├── generate-samples.js    # Sample dataset generator
├── generate-example-reports.js
└── ui-smoke.js            # Playwright end-to-end smoke test

samples/                   # Bundled sample log files + manifest.json
docs/
├── screenshots/           # UI smoke test screenshots
├── examples/              # Generated example reports
└── (documentation files)
```

## Log Ingestion

Supported formats (auto-detected or forced via `X-Format` header):

| Format ID | Description | Extensions |
|-----------|-------------|------------|
| `linux_auth` | Linux authentication log (OpenSSH, sudo, su, useradd, etc.) | `.log`, `.auth` |
| `linux_syslog` | Linux system log (systemd, cron, UFW, kernel) | `.log`, `.syslog` |
| `windows_event` | Windows Event Log export (JSON, JSONL, XML, EVTX) | `.json`, `.jsonl`, `.xml`, `.evtx` |
| `json` | JSON or JSON Lines log | `.json`, `.jsonl`, `.ndjson` |
| `generic_text` | CSV, TSV, or key=value structured text | `.csv`, `.tsv`, `.log`, `.txt` |

### Upload API

```
POST /api/investigations/:id/imports
Headers:
  X-LogLens-Request: 1          # Required for all mutations
  X-Filename: <url-encoded>     # Required, original filename
  X-Format: auto|linux_auth|... # Optional override
  Content-Type: application/octet-stream
Body: raw file bytes
```

Every record becomes an event, a duplicate record, or a malformed record — nothing is silently dropped. The original file is preserved byte-for-byte under `data/evidence/<importId>/<sanitized-filename>`.

## Detection Rules

All eight rules are configurable and enabled by default. Each finding includes name, severity, confidence, description, evidence summary, timestamps, entities, and a priority score (P1–P4).

| Rule ID | Category | Default Severity | Key Config |
|---------|----------|------------------|------------|
| `auth-bruteforce` | Credential Access | medium | threshold=5, window=10min, ignore_machine_accounts |
| `auth-success-after-failures` | Credential Access | high | failures_threshold=5, window=15min, require_same_source |
| `suspicious-account-activity` | Persistence | high | window=30min, burst_threshold=3, burst_window=15min, flag_audit_clear |
| `unusual-privilege-escalation` | Privilege Escalation | high | window=5min, include_windows_privileged_logon, flag_service_account_shells |
| `unexpected-service-activity` | Persistence | medium | sensitive_services list, burst_threshold=5, burst_window=5min |
| `suspicious-process-execution` | Execution | high | include_linux_cron, include_generic_process |
| `suspicious-network-connections` | Command & Control | high | suspicious_ports, watchlist_ips, blocked_threshold, port_scan_threshold |
| `unusual-admin-activity` | Privilege Escalation | medium | admin_accounts list, flag_external_logons, flag_after_hours, business_hours 8-18 UTC |

**Important**: Findings are heuristic leads, not confirmed attacks. The UI and reports explicitly frame them as "automated conclusions requiring analyst verification."

## Correlation

Events are correlated by shared indicators within a configurable time window (default 30 minutes):

- Source IP (weight 10, prior 8)
- Destination IP (weight 8, prior 8)
- Username (weight 6, prior 8)
- Hostname (weight 4, prior 5)
- Event type (weight 2, prior 3)

Links are bounded per indicator value and globally to maintain performance on large datasets. Strength is 1–5 based on combined indicator weights.

## Reporting

Reports are generated in two scopes:

- **Investigation report**: All events, all detections, all notes, full timeline
- **Detection report**: Only the finding's evidence events, detection-specific notes

Both formats include:
- Executive summary with counts and "evidence vs. conclusions" framing
- Automated findings with explanations marked as "not a confirmed conclusion"
- Chronological timeline cross-linking events and detections
- Verbatim raw log records preserved as evidence
- Analyst notes
- Methodology and limitations section

HTML reports are self-contained (inline CSS, no scripts) and served with a sandboxed CSP. JSON reports are machine-readable with full schema.

## Security

- **No code execution**: Log content is never passed to shells or eval
- **Strict CSP**: `script-src 'self'` — no inline scripts or event handlers in frontend
- **Parameterized SQL**: All database queries use prepared statements
- **Input validation**: Uploads validated for extension, size, encoding, format match
- **XSS prevention**: All untrusted values HTML-escaped in reports and UI
- **Evidence preservation**: Original uploads stored byte-for-byte, never modified
- **Authentication**: Optional Bearer token or `X-LogLens-Token` header
- **CSRF protection**: Mutating requests require `X-LogLens-Request: 1` + same-origin check
- **Error hygiene**: 500 responses never leak paths, stack traces, or internal details

## Testing

```bash
# Run all automated tests (102 tests, ~4s)
npm test

# Run UI smoke test (Playwright, headless Chrome)
npm run test:ui
```

Tests use isolated temporary databases under `.tmp/test-runs/` and cover:
- Timestamp parsing and normalization
- All parser formats and edge cases
- Ingestion, deduplication, malformed handling
- Detection accuracy, false positive handling, triage persistence
- Correlation bounds and link strength
- Report generation, truncation, escaping
- Full API contract: auth, validation, CRUD, uploads, reports

## Documentation

- `docs/ARCHITECTURE.md` — System architecture and data flow
- `docs/DETECTION_RULES.md` — Detailed rule logic and configuration
- `docs/TROUBLESHOOTING.md` — Common issues and solutions
- `docs/SECURITY.md` — Security model and hardening guide
- `docs/FINAL_REPORT.md` — Implementation summary

## License

MIT