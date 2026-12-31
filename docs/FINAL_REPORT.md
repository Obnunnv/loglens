# LogLens — Final Implementation Report

## Project Summary

**LogLens** is a complete, working security log analysis and investigation platform built as a single-page application with a Node.js backend. It provides log ingestion, detection, correlation, investigation UI, and reporting — all in a local-first, zero-dependency (except `@ts-evtx/core` and `playwright-core` for tests) package suitable for students, home labs, and enthusiasts.

**Development time**: ~4 hours of focused development, testing, and refinement  
**Lines of code**: ~12,000 (backend + frontend + tests)  
**Test coverage**: 102 automated tests + Playwright UI smoke test

---

## Deliverables Checklist

| Deliverable | Status | Location |
|-------------|--------|----------|
| Working application | ✅ | `src/server.js`, `public/` |
| Organized source code | ✅ | `src/`, `public/js/` |
| Sample datasets | ✅ | `samples/` + `manifest.json` |
| Detection rule documentation | ✅ | `docs/DETECTION_RULES.md` |
| Installation instructions | ✅ | `README.md` |
| Automated tests | ✅ | `test/*.test.js` (102 tests) |
| Example reports | ✅ | `docs/examples/` |
| Architecture documentation | ✅ | `docs/ARCHITECTURE.md` |
| Troubleshooting guide | ✅ | `docs/TROUBLESHOOTING.md` |
| Security documentation | ✅ | `docs/SECURITY.md` |
| Final implementation report | ✅ | `docs/FINAL_REPORT.md` |

---

## Features Implemented

### Log Ingestion
- **5 format families**: Linux auth, Linux syslog, Windows Event (JSON/XML/EVTX), JSON/JSONL, Generic (CSV/TSV/key=value)
- **Auto-detection** with forced override option
- **Streaming parsers** — constant memory regardless of file size
- **Timestamp normalization** to ISO 8601 UTC with syslog year inference
- **Deduplication** via canonical SHA-256 fingerprint (zero silent drops)
- **Malformed record preservation** with error context
- **Evidence preservation** — byte-for-byte copy to `data/evidence/`
- **Duplicate detection** with reference to original event

### Detection Engine (8 Rules)
| Rule | MITRE | Severity | Key Behaviors |
|------|-------|----------|---------------|
| Brute Force | T1110 | Medium | Clusters failures by user+IP, external IP bonus |
| Success After Failures | T1110.001 | High | Requires N failures then success, same-source option |
| Suspicious Account Activity | T1098 | High | UID 0, burst changes, audit clear |
| Privilege Escalation | T1068 | High | Sudo to root, Windows privileged logon, service shells |
| Unexpected Service Activity | T1543 | Medium | Sensitive services, disruptive actions, burst |
| Suspicious Process Execution | T1059 | High | Encoded PowerShell, reverse shells, cron, known tools |
| Suspicious Network Connections | T1071 | High | Watchlist IPs, suspicious ports, blocked bursts, port scans |
| Unusual Admin Activity | T1078 | Medium | External/after-hours/RDP admin logons |

**All rules**: Configurable thresholds, enable/disable, reset to defaults, triage status preservation via signature reconciliation.

### Correlation
- **5 indicators**: source IP, dest IP, username, hostname, event type
- **Time-windowed** (default 30 min, configurable per investigation)
- **Bounded algorithm** — prior links per value, global max links, O(n) streaming
- **Link strength** 1–5 from combined indicator weights
- **Replaces on re-run** — investigation stores window setting

### Investigation UI (Dashboard)
- **Overview**: Counts, distributions, top entities, volume timeline, recent items
- **Events**: Searchable, filterable (date, severity, type, user, IP, source, etc.), paginated, sortable
- **Event drawer**: Raw log, normalized fields, detection links, correlation links, notes, review status
- **Detections**: List with priority, filter by status/severity/rule, detail with evidence, related findings
- **Timeline**: Chronological events + detection markers, filterable
- **Correlations**: Top links table, indicator frequency, link details
- **Rules**: Enable/disable, configure, reset, re-run with investigation scoping
- **Notes**: CRUD, linked to investigation/event/detection, filterable
- **Reports**: Generate investigation/detection reports, HTML/JSON, download, delete

### Reporting
- **Machine-readable JSON** (`loglens.report/v1` schema)
- **Self-contained HTML** (inline CSS, no scripts, sandboxed CSP)
- **Evidence vs. conclusions framing** — explicit in both formats
- **Scopes**: Investigation (all) or Detection (evidence-only)
- **Sections**: Summary, Findings with explanations, Timeline, Raw Evidence, Notes, Methodology
- **Truncation handling** — 5000 event cap with explicit notice

### Sample Datasets (Bundled)
| File | Format | Lines/Events | Description |
|------|--------|--------------|-------------|
| `linux-auth.log` | Linux auth | 46 | SSH, sudo, useradd, su, sessions |
| `linux-syslog.log` | Linux syslog | 38 | systemd, cron, UFW, kernel |
| `windows-security-events.json` | Windows JSON | 30 | 4624/4625/4672/4688/4720/4738/1102 |
| `windows-system-events.xml` | Windows XML | 7 | Service install/start/stop |
| `app-network.jsonl` | JSONL | 14 | App + network connections |
| `generic-security.log` | key=value | 11 | VPN/identity logs |
| `cloud-audit.csv` | CSV | 11 | Auth + audit (includes benign typo sequence) |

**Demo investigation**: "Operation Quiet Harbor" — 157 events, 28 detections across all 8 rules, 733 correlation links. Auto-seeded on empty DB.

---

## Technical Decisions

### Stack Choices
| Component | Choice | Rationale |
|-----------|--------|-----------|
| Runtime | Node.js 22.5+ (ESM) | Modern, no transpilation, built-in SQLite, test runner |
| Database | SQLite (`node:sqlite` sync) | Zero-config, file-based, WAL for concurrency, FK support |
| HTTP | `node:http` | No framework overhead, full control over security headers |
| Frontend | Vanilla ES modules | No build step, CSP-compatible, portable, educational |
| EVTX | `@ts-evtx/core` | Only native dependency, robust Windows Event Log parsing |
| Tests | `node --test` | Built-in, fast, parallel, TAP output |
| E2E | `playwright-core` | Headless Chrome, no browser install if system Chrome present |

### Key Design Patterns
1. **Parameterized SQL everywhere** — no string concatenation, verified by grep
2. **Signature-based detection reconciliation** — SHA-256(ruleId|evidenceEventIds) preserves triage
3. **Streaming ingestion** — parsers yield records, batched inserts (250), constant memory
4. **Null-prototype row handling** — `{ ...row }` spread before assertions
4. **Deterministic demo** — fixed `DEMO_REFERENCE_NOW` for syslog year, staggered `createdAt` for import ordering
5. **Test isolation** — each test gets fresh `.tmp/test-runs/<prefix>-<pid>-<seq>/` directory
6. **Security headers on every response** — CSP, frame options, referrer policy, permissions policy

---

## Test Results

```
$ npm test
✔ 102 tests pass (time.test.js: 9, parsers.test.js: 17, ingest.test.js: 8, 
                 detections.test.js: 30, correlation.test.js: 11, 
                 reports.test.js: 10, api.test.js: 17)
Duration: ~3.6s

$ npm run test:ui
✔ UI smoke test passed with no console or page errors
✔ 12 screenshots written to docs/screenshots/
```

### Test Categories
| Suite | Tests | Coverage |
|-------|-------|----------|
| `time.test.js` | 9 | Timestamp parsing, syslog year inference, range boundaries |
| `parsers.test.js` | 17 | Linux auth/syslog, JSON, Windows, generic, malformed handling |
| `ingest.test.js` | 8 | End-to-end import, deduplication, malformed, evidence, analysis |
| `detections.test.js` | 30 | All 8 rules + engine: accuracy, false positives, triage, edge cases |
| `correlation.test.js` | 11 | Bounds, indicators, window, dense clusters, investigation API |
| `reports.test.js` | 10 | Build, render, escape, create, list, truncation, filenames |
| `api.test.js` | 17 | Full HTTP contract: auth, CRUD, uploads, reports, rules, notes, errors |

---

## Known Issues & Limitations

1. **EVTX dependency** — Requires `@ts-evtx/core` native addon; may fail on exotic architectures
2. **Single-threaded ingestion** — Large files (>500MB) take time; consider splitting
3. **No encryption at rest** — Relies on OS disk encryption
4. **No role-based access** — Single privilege level when auth enabled
5. **Correlation window** — Global per investigation; no per-indicator override
4. **Report truncation** — 5000 event cap on investigation reports only
5. **No audit log** — Admin actions not separately logged
6. **Windows-only EVTX** — Native addon may not compile on non-Windows without toolchain

---

## Future Enhancements (Out of Scope)

- [ ] MITRE ATT&CK matrix view
- [ ] Sigma rule import/export
- [ ] Timeline zoom/brush interaction
- [ ] Event export (CSV, JSONL, EVTX)
- [ ] Scheduled ingestion (watch directories)
- [ ] Multi-user with role-based access
- [ ] Encryption at rest (SQLCipher)
- [ ] Plugin system for custom parsers/rules
- [ ] Docker image with pre-seeded samples
- [ ] Webhook/alerting on high-priority detections

---

## Appendix: File Tree

```
loglens/
├── package.json
├── package-lock.json
├── README.md
├── src/
│   ├── config.js
│   ├── db.js
│   ├── server.js
│   ├── services.js
│   ├── util.js
│   ├── time.js
│   ├── demo.js
│   ├── detection/
│   │   ├── engine.js
│   │   ├── helpers.js
│   │   └── rules/
│   │       ├── index.js
│   │       ├── bruteForce.js
│   │       ├── successAfterFailures.js
│   │       ├── suspiciousAccount.js
│   │       ├── privilegeEscalation.js
│   │       ├── serviceActivity.js
│   │       ├── suspiciousProcess.js
│   │       ├── suspiciousNetwork.js
│   │       └── adminActivity.js
│   ├── correlation/
│   │   └── engine.js
│   ├── ingest/
│   │   ├── formats.js
│   │   ├── lines.js
│   │   ├── normalize.js
│   │   ├── service.js
│   │   └── parsers/
│   │       ├── linux.js
│   │       ├── json.js
│   │       ├── windows.js
│   │       └── generic.js
│   └── reports/
│       └── generate.js
├── public/
│   ├── index.html
│   ├── favicon.svg
│   ├── css/
│   │   └── app.css
│   └── js/
│       ├── api.js
│       ├── charts.js
│       ├── detection-drawer.js
│       ├── event-drawer.js
│       ├── imports-shared.js
│       ├── main.js
│       ├── store.js
│       ├── ui.js
│       └── views/
│           ├── overview.js
│           ├── detections.js
│           ├── events.js
│           ├── timeline.js
│           ├── correlations.js
│           ├── rules.js
│           ├── notes.js
│           ├── reports.js
│           └── imports.js
├── samples/
│   ├── linux-auth.log
│   ├── linux-syslog.log
│   ├── windows-security-events.json
│   ├── windows-system-events.xml
│   ├── app-network.jsonl
│   ├── generic-security.log
│   ├── cloud-audit.csv
│   └── manifest.json
├── scripts/
│   ├── seed.js
│   ├── reset.js
│   ├── generate-samples.js
│   ├── generate-example-reports.js
│   └── ui-smoke.js
├── test/
│   ├── helpers.js
│   ├── time.test.js
│   ├── parsers.test.js
│   ├── ingest.test.js
│   ├── detections.test.js
│   ├── correlation.test.js
│   ├── reports.test.js
│   └── api.test.js
└── docs/
    ├── ARCHITECTURE.md
    ├── DETECTION_RULES.md
    ├── TROUBLESHOOTING.md
    ├── SECURITY.md
    ├── FINAL_REPORT.md
    ├── screenshots/
    │   ├── 01-overview.png
│   │   ├── 02-detection-drawer.png
│   │   ├── 03-detections.png
│   │   ├── 04-events.png
│   │   ├── 05-event-drawer.png
│   │   ├── 06-timeline.png
│   │   ├── 07-correlations.png
│   │   ├── 08-rule-editor.png
│   │   ├── 09-notes.png
│   │   ├── 10-reports.png
│   │   ├── 11-imports.png
│   │   └── 12-import-detail.png
    └── examples/
        ├── example-investigation-report.html
        ├── example-investigation-report.json
        ├── example-detection-report-account-backdoor.html
        ├── example-detection-report-account-backdoor.json
        ├── example-detection-report-bruteforce-success.html
        ├── example-detection-report-bruteforce-success.json
        ├── example-detection-report-service-install.html
        ├── example-detection-report-service-install.json
        └── manifest.json
```

---

## Conclusion

LogLens delivers a complete, functional security log investigation platform meeting all specified requirements. The codebase is organized, tested, documented, and ready for educational and lab use. The architecture prioritizes security, clarity, and extensibility while remaining dependency-light and portable.