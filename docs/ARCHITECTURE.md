# LogLens Architecture

## Overview

LogLens is a single-process Node.js application using SQLite for persistence and a vanilla JavaScript SPA for the frontend. It follows a classic layered architecture:

```
┌─────────────────────────────────────────────────────────────┐
│                      HTTP Server (src/server.js)            │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │ Static Files │  │ API Routes  │  │ Security Middleware │  │
│  │ (public/)    │  │ (/api/*)    │  │ (CSP, Auth, CSRF)   │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
└───────────────────────────┬─────────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
┌───────────────┐ ┌───────────────┐ ┌───────────────┐
│  Services     │ │  Ingestion    │ │  Detection    │
│  (services.js)│ │  (ingest/*)   │ │  (detection/*)│
└───────┬───────┘ └───────┬───────┘ └───────┬───────┘
        │                 │                 │
        └─────────────────┼─────────────────┘
                          ▼
                   ┌───────────────┐
                   │   SQLite      │
                   │  (src/db.js)  │
                   └───────────────┘
```

## Core Components

### HTTP Server (`src/server.js`)

- **Built-in `node:http`** — no Express/Fastify dependency
- **Request handler** parses URL, dispatches to API or static file serving
- **Security middleware** applied to every response:
  - CSP: `script-src 'self'` (no inline scripts)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY` (reports: `SAMEORIGIN`)
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy`, `COOP`, `CORP` headers
- **Authentication**: Optional Bearer token or `X-LogLens-Token` header
- **Mutation guard**: State-changing requests require `X-LogLens-Request: 1` + same-origin check
- **Static serving**: Path traversal protection, MIME type mapping, cache control

### Configuration (`src/config.js`)

- Single `loadConfig(overrides)` function merging env vars, CLI overrides, and defaults
- Key settings: `dataDir`, `dbPath`, `maxUploadBytes`, `authToken`, `autoSeed`, `now` (for deterministic tests)
- `ensureDirs()` creates `data/`, `uploads/`, `evidence/`, `reports/`

### Database (`src/db.js`)

- **SQLite with `node:sqlite` (sync API)** — `DatabaseSync`
- **WAL mode**, `busy_timeout=5000`, foreign keys ON
- **Schema** (created on first connect):
  - `investigations` — name, description, status, correlation window
  - `imports` — file metadata, SHA-256, status, counts, evidence path
  - `events` — normalized log records with fingerprint for deduplication
  - `detections` — rule findings with signature for reconciliation
  - `detection_events` — many-to-many with role/sequence
  - `event_links` — correlation links with indicators, weight, delta
  - `notes` — analyst notes linked to investigation/event/detection
  - `reports` — generated report metadata + full JSON/HTML
  - `rules` — detection rule configs (seeded from built-ins)
  - `malformed_records`, `duplicate_records` — ingestion audit trail
- **Row hydration** converts snake_case columns to camelCase objects
- **Seed rules** on startup from `BUILTIN_RULES` with `ON CONFLICT` upsert

### Services (`src/services.js`)

Pure functions operating on `db` and `config` — no HTTP concerns. Categories:

| Area | Functions |
|------|-----------|
| Investigations | `createInvestigationService`, `updateInvestigationService`, `deleteInvestigationService`, `listInvestigationsService` |
| Overview | `getOverview` — counts, distributions, top entities, volume timeline, recent items |
| Events | `queryEvents` (paginated, filtered, sorted), `getEventDetail`, `getEventFilterOptions`, `updateEventReviewService`, `bulkReviewEventsService` |
| Detections | `queryDetections`, `getDetectionDetail`, `updateDetectionStatusService` |
| Rules | `listRulesService`, `updateRuleService`, `resetRuleService`, `rerunAnalysisService` |
| Notes | `listNotesService`, `createNoteService`, `updateNoteService`, `deleteNoteService` |
| Timeline | `getTimeline` — chronological events with detection markers |
| Correlation | `getCorrelationSummary` — top links, indicator frequencies |
| Imports | `listImportsService`, `getImportDetailPaginated` |
| Reports | Re-exports from `reports/generate.js` |

All functions validate inputs, throw `httpError(status, code, message)` for client errors, and use `tx(db, fn)` for atomic multi-statement operations.

### Ingestion Pipeline (`src/ingest/*`)

```
Upload (handleImportUpload)
    │
    ▼
Validate extension, size, encoding
    │
    ▼
Copy byte-for-byte to evidence/importId/filename
    │
    ▼
Sniff format (auto-detect or forced)
    │
    ▼
Parse via format-specific parser (streaming)
    │
    ├─► Malformed → malformed_records table
    │
    ├─► Duplicate (fingerprint match) → duplicate_records table
    │
    └─► New event → events table
                │
                ▼
         Run detection analysis (if imported > 0)
                │
                ▼
         Run correlation (if imported > 0)
```

**Parsers** (`src/ingest/parsers/`):
- `linux.js` — RFC 3164, RFC 5424, ISO syslog; OpenSSH, sudo, su, useradd, systemd, UFW, cron
- `json.js` — JSON, JSONL, Windows JSON/JSONL (forceWindows/forceGeneric modes)
- `windows.js` — EVTX (via `@ts-evtx/core`), XML (`<Event>`), JSON with Windows markers
- `generic.js` — CSV/TSV (header detection), key=value pairs

**Normalization** (`src/ingest/normalize.js`):
- Timestamp → ISO 8601 UTC (`ts_ms` for sorting)
- IP addresses → lowercase, IPv4-mapped IPv6 stripped, port removed
- Usernames → domain stripped, quotes removed, null for `-`/`(null)`/`N/A`
- Event type, outcome, severity inferred from program/action/message

**Deduplication**: Canonical fingerprint (SHA-256 of all identifying fields + raw line) prevents re-ingesting the same record.

### Detection Engine (`src/detection/engine.js`)

1. **Load all events** for investigation (chronological)
2. **Load enabled rules** from `rules` table (merged with defaults)
3. **Run each rule** with `{ events, config, investigation, rule, nowMs }`
4. **Reconcile findings** by signature (`SHA-256(ruleId|evidenceEventIds)`):
   - Same signature → update existing detection (preserve triage status)
   - New signature → insert detection with `status='open'`
   - Missing signature → delete stale detection
5. **Persist** detection + `detection_events` links
6. **Return** summary: created/updated/removed counts, errors

**Rule Interface** (`src/detection/rules/*.js`):
```javascript
export default {
  id: 'rule-id',
  name: 'Human Name',
  description: '...',
  severity: 'medium',
  confidence: 65,
  category: 'MITRE Category',
  mitre: 'T1110',
  defaultConfig: { threshold: 5, window_minutes: 10 },
  configSchema: [{ key: 'threshold', type: 'number', min: 2, max: 1000 }],
  run({ events, config, investigation, rule, nowMs }) {
    // Return array of findings:
    // { title, severity, confidence, explanation, evidence_summary, entities, events: [...] }
  }
}
```

**Priority Calculation** (`src/util.js`):
```
weights = { info: 10, low: 28, medium: 55, high: 80, critical: 100 }
score = round(weight[severity] * confidence / 100)
P1 ≥ 70, P2 ≥ 45, P3 ≥ 25, else P4
Labels: 'P1 – Critical', 'P2 – High', 'P3 – Medium', 'P4 – Low'
```

### Correlation Engine (`src/correlation/engine.js`)

- **Indicators**: source_ip, destination_ip, username, hostname, event_type
- **Per-indicator bounds**: prior (how many previous events to link), maxLinksPerValue
- **Algorithm**: For each indicator, maintain sliding window of recent events per value. Link current event to up to `prior` previous events within `windowMinutes`.
- **Link weight**: Sum of indicator weights. Strength = `clamp(ceil(weight/2), 1, 5)`.
- **Output**: Links sorted by `delta_ms` then `weight`. Persisted to `event_links` replacing previous run.

### Reporting (`src/reports/generate.js`)

- `buildReport(db, config, investigationId, { scope, detectionId, title, generatedBy })` → machine-readable report object
- `renderReportHtml(report)` → self-contained HTML string (no scripts, inline CSS)
- `createReport(...)` → persists to `reports` table + writes `reports/<id>.json` and `.html`
- `getReport`, `listReports`, `deleteReport`

**Report Schema** (`loglens.report/v1`):
- Metadata: id, scope, investigation, detection (optional), title, generated_by, generated_at
- `evidence_vs_conclusions` framing object
- Summary: counts, severity/status distributions, top findings, summary text
- Detections: full finding details with evidence event IDs
- Timeline: chronological events with detection cross-refs
- Events: verbatim raw records + normalized fields
- Notes: filtered by scope
- Limitations: truncation info

### Frontend (`public/js/*`)

- **ES Modules** — no bundler, no transpilation
- **Reactive store** (`store.js`) — simple pub/sub state
- **API client** (`api.js`) — authenticated fetch with error handling
- **UI primitives** (`ui.js`) — overlays, drawers, toasts, tables, pagination, charts
- **Views** (`views/*.js`) — one per dashboard section, mounted by router in `main.js`
- **Security**: All untrusted content rendered through `html` tagged template with auto-escaping. No `innerHTML` with user data. Delegated event listeners via `data-action` attributes.

## Data Flow Examples

### Log Upload → Detection → UI

```
1. POST /api/inv_xxx/imports (raw bytes + headers)
2. server.js → handleImportUpload()
3. ingest/service.js → ingestFile()
   - validate, copy to evidence/, sniff format
   - parseFile() → parser stream
   - for each record: fingerprint → dedupe → insert event
   - runInvestigationAnalysis() → runDetection() + correlateInvestigation()
4. Response: { import, analysis }
5. UI: overview/detections/views poll or user navigates
6. GET /api/inv_xxx/overview → services.getOverview()
7. GET /api/inv_xxx/detections → services.queryDetections()
8. Frontend renders tables, drawers, charts
```

### Report Generation

```
1. POST /api/inv_xxx/reports { scope, detectionId, title, generatedBy }
2. server.js → createReport() from reports/generate.js
3. buildReport() → queries events, detections, notes, imports
4. renderReportHtml() → HTML string
5. Persist to reports table + files
6. Response: { report: meta, summary: text }
7. Download: GET /api/reports/rpt_xxx/html?download=1
```

## Concurrency & Isolation

- **SQLite WAL** allows concurrent readers + single writer
- **`tx(db, fn)`** wraps multi-statement operations in `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`
- **Test isolation**: Each test gets fresh `dataDir` under `.tmp/test-runs/<prefix>-<pid>-<seq>/`
- **Demo seeding**: Runs once on empty DB (`LOGLENS_AUTO_SEED=1` default), uses fixed reference timestamp for deterministic syslog year inference

## Extensibility Points

1. **New parsers**: Add to `src/ingest/parsers/`, register in `formats.js` `parseFile()`
2. **New detection rules**: Add to `src/detection/rules/`, import in `index.js`
3. **New API endpoints**: Add route in `server.js` `handleApi()`, implement service in `services.js`
4. **New frontend views**: Add `views/newview.js`, register in `main.js` router
5. **New correlation indicators**: Extend `INDICATOR_DEFS` in `correlation/engine.js`