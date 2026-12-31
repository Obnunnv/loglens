# Troubleshooting Guide

## Server Won't Start

### Port Already in Use
```
Error: EADDRINUSE: address already in use :::3000
```
**Solution**: Change the port via environment variable:
```bash
PORT=3001 npm start
```
Or kill the existing process:
```bash
# Windows
netstat -ano | findstr :3000
taskkill /PID <pid> /F

# Linux/macOS
lsof -ti:3000 | xargs kill -9
```

### Database Locked
```
Error: SQLITE_BUSY: database is locked
```
**Causes**:
- Another LogLens instance is running against the same database
- Previous process didn't clean up WAL files

**Solutions**:
1. Ensure only one server instance uses the data directory
2. Run `npm run reset` to remove database and WAL files
3. Check for stale `.db-wal` / `.db-shm` files in data directory and remove them

### Permission Denied on Data Directory
```
Error: EACCES: permission denied, mkdir '/path/to/data'
```
**Solution**: Ensure the user running Node.js has read/write/execute permissions on the data directory:
```bash
chmod 755 /path/to/data
# Or run with a writable directory:
LOGLENS_DATA_DIR=~/loglens-data npm start
```

---

## Log Ingestion Issues

### "No usable records could be parsed"
**Symptoms**: Upload succeeds but `imported_count: 0`, `status: "failed"`

**Causes & Solutions**:
| Cause | Solution |
|-------|----------|
| Wrong format override | Remove `X-Format` header or use `auto` |
| File encoding not UTF-8 | Re-save as UTF-8 (not UTF-16, not binary) |
| Timestamps unrecognized | Check timestamp format matches supported patterns |
| File is empty | Verify file has content before upload |

### "Unsupported file extension"
**Supported extensions**: `.log`, `.txt`, `.out`, `.auth`, `.syslog`, `.json`, `.jsonl`, `.ndjson`, `.csv`, `.tsv`, `.xml`, `.evtx`

**Solution**: Rename file or use a supported extension. For non-standard extensions, the format must be detectable from content.

### "File exceeds the configured upload limit"
**Default limit**: 100 MB

**Solution**: Increase limit:
```bash
LOGLENS_MAX_UPLOAD_MB=500 npm start
```
Or split large files before upload.

### Windows EVTX Files Not Parsing
**Requirements**:
- File must start with `ElfFile\0` magic bytes
- Requires `@ts-evtx/core` dependency (installed via `npm install`)

**Common issues**:
- Exported EVTX from Event Viewer may be corrupted — use `wevtutil` instead:
  ```cmd
  wevtutil qe Security /f:evtx /q:"*[System/EventID=4625]" > security.evtx
  ```
- Large EVTX files may exceed memory — export smaller time ranges

### Windows XML Export Not Recognized
**Requirement**: XML must contain `<Event>` elements (from Event Viewer "Save Selected Events as XML" or `wevtutil qe <channel> /f:xml`)

**Solution**: Export correctly — full channel exports without `<Event>` wrapper are not supported.

### Timestamps Off by One Year (Syslog)
**Cause**: Classic syslog timestamps (e.g., `Dec 28 02:14:10`) lack a year. LogLens infers the year from the current date (or `nowMs` during ingestion), rolling back one year if the result would be >2 days in the future.

**For deterministic results**: Set `LOGLENS_NOW` or use `nowMs` in API:
```bash
LOGLENS_NOW=2026-12-30T23:59:00.000Z npm start
```

---

## Detection & Analysis Issues

### No Detections Generated
**Checklist**:
1. Events were imported successfully (`imported_count > 0`)
2. Rules are enabled: `GET /api/rules?investigation_id=xxx` → check `enabled: true`
3. Events match rule criteria (e.g., brute force needs ≥5 failures in 10 min)
4. Run analysis manually: `POST /api/rules/rerun { "investigation_id": "xxx" }`

### Detections Disappear After Rule Change
**Expected behavior**: When a rule's configuration changes, it re-runs and reconciles findings by signature (rule ID + evidence event IDs). Findings with changed evidence are removed; new ones are created. Triage status is preserved only for unchanged signatures.

**To preserve triage**: Avoid changing rule config after triaging, or re-apply triage after re-run.

### False Positives Not Staying Marked
**Cause**: If rule configuration changes, the finding's signature changes, so it's treated as a new finding and the old `false_positive` status is not carried over.

**Solution**: Finalize rule tuning before triaging, or use "Reset Rule" which preserves triage for unchanged evidence.

### Correlation Links Missing
**Checklist**:
1. Events have overlapping indicator values (source IP, dest IP, username, hostname, event type)
2. Events are within `correlation_window_minutes` (default 30, check investigation setting)
3. Run correlation manually: `POST /api/investigations/xxx/rerun` (includes correlation)
4. Check `GET /api/investigations/xxx/correlations` for link count

---

## UI Issues

### Blank Page / "Loading investigation workspace..." Stuck
**Causes**:
1. JavaScript disabled — LogLens requires JS
2. CSP blocking scripts — check browser console for CSP violations
3. Server not responding — check network tab for failed requests

**Debug**:
- Open browser DevTools → Console for errors
- Check Network tab for failed `/api/health` or `/api/meta`
- Verify server is running: `curl http://127.0.0.1:3000/api/health`

### "Could not reach the LogLens server"
**Causes**:
- Server not started
- Wrong host/port in browser (check address bar)
- Firewall blocking localhost

**Solution**: Ensure server is running and accessible at `http://127.0.0.1:3000` (or configured host/port).

### Authentication Loop / 401 Errors
**With `LOGLENS_AUTH_TOKEN` set**:
- Include `Authorization: Bearer <token>` header in API calls
- Or `X-LogLens-Token: <token>`
- The UI stores token in `sessionStorage` — clear it to reset

**Health endpoint**: `GET /api/health` works without auth to let UI detect token requirement.

### Event/Detection Tables Empty
**Checklist**:
1. Investigation has events: `GET /api/investigations/xxx/overview` → `counts.events > 0`
2. Filters not too restrictive — clear all filters
3. Pagination — check page number, page size
4. Sort order — try "Oldest" to see earliest events

### Charts Not Rendering
- Charts are inline SVG — no external dependencies
- Check browser console for JS errors
- Ensure data has numeric values for chart series

---

## Report Issues

### Report Generation Fails
**Error**: "Detection not found" or "Investigation not found"
**Cause**: Invalid `detection_id` or `investigation_id` in request

**Solution**: Verify IDs exist via `GET /api/investigations` and `GET /api/investigations/xxx/detections`

### HTML Report Looks Broken / Missing Styles
**Cause**: Report HTML is self-contained with inline `<style>`. If viewing via `srcdoc` in iframe, some browsers restrict styles.

**Solution**: Use `?download=1` to download as file, or open the `.html` file directly from `data/reports/`.

### JSON Report Truncated
**Limit**: Investigation reports capped at 5000 events (chronological). Detection reports not capped.

**Check**: `report.limitations.events_truncated` — if true, use filtered exports or UI for remaining events.

---

## Performance

### Slow Ingestion of Large Files
**Tips**:
- Files are streamed — memory usage stays low
- Parsing is single-threaded — CPU bound
- For very large files (>1GB), consider splitting by date
- Disable analysis during bulk import: `skipAnalysis: true` in API, then `POST /api/rules/rerun` once

### Slow UI with Many Events
**Optimizations in place**:
- Event lists paginated (default 50, max 200)
- Timeline limited to 1500 events (configurable via `?limit=`)
- Correlation links capped at 5000 (configurable)
- Overview aggregates via SQL, not JS

**If still slow**:
- Reduce `page_size` in event queries
- Use filters (date range, severity, event type) to narrow results
- Run `npm run reset` and re-import only needed logs

### Database Growth
**Maintenance**:
- `npm run reset` removes all data
- Individual investigation deletion cascades to events, detections, links, notes, reports, evidence files
- Evidence files in `data/evidence/<importId>/` removed on investigation/import deletion

---

## Common Error Codes

| Code | HTTP | Meaning | Resolution |
|------|------|---------|------------|
| `INVESTIGATION_NOT_FOUND` | 404 | Investigation ID doesn't exist | Check ID, list investigations |
| `DETECTION_NOT_FOUND` | 404 | Detection ID doesn't exist | Check ID, list detections |
| `EVENT_NOT_FOUND` | 404 | Event ID doesn't exist | Check ID, list events |
| `IMPORT_NOT_FOUND` | 404 | Import ID doesn't exist | Check ID, list imports |
| `REPORT_NOT_FOUND` | 404 | Report ID doesn't exist | Check ID, list reports |
| `INVALID_ID` | 400 | ID not a positive integer | Use numeric IDs from API |
| `INVALID_FILTER` | 400 | Filter value not in allowed list | Use valid enum values |
| `INVALID_DATE_FILTER` | 400 | Date format invalid | Use YYYY-MM-DD or ISO 8601 |
| `INVALID_DATE_RANGE` | 400 | `from` after `to` | Ensure `from ≤ to` |
| `MISSING_REQUEST_HEADER` | 403 | `X-LogLens-Request: 1` missing | Add header to mutations |
| `INVALID_ORIGIN` | 403 | Cross-origin mutation | Use same origin, check `Sec-Fetch-Site` |
| `UNAUTHORIZED` | 401 | Missing/invalid token | Provide Bearer or X-LogLens-Token |
| `UNSUPPORTED_EXTENSION` | 422 | File extension not allowed | Use supported extension |
| `FORMAT_MISMATCH` | 422 | Format override doesn't match content | Use `auto` or correct override |
| `EMPTY_FILE` | 422 | Uploaded file is empty | Upload non-empty file |
| `FILE_TOO_LARGE` | 413 | Exceeds `maxUploadBytes` | Increase limit or split file |
| `INVALID_JSON` | 400 | Request body not valid JSON object | Send valid JSON object |
| `BODY_TOO_LARGE` | 413 | JSON body > 1 MB | Reduce payload size |
| `INTERNAL_ERROR` | 500 | Unexpected server error | Check server logs, report issue |

---

## Getting Help

1. **Check server console** — structured logs show request method, path, status, duration
2. **Enable debug logging** — set `LOGLENS_QUIET=false` (default)
3. **Run tests** — `npm test` validates core functionality
4. **UI smoke test** — `npm run test:ui` runs headless browser checks
5. **Report issues** — include Node version, OS, error message, and steps to reproduce