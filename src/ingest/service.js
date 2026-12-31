import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { getInvestigation, tx } from '../db.js';
import { httpError, newId, nowIso, sanitizeFilename, sha256Hex, parseJsonSafe } from '../util.js';
import {
  sniffConcreteFormat, resolveFormat, validateUploadedFile, parseFile, FORMAT_LABELS, FORMAT_SOURCE_TYPES,
} from './formats.js';
import { runInvestigationAnalysis } from '../detection/engine.js';

const MAX_MALFORMED_RAW = 16384;
const MAX_DUPLICATE_RAW = 4096;
const INSERT_BATCH = 250;

export function evidencePathFor(config, importRow) {
  if (!importRow || !importRow.stored_path) return null;
  const resolved = path.resolve(config.dataDir, importRow.stored_path);
  const base = path.resolve(config.evidenceDir);
  if (resolved !== base && !resolved.startsWith(base + path.sep)) return null;
  return resolved;
}

export async function hashFile(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

export function eventFingerprint(event, raw) {
  const canonical = [
    event.timestamp, event.source_type, event.source || '', event.hostname || '', event.username || '',
    event.actor || '', event.target_user || '', event.source_ip || '', event.destination_ip || '',
    event.source_port ?? '', event.destination_port ?? '', event.action || '', event.outcome || '',
    event.event_type || '', event.event_id || '', event.logon_type || '', event.process_name || '',
    event.command || '', event.service_name || '', event.message || '', raw,
  ];
  return sha256Hex(JSON.stringify(canonical));
}

function truncateRaw(raw, limit) {
  const s = typeof raw === 'string' ? raw : String(raw ?? '');
  return s.length > limit ? `${s.slice(0, limit)}… [truncated for storage]` : s;
}

function statusFor(imported, duplicates, malformed) {
  if (imported === 0 && duplicates === 0) return 'failed';
  if (imported === 0 && duplicates > 0 && malformed === 0) return 'duplicate';
  if (malformed > 0) return 'completed_with_errors';
  return 'completed';
}

/**
 * Import a log file into an investigation.
 * The original file is copied byte-for-byte into evidence storage before parsing; the evidence copy is parsed.
 * Every record ends up as an event, a duplicate record, or a malformed record (nothing is silently dropped).
 */
export async function ingestFile(db, config, opts) {
  const {
    investigationId, sourcePath, originalName, formatRequested = 'auto', sha256: knownSha,
    sizeBytes: knownSize, removeSource = false, skipAnalysis = false, nowMs, createdAt: createdAtOverride,
  } = opts;
  const inv = getInvestigation(db, investigationId);
  if (!inv) throw httpError(404, 'INVESTIGATION_NOT_FOUND', 'Investigation not found.');
  if (!sourcePath) throw httpError(400, 'MISSING_FILE', 'No log file was supplied.');

  let stat;
  try {
    stat = await fs.promises.stat(sourcePath);
  } catch {
    throw httpError(400, 'FILE_UNREADABLE', 'The uploaded file could not be read.');
  }
  const sizeBytes = knownSize ?? stat.size;
  const displayName = String(originalName || path.basename(sourcePath)).slice(0, 255);
  try {
    await validateUploadedFile(sourcePath, displayName, sizeBytes, config);
  } catch (err) {
    if (removeSource) await fs.promises.rm(sourcePath, { force: true }).catch(() => {});
    throw err;
  }

  let concreteFormat;
  try {
    concreteFormat = await sniffConcreteFormat(sourcePath, displayName, { nowMs });
  } catch (err) {
    if (removeSource) await fs.promises.rm(sourcePath, { force: true }).catch(() => {});
    throw err;
  }
  let format;
  try {
    format = resolveFormat(formatRequested, concreteFormat, displayName);
  } catch (err) {
    if (removeSource) await fs.promises.rm(sourcePath, { force: true }).catch(() => {});
    throw err;
  }

  const importId = newId('imp');
  const safeName = sanitizeFilename(displayName);
  const importEvidenceDir = path.join(config.evidenceDir, importId);
  await fs.promises.mkdir(importEvidenceDir, { recursive: true });
  const evidenceFile = path.join(importEvidenceDir, safeName);
  try {
    await fs.promises.copyFile(sourcePath, evidenceFile);
  } catch (err) {
    if (removeSource) await fs.promises.rm(sourcePath, { force: true }).catch(() => {});
    await fs.promises.rm(importEvidenceDir, { recursive: true, force: true }).catch(() => {});
    throw httpError(500, 'EVIDENCE_WRITE_FAILED', `Could not preserve the original evidence file: ${err.message}`);
  }
  if (removeSource) await fs.promises.rm(sourcePath, { force: true }).catch(() => {});
  const sha256 = knownSha || await hashFile(evidenceFile);
  const storedPath = path.relative(config.dataDir, evidenceFile);
  // nowMs controls timestamp inference (e.g. syslog year); createdAtOverride controls bookkeeping time.
  const createdAt = createdAtOverride
    ? nowIso({ now: createdAtOverride })
    : nowIso({ now: nowMs ? new Date(nowMs).toISOString() : config.now });
  const started = Date.now();

  const prior = db.prepare(`
    SELECT id, filename FROM imports
    WHERE investigation_id = ? AND sha256 = ? AND id <> ? AND status IN ('completed','completed_with_errors','duplicate')
    ORDER BY created_at LIMIT 1
  `).get(investigationId, sha256, importId);

  db.prepare(`
    INSERT INTO imports (id, investigation_id, filename, stored_path, format, format_requested, sha256, size_bytes, status,
      duplicate_of, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'processing', ?, ?)
  `).run(importId, investigationId, displayName, storedPath, format, formatRequested || 'auto', sha256, sizeBytes, prior ? prior.id : null, createdAt);

  let totalRecords = 0;
  let importedCount = 0;
  let duplicateCount = 0;
  let malformedCount = 0;
  let fatalError = null;

  const insertEvent = db.prepare(`
    INSERT OR IGNORE INTO events (investigation_id, import_id, fingerprint, timestamp, ts_ms, timestamp_raw, source_type, source,
      hostname, username, actor, target_user, source_ip, destination_ip, source_port, destination_port, action, outcome,
      event_type, severity, event_id, logon_type, process_name, command, service_name, message, raw, fields_json,
      review_status, ingested_at, line_number)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unreviewed', ?, ?)
  `);
  const findExisting = db.prepare('SELECT id FROM events WHERE investigation_id = ? AND fingerprint = ?');
  const insertDuplicate = db.prepare(`
    INSERT INTO duplicate_records (import_id, investigation_id, existing_event_id, line_number, raw, fingerprint, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const insertMalformed = db.prepare(`
    INSERT INTO malformed_records (import_id, investigation_id, line_number, raw, error, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const updateImport = db.prepare(`
    UPDATE imports SET status = ?, total_records = ?, imported_count = ?, duplicate_count = ?, malformed_count = ?,
      error_message = ?, duration_ms = ?, completed_at = ?, duplicate_of = ? WHERE id = ?
  `);

  const flushBatch = (batch) => {
    if (!batch.length) return;
    tx(db, () => {
      for (const item of batch) item();
    });
    batch.length = 0;
  };

  const pending = [];
  const enqueue = (fn) => {
    pending.push(fn);
    if (pending.length >= INSERT_BATCH) flushBatch(pending);
  };

  try {
    const iterator = parseFile(evidenceFile, format, {
      nowMs: nowMs ?? Date.now(),
      maxRecordBytes: config.maxRecordBytes,
      originalName: displayName,
    });
    while (true) {
      let step;
      try {
        step = await iterator.next();
      } catch (err) {
        fatalError = `Parser stopped unexpectedly: ${err.message}`;
        enqueue(() => insertMalformed.run(importId, investigationId, totalRecords + 1, '', truncateRaw(fatalError, MAX_MALFORMED_RAW), createdAt));
        malformedCount++;
        totalRecords++;
        break;
      }
      if (step.done) break;
      const rec = step.value;
      totalRecords++;

      if (rec.malformed) {
        malformedCount++;
        const lineNo = Number.isFinite(rec.lineNumber) ? rec.lineNumber : totalRecords;
        const raw = truncateRaw(rec.raw || '', MAX_MALFORMED_RAW);
        const error = truncateRaw(rec.error || 'Malformed record', 2000);
        enqueue(() => insertMalformed.run(importId, investigationId, lineNo, raw, error, createdAt));
        continue;
      }

      const event = rec.event;
      const raw = typeof rec.raw === 'string' ? rec.raw : String(rec.raw ?? '');
      const fingerprint = eventFingerprint(event, raw);
      const existing = findExisting.get(investigationId, fingerprint);
      if (existing) {
        duplicateCount++;
        const rawStored = truncateRaw(raw, MAX_DUPLICATE_RAW);
        enqueue(() => insertDuplicate.run(importId, investigationId, existing.id, rec.lineNumber ?? null, rawStored, fingerprint, createdAt));
        continue;
      }
      importedCount++;
      const lineNo = rec.lineNumber ?? null;
      enqueue(() => {
        insertEvent.run(
          investigationId, importId, fingerprint, event.timestamp, event.ts_ms, event.timestamp_raw, event.source_type,
          event.source, event.hostname, event.username, event.actor, event.target_user, event.source_ip, event.destination_ip,
          event.source_port, event.destination_port, event.action, event.outcome, event.event_type, event.severity,
          event.event_id, event.logon_type, event.process_name, event.command, event.service_name, event.message,
          truncateRaw(raw, Math.max(config.maxRecordBytes * 2, 65536)), JSON.stringify(event.fields || {}), createdAt, lineNo,
        );
      });
    }
    flushBatch(pending);

    const status = statusFor(importedCount, duplicateCount, malformedCount);
    if (status === 'failed' && !fatalError) {
      fatalError = `No usable records could be parsed as ${FORMAT_LABELS[format] || format}. ${malformedCount} malformed record(s) were preserved for review.`;
    }
    const duration = Date.now() - started;
    db.prepare(`
      UPDATE imports SET status = ?, total_records = ?, imported_count = ?, duplicate_count = ?, malformed_count = ?,
        error_message = ?, duration_ms = ?, completed_at = ?, duplicate_of = ? WHERE id = ?
    `).run(status, totalRecords, importedCount, duplicateCount, malformedCount, fatalError, duration, nowIso(config), prior ? prior.id : null, importId);

    let analysis = null;
    if (!skipAnalysis && importedCount > 0) {
      try {
        analysis = runInvestigationAnalysis(db, investigationId, { config });
        if (analysis?.detection?.created) {
          db.prepare('UPDATE imports SET detections_created = ? WHERE id = ?').run(analysis.detection.created, importId);
        }
      } catch (err) {
        db.prepare('UPDATE imports SET error_message = COALESCE(error_message, ?) WHERE id = ?')
          .run(`Analysis failed after import: ${err.message}`, importId);
      }
    }
    return {
      import: getImport(db, importId),
      analysis,
    };
  } catch (err) {
    // Unexpected failure outside the parser loop: mark the import failed, preserving the evidence file and import row.
    try {
      flushBatch(pending);
    } catch { /* ignore */ }
    db.prepare(`
      UPDATE imports SET status = 'failed', total_records = ?, imported_count = ?, duplicate_count = ?, malformed_count = ?,
        error_message = ?, duration_ms = ?, completed_at = ? WHERE id = ?
    `).run(totalRecords, importedCount, duplicateCount, malformedCount, `Import failed: ${err.message}`, Date.now() - started, nowIso(config), importId);
    return { import: getImport(db, importId), analysis: null };
  }
}

export function getImport(db, importId) {
  const row = db.prepare('SELECT * FROM imports WHERE id = ?').get(importId);
  return row ? hydrateImport(row) : null;
}

export function hydrateImport(row) {
  if (!row) return null;
  return {
    id: row.id,
    investigation_id: row.investigation_id,
    filename: row.filename,
    format: row.format,
    format_label: FORMAT_LABELS[row.format] || row.format || 'Unknown',
    format_requested: row.format_requested,
    source_type: FORMAT_SOURCE_TYPES[row.format] || null,
    sha256: row.sha256,
    size_bytes: row.size_bytes,
    status: row.status,
    total_records: row.total_records,
    imported_count: row.imported_count,
    duplicate_count: row.duplicate_count,
    malformed_count: row.malformed_count,
    detections_created: row.detections_created,
    error_message: row.error_message,
    duplicate_of: row.duplicate_of,
    duration_ms: row.duration_ms,
    created_at: row.created_at,
    completed_at: row.completed_at,
    evidence_available: Boolean(row.stored_path),
  };
}

export function getImportDetails(db, importId, opts = {}) {
  const row = db.prepare('SELECT * FROM imports WHERE id = ?').get(importId);
  if (!row) return null;
  const limit = Math.min(500, Math.max(1, Number(opts.limit) || 100));
  const malformedOffset = Math.max(0, Number(opts.malformedOffset) || 0);
  const duplicateOffset = Math.max(0, Number(opts.duplicateOffset) || 0);
  const malformed = db.prepare(`
    SELECT id, line_number, raw, error, created_at FROM malformed_records WHERE import_id = ? ORDER BY id LIMIT ? OFFSET ?
  `).all(importId, limit, malformedOffset);
  const duplicates = db.prepare(`
    SELECT d.id, d.line_number, d.raw, d.existing_event_id, d.fingerprint, d.created_at,
      e.timestamp AS existing_timestamp, e.action AS existing_action, e.username AS existing_username
    FROM duplicate_records d LEFT JOIN events e ON e.id = d.existing_event_id
    WHERE d.import_id = ? ORDER BY d.id LIMIT ? OFFSET ?
  `).all(importId, limit, duplicateOffset);
  const sources = db.prepare(`
    SELECT source_type, source, COUNT(*) AS count, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
    FROM events WHERE import_id = ? GROUP BY source_type, source ORDER BY count DESC LIMIT 25
  `).all(importId);
  return {
    import: hydrateImport(row),
    malformed_records: malformed,
    duplicates,
    sources,
    pagination: { limit, malformed_offset: malformedOffset, duplicate_offset: duplicateOffset },
  };
}
