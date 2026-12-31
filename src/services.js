import fs from 'node:fs';
import path from 'node:path';
import {
  getInvestigation, listInvestigations, getEventById, hydrateEvent, getRule, listRules, hydrateRule, tx,
} from './db.js';
import {
  httpError, newId, nowIso, SEVERITIES, SEVERITY_RANK, REVIEW_STATUSES, DETECTION_STATUSES,
  INVESTIGATION_STATUSES, EVENT_TYPES, OUTCOMES, SOURCE_TYPES, confidenceLabel, parseJsonSafe, cleanString,
} from './util.js';
import { parseRangeBoundary, isoFromMs } from './time.js';
import { runInvestigationAnalysis } from './detection/engine.js';
import { BUILTIN_RULES, RULE_MAP } from './detection/rules/index.js';
import { hydrateImport, getImportDetails, evidencePathFor } from './ingest/service.js';
import { listReports, getReport } from './reports/generate.js';

// ---------------------------------------------------------------------------
// Investigations
// ---------------------------------------------------------------------------

export function requireInvestigation(db, id) {
  const inv = getInvestigation(db, id);
  if (!inv) throw httpError(404, 'INVESTIGATION_NOT_FOUND', 'Investigation not found.');
  return inv;
}

function validateInvestigationInput(payload, { partial = false } = {}) {
  const out = {};
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw httpError(400, 'INVALID_BODY', 'Expected a JSON object.');
  if (!partial || payload.name !== undefined) {
    const name = cleanString(payload.name, 120);
    if (!name) throw httpError(400, 'INVALID_NAME', 'Investigation name is required and must be 1–120 characters.');
    out.name = name;
  }
  if (payload.description !== undefined) {
    out.description = cleanString(payload.description, 4000) || '';
  } else if (!partial) out.description = '';
  if (payload.status !== undefined) {
    if (!INVESTIGATION_STATUSES.includes(payload.status)) throw httpError(400, 'INVALID_STATUS', `Status must be one of: ${INVESTIGATION_STATUSES.join(', ')}.`);
    out.status = payload.status;
  }
  if (payload.correlation_window_minutes !== undefined) {
    const n = Number(payload.correlation_window_minutes);
    if (!Number.isFinite(n) || n < 1 || n > 1440) throw httpError(400, 'INVALID_WINDOW', 'Correlation window must be between 1 and 1440 minutes.');
    out.correlation_window_minutes = Math.round(n);
  }
  return out;
}

export function listInvestigationsService(db) {
  return listInvestigations(db);
}

export function createInvestigationService(db, config, payload) {
  const data = validateInvestigationInput(payload);
  const id = newId('inv');
  const ts = nowIso(config);
  db.prepare(`
    INSERT INTO investigations (id, name, description, status, correlation_window_minutes, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(id, data.name, data.description || '', data.status || 'open', data.correlation_window_minutes || 30, ts, ts);
  return getInvestigation(db, id);
}

export function updateInvestigationService(db, config, id, payload) {
  requireInvestigation(db, id);
  const data = validateInvestigationInput(payload, { partial: true });
  const sets = [];
  const params = [];
  for (const key of ['name', 'description', 'status', 'correlation_window_minutes']) {
    if (data[key] !== undefined) {
      sets.push(`${key} = ?`);
      params.push(data[key]);
    }
  }
  if (!sets.length) return getInvestigation(db, id);
  sets.push('updated_at = ?');
  params.push(nowIso(config), id);
  db.prepare(`UPDATE investigations SET ${sets.join(', ')} WHERE id = ?`).run(...params);
  return getInvestigation(db, id);
}

export function deleteInvestigationService(db, config, id) {
  const inv = requireInvestigation(db, id);
  const imports = db.prepare('SELECT id, stored_path FROM imports WHERE investigation_id = ?').all(id);
  const reports = db.prepare('SELECT id FROM reports WHERE investigation_id = ?').all(id);
  db.prepare('DELETE FROM investigations WHERE id = ?').run(id);
  // Best-effort cleanup of preserved evidence and report files for the deleted investigation.
  for (const imp of imports) {
    const file = evidencePathFor(config, imp);
    if (file) {
      try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
      const dir = path.dirname(file);
      const base = path.resolve(config.evidenceDir);
      if (path.resolve(dir).startsWith(base + path.sep) && path.basename(dir) === imp.id) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    }
  }
  for (const r of reports) {
    for (const ext of ['json', 'html']) {
      try { fs.rmSync(path.join(config.reportsDir, `${r.id}.${ext}`), { force: true }); } catch { /* ignore */ }
    }
  }
  return { deleted: true, id: inv.id };
}

// ---------------------------------------------------------------------------
// Overview / dashboard
// ---------------------------------------------------------------------------

function toCountMap(rows, key = 'key') {
  const out = {};
  for (const r of rows) out[r[key]] = Number(r.count) || 0;
  return out;
}

function chooseBucketMinutes(spanMs) {
  const candidates = [5, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080, 20160, 43200];
  for (const m of candidates) {
    if (spanMs / (m * 60000) <= 180) return m;
  }
  return 86400;
}

export function getOverview(db, investigationId) {
  const inv = requireInvestigation(db, investigationId);
  const eventCount = Number(db.prepare('SELECT COUNT(*) AS n FROM events WHERE investigation_id = ?').get(investigationId).n);
  const range = db.prepare('SELECT MIN(ts_ms) AS min_ts, MAX(ts_ms) AS max_ts FROM events WHERE investigation_id = ?').get(investigationId);
  const eventSeverity = toCountMap(db.prepare('SELECT severity AS key, COUNT(*) AS count FROM events WHERE investigation_id = ? GROUP BY severity').all(investigationId));
  const eventType = toCountMap(db.prepare('SELECT event_type AS key, COUNT(*) AS count FROM events WHERE investigation_id = ? GROUP BY event_type ORDER BY count DESC').all(investigationId));
  const eventOutcome = toCountMap(db.prepare('SELECT outcome AS key, COUNT(*) AS count FROM events WHERE investigation_id = ? GROUP BY outcome').all(investigationId));
  const sourceTypes = db.prepare(`
    SELECT source_type, COUNT(*) AS count FROM events WHERE investigation_id = ? GROUP BY source_type ORDER BY count DESC
  `).all(investigationId);
  const review = toCountMap(db.prepare('SELECT review_status AS key, COUNT(*) AS count FROM events WHERE investigation_id = ? GROUP BY review_status').all(investigationId));
  for (const s of REVIEW_STATUSES) review[s] = review[s] || 0;

  const detRows = db.prepare('SELECT * FROM detections WHERE investigation_id = ?').all(investigationId);
  const detectionSeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const detectionStatus = { open: 0, investigating: 0, confirmed: 0, false_positive: 0, closed: 0 };
  const ruleStats = new Map();
  let activeHighCritical = 0;
  for (const d of detRows) {
    detectionSeverity[d.severity] = (detectionSeverity[d.severity] || 0) + 1;
    detectionStatus[d.status] = (detectionStatus[d.status] || 0) + 1;
    const active = !['false_positive', 'closed'].includes(d.status);
    if (active && ['high', 'critical'].includes(d.severity)) activeHighCritical++;
    if (!ruleStats.has(d.rule_id)) ruleStats.set(d.rule_id, { rule_id: d.rule_id, rule_name: d.rule_name, total: 0, active: 0, false_positive: 0, max_priority: 0, max_severity: 'info' });
    const rs = ruleStats.get(d.rule_id);
    rs.total++;
    if (active) rs.active++;
    if (d.status === 'false_positive') rs.false_positive++;
    rs.max_priority = Math.max(rs.max_priority, d.priority_score);
    if (SEVERITY_RANK[d.severity] > SEVERITY_RANK[rs.max_severity]) rs.max_severity = d.severity;
  }
  const detectionByRule = [...ruleStats.values()].sort((a, b) => b.total - a.total || b.max_priority - a.max_priority);

  const importCount = Number(db.prepare('SELECT COUNT(*) AS n FROM imports WHERE investigation_id = ?').get(investigationId).n);
  const noteCount = Number(db.prepare('SELECT COUNT(*) AS n FROM notes WHERE investigation_id = ?').get(investigationId).n);
  const malformedCount = Number(db.prepare('SELECT COUNT(*) AS n FROM malformed_records WHERE investigation_id = ?').get(investigationId).n);
  const duplicateCount = Number(db.prepare('SELECT COUNT(*) AS n FROM duplicate_records WHERE investigation_id = ?').get(investigationId).n);
  const linkCount = Number(db.prepare('SELECT COUNT(*) AS n FROM event_links WHERE investigation_id = ?').get(investigationId).n);

  // Event volume timeline
  let volume = [];
  let bucketMinutes = null;
  if (range.min_ts !== null && range.max_ts !== null) {
    const span = Math.max(0, range.max_ts - range.min_ts);
    bucketMinutes = chooseBucketMinutes(span);
    const bucketMs = bucketMinutes * 60000;
    const rows = db.prepare(`
      SELECT CAST(ts_ms / ? AS INTEGER) AS bucket, COUNT(*) AS total,
        SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) AS high
      FROM events WHERE investigation_id = ? GROUP BY bucket ORDER BY bucket
    `).all(bucketMs, investigationId);
    const byBucket = new Map(rows.map((r) => [Number(r.bucket) * bucketMs, r]));
    const first = Math.floor(range.min_ts / bucketMs) * bucketMs;
    const last = Math.floor(range.max_ts / bucketMs) * bucketMs;
    const maxBuckets = 200;
    const step = Math.max(1, Math.ceil((last - first) / bucketMs / maxBuckets)) * bucketMs;
    for (let t = first; t <= last; t += step) {
      // Aggregate any skipped buckets into the coarser step.
      let total = 0;
      let high = 0;
      for (let sub = t; sub < t + step && sub <= last; sub += bucketMs) {
        const row = byBucket.get(sub);
        if (row) { total += Number(row.total); high += Number(row.high); }
      }
      volume.push({ t, timestamp: isoFromMs(t), total, high });
    }
  }

  const topSourceIps = db.prepare(`
    SELECT source_ip AS ip, COUNT(*) AS count,
      SUM(CASE WHEN outcome = 'failure' THEN 1 ELSE 0 END) AS failures,
      SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) AS high
    FROM events WHERE investigation_id = ? AND source_ip IS NOT NULL AND source_ip <> ''
    GROUP BY source_ip ORDER BY count DESC, failures DESC LIMIT 8
  `).all(investigationId);
  const topUsernames = db.prepare(`
    SELECT username, COUNT(*) AS count,
      SUM(CASE WHEN outcome = 'failure' THEN 1 ELSE 0 END) AS failures,
      SUM(CASE WHEN outcome = 'success' THEN 1 ELSE 0 END) AS successes
    FROM events WHERE investigation_id = ? AND username IS NOT NULL AND username <> ''
    GROUP BY username ORDER BY count DESC, failures DESC LIMIT 8
  `).all(investigationId);
  const topDestinationIps = db.prepare(`
    SELECT destination_ip AS ip, COUNT(*) AS count,
      SUM(CASE WHEN outcome = 'failure' THEN 1 ELSE 0 END) AS blocked
    FROM events WHERE investigation_id = ? AND destination_ip IS NOT NULL AND destination_ip <> ''
    GROUP BY destination_ip ORDER BY count DESC LIMIT 8
  `).all(investigationId);

  const recentDetections = db.prepare(`
    SELECT id, rule_id, rule_name, severity, confidence, priority_score, priority_label, status, title, evidence_summary,
      first_seen, last_seen, event_count
    FROM detections WHERE investigation_id = ?
    ORDER BY CASE WHEN status IN ('false_positive','closed') THEN 1 ELSE 0 END, priority_score DESC, last_seen_ms DESC, id DESC
    LIMIT 6
  `).all(investigationId);
  const recentEvents = db.prepare(`
    SELECT id, timestamp, ts_ms, source_type, source, hostname, username, source_ip, destination_ip, action, outcome,
      event_type, severity, message, service_name
    FROM events WHERE investigation_id = ? ORDER BY ts_ms DESC, id DESC LIMIT 8
  `).all(investigationId);

  const imports = db.prepare('SELECT * FROM imports WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 8').all(investigationId).map(hydrateImport);
  const reportsCount = Number(db.prepare('SELECT COUNT(*) AS n FROM reports WHERE investigation_id = ?').get(investigationId).n);

  return {
    investigation: inv,
    generated_at: nowIso(),
    counts: {
      events: eventCount,
      detections: detRows.length,
      active_detections: detRows.filter((d) => !['false_positive', 'closed'].includes(d.status)).length,
      confirmed_detections: detectionStatus.confirmed,
      false_positive_detections: detectionStatus.false_positive,
      active_high_critical: activeHighCritical,
      open_detections: detectionStatus.open + detectionStatus.investigating,
      imports: importCount,
      notes: noteCount,
      reports: reportsCount,
      malformed_records: malformedCount,
      duplicate_records: duplicateCount,
      correlation_links: linkCount,
    },
    range: {
      first_event: range.min_ts !== null ? isoFromMs(range.min_ts) : null,
      last_event: range.max_ts !== null ? isoFromMs(range.max_ts) : null,
      first_event_ms: range.min_ts,
      last_event_ms: range.max_ts,
    },
    event_severity: eventSeverity,
    event_type: eventType,
    event_outcome: eventOutcome,
    source_types: sourceTypes,
    review_status: review,
    detection_severity: detectionSeverity,
    detection_status: detectionStatus,
    detection_by_rule: detectionByRule,
    volume: { bucket_minutes: bucketMinutes, points: volume },
    top_source_ips: topSourceIps,
    top_usernames: topUsernames,
    top_destination_ips: topDestinationIps,
    recent_detections: recentDetections,
    recent_events: recentEvents,
    imports,
  };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

function escapeLike(s) {
  return String(s).replace(/[\\%_]/g, '\\$&');
}

function multiParam(value, allowed, fieldName) {
  if (value === undefined || value === null || value === '') return [];
  const parts = (Array.isArray(value) ? value : String(value).split(','))
    .map((v) => String(v).trim().toLowerCase()).filter(Boolean);
  if (!parts.length) return [];
  const bad = parts.filter((p) => !allowed.includes(p));
  if (bad.length) throw httpError(400, 'INVALID_FILTER', `Invalid ${fieldName} filter: ${bad.join(', ')}. Allowed: ${allowed.join(', ')}.`);
  return [...new Set(parts)];
}

function parseFilterTime(value, endOfDay, fieldName) {
  if (value === undefined || value === null || value === '') return null;
  const ms = parseRangeBoundary(String(value), endOfDay);
  if (ms === null) throw httpError(400, 'INVALID_DATE_FILTER', `Invalid ${fieldName} date/time filter: ${String(value).slice(0, 60)}. Use YYYY-MM-DD or ISO-8601.`);
  return ms;
}

export function parseEventFilters(query = {}) {
  const q = cleanString(query.q, 200);
  const tokens = q ? q.split(/\s+/).filter(Boolean).slice(0, 6) : [];
  const filters = {
    tokens,
    severity: multiParam(query.severity, SEVERITIES, 'severity'),
    event_type: multiParam(query.event_type, EVENT_TYPES, 'event_type'),
    outcome: multiParam(query.outcome, OUTCOMES, 'outcome'),
    review_status: multiParam(query.review_status, REVIEW_STATUSES, 'review_status'),
    source_type: multiParam(query.source_type, SOURCE_TYPES, 'source_type'),
    source: cleanString(query.source, 256),
    username: cleanString(query.username, 128),
    hostname: cleanString(query.hostname, 256),
    ip: cleanString(query.ip, 128),
    source_ip: cleanString(query.source_ip, 128),
    destination_ip: cleanString(query.destination_ip, 128),
    action: cleanString(query.action, 128),
    service_name: cleanString(query.service_name, 256),
    fromMs: parseFilterTime(query.from, false, 'from'),
    toMs: parseFilterTime(query.to, true, 'to'),
    detection_id: query.detection_id !== undefined && query.detection_id !== '' && Number.isFinite(Number(query.detection_id)) ? Number(query.detection_id) : null,
    sort: ['time_desc', 'time_asc', 'severity_desc', 'oldest'].includes(query.sort) ? query.sort : 'time_desc',
  };
  if (filters.fromMs !== null && filters.toMs !== null && filters.fromMs > filters.toMs) {
    throw httpError(400, 'INVALID_DATE_RANGE', 'The "from" filter must not be after the "to" filter.');
  }
  return filters;
}

function buildEventWhere(investigationId, f) {
  const where = ['e.investigation_id = ?'];
  const params = [investigationId];
  if (f.fromMs !== null) { where.push('e.ts_ms >= ?'); params.push(f.fromMs); }
  if (f.toMs !== null) { where.push('e.ts_ms <= ?'); params.push(f.toMs); }
  const addIn = (col, values) => {
    if (!values.length) return;
    where.push(`${col} IN (${values.map(() => '?').join(',')})`);
    params.push(...values);
  };
  addIn('e.severity', f.severity);
  addIn('e.event_type', f.event_type);
  addIn('e.outcome', f.outcome);
  addIn('e.review_status', f.review_status);
  addIn('e.source_type', f.source_type);
  if (f.source) { where.push('lower(e.source) = lower(?)'); params.push(f.source); }
  if (f.username) { where.push('(lower(e.username) = lower(?) OR lower(e.actor) = lower(?) OR lower(e.target_user) = lower(?))'); params.push(f.username, f.username, f.username); }
  if (f.hostname) { where.push('lower(e.hostname) = lower(?)'); params.push(f.hostname); }
  if (f.ip) { where.push('(e.source_ip = ? OR e.destination_ip = ?)'); params.push(f.ip, f.ip); }
  if (f.source_ip) { where.push('e.source_ip = ?'); params.push(f.source_ip); }
  if (f.destination_ip) { where.push('e.destination_ip = ?'); params.push(f.destination_ip); }
  if (f.action) { where.push('e.action = ?'); params.push(f.action); }
  if (f.service_name) { where.push('lower(e.service_name) = lower(?)'); params.push(f.service_name); }
  if (f.detection_id !== null) {
    where.push('EXISTS (SELECT 1 FROM detection_events de WHERE de.event_id = e.id AND de.detection_id = ?)');
    params.push(f.detection_id);
  }
  for (const token of f.tokens) {
    const pattern = `%${escapeLike(token)}%`;
    const cols = [
      'e.message', 'e.action', 'e.username', 'e.actor', 'e.target_user', 'e.hostname', 'e.source_ip',
      'e.destination_ip', 'e.process_name', 'e.command', 'e.service_name', 'e.source', 'e.event_id',
      'e.raw', 'e.raw',
    ];
    // Include raw only for the first two search tokens to keep broad searches responsive.
    const useCols = cols.slice(0, 13).concat(f.tokens.indexOf(token) < 2 ? ['e.raw'] : []);
    where.push(`(${useCols.map((c) => `${c} LIKE ? ESCAPE '\\'`).join(' OR ')})`);
    for (let i = 0; i < useCols.length; i++) params.push(pattern);
  }
  return { sql: where.join(' AND '), params };
}

const EVENT_LIST_COLUMNS = `
  e.id, e.investigation_id, e.import_id, e.timestamp, e.ts_ms, e.source_type, e.source, e.hostname, e.username,
  e.actor, e.target_user, e.source_ip, e.destination_ip, e.source_port, e.destination_port, e.action, e.outcome,
  e.event_type, e.severity, e.event_id, e.logon_type, e.process_name, e.command, e.service_name, e.message,
  e.review_status, e.reviewed_at, e.ingested_at, e.line_number
`;

function detectionRefsForEvents(db, ids) {
  const map = new Map();
  if (!ids.length) return map;
  const rows = db.prepare(`
    SELECT de.event_id, d.id, d.rule_id, d.title, d.severity, d.priority_label, d.status
    FROM detection_events de JOIN detections d ON d.id = de.detection_id
    WHERE de.event_id IN (${ids.map(() => '?').join(',')}) ORDER BY d.priority_score DESC, d.id
  `).all(...ids);
  for (const r of rows) {
    if (!map.has(r.event_id)) map.set(r.event_id, []);
    map.get(r.event_id).push({ id: r.id, rule_id: r.rule_id, title: r.title, severity: r.severity, priority_label: r.priority_label, status: r.status });
  }
  return map;
}

function lightEvent(row) {
  const e = hydrateEvent(row, { includeRaw: false });
  delete e.fields;
  return e;
}

export function queryEvents(db, investigationId, query = {}) {
  requireInvestigation(db, investigationId);
  const filters = parseEventFilters(query);
  const { sql, params } = buildEventWhere(investigationId, filters);
  const total = Number(db.prepare(`SELECT COUNT(*) AS n FROM events e WHERE ${sql}`).get(...params).n);
  const pageSize = Math.min(200, Math.max(1, Number.parseInt(query.page_size, 10) || 50));
  const totalPages = Math.ceil(total / pageSize);
  const page = Math.min(Math.max(1, Number.parseInt(query.page, 10) || 1), Math.max(1, totalPages));
  const order = {
    time_desc: 'e.ts_ms DESC, e.id DESC',
    time_asc: 'e.ts_ms ASC, e.id ASC',
    oldest: 'e.ts_ms ASC, e.id ASC',
    severity_desc: "CASE e.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, e.ts_ms DESC, e.id DESC",
  }[filters.sort];
  const rows = db.prepare(`SELECT ${EVENT_LIST_COLUMNS} FROM events e WHERE ${sql} ORDER BY ${order} LIMIT ? OFFSET ?`)
    .all(...params, pageSize, (page - 1) * pageSize);
  const refs = detectionRefsForEvents(db, rows.map((r) => r.id));
  const events = rows.map((row) => {
    const e = hydrateEvent(row, { includeRaw: false });
    e.detections = refs.get(e.id) || [];
    return e;
  });
  return {
    events,
    total,
    page,
    page_size: pageSize,
    total_pages: totalPages,
    sort: filters.sort,
    filtered: {
      from_ms: filters.fromMs, to_ms: filters.toMs, severity: filters.severity, event_type: filters.event_type,
      outcome: filters.outcome, review_status: filters.review_status, source_type: filters.source_type,
      source: filters.source, username: filters.username, hostname: filters.hostname, ip: filters.ip,
      detection_id: filters.detection_id, q: filters.tokens.join(' '),
    },
  };
}

export function getEventFilterOptions(db, investigationId) {
  requireInvestigation(db, investigationId);
  const distinct = (sql) => db.prepare(sql).all(investigationId).map((r) => r.v).filter((v) => v !== null && v !== '');
  const usernames = db.prepare(`
    SELECT username AS v, COUNT(*) AS count FROM events WHERE investigation_id = ? AND username IS NOT NULL AND username <> ''
    GROUP BY username ORDER BY count DESC, username LIMIT 100
  `).all(investigationId);
  const ips = db.prepare(`
    SELECT ip, COUNT(*) AS count FROM (
      SELECT source_ip AS ip FROM events WHERE investigation_id = ? AND source_ip IS NOT NULL
      UNION ALL SELECT destination_ip AS ip FROM events WHERE investigation_id = ? AND destination_ip IS NOT NULL
    ) GROUP BY ip ORDER BY count DESC, ip LIMIT 100
  `).all(investigationId, investigationId);
  const hostnames = db.prepare(`
    SELECT hostname AS v, COUNT(*) AS count FROM events WHERE investigation_id = ? AND hostname IS NOT NULL AND hostname <> ''
    GROUP BY hostname ORDER BY count DESC, hostname LIMIT 100
  `).all(investigationId);
  const sources = db.prepare(`
    SELECT source_type, source, COUNT(*) AS count FROM events WHERE investigation_id = ?
    GROUP BY source_type, source ORDER BY count DESC LIMIT 100
  `).all(investigationId);
  const actions = db.prepare(`
    SELECT action AS v, COUNT(*) AS count FROM events WHERE investigation_id = ? AND action IS NOT NULL AND action <> ''
    GROUP BY action ORDER BY count DESC, action LIMIT 150
  `).all(investigationId);
  const services = db.prepare(`
    SELECT service_name AS v, COUNT(*) AS count FROM events WHERE investigation_id = ? AND service_name IS NOT NULL AND service_name <> ''
    GROUP BY service_name ORDER BY count DESC, service_name LIMIT 100
  `).all(investigationId);
  return { usernames, ips, hostnames, sources, actions, services, event_types: distinct('SELECT DISTINCT event_type AS v FROM events WHERE investigation_id = ? ORDER BY event_type') };
}

function hydrateNote(row) {
  return {
    id: row.id,
    investigation_id: row.investigation_id,
    event_id: row.event_id,
    detection_id: row.detection_id,
    author: row.author,
    body: row.body,
    created_at: row.created_at,
    updated_at: row.updated_at,
    event_summary: row.event_summary || null,
    detection_title: row.detection_title || null,
  };
}

const NOTE_SELECT = `
  SELECT n.*,
    (SELECT e.timestamp || ' · ' || COALESCE(e.action, 'event') || COALESCE(' · ' || e.username, '') FROM events e WHERE e.id = n.event_id) AS event_summary,
    (SELECT d.title FROM detections d WHERE d.id = n.detection_id) AS detection_title
  FROM notes n
`;

export function listNotesService(db, investigationId, filters = {}) {
  requireInvestigation(db, investigationId);
  const where = ['n.investigation_id = ?'];
  const params = [investigationId];
  if (filters.event_id !== undefined && filters.event_id !== null && filters.event_id !== '') {
    where.push('n.event_id = ?'); params.push(Number(filters.event_id));
  }
  if (filters.detection_id !== undefined && filters.detection_id !== null && filters.detection_id !== '') {
    where.push('n.detection_id = ?'); params.push(Number(filters.detection_id));
  }
  return db.prepare(`${NOTE_SELECT} WHERE ${where.join(' AND ')} ORDER BY n.created_at DESC, n.id DESC`).all(...params).map(hydrateNote);
}

export function getEventDetail(db, eventId, config) {
  const id = Number(eventId);
  if (!Number.isInteger(id) || id <= 0) throw httpError(404, 'EVENT_NOT_FOUND', 'Event not found.');
  const row = db.prepare('SELECT * FROM events WHERE id = ?').get(id);
  if (!row) throw httpError(404, 'EVENT_NOT_FOUND', 'Event not found.');
  const event = hydrateEvent(row, { includeRaw: true });
  const importRow = row.import_id ? db.prepare('SELECT * FROM imports WHERE id = ?').get(row.import_id) : null;
  const detections = db.prepare(`
    SELECT d.id, d.rule_id, d.rule_name, d.title, d.severity, d.confidence, d.priority_score, d.priority_label, d.status,
      de.role, de.sequence
    FROM detection_events de JOIN detections d ON d.id = de.detection_id
    WHERE de.event_id = ? ORDER BY d.priority_score DESC, d.id
  `).all(id);
  const notes = db.prepare(`${NOTE_SELECT} WHERE n.event_id = ? ORDER BY n.created_at DESC, n.id DESC`).all(id).map(hydrateNote);
  const links = db.prepare(`
    SELECT l.id AS link_id, l.indicators_json, l.weight, l.delta_ms,
      CASE WHEN l.event_a_id = ? THEN l.event_b_id ELSE l.event_a_id END AS other_id,
      CASE WHEN l.event_a_id = ? THEN 'after' ELSE 'before' END AS direction
    FROM event_links l WHERE l.investigation_id = ? AND (l.event_a_id = ? OR l.event_b_id = ?)
    ORDER BY l.weight DESC, ABS(l.delta_ms) ASC LIMIT 60
  `).all(id, id, row.investigation_id, id, id);
  const otherIds = links.map((l) => l.other_id);
  const otherRows = otherIds.length
    ? db.prepare(`SELECT ${EVENT_LIST_COLUMNS} FROM events e WHERE e.id IN (${otherIds.map(() => '?').join(',')})`).all(...otherIds)
    : [];
  const otherById = new Map(otherRows.map((r) => [r.id, lightEvent(r)]));
  const correlated = links.map((l) => ({
    link_id: l.link_id,
    direction: l.direction,
    delta_ms: l.delta_ms,
    weight: l.weight,
    indicators: parseJsonSafe(l.indicators_json, []),
    event: otherById.get(l.other_id) || null,
  })).filter((l) => l.event);
  return {
    event,
    import: importRow ? hydrateImport(importRow) : null,
    detections,
    notes,
    correlated,
    investigation: getInvestigation(db, row.investigation_id),
  };
}

export function updateEventReviewService(db, config, eventId, payload) {
  const id = Number(eventId);
  const row = db.prepare('SELECT id, investigation_id FROM events WHERE id = ?').get(id);
  if (!row) throw httpError(404, 'EVENT_NOT_FOUND', 'Event not found.');
  const status = payload?.review_status;
  if (!REVIEW_STATUSES.includes(status)) throw httpError(400, 'INVALID_REVIEW_STATUS', `review_status must be one of: ${REVIEW_STATUSES.join(', ')}.`);
  const ts = nowIso(config);
  db.prepare('UPDATE events SET review_status = ?, reviewed_at = ? WHERE id = ?').run(status, status === 'unreviewed' ? null : ts, id);
  return getEventDetail(db, id, config);
}

export function bulkReviewEventsService(db, config, payload) {
  if (!payload || !Array.isArray(payload.event_ids) || !payload.event_ids.length) throw httpError(400, 'INVALID_BODY', 'event_ids must be a non-empty array.');
  if (payload.event_ids.length > 500) throw httpError(400, 'TOO_MANY_EVENTS', 'At most 500 events can be updated at once.');
  const status = payload.review_status;
  if (!REVIEW_STATUSES.includes(status)) throw httpError(400, 'INVALID_REVIEW_STATUS', `review_status must be one of: ${REVIEW_STATUSES.join(', ')}.`);
  const ids = [...new Set(payload.event_ids.map(Number).filter((n) => Number.isInteger(n) && n > 0))];
  if (!ids.length) throw httpError(400, 'INVALID_BODY', 'No valid event IDs were provided.');
  const ts = nowIso(config);
  const info = db.prepare(`UPDATE events SET review_status = ?, reviewed_at = ? WHERE id IN (${ids.map(() => '?').join(',')})`)
    .run(status, status === 'unreviewed' ? null : ts, ...ids);
  return { updated: Number(info.changes), review_status: status };
}

// ---------------------------------------------------------------------------
// Detections
// ---------------------------------------------------------------------------

function hydrateDetection(row) {
  if (!row) return null;
  return {
    id: row.id,
    investigation_id: row.investigation_id,
    rule_id: row.rule_id,
    rule_name: row.rule_name,
    severity: row.severity,
    confidence: row.confidence,
    confidence_label: confidenceLabel(row.confidence),
    priority_score: row.priority_score,
    priority_label: row.priority_label,
    status: row.status,
    title: row.title,
    description: row.description,
    explanation: row.explanation,
    evidence_summary: row.evidence_summary,
    entities: parseJsonSafe(row.entities_json, {}),
    first_seen: row.first_seen,
    first_seen_ms: row.first_seen_ms,
    last_seen: row.last_seen,
    last_seen_ms: row.last_seen_ms,
    event_count: row.event_count,
    created_at: row.created_at,
    updated_at: row.updated_at,
    triaged_at: row.triaged_at,
  };
}

export function queryDetections(db, investigationId, query = {}) {
  requireInvestigation(db, investigationId);
  const where = ['investigation_id = ?'];
  const params = [investigationId];
  let statusFilter = [];
  if (query.status !== undefined && query.status !== '') {
    const raw = String(query.status).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    if (raw.includes('active')) {
      where.push("status NOT IN ('false_positive','closed')");
    }
    statusFilter = raw.filter((s) => s !== 'active');
    const bad = statusFilter.filter((s) => !DETECTION_STATUSES.includes(s));
    if (bad.length) throw httpError(400, 'INVALID_FILTER', `Invalid detection status filter: ${bad.join(', ')}.`);
    if (statusFilter.length) {
      where.push(`status IN (${statusFilter.map(() => '?').join(',')})`);
      params.push(...statusFilter);
    }
  }
  const severities = multiParam(query.severity, SEVERITIES, 'severity');
  if (severities.length) {
    where.push(`severity IN (${severities.map(() => '?').join(',')})`);
    params.push(...severities);
  }
  if (query.rule_id) { where.push('rule_id = ?'); params.push(String(query.rule_id)); }
  if (query.q) {
    const pattern = `%${escapeLike(cleanString(query.q, 200))}%`;
    where.push("(title LIKE ? ESCAPE '\\' OR explanation LIKE ? ESCAPE '\\' OR rule_name LIKE ? ESCAPE '\\' OR evidence_summary LIKE ? ESCAPE '\\')");
    params.push(pattern, pattern, pattern, pattern);
  }
  const whereSql = where.join(' AND ');
  const total = Number(db.prepare(`SELECT COUNT(*) AS n FROM detections WHERE ${whereSql}`).get(...params).n);
  const pageSize = Math.min(200, Math.max(1, Number.parseInt(query.page_size, 10) || 100));
  const totalPages = Math.ceil(total / pageSize);
  const page = Math.min(Math.max(1, Number.parseInt(query.page, 10) || 1), Math.max(1, totalPages));
  const sort = ['priority', 'newest', 'oldest', 'severity'].includes(query.sort) ? query.sort : 'priority';
  const order = {
    priority: 'priority_score DESC, last_seen_ms DESC, id DESC',
    newest: 'last_seen_ms DESC, priority_score DESC, id DESC',
    oldest: 'first_seen_ms ASC, id ASC',
    severity: "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, priority_score DESC, id DESC",
  }[sort];
  const rows = db.prepare(`SELECT * FROM detections WHERE ${whereSql} ORDER BY ${order} LIMIT ? OFFSET ?`).all(...params, pageSize, (page - 1) * pageSize);
  const counts = db.prepare('SELECT status, COUNT(*) AS count FROM detections WHERE investigation_id = ? GROUP BY status').all(investigationId);
  return {
    detections: rows.map(hydrateDetection),
    total,
    page,
    page_size: pageSize,
    total_pages: totalPages,
    sort,
    status_counts: toCountMap(counts, 'status'),
  };
}

export function getDetectionDetail(db, detectionId, config) {
  const id = Number(detectionId);
  const row = Number.isInteger(id) && id > 0 ? db.prepare('SELECT * FROM detections WHERE id = ?').get(id) : null;
  if (!row) throw httpError(404, 'DETECTION_NOT_FOUND', 'Detection not found.');
  const detection = hydrateDetection(row);
  const evidenceRows = db.prepare(`
    SELECT e.*, de.role AS evidence_role, de.sequence AS evidence_sequence
    FROM detection_events de JOIN events e ON e.id = de.event_id
    WHERE de.detection_id = ? ORDER BY de.sequence, e.ts_ms, e.id
  `).all(id);
  detection.evidence_events = evidenceRows.map((r) => {
    const e = hydrateEvent(r, { includeRaw: true });
    e.evidence_role = r.evidence_role;
    e.evidence_sequence = r.evidence_sequence;
    return e;
  });
  const rule = getRule(db, row.rule_id);
  const notes = db.prepare(`${NOTE_SELECT} WHERE n.detection_id = ? ORDER BY n.created_at DESC, n.id DESC`).all(id).map(hydrateNote);
  const related = db.prepare(`
    SELECT DISTINCT d.id, d.title, d.severity, d.priority_label, d.status, d.rule_id,
      (SELECT COUNT(*) FROM detection_events x WHERE x.detection_id = d.id AND x.event_id IN (SELECT event_id FROM detection_events WHERE detection_id = ?)) AS shared_events
    FROM detections d JOIN detection_events de ON de.detection_id = d.id
    WHERE d.investigation_id = ? AND d.id <> ?
      AND de.event_id IN (SELECT event_id FROM detection_events WHERE detection_id = ?)
    ORDER BY shared_events DESC, d.priority_score DESC LIMIT 10
  `).all(id, row.investigation_id, id);
  const investigation = getInvestigation(db, row.investigation_id);
  return { detection, rule, notes, related_detections: related, investigation };
}

export function updateDetectionStatusService(db, config, detectionId, payload) {
  const id = Number(detectionId);
  const row = db.prepare('SELECT id FROM detections WHERE id = ?').get(id);
  if (!row) throw httpError(404, 'DETECTION_NOT_FOUND', 'Detection not found.');
  const status = payload?.status;
  if (!DETECTION_STATUSES.includes(status)) throw httpError(400, 'INVALID_DETECTION_STATUS', `status must be one of: ${DETECTION_STATUSES.join(', ')}.`);
  const ts = nowIso(config);
  db.prepare('UPDATE detections SET status = ?, triaged_at = ?, updated_at = ? WHERE id = ?').run(status, ts, ts, id);
  return getDetectionDetail(db, id, config);
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export function listRulesService(db, investigationId = null) {
  const rules = listRules(db);
  const stats = new Map();
  if (investigationId) {
    requireInvestigation(db, investigationId);
    const rows = db.prepare('SELECT rule_id, status, COUNT(*) AS count FROM detections WHERE investigation_id = ? GROUP BY rule_id, status').all(investigationId);
    for (const r of rows) {
      if (!stats.has(r.rule_id)) stats.set(r.rule_id, { total: 0, active: 0, false_positive: 0, confirmed: 0 });
      const s = stats.get(r.rule_id);
      s.total += Number(r.count);
      if (!['false_positive', 'closed'].includes(r.status)) s.active += Number(r.count);
      if (r.status === 'false_positive') s.false_positive += Number(r.count);
      if (r.status === 'confirmed') s.confirmed += Number(r.count);
    }
  }
  return rules.map((r) => ({ ...r, stats: stats.get(r.id) || { total: 0, active: 0, false_positive: 0, confirmed: 0 } }));
}

function normalizeRuleConfig(rule, patchConfig) {
  const schema = rule.configSchema || [];
  const schemaByKey = new Map(schema.map((f) => [f.key, f]));
  const current = { ...rule.defaultConfig, ...rule.config };
  const out = { ...current };
  if (patchConfig !== undefined) {
    if (!patchConfig || typeof patchConfig !== 'object' || Array.isArray(patchConfig)) throw httpError(400, 'INVALID_RULE_CONFIG', 'config must be an object.');
    for (const [key, rawValue] of Object.entries(patchConfig)) {
      const field = schemaByKey.get(key);
      if (!field) throw httpError(400, 'UNKNOWN_RULE_SETTING', `Unknown setting "${key}" for rule "${rule.id}".`);
      if (field.type === 'number') {
        const n = Number(rawValue);
        if (!Number.isFinite(n)) throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" must be a number.`);
        const min = field.min !== undefined ? Number(field.min) : -Infinity;
        const max = field.max !== undefined ? Number(field.max) : Infinity;
        if (n < min || n > max) throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" must be between ${field.min ?? '-∞'} and ${field.max ?? '∞'}.`);
        out[key] = Math.round(n);
      } else if (field.type === 'boolean') {
        if (rawValue === true || rawValue === false) out[key] = rawValue;
        else if (rawValue === 'true' || rawValue === 'false') out[key] = rawValue === 'true';
        else throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" must be true or false.`);
      } else if (field.type === 'list') {
        let items;
        if (Array.isArray(rawValue)) items = rawValue;
        else if (typeof rawValue === 'string') items = rawValue.split(/[,\n]/);
        else throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" must be a list or comma-separated string.`);
        items = [...new Set(items.map((v) => String(v).trim()).filter(Boolean))];
        if (items.length > 100) throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" may contain at most 100 entries.`);
        if (items.some((v) => v.length > 120)) throw httpError(400, 'INVALID_RULE_SETTING', `Entries in "${field.label || key}" must be at most 120 characters.`);
        out[key] = items;
      } else {
        const s = cleanString(rawValue, 500);
        if (!s) throw httpError(400, 'INVALID_RULE_SETTING', `"${field.label || key}" must be a non-empty string.`);
        out[key] = s;
      }
    }
  }
  return out;
}

export function updateRuleService(db, config, ruleId, payload, opts = {}) {
  const existing = getRule(db, ruleId);
  if (!existing) throw httpError(404, 'RULE_NOT_FOUND', 'Detection rule not found.');
  const builtin = RULE_MAP.get(ruleId);
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw httpError(400, 'INVALID_BODY', 'Expected a JSON object.');
  const allowedTop = new Set(['enabled', 'severity', 'confidence', 'config']);
  for (const k of Object.keys(payload)) {
    if (!allowedTop.has(k)) throw httpError(400, 'UNKNOWN_RULE_FIELD', `Unknown rule field "${k}". Allowed: enabled, severity, confidence, config.`);
  }
  let enabled = existing.enabled;
  if (payload.enabled !== undefined) {
    if (typeof payload.enabled !== 'boolean') throw httpError(400, 'INVALID_RULE_SETTING', 'enabled must be true or false.');
    enabled = payload.enabled;
  }
  let severity = existing.config.severity || existing.severity || builtin.severity;
  if (payload.severity !== undefined) {
    if (!SEVERITIES.includes(payload.severity)) throw httpError(400, 'INVALID_RULE_SETTING', `severity must be one of: ${SEVERITIES.join(', ')}.`);
    severity = payload.severity;
  }
  let confidence = Number.isFinite(Number(payload.confidence ?? existing.config.confidence ?? existing.confidence))
    ? Number(payload.confidence ?? existing.config.confidence ?? existing.confidence) : builtin.confidence;
  if (payload.confidence !== undefined) {
    const n = Number(payload.confidence);
    if (!Number.isFinite(n) || n < 5 || n > 99) throw httpError(400, 'INVALID_RULE_SETTING', 'confidence must be between 5 and 99.');
    confidence = Math.round(n);
  }
  const mergedRule = { ...existing, config: { ...existing.defaultConfig, ...existing.config } };
  const nextConfig = normalizeRuleConfig(mergedRule, payload.config);
  nextConfig.severity = severity;
  nextConfig.confidence = confidence;
  const ts = nowIso(config);
  db.prepare(`
    UPDATE rules SET enabled = ?, severity = ?, confidence = ?, config_json = ?, version = version + 1, updated_at = ? WHERE id = ?
  `).run(enabled ? 1 : 0, severity, confidence, JSON.stringify(nextConfig), ts, ruleId);

  let rerun = null;
  if (opts.rerun !== false) {
    rerun = rerunAnalysisService(db, config, { investigation_id: opts.investigation_id || null });
  }
  return { rule: getRule(db, ruleId), rerun };
}

export function resetRuleService(db, config, ruleId, opts = {}) {
  const existing = getRule(db, ruleId);
  if (!existing) throw httpError(404, 'RULE_NOT_FOUND', 'Detection rule not found.');
  const builtin = RULE_MAP.get(ruleId);
  const defaults = { severity: builtin.severity, confidence: builtin.confidence, ...builtin.defaultConfig };
  const ts = nowIso(config);
  db.prepare(`
    UPDATE rules SET enabled = 1, severity = ?, confidence = ?, config_json = ?, default_config_json = ?, version = version + 1, updated_at = ? WHERE id = ?
  `).run(builtin.severity, builtin.confidence, JSON.stringify(defaults), JSON.stringify(defaults), ts, ruleId);
  let rerun = null;
  if (opts.rerun !== false) {
    rerun = rerunAnalysisService(db, config, { investigation_id: opts.investigation_id || null });
  }
  return { rule: getRule(db, ruleId), rerun };
}

export function rerunAnalysisService(db, config, opts = {}) {
  const started = Date.now();
  const investigationId = opts.investigation_id || null;
  if (investigationId) {
    requireInvestigation(db, investigationId);
    const result = runInvestigationAnalysis(db, investigationId, { config });
    return { investigations: 1, duration_ms: Date.now() - started, results: [result] };
  }
  const invs = db.prepare('SELECT id FROM investigations ORDER BY created_at').all();
  const results = [];
  for (const inv of invs) results.push(runInvestigationAnalysis(db, inv.id, { config }));
  return { investigations: invs.length, duration_ms: Date.now() - started, results };
}

// ---------------------------------------------------------------------------
// Notes
// ---------------------------------------------------------------------------

function validateNotePayload(payload, { partial = false } = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw httpError(400, 'INVALID_BODY', 'Expected a JSON object.');
  const out = {};
  if (!partial || payload.body !== undefined) {
    const body = cleanString(payload.body, 8000);
    if (!body) throw httpError(400, 'INVALID_NOTE', 'Note body is required and must be at most 8000 characters.');
    out.body = body;
  }
  if (payload.author !== undefined) {
    out.author = cleanString(payload.author, 80) || 'Analyst';
  } else if (!partial) out.author = 'Analyst';
  return out;
}

export function createNoteService(db, config, investigationId, payload) {
  requireInvestigation(db, investigationId);
  const data = validateNotePayload(payload);
  let eventId = null;
  let detectionId = null;
  if (payload.event_id !== undefined && payload.event_id !== null && payload.event_id !== '') {
    eventId = Number(payload.event_id);
    const ev = db.prepare('SELECT id FROM events WHERE id = ? AND investigation_id = ?').get(eventId, investigationId);
    if (!ev) throw httpError(400, 'INVALID_EVENT', 'The referenced event does not exist in this investigation.');
  }
  if (payload.detection_id !== undefined && payload.detection_id !== null && payload.detection_id !== '') {
    detectionId = Number(payload.detection_id);
    const det = db.prepare('SELECT id FROM detections WHERE id = ? AND investigation_id = ?').get(detectionId, investigationId);
    if (!det) throw httpError(400, 'INVALID_DETECTION', 'The referenced detection does not exist in this investigation.');
  }
  const ts = nowIso(config);
  const info = db.prepare(`
    INSERT INTO notes (investigation_id, event_id, detection_id, author, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(investigationId, eventId, detectionId, data.author, data.body, ts, ts);
  const row = db.prepare(`${NOTE_SELECT} WHERE n.id = ?`).get(Number(info.lastInsertRowid));
  return hydrateNote(row);
}

export function updateNoteService(db, config, noteId, payload) {
  const id = Number(noteId);
  const existing = db.prepare('SELECT * FROM notes WHERE id = ?').get(id);
  if (!existing) throw httpError(404, 'NOTE_NOT_FOUND', 'Note not found.');
  const data = validateNotePayload(payload, { partial: true });
  const body = data.body !== undefined ? data.body : existing.body;
  const author = data.author !== undefined ? data.author : existing.author;
  db.prepare('UPDATE notes SET body = ?, author = ?, updated_at = ? WHERE id = ?').run(body, author, nowIso(config), id);
  return hydrateNote(db.prepare(`${NOTE_SELECT} WHERE n.id = ?`).get(id));
}

export function deleteNoteService(db, noteId) {
  const id = Number(noteId);
  const info = db.prepare('DELETE FROM notes WHERE id = ?').run(id);
  if (!Number(info.changes)) throw httpError(404, 'NOTE_NOT_FOUND', 'Note not found.');
  return { deleted: true, id };
}

// ---------------------------------------------------------------------------
// Timeline & correlation
// ---------------------------------------------------------------------------

export function getTimeline(db, investigationId, query = {}) {
  requireInvestigation(db, investigationId);
  const filters = parseEventFilters({ ...query, sort: 'time_asc' });
  const { sql, params } = buildEventWhere(investigationId, filters);
  const max = Math.min(3000, Math.max(1, Number.parseInt(query.limit, 10) || 1500));
  const total = Number(db.prepare(`SELECT COUNT(*) AS n FROM events e WHERE ${sql}`).get(...params).n);
  const rows = db.prepare(`SELECT ${EVENT_LIST_COLUMNS} FROM events e WHERE ${sql} ORDER BY e.ts_ms ASC, e.id ASC LIMIT ?`).all(...params, max);
  const ids = rows.map((r) => r.id);
  const refs = detectionRefsForEvents(db, ids);
  const linkCounts = new Map();
  if (ids.length) {
    const linkRows = db.prepare(`
      SELECT event_id, COUNT(*) AS n FROM (
        SELECT event_a_id AS event_id FROM event_links WHERE investigation_id = ? AND event_a_id IN (${ids.map(() => '?').join(',')})
        UNION ALL
        SELECT event_b_id AS event_id FROM event_links WHERE investigation_id = ? AND event_b_id IN (${ids.map(() => '?').join(',')})
      ) GROUP BY event_id
    `).all(investigationId, ...ids, investigationId, ...ids);
    for (const r of linkRows) linkCounts.set(r.event_id, Number(r.n));
  }
  const events = rows.map((row) => {
    const e = hydrateEvent(row, { includeRaw: false });
    e.detections = refs.get(e.id) || [];
    e.link_count = linkCounts.get(e.id) || 0;
    return e;
  });
  const detections = db.prepare(`
    SELECT id, rule_id, rule_name, title, severity, confidence, priority_score, priority_label, status, first_seen, first_seen_ms,
      last_seen, last_seen_ms, event_count
    FROM detections WHERE investigation_id = ? AND status NOT IN ('false_positive','closed')
    ORDER BY first_seen_ms ASC, id ASC
  `).all(investigationId);
  const detectionEvents = db.prepare(`
    SELECT de.detection_id, de.event_id FROM detection_events de JOIN detections d ON d.id = de.detection_id
    WHERE d.investigation_id = ? AND d.status NOT IN ('false_positive','closed')
  `).all(investigationId);
  const markers = new Map();
  for (const r of detectionEvents) {
    if (!markers.has(r.detection_id)) markers.set(r.detection_id, []);
    markers.get(r.detection_id).push(r.event_id);
  }
  return {
    events,
    total,
    included: events.length,
    truncated: total > events.length,
    window: { from_ms: filters.fromMs, to_ms: filters.toMs },
    correlation_window_minutes: getInvestigation(db, investigationId).correlation_window_minutes,
    detections: detections.map((d) => ({ ...d, evidence_event_ids: markers.get(d.id) || [] })),
  };
}

export function getCorrelationSummary(db, investigationId, opts = {}) {
  requireInvestigation(db, investigationId);
  const limit = Math.min(500, Math.max(1, Number(opts.limit) || 200));
  const linkCount = Number(db.prepare('SELECT COUNT(*) AS n FROM event_links WHERE investigation_id = ?').get(investigationId).n);
  const rows = db.prepare(`
    SELECT l.id, l.event_a_id, l.event_b_id, l.indicators_json, l.weight, l.delta_ms,
      a.timestamp AS a_timestamp, a.action AS a_action, a.username AS a_username, a.source_ip AS a_source_ip,
      a.destination_ip AS a_destination_ip, a.event_type AS a_event_type, a.severity AS a_severity, a.hostname AS a_hostname,
      b.timestamp AS b_timestamp, b.action AS b_action, b.username AS b_username, b.source_ip AS b_source_ip,
      b.destination_ip AS b_destination_ip, b.event_type AS b_event_type, b.severity AS b_severity, b.hostname AS b_hostname
    FROM event_links l JOIN events a ON a.id = l.event_a_id JOIN events b ON b.id = l.event_b_id
    WHERE l.investigation_id = ? ORDER BY l.weight DESC, ABS(l.delta_ms) ASC LIMIT ?
  `).all(investigationId, limit);
  const indicatorCounts = new Map();
  const allIndicatorRows = db.prepare('SELECT indicators_json FROM event_links WHERE investigation_id = ?').all(investigationId);
  for (const row of allIndicatorRows) {
    for (const ind of parseJsonSafe(row.indicators_json, [])) {
      const key = `${ind.type}:${ind.value}`;
      if (!indicatorCounts.has(key)) indicatorCounts.set(key, { type: ind.type, value: ind.value, links: 0 });
      indicatorCounts.get(key).links++;
    }
  }
  const indicators = [...indicatorCounts.values()].sort((a, b) => b.links - a.links).slice(0, 25);
  const links = rows.map((r) => ({
    id: r.id,
    weight: r.weight,
    delta_ms: r.delta_ms,
    indicators: parseJsonSafe(r.indicators_json, []),
    event_a: {
      id: r.event_a_id, timestamp: r.a_timestamp, action: r.a_action, username: r.a_username, source_ip: r.a_source_ip,
      destination_ip: r.a_destination_ip, event_type: r.a_event_type, severity: r.a_severity, hostname: r.a_hostname,
    },
    event_b: {
      id: r.event_b_id, timestamp: r.b_timestamp, action: r.b_action, username: r.b_username, source_ip: r.b_source_ip,
      destination_ip: r.b_destination_ip, event_type: r.b_event_type, severity: r.b_severity, hostname: r.b_hostname,
    },
  }));
  return {
    window_minutes: getInvestigation(db, investigationId).correlation_window_minutes,
    link_count: linkCount,
    returned_links: links.length,
    indicators,
    links,
  };
}

// ---------------------------------------------------------------------------
// Imports / reports re-exports used by API
// ---------------------------------------------------------------------------

export function listImportsService(db, investigationId) {
  requireInvestigation(db, investigationId);
  const rows = db.prepare('SELECT * FROM imports WHERE investigation_id = ? ORDER BY created_at DESC, id DESC').all(investigationId);
  return rows.map(hydrateImport);
}

export function getImportService(db, importId) {
  const details = getImportDetails(db, importId, { limit: 100 });
  if (!details) throw httpError(404, 'IMPORT_NOT_FOUND', 'Import not found.');
  return details;
}

export function getImportDetailPaginated(db, importId, query = {}) {
  const details = getImportDetails(db, importId, {
    limit: query.limit,
    malformedOffset: query.malformed_offset,
    duplicateOffset: query.duplicate_offset,
  });
  if (!details) throw httpError(404, 'IMPORT_NOT_FOUND', 'Import not found.');
  return details;
}

export { listReports, getReport };
