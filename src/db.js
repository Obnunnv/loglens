import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { nowIso, parseJsonSafe } from './util.js';
import { BUILTIN_RULES } from './detection/rules/index.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','monitoring','closed')),
  correlation_window_minutes INTEGER NOT NULL DEFAULT 30,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS imports (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  stored_path TEXT,
  format TEXT,
  format_requested TEXT,
  sha256 TEXT,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'processing' CHECK (status IN ('processing','completed','completed_with_errors','failed','duplicate')),
  total_records INTEGER NOT NULL DEFAULT 0,
  imported_count INTEGER NOT NULL DEFAULT 0,
  duplicate_count INTEGER NOT NULL DEFAULT 0,
  malformed_count INTEGER NOT NULL DEFAULT 0,
  detections_created INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  duplicate_of TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_imports_inv ON imports(investigation_id, created_at);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  import_id TEXT REFERENCES imports(id) ON DELETE SET NULL,
  fingerprint TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  timestamp_raw TEXT,
  source_type TEXT NOT NULL,
  source TEXT,
  hostname TEXT,
  username TEXT,
  actor TEXT,
  target_user TEXT,
  source_ip TEXT,
  destination_ip TEXT,
  source_port INTEGER,
  destination_port INTEGER,
  action TEXT,
  outcome TEXT,
  event_type TEXT,
  severity TEXT NOT NULL DEFAULT 'info',
  event_id TEXT,
  logon_type TEXT,
  process_name TEXT,
  command TEXT,
  service_name TEXT,
  message TEXT,
  raw TEXT NOT NULL,
  fields_json TEXT NOT NULL DEFAULT '{}',
  review_status TEXT NOT NULL DEFAULT 'unreviewed' CHECK (review_status IN ('unreviewed','reviewed','suspicious','false_positive')),
  reviewed_at TEXT,
  ingested_at TEXT NOT NULL,
  line_number INTEGER,
  UNIQUE (investigation_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_events_inv_ts ON events(investigation_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_events_import ON events(import_id);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(investigation_id, username);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(investigation_id, source_ip);
CREATE INDEX IF NOT EXISTS idx_events_dst_ip ON events(investigation_id, destination_ip);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(investigation_id, hostname);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(investigation_id, event_type);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(investigation_id, action);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(investigation_id, severity);
CREATE INDEX IF NOT EXISTS idx_events_review ON events(investigation_id, review_status);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(investigation_id, source_type, source);

CREATE TABLE IF NOT EXISTS malformed_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  import_id TEXT NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  line_number INTEGER,
  raw TEXT NOT NULL,
  error TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_malformed_import ON malformed_records(import_id);

CREATE TABLE IF NOT EXISTS duplicate_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  import_id TEXT NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  existing_event_id INTEGER,
  line_number INTEGER,
  raw TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_duplicates_import ON duplicate_records(import_id);

CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  config_json TEXT NOT NULL DEFAULT '{}',
  default_config_json TEXT NOT NULL DEFAULT '{}',
  config_schema_json TEXT NOT NULL DEFAULT '[]',
  mitre TEXT,
  category TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  rule_name TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence INTEGER NOT NULL,
  priority_score INTEGER NOT NULL,
  priority_label TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','confirmed','false_positive','closed')),
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  explanation TEXT NOT NULL,
  evidence_summary TEXT NOT NULL,
  entities_json TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  first_seen_ms INTEGER NOT NULL,
  last_seen TEXT NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  event_count INTEGER NOT NULL DEFAULT 0,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  triaged_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_detections_inv ON detections(investigation_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_detections_rule ON detections(investigation_id, rule_id);

CREATE TABLE IF NOT EXISTS detection_events (
  detection_id INTEGER NOT NULL REFERENCES detections(id) ON DELETE CASCADE,
  event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'evidence',
  sequence INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (detection_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_detection_events_event ON detection_events(event_id);

CREATE TABLE IF NOT EXISTS event_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  event_a_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  event_b_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  indicators_json TEXT NOT NULL DEFAULT '[]',
  weight INTEGER NOT NULL DEFAULT 0,
  delta_ms INTEGER NOT NULL DEFAULT 0,
  UNIQUE (investigation_id, event_a_id, event_b_id)
);
CREATE INDEX IF NOT EXISTS idx_event_links_a ON event_links(investigation_id, event_a_id);
CREATE INDEX IF NOT EXISTS idx_event_links_b ON event_links(investigation_id, event_b_id);

CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
  detection_id INTEGER REFERENCES detections(id) ON DELETE SET NULL,
  author TEXT NOT NULL DEFAULT 'Analyst',
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_inv ON notes(investigation_id, created_at);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  detection_id INTEGER,
  title TEXT NOT NULL,
  scope TEXT NOT NULL,
  severity TEXT,
  summary TEXT,
  json_data TEXT NOT NULL,
  html_content TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'Analyst'
);
CREATE INDEX IF NOT EXISTS idx_reports_inv ON reports(investigation_id, created_at);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
`;

export function openDatabase(dbPath, config = {}) {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = NORMAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA);
  seedRules(db, config);
  return db;
}

export function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore rollback errors */ }
    throw err;
  }
}

export function seedRules(db, config = {}) {
  const ts = nowIso(config);
  const upsert = db.prepare(`
    INSERT INTO rules (id, name, description, severity, confidence, enabled, config_json, default_config_json, config_schema_json, mitre, category, version, updated_at)
    VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      description = excluded.description,
      config_schema_json = excluded.config_schema_json,
      default_config_json = excluded.default_config_json,
      mitre = excluded.mitre,
      category = excluded.category,
      version = excluded.version
  `);
  for (const rule of BUILTIN_RULES) {
    const defaults = { severity: rule.severity, confidence: rule.confidence, ...rule.defaultConfig };
    upsert.run(
      rule.id,
      rule.name,
      rule.description,
      rule.severity,
      rule.confidence,
      JSON.stringify(defaults),
      JSON.stringify(defaults),
      JSON.stringify(rule.configSchema || []),
      rule.mitre || null,
      rule.category || null,
      rule.version || 1,
      ts,
    );
  }
}

export function hydrateRule(row) {
  if (!row) return null;
  const defaults = parseJsonSafe(row.default_config_json, {});
  const config = { ...defaults, ...parseJsonSafe(row.config_json, {}) };
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    severity: row.severity,
    confidence: row.confidence,
    enabled: Boolean(row.enabled),
    config,
    defaultConfig: defaults,
    configSchema: parseJsonSafe(row.config_schema_json, []),
    mitre: row.mitre,
    category: row.category,
    version: row.version,
    updatedAt: row.updated_at,
  };
}

export function listRules(db) {
  return db.prepare('SELECT * FROM rules ORDER BY id').all().map(hydrateRule);
}

export function getRule(db, id) {
  return hydrateRule(db.prepare('SELECT * FROM rules WHERE id = ?').get(id));
}

export function getInvestigation(db, id) {
  return db.prepare('SELECT * FROM investigations WHERE id = ?').get(id) || null;
}

export function listInvestigations(db) {
  return db.prepare(`
    SELECT i.*,
      (SELECT COUNT(*) FROM events e WHERE e.investigation_id = i.id) AS event_count,
      (SELECT COUNT(*) FROM detections d WHERE d.investigation_id = i.id AND d.status NOT IN ('false_positive','closed')) AS active_detection_count,
      (SELECT COUNT(*) FROM detections d WHERE d.investigation_id = i.id AND d.status NOT IN ('false_positive','closed') AND d.severity IN ('high','critical')) AS high_critical_count,
      (SELECT COUNT(*) FROM notes n WHERE n.investigation_id = i.id) AS note_count
    FROM investigations i
    ORDER BY i.created_at DESC
  `).all();
}

export function getEventById(db, id) {
  const row = db.prepare('SELECT * FROM events WHERE id = ?').get(id);
  return row ? hydrateEvent(row) : null;
}

export function hydrateEvent(row, { includeRaw = true } = {}) {
  if (!row) return null;
  const fields = parseJsonSafe(row.fields_json, {});
  const event = {
    id: row.id,
    investigation_id: row.investigation_id,
    import_id: row.import_id,
    fingerprint: row.fingerprint,
    timestamp: row.timestamp,
    ts_ms: row.ts_ms,
    timestamp_raw: row.timestamp_raw,
    source_type: row.source_type,
    source: row.source,
    hostname: row.hostname,
    username: row.username,
    actor: row.actor,
    target_user: row.target_user,
    source_ip: row.source_ip,
    destination_ip: row.destination_ip,
    source_port: row.source_port,
    destination_port: row.destination_port,
    action: row.action,
    outcome: row.outcome,
    event_type: row.event_type,
    severity: row.severity,
    event_id: row.event_id,
    logon_type: row.logon_type,
    process_name: row.process_name,
    command: row.command,
    service_name: row.service_name,
    message: row.message,
    fields,
    review_status: row.review_status,
    reviewed_at: row.reviewed_at,
    ingested_at: row.ingested_at,
    line_number: row.line_number,
  };
  if (includeRaw) event.raw = row.raw;
  return event;
}
