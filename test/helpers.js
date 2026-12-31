// Shared helpers for the LogLens automated test suite.
// All test data lives under .tmp/test-runs and is removed by the owning test.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, ensureDirs } from '../src/config.js';
import { openDatabase } from '../src/db.js';
import { createInvestigationService, listInvestigationsService } from '../src/services.js';
import { ingestFile } from '../src/ingest/service.js';
import { RULE_MAP } from '../src/detection/rules/index.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const SAMPLES_DIR = path.join(ROOT, 'samples');
const TMP_BASE = path.join(ROOT, '.tmp', 'test-runs');

let seq = 0;
let eventSeq = 0;

export function tempDir(prefix = 'case') {
  seq += 1;
  const dir = path.join(TMP_BASE, `${prefix}-${process.pid}-${seq}`);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function removeDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort on Windows */ }
}

/** Create an isolated database + config + one investigation. Call cleanup() when done. */
export async function makeContext({ investigation = { name: 'Test Investigation' }, ...overrides } = {}) {
  const dataDir = overrides.dataDir || tempDir('ctx');
  const config = loadConfig({ dataDir, quiet: true, autoSeed: false, ...overrides });
  await ensureDirs(config);
  const db = openDatabase(config.dbPath, config);
  const inv = createInvestigationService(db, config, investigation);
  const cleanup = () => {
    try { db.close(); } catch { /* already closed */ }
    removeDir(dataDir);
  };
  return { dataDir, config, db, inv, cleanup };
}

/** Create a second investigation inside an existing context. */
export function addInvestigation(ctx, name = 'Second Investigation') {
  return createInvestigationService(ctx.db, ctx.config, { name });
}

/** Write a source fixture inside the context data directory and ingest it. */
export async function ingestText(ctx, name, content, opts = {}) {
  const dir = path.join(ctx.dataDir, '_fixtures');
  fs.mkdirSync(dir, { recursive: true });
  seq += 1;
  const base = path.basename(String(name || 'upload.log').replace(/\\/g, '/')) || 'upload.log';
  const file = path.join(dir, `${seq}-${base}`);
  fs.writeFileSync(file, content, typeof content === 'string' || Buffer.isBuffer(content) ? undefined : 'utf8');
  return ingestFile(ctx.db, ctx.config, {
    investigationId: ctx.inv.id,
    sourcePath: file,
    originalName: name,
    ...opts,
  });
}

/** Write an arbitrary fixture file under a temp directory and return its path. */
export function writeFixture(dir, name, content) {
  const file = path.join(dir, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, typeof content === 'string' || Buffer.isBuffer(content) ? undefined : 'utf8');
  return file;
}

/** Collect every yielded record from a parser stream. */
export async function collect(iterable) {
  const out = [];
  for await (const item of iterable) out.push(item);
  return out;
}

export function countRows(db, table, where = '', params = []) {
  return Number(db.prepare(`SELECT COUNT(*) AS n FROM ${table} ${where}`).get(...params).n);
}

/** Build a normalized event object for direct rule unit tests. */
export function makeEvent(partial = {}) {
  const ts = partial.timestamp || partial.ts || '2026-12-28T02:00:00.000Z';
  eventSeq += 1;
  const base = {
    id: partial.id ?? eventSeq,
    timestamp: ts,
    ts_ms: partial.ts_ms ?? Date.parse(ts),
    source_type: 'linux_auth',
    source: 'sshd',
    hostname: 'web-01',
    username: null,
    actor: null,
    target_user: null,
    source_ip: null,
    destination_ip: null,
    source_port: null,
    destination_port: null,
    action: 'generic_event',
    outcome: 'info',
    event_type: 'other',
    severity: 'info',
    event_id: null,
    logon_type: null,
    process_name: null,
    command: null,
    service_name: null,
    message: '',
    fields: {},
  };
  return {
    ...base,
    ...partial,
    timestamp: ts,
    ts_ms: partial.ts_ms ?? Date.parse(ts),
    fields: { ...(partial.fields || {}) },
  };
}

/** Run a single built-in rule implementation against synthetic events with merged config. */
export function runRule(ruleId, events, configOverrides = {}) {
  const rule = RULE_MAP.get(ruleId);
  if (!rule) throw new Error(`Unknown rule: ${ruleId}`);
  const config = {
    severity: rule.severity,
    confidence: rule.confidence,
    ...rule.defaultConfig,
    ...configOverrides,
  };
  const sorted = [...events].sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
  return rule.run({
    events: sorted,
    config,
    investigation: { id: 'inv_test', correlation_window_minutes: 30 },
    rule,
    nowMs: Date.parse('2026-12-30T23:59:00.000Z'),
  }) || [];
}

export function listInvestigations(ctx) {
  return listInvestigationsService(ctx.db);
}
