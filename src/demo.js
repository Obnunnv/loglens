import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ingestFile } from './ingest/service.js';
import { runInvestigationAnalysis } from './detection/engine.js';
import { createInvestigationService, listInvestigationsService } from './services.js';
import { nowIso } from './util.js';

// The bundled demo timeline is anchored around 2026-12-28. A fixed reference "now" keeps
// year inference for classic syslog timestamps deterministic no matter when the demo is seeded.
export const DEMO_REFERENCE_NOW = '2026-12-30T23:59:00.000Z';
export const DEMO_INVESTIGATION_NAME = 'Operation Quiet Harbor — Lab Investigation';
export const DEMO_INVESTIGATION_DESCRIPTION = 'Mixed lab dataset for LogLens: normal Linux and Windows activity alongside an external SSH/RDP password-guessing sequence, suspicious privileged commands, a newly created backdoor account, a suspicious service installation, encoded PowerShell, C2-style network traffic, and an audit log clear. Includes benign activity that may legitimately trigger findings so false-positive triage can be practiced.';

export const DEMO_SAMPLES = [
  { file: 'linux-auth.log', format: 'linux_auth', description: 'Linux authentication log (OpenSSH, sudo, useradd, su, sessions)' },
  { file: 'linux-syslog.log', format: 'linux_syslog', description: 'Linux system log (systemd services, cron, UFW firewall, kernel)' },
  { file: 'windows-security-events.json', format: 'windows_event', description: 'Windows Security/System events exported as JSON' },
  { file: 'windows-system-events.xml', format: 'windows_event', description: 'Windows System events exported as XML' },
  { file: 'app-network.jsonl', format: 'json', description: 'Application and network JSON Lines log' },
  { file: 'generic-security.log', format: 'generic_text', description: 'Generic key=value VPN/identity/security log' },
  { file: 'cloud-audit.csv', format: 'generic_text', description: 'CSV authentication and audit log (includes a benign typo sequence for triage practice)' },
];

function uniqueName(db, baseName) {
  const existing = new Set(db.prepare('SELECT name FROM investigations').all().map((r) => r.name.toLowerCase()));
  if (!existing.has(baseName.toLowerCase())) return baseName;
  for (let i = 2; i < 1000; i++) {
    const candidate = `${baseName} (${i})`;
    if (!existing.has(candidate.toLowerCase())) return candidate;
  }
  return `${baseName} (${Date.now()})`;
}

export async function seedDemo(db, config, opts = {}) {
  const samplesDir = config.samplesDir || path.resolve('samples');
  const available = DEMO_SAMPLES.filter((s) => fs.existsSync(path.join(samplesDir, s.file)));
  if (!available.length) {
    return { seeded: false, reason: 'samples_missing', message: `No sample datasets were found in ${samplesDir}. Run "npm run generate:samples" first.` };
  }
  const name = uniqueName(db, String(opts.name || '').trim() || DEMO_INVESTIGATION_NAME);
  const referenceNowMs = Date.parse(DEMO_REFERENCE_NOW);
  // Bookkeeping timestamps use the real clock; only timestamp inference (syslog year) is anchored.
  const createdAt = opts.now || nowIso();
  const id = `inv_${crypto.randomUUID()}`;
  db.prepare(`
    INSERT INTO investigations (id, name, description, status, correlation_window_minutes, created_at, updated_at)
    VALUES (?, ?, ?, 'open', 30, ?, ?)
  `).run(id, name, DEMO_INVESTIGATION_DESCRIPTION, createdAt, createdAt);

  const imports = [];
  const failures = [];
  const seededAtMs = Date.now();
  for (const [index, sample] of available.entries()) {
    const filePath = path.join(samplesDir, sample.file);
    try {
      const result = await ingestFile(db, config, {
        investigationId: id,
        sourcePath: filePath,
        originalName: sample.file,
        formatRequested: sample.format,
        skipAnalysis: true,
        nowMs: referenceNowMs,
        // Bookkeeping time is the real clock (staggered per file) so future uploads sort above demo imports.
        createdAt: new Date(seededAtMs + index).toISOString(),
      });
      imports.push(result.import);
    } catch (err) {
      failures.push({ file: sample.file, error: err.message });
    }
  }
  let analysis = null;
  try {
    analysis = runInvestigationAnalysis(db, id, { config });
  } catch (err) {
    failures.push({ file: '(analysis)', error: err.message });
  }
  return {
    seeded: true,
    investigation: db.prepare('SELECT * FROM investigations WHERE id = ?').get(id),
    imports,
    failures,
    analysis,
  };
}

export async function seedDemoIfNeeded(db, config) {
  if (!config.autoSeed) return { seeded: false, reason: 'auto_seed_disabled' };
  const count = Number(db.prepare('SELECT COUNT(*) AS n FROM investigations').get().n);
  if (count > 0) return { seeded: false, reason: 'database_not_empty' };
  return seedDemo(db, config);
}

export { listInvestigationsService, createInvestigationService };
