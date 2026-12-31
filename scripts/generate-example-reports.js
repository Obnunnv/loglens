#!/usr/bin/env node
// Generates example investigation and detection reports into docs/examples/ from the bundled demo data.
// The reports are rendered from the same code path used by the web UI and API.
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, ensureDirs, ROOT_DIR } from '../src/config.js';
import { openDatabase } from '../src/db.js';
import { seedDemo } from '../src/demo.js';
import { buildReport, renderReportHtml } from '../src/reports/generate.js';

const config = loadConfig({ quiet: true });
await ensureDirs(config);
const db = openDatabase(config.dbPath, config);
const outDir = path.join(ROOT_DIR, 'docs', 'examples');
fs.mkdirSync(outDir, { recursive: true });

function writeReport(baseName, report) {
  const html = renderReportHtml(report);
  fs.writeFileSync(path.join(outDir, `${baseName}.html`), html, 'utf8');
  fs.writeFileSync(path.join(outDir, `${baseName}.json`), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  return { html: path.join(outDir, `${baseName}.html`), json: path.join(outDir, `${baseName}.json`), bytes: Buffer.byteLength(html) };
}

try {
  let inv = db.prepare('SELECT * FROM investigations ORDER BY created_at DESC LIMIT 1').get();
  if (!inv) {
    const seeded = await seedDemo(db, config);
    if (!seeded.seeded) throw new Error(seeded.message || 'Unable to seed demo investigation.');
    inv = seeded.investigation;
  }
  // Deterministic report timestamp so regenerated examples remain stable.
  const reportConfig = { ...config, now: '2026-12-30T12:00:00.000Z' };
  const invReport = buildReport(db, reportConfig, inv.id, { generatedBy: 'LogLens Example Generator' });
  const invFiles = writeReport('example-investigation-report', invReport);
  console.log(`Investigation report: ${invFiles.html} (${invFiles.bytes} bytes HTML)`);

  const detections = db.prepare('SELECT id, rule_id, title, severity FROM detections WHERE investigation_id = ? ORDER BY priority_score DESC, id').all(inv.id);
  const picks = [
    ['example-detection-report-account-backdoor', detections.find((d) => d.rule_id === 'suspicious-account-activity' && /svcmon/.test(d.title))],
    ['example-detection-report-bruteforce-success', detections.find((d) => d.rule_id === 'auth-success-after-failures' && /svc-backup/.test(d.title))],
    ['example-detection-report-service-install', detections.find((d) => d.rule_id === 'unexpected-service-activity' && /WinUpdateHelper/.test(d.title))],
  ];
  for (const [name, det] of picks) {
    if (!det) { console.warn(`  (skipped ${name}: matching detection not found)`); continue; }
    const rep = buildReport(db, reportConfig, inv.id, { scope: 'detection', detectionId: det.id, generatedBy: 'LogLens Example Generator' });
    const files = writeReport(name, rep);
    console.log(`Detection report [${det.rule_id}]: ${files.html} (${files.bytes} bytes HTML)`);
  }
  const summary = {
    generated_at: reportConfig.now,
    investigation: { id: inv.id, name: inv.name },
    reports: [invFiles.html, invFiles.json, ...picks.filter(([, d]) => d).flatMap(([n]) => [path.join(outDir, `${n}.html`), path.join(outDir, `${n}.json`)])].map((p) => path.basename(p)),
  };
  fs.writeFileSync(path.join(outDir, 'manifest.json'), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  console.log(`Example reports written to ${outDir}`);
} finally {
  db.close();
}
