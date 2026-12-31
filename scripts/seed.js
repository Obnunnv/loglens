#!/usr/bin/env node
// Seeds the bundled lab investigation from samples/ into the configured data directory.
import { loadConfig, ensureDirs } from '../src/config.js';
import { openDatabase } from '../src/db.js';
import { seedDemo } from '../src/demo.js';

const config = loadConfig({ quiet: true });
await ensureDirs(config);
const db = openDatabase(config.dbPath, config);
try {
  const result = await seedDemo(db, config);
  if (!result.seeded) {
    console.error(`Seed skipped: ${result.message || result.reason}`);
    process.exitCode = 1;
  } else {
    console.log(`Seeded investigation: ${result.investigation.name} (${result.investigation.id})`);
    for (const imp of result.imports) {
      console.log(`  ${imp.filename.padEnd(32)} ${String(imp.status).padEnd(22)} imported=${imp.imported_count} duplicate=${imp.duplicate_count} malformed=${imp.malformed_count}`);
    }
    if (result.failures.length) {
      console.error('Failures:');
      for (const f of result.failures) console.error(`  ${f.file}: ${f.error}`);
      process.exitCode = 1;
    }
    const det = result.analysis?.detection;
    if (det) console.log(`Analysis: ${det.findings} detection(s) from ${det.events_considered} events in ${det.duration_ms} ms; ${result.analysis.correlation.links_created} correlation link(s).`);
    console.log(`Database: ${config.dbPath}`);
  }
} finally {
  db.close();
}
