#!/usr/bin/env node
// Removes all LogLens runtime data (database, preserved evidence, uploads, generated reports).
// Only paths inside the configured data directory are removed. Re-run "npm run seed" afterwards.
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';

const config = loadConfig({ quiet: true });
const dataDir = path.resolve(config.dataDir);
if (!fs.existsSync(dataDir)) {
  console.log(`Nothing to reset: ${dataDir} does not exist.`);
  process.exit(0);
}
let removed = 0;
for (const entry of fs.readdirSync(dataDir)) {
  const target = path.join(dataDir, entry);
  if (path.dirname(path.resolve(target)) !== dataDir) continue;
  fs.rmSync(target, { recursive: true, force: true });
  removed++;
}
console.log(`Reset complete: removed ${removed} item(s) from ${dataDir}.`);
console.log('Start the server or run "npm run seed" to create a fresh database (the bundled demo is seeded automatically on first start).');
