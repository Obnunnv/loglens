#!/usr/bin/env node
// Browser smoke test: boots the server with the bundled demo data, drives every view in a real
// browser, captures console/page errors, and writes screenshots to docs/screenshots/.
// Requires Chromium-based Chrome or Edge (playwright-core is used as the driver only).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { loadConfig } from '../src/config.js';
import { createLogLensServer } from '../src/server.js';

const __filename = fileURLToPath(import.meta.url);
const ROOT = path.resolve(path.dirname(__filename), '..');

const CHROME_CANDIDATES = [
  process.env.LOGLENS_CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  `${process.env.LOCALAPPDATA || ''}\\Google\\Chrome\\Application\\chrome.exe`,
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
].filter(Boolean);
const executablePath = CHROME_CANDIDATES.find((p) => fs.existsSync(p));
if (!executablePath) {
  console.error('No Chrome/Edge executable found. Set LOGLENS_CHROME_PATH to your browser binary.');
  process.exit(1);
}

const dataDir = path.join(ROOT, '.tmp', 'ui-smoke-data');
fs.rmSync(dataDir, { recursive: true, force: true });
const config = loadConfig({ dataDir, port: 0, quiet: true });
const app = await createLogLensServer({ config });
await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${app.server.address().port}`;
console.log(`Server: ${base}`);

const shotDir = path.join(ROOT, 'docs', 'screenshots');
fs.mkdirSync(shotDir, { recursive: true });

const problems = [];
const browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  page.on('console', (msg) => {
    if (msg.type() === 'error') problems.push(`console.error: ${msg.text()}`);
    if (msg.type() === 'warning' && /Content Security Policy/i.test(msg.text())) problems.push(`CSP warning: ${msg.text()}`);
  });
  page.on('pageerror', (err) => problems.push(`pageerror: ${err.message}`));
  page.on('requestfailed', (req) => {
    const url = req.url();
    if (url.startsWith(base) && !url.includes('/favicon')) problems.push(`requestfailed: ${url} (${req.failure()?.errorText})`);
  });

  async function shot(name) {
    await page.screenshot({ path: path.join(shotDir, `${name}.png`), fullPage: false });
  }

  // Overview
  await page.goto(`${base}/#/overview`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.hero-strip', { timeout: 15000 });
  await page.waitForSelector('#volume-chart svg', { timeout: 10000 });
  const kpiCount = await page.locator('.kpi').count();
  if (kpiCount < 5) problems.push(`overview: expected >=5 KPI cards, found ${kpiCount}`);
  await shot('01-overview');

  // Open a detection from overview, then close it.
  const detRow = page.locator('.det-row').first();
  if (await detRow.count()) {
    await detRow.click();
    await page.waitForSelector('.drawer .drawer-foot [data-triage]', { timeout: 10000 });
    const triage = page.locator('.drawer-foot [data-triage="investigating"]').first();
    await triage.click();
    await page.waitForTimeout(400);
    await shot('02-detection-drawer');
    await page.keyboard.press('Escape');
    await page.waitForSelector('.drawer', { state: 'detached', timeout: 5000 });
  } else {
    problems.push('overview: no detection rows rendered');
  }

  // Detections view
  await page.goto(`${base}/#/detections`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.det-row', { timeout: 15000 });
  await page.fill('#det-q', 'svc-backup');
  await page.waitForTimeout(700);
  const filteredRows = await page.locator('.det-row').count();
  if (filteredRows < 1) problems.push('detections: search for "svc-backup" returned no rows');
  await shot('03-detections');
  await page.click('#det-clear');
  await page.waitForTimeout(500);

  // Events view + search + row drawer
  await page.goto(`${base}/#/events`, { waitUntil: 'networkidle' });
  await page.waitForSelector('table.data tbody tr', { timeout: 15000 });
  await page.fill('#ev-q', 'certutil');
  await page.waitForTimeout(800);
  const rows = await page.locator('table.data tbody tr').count();
  if (rows < 1) problems.push('events: search for "certutil" returned no rows');
  await page.fill('#ev-q', '');
  await page.waitForTimeout(800);
  await shot('04-events');
  await page.locator('table.data tbody tr').first().click();
  await page.waitForSelector('.drawer .kv', { timeout: 10000 });
  await page.click('.drawer [data-tab="evidence"]');
  await page.waitForSelector('.drawer pre.raw', { timeout: 5000 });
  await page.click('.drawer [data-tab="correlated"]');
  await page.waitForTimeout(400);
  await shot('05-event-drawer');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.drawer', { state: 'detached', timeout: 5000 });

  // Timeline
  await page.goto(`${base}/#/timeline`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.tl-item', { timeout: 15000 });
  const tlItems = await page.locator('.tl-item').count();
  if (tlItems < 10) problems.push(`timeline: expected many items, found ${tlItems}`);
  await shot('06-timeline');

  // Correlations
  await page.goto(`${base}/#/correlations`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.kpi', { timeout: 10000 });
  await shot('07-correlations');

  // Rules
  await page.goto(`${base}/#/rules`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.rule-card', { timeout: 10000 });
  const ruleCards = await page.locator('.rule-card').count();
  if (ruleCards !== 8) problems.push(`rules: expected 8 rule cards, found ${ruleCards}`);
  await page.locator('[data-edit]').first().click();
  await page.waitForSelector('.modal .rule-config-block', { timeout: 5000 });
  await shot('08-rule-editor');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.modal', { state: 'detached', timeout: 5000 });

  // Notes
  await page.goto(`${base}/#/notes`, { waitUntil: 'networkidle' });
  await page.waitForSelector('#note-body', { timeout: 10000 });
  await page.fill('#note-body', 'UI smoke test note: verified the case notes workspace renders.');
  await page.click('#note-add');
  await page.waitForTimeout(700);
  const noteCount = await page.locator('.note-card').count();
  if (noteCount < 1) problems.push('notes: note was not added');
  await shot('09-notes');

  // Reports: generate + preview
  await page.goto(`${base}/#/reports`, { waitUntil: 'networkidle' });
  await page.waitForSelector('#rp-create', { timeout: 10000 });
  await page.click('#rp-create');
  await page.waitForTimeout(1500);
  await page.waitForSelector('.report-item', { timeout: 10000 });
  await page.waitForSelector('#report-frame', { timeout: 15000 });
  await page.waitForTimeout(600);
  await shot('10-reports');

  // Imports: upload a sample file through the UI
  await page.goto(`${base}/#/imports`, { waitUntil: 'networkidle' });
  await page.waitForSelector('#up-input', { state: 'attached', timeout: 10000 });
  const before = await page.locator('table.data tbody tr').count();
  await page.setInputFiles('#up-input', path.join(ROOT, 'samples', 'app-network.jsonl'));
  await page.waitForTimeout(3500);
  const after = await page.locator('table.data tbody tr').count();
  if (after <= before) problems.push(`imports: upload did not add a row (${before} -> ${after})`);
  await shot('11-imports');

  // Upload a malformed + duplicate mix to verify graceful handling
  const mixedPath = path.join(ROOT, '.tmp', 'ui-mixed.log');
  fs.writeFileSync(mixedPath, [
    'Dec 28 03:10:00 web-01 sshd[4001]: Failed password for alice from 198.51.100.99 port 40100 ssh2',
    'this line is not a syslog line at all',
    '{"timestamp":"2026-12-28T03:11:00Z","message":"json record in text file","level":"warning"}',
    '',
    'Dec 28 03:12:00 web-01 sshd[4002]: Accepted publickey for alice from 10.20.4.15 port 40200 ssh2',
  ].join('\n'), 'utf8');
  await page.setInputFiles('#up-input', mixedPath);
  await page.waitForTimeout(3500);
  await page.locator('table.data tbody tr').first().click();
  await page.waitForSelector('.modal .modal-body', { timeout: 8000 });
  await page.waitForTimeout(1200);
  const modalText = await page.locator('.modal-body').innerText();
  if (!/malformed/i.test(modalText)) problems.push('imports: mixed upload did not show malformed records in detail modal');
  await shot('12-import-detail');
  await page.keyboard.press('Escape');

  // Landing / empty-investigation state
  await page.goto(`${base}/#/overview`, { waitUntil: 'networkidle' });

  if (problems.length) {
    console.error('\nUI smoke problems:');
    for (const p of problems) console.error(' -', p);
  } else {
    console.log('\nUI smoke test passed with no console or page errors.');
  }
  console.log(`Screenshots written to ${shotDir}`);
} finally {
  await browser.close();
  await app.close();
}
process.exit(problems.length ? 1 : 0);
