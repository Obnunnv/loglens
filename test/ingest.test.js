import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { makeContext, ingestText, writeFixture, countRows } from './helpers.js';
import {
  ingestFile, getImport, getImportDetails, evidencePathFor, hashFile, eventFingerprint,
} from '../src/ingest/service.js';
import { sanitizeFilename } from '../src/util.js';

const REF_NOW = Date.parse('2026-12-30T23:59:00.000Z');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

test('ingestFile preserves evidence byte-for-byte, records SHA-256, and normalizes parsed events', async () => {
  const ctx = await makeContext();
  try {
    const content = Buffer.from('\uFEFFDec 28 02:14:02 web-01 sshd[912]: Failed password for svc-backup from 203.0.113.45 port 39210 ssh2\r\nDec 28 02:20:11 web-01 sshd[950]: Accepted password for svc-backup from 203.0.113.45 port 39280 ssh2\r\n', 'utf8');
    const { import: imp, analysis } = await ingestText(ctx, 'auth-upload.log', content, { nowMs: REF_NOW });
    assert.ok(imp.id.startsWith('imp_'));
    assert.equal(imp.filename, 'auth-upload.log');
    assert.equal(imp.format, 'linux_auth');
    assert.equal(imp.format_label, 'Linux auth log');
    assert.equal(imp.status, 'completed');
    assert.equal(imp.total_records, 2);
    assert.equal(imp.imported_count, 2);
    assert.equal(imp.duplicate_count, 0);
    assert.equal(imp.malformed_count, 0);
    assert.equal(imp.sha256, sha256(content));
    assert.equal(imp.size_bytes, content.length);
    assert.equal(imp.evidence_available, true);
    assert.equal(imp.duplicate_of, null);
    assert.ok(analysis);
    assert.equal(analysis.detection.events_considered, 2);

    const row = ctx.db.prepare('SELECT * FROM imports WHERE id = ?').get(imp.id);
    assert.ok(row.stored_path.startsWith('evidence'));
    const evidenceFile = evidencePathFor(ctx.config, row);
    assert.ok(evidenceFile && fs.existsSync(evidenceFile));
    assert.deepEqual(fs.readFileSync(evidenceFile), content, 'evidence copy must be byte-for-byte identical');
    assert.equal(await hashFile(evidenceFile), sha256(content));
    assert.equal(path.basename(evidenceFile), 'auth-upload.log');

    const events = ctx.db.prepare('SELECT * FROM events WHERE import_id = ? ORDER BY ts_ms, id').all(imp.id);
    assert.equal(events.length, 2);
    assert.equal(events[0].timestamp, '2026-12-28T02:14:02.000Z');
    assert.equal(events[0].source_type, 'linux_auth');
    assert.equal(events[0].source, 'sshd');
    assert.equal(events[0].hostname, 'web-01');
    assert.equal(events[0].username, 'svc-backup');
    assert.equal(events[0].source_ip, '203.0.113.45');
    assert.equal(events[0].source_port, 39210);
    assert.equal(events[0].action, 'ssh_login_failed');
    assert.equal(events[0].event_type, 'authentication');
    assert.equal(events[0].outcome, 'failure');
    assert.equal(events[0].review_status, 'unreviewed');
    assert.equal(events[0].line_number, 1);
    assert.match(events[0].raw, /Failed password for svc-backup/);
    assert.equal(events[1].action, 'ssh_login_success');
    assert.equal(events[1].line_number, 2);
  } finally {
    ctx.cleanup();
  }
});

test('duplicate uploads are recorded, not re-imported, and partial duplicates count honestly', async () => {
  const ctx = await makeContext();
  try {
    const lines = [
      'Dec 28 02:14:02 web-01 sshd[912]: Failed password for svc-backup from 203.0.113.45 port 39210 ssh2',
      'Dec 28 02:14:41 web-01 sshd[915]: Failed password for svc-backup from 203.0.113.45 port 39217 ssh2',
      'Dec 28 02:20:11 web-01 sshd[950]: Accepted password for alice from 10.20.4.15 port 54812 ssh2',
    ];
    const first = await ingestText(ctx, 'auth.log', `${lines.join('\n')}\n`, { nowMs: REF_NOW });
    assert.equal(first.import.status, 'completed');
    assert.equal(first.import.imported_count, 3);

    const second = await ingestText(ctx, 'auth-copy.log', `${lines.join('\n')}\n`, { nowMs: REF_NOW });
    assert.equal(second.import.status, 'duplicate');
    assert.equal(second.import.imported_count, 0);
    assert.equal(second.import.duplicate_count, 3);
    assert.equal(second.import.malformed_count, 0);
    assert.equal(second.import.duplicate_of, first.import.id);
    assert.equal(second.import.sha256, first.import.sha256);
    assert.equal(second.import.total_records, 3);
    assert.equal(second.analysis, null, 'no analysis rerun when nothing new was imported');
    assert.equal(countRows(ctx.db, 'events'), 3);
    assert.equal(countRows(ctx.db, 'duplicate_records', 'WHERE import_id = ?', [second.import.id]), 3);
    const dupRows = ctx.db.prepare('SELECT * FROM duplicate_records WHERE import_id = ? ORDER BY line_number').all(second.import.id);
    assert.deepEqual(dupRows.map((r) => r.line_number), [1, 2, 3]);
    assert.ok(dupRows.every((r) => r.existing_event_id > 0));
    assert.match(dupRows[0].raw, /Failed password/);

    // A file with two previously seen lines and one new line imports only the new event.
    const partialContent = `${lines[0]}\n${lines[2]}\nDec 28 02:25:00 web-01 sshd[960]: Failed password for svc-backup from 203.0.113.45 port 39300 ssh2\n`;
    const third = await ingestText(ctx, 'auth-partial.log', partialContent, { nowMs: REF_NOW });
    assert.equal(third.import.status, 'completed');
    assert.equal(third.import.imported_count, 1);
    assert.equal(third.import.duplicate_count, 2);
    assert.equal(third.import.malformed_count, 0);
    assert.equal(third.import.duplicate_of, null, 'file hash is new, so this is not a whole-file duplicate');
    assert.equal(third.import.total_records, 3);
    assert.equal(countRows(ctx.db, 'events'), 4);
    assert.equal(countRows(ctx.db, 'duplicate_records', 'WHERE import_id = ?', [third.import.id]), 2);

    // Re-uploading an identical copy of the partial file is now a whole-file duplicate.
    const fourth = await ingestText(ctx, 'auth-partial-again.log', partialContent, { nowMs: REF_NOW });
    assert.equal(fourth.import.status, 'duplicate');
    assert.equal(fourth.import.duplicate_of, third.import.id);
    assert.equal(fourth.import.duplicate_count, 3);

    // Same content is distinct in another investigation.
    const inv2 = ctx.db.prepare("INSERT INTO investigations (id, name, description, status, correlation_window_minutes, created_at, updated_at) VALUES ('inv_other', 'Other', '', 'open', 30, '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')").run();
    assert.ok(inv2.changes);
    const other = await ingestText(ctx, 'auth.log', `${lines.join('\n')}\n`, { nowMs: REF_NOW, investigationId: 'inv_other' });
    assert.equal(other.import.status, 'completed');
    assert.equal(other.import.imported_count, 3);
  } finally {
    ctx.cleanup();
  }
});

test('malformed records are preserved with line numbers; all-malformed imports fail cleanly', async () => {
  const ctx = await makeContext();
  try {
    const mixed = await ingestText(ctx, 'mixed-auth.log', [
      'Dec 28 02:14:02 web-01 sshd[912]: Failed password for svc-backup from 203.0.113.45 port 39210 ssh2',
      'THIS IS GARBAGE, not syslog',
      'Dec 28 02:20:11 web-01 sshd[950]: Accepted password for svc-backup from 203.0.113.45 port 39280 ssh2',
      'Dec 99 99:99:99 web-01 sshd[951]: Broken timestamp',
    ].join('\n'), { nowMs: REF_NOW });
    assert.equal(mixed.import.status, 'completed_with_errors');
    assert.equal(mixed.import.total_records, 4);
    assert.equal(mixed.import.imported_count, 2);
    assert.equal(mixed.import.duplicate_count, 0);
    assert.equal(mixed.import.malformed_count, 2);
    assert.equal(mixed.import.error_message, null);
    assert.equal(countRows(ctx.db, 'events', 'WHERE import_id = ?', [mixed.import.id]), 2);
    const details = getImportDetails(ctx.db, mixed.import.id);
    assert.equal(details.malformed_records.length, 2);
    assert.deepEqual(details.malformed_records.map((r) => r.line_number), [2, 4]);
    assert.match(details.malformed_records[0].raw, /THIS IS GARBAGE/);
    assert.match(details.malformed_records[0].error, /syslog/i);
    assert.match(details.malformed_records[1].error, /timestamp/i);
    assert.equal(details.sources.length, 1);
    assert.equal(details.sources[0].source, 'sshd');

    // All-malformed file: nothing imported, status failed, rows preserved, evidence preserved.
    const allBad = await ingestText(ctx, 'all-bad.log', 'garbage one\ngarbage two\n', { nowMs: REF_NOW });
    assert.equal(allBad.import.status, 'failed');
    assert.equal(allBad.import.imported_count, 0);
    assert.equal(allBad.import.malformed_count, 2);
    assert.equal(allBad.import.total_records, 2);
    assert.match(allBad.import.error_message, /No usable records/);
    assert.equal(allBad.import.evidence_available, true);
    assert.equal(allBad.analysis, null);
    const badRow = ctx.db.prepare('SELECT * FROM imports WHERE id = ?').get(allBad.import.id);
    assert.ok(fs.existsSync(evidencePathFor(ctx.config, badRow)));
    const badDetails = getImportDetails(ctx.db, allBad.import.id);
    assert.equal(badDetails.malformed_records.length, 2);
    assert.deepEqual(badDetails.malformed_records.map((r) => r.line_number), [1, 2]);

    // Pagination over malformed/duplicate records.
    const page = getImportDetails(ctx.db, mixed.import.id, { limit: 1, malformedOffset: 1 });
    assert.equal(page.malformed_records.length, 1);
    assert.equal(page.malformed_records[0].line_number, 4);
    assert.equal(page.pagination.limit, 1);
    assert.equal(page.pagination.malformed_offset, 1);
  } finally {
    ctx.cleanup();
  }
});

test('malformed JSONL, CSV, XML, and EVTX records are preserved rather than silently dropped', async () => {
  const ctx = await makeContext();
  try {
    const jsonl = await ingestText(ctx, 'events.jsonl', [
      '{"timestamp":"2026-12-28T08:00:00Z","host":"h1","user":"alice","action":"login_success","outcome":"success"}',
      '{broken json',
      '{"timestamp":"nonsense","host":"h1","action":"login_failed"}',
    ].join('\n'), { nowMs: REF_NOW });
    assert.equal(jsonl.import.format, 'jsonl');
    assert.equal(jsonl.import.status, 'completed_with_errors');
    assert.equal(jsonl.import.imported_count, 1);
    assert.equal(jsonl.import.malformed_count, 2);
    const jd = getImportDetails(ctx.db, jsonl.import.id);
    assert.deepEqual(jd.malformed_records.map((r) => r.line_number), [2, 3]);

    const xml = await ingestText(ctx, 'events.xml', `<Events>
<Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-12-28T02:31:02Z"/><Computer>DC-01</Computer><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType">2</Data></EventData></Event>
<Event><System><EventID>4624</EventID></System></Event>
<Event><System><EventID>4625</EventID><TimeCreated SystemTime="2026-12-28T02:31:05Z"/></System>
</Events>`, { nowMs: REF_NOW });
    assert.equal(xml.import.format, 'windows_xml');
    assert.equal(xml.import.status, 'completed_with_errors');
    assert.equal(xml.import.imported_count, 1);
    assert.equal(xml.import.malformed_count, 2);
    const xd = getImportDetails(ctx.db, xml.import.id);
    assert.equal(xd.malformed_records.length, 2);
    assert.match(xd.malformed_records.map((r) => r.error).join(' | '), /TimeCreated|Unclosed|malformed/);

    // A file with the EVTX magic header but corrupt contents yields malformed record(s), not a crash.
    const corruptEvtx = Buffer.concat([Buffer.from('ElfFile\0', 'ascii'), Buffer.alloc(256, 0x41)]);
    const evtx = await ingestText(ctx, 'corrupt.evtx', corruptEvtx);
    assert.equal(evtx.import.format, 'windows_evtx');
    assert.ok(['failed', 'completed_with_errors'].includes(evtx.import.status));
    assert.ok(evtx.import.malformed_count >= 1);
    assert.equal(evtx.import.imported_count, 0);
    assert.equal(evtx.import.evidence_available, true);
    const ed = getImportDetails(ctx.db, evtx.import.id);
    assert.ok(ed.malformed_records.some((r) => /EVTX|Unable to parse/i.test(r.error)));
  } finally {
    ctx.cleanup();
  }
});

test('evidence storage sanitizes filenames, blocks path traversal, and cleans up unreadable inputs', async () => {
  const ctx = await makeContext();
  try {
    const content = 'Dec 28 02:14:02 web-01 sshd[912]: Failed password for svc-backup from 203.0.113.45 port 39210 ssh2\n';
    const res = await ingestText(ctx, '../../evil dir/..\\auth log (1).log', content, { nowMs: REF_NOW });
    assert.equal(res.import.status, 'completed');
    const row = ctx.db.prepare('SELECT * FROM imports WHERE id = ?').get(res.import.id);
    const evidenceFile = evidencePathFor(ctx.config, row);
    assert.ok(evidenceFile);
    const evidenceRoot = path.resolve(ctx.config.evidenceDir);
    assert.ok(path.resolve(evidenceFile).startsWith(evidenceRoot + path.sep), 'evidence must stay inside the evidence directory');
    assert.equal(path.basename(path.dirname(evidenceFile)), res.import.id);
    assert.equal(path.basename(evidenceFile), sanitizeFilename('../../evil dir/..\\auth log (1).log'));
    assert.equal(path.basename(evidenceFile), 'auth_log_1_.log');
    assert.equal(fs.existsSync(path.resolve(ctx.config.evidenceDir, '..', 'auth_log__1_.log')), false);
    assert.deepEqual(fs.readFileSync(evidenceFile), Buffer.from(content, 'utf8'));

    // evidencePathFor refuses stored paths that escape the evidence directory.
    assert.equal(evidencePathFor(ctx.config, { stored_path: path.join('..', 'loglens.db') }), null);
    assert.equal(evidencePathFor(ctx.config, { stored_path: path.join('..', '..', 'Windows', 'win.ini') }), null);
    assert.equal(evidencePathFor(ctx.config, { stored_path: path.resolve(ctx.config.evidenceDir, 'x', 'file.log') }), path.resolve(ctx.config.evidenceDir, 'x', 'file.log'));
    assert.equal(evidencePathFor(ctx.config, { stored_path: null }), null);

    // Upload validation failures do not create imports or leave temp files.
    const before = countRows(ctx.db, 'imports');
    const badName = writeFixture(path.join(ctx.dataDir, 'uploads'), 'payload.exe', 'MZ binary');
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: badName, originalName: 'payload.exe', removeSource: true }), (err) => err.code === 'UNSUPPORTED_EXTENSION');
    assert.equal(fs.existsSync(badName), false, 'removeSource deletes rejected temp uploads');
    assert.equal(countRows(ctx.db, 'imports'), before);

    // Unknown investigation.
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: 'inv_missing', sourcePath: badName, originalName: 'a.log' }), (err) => err.code === 'INVESTIGATION_NOT_FOUND' && err.status === 404);
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: path.join(ctx.dataDir, 'nope.log'), originalName: 'nope.log' }), (err) => err.code === 'FILE_UNREADABLE');
  } finally {
    ctx.cleanup();
  }
});

test('eventFingerprint is stable for identical events and changes with evidence', () => {
  const baseEvent = { timestamp: '2026-12-28T02:14:02.000Z', source_type: 'linux_auth', action: 'ssh_login_failed', outcome: 'failure', event_type: 'authentication', username: 'svc-backup', source_ip: '203.0.113.45' };
  const raw = 'Dec 28 02:14:02 web-01 sshd[912]: Failed password for svc-backup from 203.0.113.45 port 39210 ssh2';
  assert.equal(eventFingerprint(baseEvent, raw), eventFingerprint({ ...baseEvent }, raw));
  assert.notEqual(eventFingerprint(baseEvent, raw), eventFingerprint(baseEvent, `${raw} `));
  assert.notEqual(eventFingerprint(baseEvent, raw), eventFingerprint({ ...baseEvent, username: 'other' }, raw));
  assert.match(eventFingerprint(baseEvent, raw), /^[0-9a-f]{64}$/);
});

test('large log files are streamed and ingested with bounded work', async () => {
  const ctx = await makeContext();
  try {
    const lineCount = 6000;
    const lines = [];
    for (let i = 0; i < lineCount; i++) {
      const sec = i % 60;
      const min = Math.floor(i / 60) % 60;
      const hour = 1 + Math.floor(i / 3600);
      const ts = `Dec 28 ${String(hour).padStart(2, '0')}:${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
      const ip = `203.0.113.${10 + (i % 7)}`;
      const user = `user${i % 5}`;
      if (i % 10 === 9) {
        lines.push(`${ts} web-01 sshd[${1000 + i}]: Accepted password for ${user} from ${ip} port ${40000 + i} ssh2`);
      } else {
        lines.push(`${ts} web-01 sshd[${1000 + i}]: Failed password for ${user} from ${ip} port ${40000 + i} ssh2`);
      }
    }
    const started = Date.now();
    const res = await ingestText(ctx, 'large-auth.log', `${lines.join('\n')}\n`, { nowMs: REF_NOW });
    const elapsed = Date.now() - started;
    assert.equal(res.import.status, 'completed');
    assert.equal(res.import.total_records, lineCount);
    assert.equal(res.import.imported_count, lineCount);
    assert.equal(res.import.duplicate_count, 0);
    assert.equal(res.import.malformed_count, 0);
    assert.equal(countRows(ctx.db, 'events', 'WHERE investigation_id = ?', [ctx.inv.id]), lineCount);
    assert.ok(res.analysis, 'analysis should run after a large import');
    assert.ok(res.analysis.detection.findings > 0);
    assert.ok(res.analysis.correlation.links_created > 0);
    assert.ok(res.analysis.correlation.links_created <= 5000, 'correlation links are bounded');
    assert.ok(elapsed < 30000, `large import took too long: ${elapsed} ms`);

    // Re-importing the same large file must be detected as a duplicate without re-inserting events.
    const dup = await ingestText(ctx, 'large-auth-copy.log', `${lines.join('\n')}\n`, { nowMs: REF_NOW });
    assert.equal(dup.import.status, 'duplicate');
    assert.equal(dup.import.imported_count, 0);
    assert.equal(dup.import.duplicate_count, lineCount);
    assert.equal(countRows(ctx.db, 'events', 'WHERE investigation_id = ?', [ctx.inv.id]), lineCount);
  } finally {
    ctx.cleanup();
  }
});

test('ingestFile respects the configured upload size limit and empty files', async () => {
  const ctx = await makeContext();
  try {
    const big = writeFixture(path.join(ctx.dataDir, '_fixtures'), 'big.log.txt', 'Dec 28 02:14:02 web-01 sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2\n'.repeat(50));
    ctx.config.maxUploadBytes = 100;
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: big, originalName: 'big.log', removeSource: false }), (err) => err.code === 'FILE_TOO_LARGE' && err.status === 413);
    assert.equal(fs.existsSync(big), true, 'source retained when removeSource is false');
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: big, originalName: 'big.log', removeSource: true }), (err) => err.code === 'FILE_TOO_LARGE');
    assert.equal(fs.existsSync(big), false, 'oversized temp upload removed');
    ctx.config.maxUploadBytes = 10 * 1024 * 1024;
    const empty = writeFixture(path.join(ctx.dataDir, '_fixtures'), 'empty.log', '');
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: empty, originalName: 'empty.log' }), (err) => err.code === 'EMPTY_FILE' && err.status === 422);
    // Extension checks use the client-supplied display name, not the temp file name.
    const exe = writeFixture(path.join(ctx.dataDir, '_fixtures'), 'upload.tmp', 'MZ');
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: exe, originalName: 'payload.exe' }), (err) => err.code === 'UNSUPPORTED_EXTENSION');
    const binary = writeFixture(path.join(ctx.dataDir, '_fixtures'), 'bin.log', Buffer.from([0x44, 0x65, 0x63, 0x00, 0x01, 0x02, 0x03, 0x04]));
    await assert.rejects(() => ingestFile(ctx.db, ctx.config, { investigationId: ctx.inv.id, sourcePath: binary, originalName: 'bin.log' }), (err) => err.code === 'BINARY_FILE' && err.status === 422);
    assert.equal(countRows(ctx.db, 'imports'), 0);
  } finally {
    ctx.cleanup();
  }
});
