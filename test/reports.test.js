import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { makeContext, ingestText, addInvestigation, countRows } from './helpers.js';
import {
  escapeHtml, buildReport, renderReportHtml, createReport, getReport, getReportMeta, listReports,
  reportFilename, MAX_REPORT_EVENTS, REPORT_SCOPES,
} from '../src/reports/generate.js';
import {
  createNoteService, deleteInvestigationService, updateDetectionStatusService,
} from '../src/services.js';
import { priorityFrom } from '../src/util.js';

const REF_NOW = Date.parse('2026-12-30T23:59:00.000Z');

// Six failed SSH logins followed by one success for the same account and source: this reliably
// produces exactly two findings (brute force + success after failures) on the sample lines below.
const AUTH_LINES = [
  ...Array.from({ length: 6 }, (_, i) => `Dec 28 02:14:${String(10 + i * 5).padStart(2, '0')} web-01 sshd[9${i}]: Failed password for svc-backup from 203.0.113.45 port ${39210 + i} ssh2`),
  'Dec 28 02:16:00 web-01 sshd[950]: Accepted password for svc-backup from 203.0.113.45 port 39280 ssh2',
];
const AUTH_LOG = `${AUTH_LINES.join('\n')}\n`;

// A harmless JSON log event whose fields deliberately contain markup and quotes. Nothing in the
// detection rules should fire on it, so it serves purely as hostile text for escaping checks.
const XSS_EVENT = {
  timestamp: '2026-12-28T03:00:00Z',
  hostname: '<img src=x onerror=alert(1)>',
  username: '<script>alert("u")</script>',
  action: 'login_success',
  event_type: 'authentication',
  outcome: 'success',
  source_ip: '10.20.9.9',
  message: '<b>bold</b> & "double" \'single\'',
};
const XSS_RAW = JSON.stringify(XSS_EVENT);

const EVIL_TITLE = '<script>alert("title")</script> & <img src=x onerror=alert(1)>';

async function makeFixture() {
  const ctx = await makeContext({ now: '2026-12-30T12:00:00.000Z' });
  const auth = await ingestText(ctx, 'auth.log', AUTH_LOG, { nowMs: REF_NOW });
  assert.equal(auth.import.imported_count, 7);
  const json = await ingestText(ctx, 'browser.jsonl', `${XSS_RAW}\n`, { nowMs: REF_NOW });
  assert.equal(json.import.imported_count, 1);
  assert.equal(json.import.malformed_count, 0);

  const detections = ctx.db.prepare('SELECT * FROM detections WHERE investigation_id = ? ORDER BY rule_id').all(ctx.inv.id)
    .map((r) => ({ ...r }));
  const brute = detections.find((d) => d.rule_id === 'auth-bruteforce');
  const success = detections.find((d) => d.rule_id === 'auth-success-after-failures');
  assert.ok(brute && success, 'fixture must produce the two authentication findings');

  const events = ctx.db.prepare('SELECT * FROM events WHERE investigation_id = ? ORDER BY ts_ms, id').all(ctx.inv.id)
    .map((r) => ({ ...r }));
  const jsonEvent = events.find((e) => e.source_type === 'json');
  const successEvent = events.find((e) => e.action === 'ssh_login_success');
  const firstFailure = events.find((e) => e.action === 'ssh_login_failed');
  assert.equal(events.length, 8);
  assert.ok(jsonEvent && successEvent && firstFailure);

  const notes = {
    investigation: createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: 'Investigation-wide note: verify change ticket CHG-1042 before escalating.', author: 'Jordan Reyes',
    }),
    bruteDetection: createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: 'Detection note for brute force: network team confirmed 203.0.113.45 is not a scanner.', author: 'Sam', detection_id: brute.id,
    }),
    successEvent: createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: 'Success event note: session reviewed, credentials reset.', author: 'Sam', event_id: successEvent.id,
    }),
    firstFailure: createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: 'Failure event note: first failed attempt in the cluster.', author: 'Sam', event_id: firstFailure.id,
    }),
    unrelated: createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: 'Unrelated note on the harmless JSON event.', author: 'Sam', event_id: jsonEvent.id,
    }),
  };

  return { ctx, brute, success, events, jsonEvent, successEvent, firstFailure, notes };
}

function bodySet(notes) {
  return new Set(notes.map((n) => n.body));
}

// ---------------------------------------------------------------------------
// Escaping helper
// ---------------------------------------------------------------------------

test('escapeHtml neutralises all HTML-significant characters and handles empty values', () => {
  assert.equal(
    escapeHtml('<a href="x" onclick=\'y\'>&</a>'),
    '&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;&lt;/a&gt;',
  );
  assert.equal(escapeHtml('plain text'), 'plain text');
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(undefined), '');
  assert.equal(escapeHtml(0), '0');
  assert.equal(escapeHtml(false), 'false');
  assert.equal(escapeHtml('<script>alert(1)</script>'), '&lt;script&gt;alert(1)&lt;/script&gt;');
  // Ampersands are escaped first so existing entities are not double-decoded by browsers.
  assert.equal(escapeHtml('&lt;'), '&amp;lt;');
  // Single pass: the output contains no raw angle brackets.
  assert.equal(/[<>"']/.test(escapeHtml('<>"\'')), false);
});

// ---------------------------------------------------------------------------
// buildReport: investigation scope
// ---------------------------------------------------------------------------

test('buildReport for an investigation includes summary, findings, timeline, evidence and notes', async () => {
  const { ctx, brute, success, events, jsonEvent, successEvent, firstFailure, notes } = await makeFixture();
  try {
    const report = buildReport(ctx.db, ctx.config, ctx.inv.id);

    assert.equal(report.schema, 'loglens.report/v1');
    assert.match(report.id, /^rpt_[0-9a-f-]{36}$/);
    assert.equal(report.scope, 'investigation');
    assert.equal(report.title, 'Investigation report: Test Investigation');
    assert.equal(report.generated_by, 'Analyst');
    assert.equal(report.generated_at, '2026-12-30T12:00:00.000Z');
    assert.ok(Array.isArray(REPORT_SCOPES) && REPORT_SCOPES.includes('investigation') && REPORT_SCOPES.includes('detection'));

    // Evidence vs. conclusions framing is explicit in the machine-readable report.
    assert.match(report.evidence_vs_conclusions.evidence, /preserved byte-for-byte/);
    assert.match(report.evidence_vs_conclusions.evidence, /verbatim raw records/);
    assert.match(report.evidence_vs_conclusions.conclusions, /heuristic leads, not confirmed facts/);
    assert.match(report.evidence_vs_conclusions.conclusions, /Only an analyst can confirm/);

    // Investigation metadata.
    assert.equal(report.investigation.id, ctx.inv.id);
    assert.equal(report.investigation.name, 'Test Investigation');
    assert.equal(report.investigation.status, 'open');
    assert.equal(report.investigation.correlation_window_minutes, 30);

    // Summary counts.
    const s = report.summary;
    assert.equal(s.event_count, 8);
    assert.equal(s.detection_count, 2);
    assert.equal(s.active_detection_count, 2);
    assert.equal(s.confirmed_detection_count, 0);
    assert.equal(s.false_positive_count, 0);
    assert.equal(s.import_count, 2);
    assert.deepEqual(s.detection_severity, { critical: 0, high: 1, medium: 1, low: 0, info: 0 });
    assert.deepEqual(s.detection_status, { open: 2, investigating: 0, confirmed: 0, false_positive: 0, closed: 0 });
    assert.deepEqual(
      s.detections_by_rule.slice().sort((a, b) => a.rule_id.localeCompare(b.rule_id)),
      [{ rule_id: 'auth-bruteforce', count: 1 }, { rule_id: 'auth-success-after-failures', count: 1 }],
    );
    assert.equal(Object.values(s.event_severity).reduce((a, b) => a + b, 0), 8, 'event severity counts sum to the event total');
    assert.ok(s.event_severity.medium >= 1, 'failed logins carry medium severity');
    assert.equal(s.imports.length, 2);
    assert.deepEqual(s.imports.map((i) => i.filename), ['auth.log', 'browser.jsonl']);
    assert.equal(s.imports[0].imported_count, 7);
    assert.equal(s.imports[1].imported_count, 1);

    // Summary text separates facts, automated findings, and caveats.
    assert.match(s.summary_text, /covers investigation "Test Investigation" and 8 normalized event\(s\) from 2 import\(s\)/);
    assert.match(s.summary_text, /LogLens generated 2 automated detection finding\(s\): 2 currently active, 1 rated high or critical, 0 marked confirmed by an analyst, and 0 marked false positive/);
    assert.match(s.summary_text, /Highest-priority automated leads: "Successful login for 'svc-backup' after 6 failures from 203\.0\.113\.45"/);
    assert.match(s.summary_text, /They are not confirmed security incidents unless an analyst has explicitly triaged and confirmed them/);

    // Top findings are ordered by priority score.
    assert.equal(s.top_findings.length, 2);
    assert.equal(s.top_findings[0].title, "Successful login for 'svc-backup' after 6 failures from 203.0.113.45");
    assert.equal(s.top_findings[0].priority_label, 'P1 – Critical');
    assert.equal(s.top_findings[0].confidence, 89);
    assert.equal(s.top_findings[1].title, "Repeated failed logins for 'svc-backup' from 203.0.113.45");
    assert.equal(s.top_findings[1].priority_label, 'P3 – Medium');

    // Detection findings in scope.
    assert.equal(report.detections.length, 2);
    const [top, second] = report.detections;
    assert.equal(top.id, success.id);
    assert.equal(second.id, brute.id);
    assert.equal(top.rule_id, 'auth-success-after-failures');
    assert.equal(top.severity, 'high');
    assert.equal(top.confidence, 89);
    assert.equal(top.confidence_label, 'High');
    assert.equal(top.priority_score, priorityFrom('high', 89).score);
    assert.equal(top.priority_label, priorityFrom('high', 89).label);
    assert.equal(top.status, 'open');
    assert.equal(top.event_count, 7);
    assert.equal(top.evidence_event_ids.length, 7);
    assert.ok(top.evidence_event_ids.includes(successEvent.id));
    assert.equal(top.first_seen, '2026-12-28T02:14:10.000Z');
    assert.equal(top.last_seen, '2026-12-28T02:16:00.000Z');
    assert.deepEqual(top.entities.usernames, ['svc-backup']);
    assert.deepEqual(top.entities.ips, ['203.0.113.45']);
    assert.match(top.explanation, /Treat it as an investigation lead, not a confirmed compromise/);
    assert.ok(top.description.length > 40);
    assert.ok(top.evidence_summary.length > 10);
    assert.equal(second.severity, 'medium');
    assert.equal(second.confidence, 79);
    assert.equal(second.confidence_label, 'Moderate');
    assert.equal(second.event_count, 6);
    assert.equal(second.evidence_event_ids.length, 6);
    assert.equal(second.evidence_event_ids.includes(successEvent.id), false, 'the successful login is not brute-force evidence');

    // Timeline is chronological and cross-links events and findings.
    assert.equal(report.timeline.length, 8);
    assert.deepEqual(report.timeline.map((t) => t.event_id), events.map((e) => e.id));
    for (let i = 1; i < report.timeline.length; i++) assert.ok(report.timeline[i].ts_ms >= report.timeline[i - 1].ts_ms);
    const successTl = report.timeline.find((t) => t.event_id === successEvent.id);
    assert.deepEqual(successTl.detections.map((d) => d.id), [success.id]);
    assert.equal(successTl.summary, successEvent.message);
    const failureTl = report.timeline.find((t) => t.event_id === firstFailure.id);
    assert.deepEqual(failureTl.detections.map((d) => d.id).sort((a, b) => a - b), [brute.id, success.id].sort((a, b) => a - b));
    assert.equal(failureTl.username, 'svc-backup');
    assert.equal(failureTl.source_ip, '203.0.113.45');
    const jsonTl = report.timeline.find((t) => t.event_id === jsonEvent.id);
    assert.deepEqual(jsonTl.detections, []);
    assert.equal(jsonTl.summary, XSS_EVENT.message);

    // Raw evidence records are preserved verbatim alongside normalized fields.
    assert.equal(report.events.length, 8);
    assert.deepEqual(report.events.map((e) => e.id), events.map((e) => e.id));
    const jsonEvidence = report.events.find((e) => e.id === jsonEvent.id);
    assert.equal(jsonEvidence.raw, XSS_RAW, 'raw JSON record preserved byte-for-byte');
    assert.equal(jsonEvidence.timestamp, '2026-12-28T03:00:00.000Z');
    assert.equal(jsonEvidence.hostname, XSS_EVENT.hostname);
    assert.equal(jsonEvidence.username, XSS_EVENT.username);
    assert.equal(jsonEvidence.message, XSS_EVENT.message);
    assert.equal(jsonEvidence.review_status, 'unreviewed');
    assert.equal(typeof jsonEvidence.fields, 'object');
    assert.equal(typeof jsonEvidence.line_number, 'number');
    assert.deepEqual(jsonEvidence.detections, []);
    const authEvidence = report.events.find((e) => e.id === successEvent.id);
    assert.equal(authEvidence.raw, 'Dec 28 02:16:00 web-01 sshd[950]: Accepted password for svc-backup from 203.0.113.45 port 39280 ssh2');
    assert.equal(authEvidence.source_type, 'linux_auth');
    assert.equal(authEvidence.source, 'sshd');
    assert.equal(authEvidence.line_number, 7);
    assert.equal(authEvidence.action, 'ssh_login_success');
    assert.equal(authEvidence.outcome, 'success');
    assert.equal(authEvidence.event_type, 'authentication');
    assert.ok(authEvidence.detections.some((d) => d.id === success.id));
    assert.equal(authEvidence.timestamp_raw, 'Dec 28 02:16:00');

    // Analyst notes: all five notes appear, linked to their event / detection where relevant.
    assert.equal(report.notes.length, 5);
    assert.deepEqual(bodySet(report.notes), bodySet(Object.values(notes)));
    const detectionNote = report.notes.find((n) => n.id === notes.bruteDetection.id);
    assert.equal(detectionNote.detection_title, brute.title);
    assert.equal(detectionNote.event_summary, null);
    assert.equal(detectionNote.author, 'Sam');
    const eventNote = report.notes.find((n) => n.id === notes.successEvent.id);
    assert.match(eventNote.event_summary, /^2026-12-28T02:16:00\.000Z ssh_login_success$/);
    assert.equal(eventNote.event_summary, `${successEvent.timestamp} ssh_login_success`);
    assert.equal(eventNote.detection_title, null);
    const invNote = report.notes.find((n) => n.id === notes.investigation.id);
    assert.equal(invNote.event_id, null);
    assert.equal(invNote.detection_id, null);

    // Limits and truncation metadata.
    assert.deepEqual(report.limitations, { events_truncated: false, events_total: 8, events_included: 8, note: null });
  } finally {
    ctx.cleanup();
  }
});

// ---------------------------------------------------------------------------
// buildReport: detection scope
// ---------------------------------------------------------------------------

test('buildReport for a detection scope narrows events and notes to that finding and its evidence', async () => {
  const { ctx, brute, success, events, jsonEvent, successEvent, firstFailure, notes } = await makeFixture();
  try {
    const bruteReport = buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: brute.id });
    assert.equal(bruteReport.scope, 'detection');
    assert.equal(bruteReport.title, `Detection report: ${brute.title}`);
    assert.equal(bruteReport.events.length, 6);
    assert.ok(bruteReport.events.every((e) => e.action === 'ssh_login_failed' && e.outcome === 'failure'));
    assert.ok(bruteReport.events.every((e) => e.username === 'svc-backup' && e.source_ip === '203.0.113.45'));
    assert.equal(bruteReport.events.some((e) => e.id === successEvent.id), false);
    assert.equal(bruteReport.events.some((e) => e.id === jsonEvent.id), false);
    assert.deepEqual(bruteReport.timeline.map((t) => t.event_id), bruteReport.events.map((e) => e.id));
    assert.deepEqual(bruteReport.events.map((e) => e.raw), AUTH_LINES.slice(0, 6), 'each failure line is preserved verbatim');
    assert.ok(bruteReport.timeline.every((t) => t.detections.length === 1 && t.detections[0].id === brute.id));

    // Only one finding in scope; summary reflects the narrower scope.
    assert.equal(bruteReport.detections.length, 1);
    assert.equal(bruteReport.detections[0].id, brute.id);
    assert.deepEqual(bruteReport.detections[0].evidence_event_ids, bruteReport.events.map((e) => e.id));
    const s = bruteReport.summary;
    assert.equal(s.event_count, 6);
    assert.equal(s.detection_count, 1);
    assert.equal(s.active_detection_count, 1);
    assert.deepEqual(s.detection_severity, { critical: 0, high: 0, medium: 1, low: 0, info: 0 });
    assert.equal(s.top_findings.length, 1);
    assert.match(s.summary_text, /and 6 normalized event\(s\) from 2 import\(s\)/);
    assert.match(s.summary_text, /1 automated detection finding\(s\): 1 currently active, 0 rated high or critical/);
    assert.equal(bruteReport.limitations.events_total, 6);
    assert.equal(bruteReport.limitations.events_included, 6);
    assert.equal(bruteReport.limitations.events_truncated, false);

    // Notes in scope: the detection's own note plus notes on its evidence events only.
    assert.deepEqual(
      bodySet(bruteReport.notes),
      new Set([notes.bruteDetection.body, notes.firstFailure.body]),
    );
    const bruteDetectionNote = bruteReport.notes.find((n) => n.id === notes.bruteDetection.id);
    assert.equal(bruteDetectionNote.detection_title, brute.title);
    const bruteFailureNote = bruteReport.notes.find((n) => n.id === notes.firstFailure.id);
    assert.equal(bruteFailureNote.event_summary, `${firstFailure.timestamp} ssh_login_failed`);
    assert.equal(bruteFailureNote.detection_title, null);

    // The success-after-failures report covers all seven auth events, including the success event.
    const successReport = buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: success.id });
    assert.equal(successReport.events.length, 7);
    assert.equal(successReport.events.some((e) => e.id === successEvent.id), true);
    assert.equal(successReport.events.some((e) => e.id === jsonEvent.id), false);
    assert.equal(successReport.summary.event_count, 7);
    assert.equal(successReport.detections.length, 1);
    assert.deepEqual(successReport.detections[0].evidence_event_ids, successReport.events.map((e) => e.id));
    const successEventTtl = successReport.timeline.find((t) => t.event_id === successEvent.id);
    assert.equal(successEventTtl.detections.length, 1);
    assert.equal(successEventTtl.detections[0].id, success.id);
    // First failure event carries a note and is evidence in both findings; success event has its own note.
    assert.deepEqual(
      bodySet(successReport.notes),
      new Set([notes.successEvent.body, notes.firstFailure.body]),
    );
    assert.equal(successReport.notes.some((n) => n.id === notes.investigation.id), false);
    assert.equal(successReport.notes.some((n) => n.id === notes.unrelated.id), false);
    assert.equal(successReport.notes.some((n) => n.id === notes.bruteDetection.id), false);

    // Unknown scope names fall back to a full investigation report instead of failing or leaking data.
    const fallback = buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'nonsense' });
    assert.equal(fallback.scope, 'investigation');
    assert.equal(fallback.events.length, 8);
    assert.equal(fallback.notes.length, 5);
  } finally {
    ctx.cleanup();
  }
});

test('buildReport normalises title and author options and reflects triage status in the summary', async () => {
  const { ctx, brute } = await makeFixture();
  try {
    // Custom title is trimmed and capped at 200 characters; blank falls back to the default.
    const custom = buildReport(ctx.db, ctx.config, ctx.inv.id, { title: '  Quarterly review  ', generatedBy: '  Jordan Reyes  ' });
    assert.equal(custom.title, 'Quarterly review');
    assert.equal(custom.generated_by, 'Jordan Reyes');
    const longTitle = buildReport(ctx.db, ctx.config, ctx.inv.id, { title: `  ${'T'.repeat(250)}  ` });
    assert.equal(longTitle.title.length, 200);
    assert.equal(longTitle.title, 'T'.repeat(200));
    const blank = buildReport(ctx.db, ctx.config, ctx.inv.id, { title: '   ', generatedBy: '   ' });
    assert.equal(blank.title, 'Investigation report: Test Investigation');
    assert.equal(blank.generated_by, 'Analyst');
    const longAuthor = buildReport(ctx.db, ctx.config, ctx.inv.id, { generatedBy: 'A'.repeat(100) });
    assert.equal(longAuthor.generated_by, 'A'.repeat(80));

    // Detection scope with an explicit title keeps the custom title and trims the author.
    const detection = buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: brute.id, title: '  Focused review  ', generatedBy: ' Sam ' });
    assert.equal(detection.title, 'Focused review');
    assert.equal(detection.generated_by, 'Sam');

    // Triage status flows into counts and the summary text.
    updateDetectionStatusService(ctx.db, ctx.config, brute.id, { status: 'false_positive' });
    const triaged = buildReport(ctx.db, ctx.config, ctx.inv.id);
    assert.equal(triaged.summary.active_detection_count, 1);
    assert.equal(triaged.summary.false_positive_count, 1);
    assert.deepEqual(triaged.summary.detection_status, { open: 1, investigating: 0, confirmed: 0, false_positive: 1, closed: 0 });
    assert.match(triaged.summary.summary_text, /1 currently active, 1 rated high or critical, 0 marked confirmed by an analyst, and 1 marked false positive/);
    assert.equal(triaged.detections.find((d) => d.id === brute.id).status, 'false_positive');

    const confirmed = updateDetectionStatusService(ctx.db, ctx.config, triaged.detections.find((d) => d.rule_id === 'auth-success-after-failures').id, { status: 'confirmed' });
    const afterConfirm = buildReport(ctx.db, ctx.config, ctx.inv.id);
    assert.equal(afterConfirm.summary.confirmed_detection_count, 1);
    assert.equal(afterConfirm.summary.active_detection_count, 1, 'confirmed findings are still active, false positives are not');
    assert.match(afterConfirm.summary.summary_text, /1 currently active, 1 rated high or critical, 1 marked confirmed by an analyst, and 1 marked false positive/);
    assert.equal(afterConfirm.detections.find((d) => d.id === confirmed.detection.id).status, 'confirmed');
  } finally {
    ctx.cleanup();
  }
});

test('buildReport rejects missing investigations, missing detections, and detections from other investigations', async () => {
  const { ctx, brute } = await makeFixture();
  try {
    const expectError = (fn, status, code) => assert.throws(fn, (err) => {
      assert.equal(err.status, status);
      assert.equal(err.code, code);
      return true;
    });

    expectError(() => buildReport(ctx.db, ctx.config, 'inv_missing'), 404, 'INVESTIGATION_NOT_FOUND');
    expectError(() => buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection' }), 400, 'DETECTION_REQUIRED');
    expectError(() => buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: 'abc' }), 400, 'DETECTION_REQUIRED');
    expectError(() => buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: 0 }), 400, 'DETECTION_REQUIRED');
    expectError(() => buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: 999999 }), 404, 'DETECTION_NOT_FOUND');

    // A detection that exists in a different investigation must not be reportable from this one.
    const other = addInvestigation(ctx, 'Other investigation');
    const otherIngest = await ingestText({ ...ctx, inv: other }, 'auth.log', AUTH_LOG, { nowMs: REF_NOW });
    assert.equal(otherIngest.import.imported_count, 7);
    const otherDetection = ctx.db.prepare('SELECT id FROM detections WHERE investigation_id = ? LIMIT 1').get(other.id);
    assert.ok(otherDetection);
    expectError(() => buildReport(ctx.db, ctx.config, ctx.inv.id, { scope: 'detection', detectionId: otherDetection.id }), 404, 'DETECTION_NOT_FOUND');
    // ...while the same detection is valid from its own investigation.
    const ok = buildReport(ctx.db, ctx.config, other.id, { scope: 'detection', detectionId: otherDetection.id });
    assert.equal(ok.investigation.id, other.id);
    assert.equal(ok.detections.length, 1);
    // The original investigation's finding is unaffected by the other investigation's report.
    assert.equal(brute.investigation_id, ctx.inv.id);
  } finally {
    ctx.cleanup();
  }
});

// ---------------------------------------------------------------------------
// renderReportHtml
// ---------------------------------------------------------------------------

test('renderReportHtml produces a self-contained, script-free document that escapes every untrusted field', async () => {
  const { ctx, brute, success, events, jsonEvent, successEvent, notes } = await makeFixture();
  try {
    const evilAuthor = '"><svg onload=alert(1)>';
    const evilBody = "</div><script>alert('note')</script>";
    const evilDetectionNote = createNoteService(ctx.db, ctx.config, ctx.inv.id, {
      body: evilBody, author: evilAuthor, detection_id: brute.id,
    });
    assert.equal(evilDetectionNote.author, evilAuthor);

    const report = buildReport(ctx.db, ctx.config, ctx.inv.id, {
      title: EVIL_TITLE,
      generatedBy: '<img src=x onerror=alert(9)>',
    });
    const html = renderReportHtml(report);

    assert.ok(html.startsWith('<!DOCTYPE html>'));
    assert.ok(html.includes('<html lang="en">'));
    assert.ok(html.includes('<meta charset="utf-8">'));
    assert.ok(html.includes('<meta name="referrer" content="no-referrer">'));
    assert.ok(html.endsWith('</html>'));

    // No executable content of any kind.
    assert.equal(/<script/i.test(html), false, 'report HTML must never contain a script element');
    assert.equal(/<\/script/i.test(html), false);
    assert.equal(/<img\b/i.test(html), false, 'no image element may be injected');
    assert.equal(/<svg\b/i.test(html), false, 'no SVG element may be injected');
    assert.equal(/<iframe\b/i.test(html), false);
    assert.equal(/<object\b|<embed\b|<link\b|<base\b|<form\b/i.test(html), false);
    assert.equal(/\sjavascript:/i.test(html), false);
    // The only event-handler-looking text is inside escaped payload strings, never as an attribute.
    assert.equal(/<[^>]*\son[a-z]+\s*=/i.test(html), false, 'no element may carry an inline event handler');
    // The style block is the only <style> and contains no url()/expression()/import.
    assert.equal((html.match(/<style>/g) || []).length, 1);
    assert.equal(/url\s*\(|expression\s*\(|@import/i.test(html.match(/<style>[\s\S]*?<\/style>/)[0]), false);

    // Hostile strings appear only in escaped form.
    const escapedTitle = '&lt;script&gt;alert(&quot;title&quot;)&lt;/script&gt; &amp; &lt;img src=x onerror=alert(1)&gt;';
    assert.ok(html.includes(`<title>${escapedTitle} — LogLens Report</title>`));
    assert.ok(html.includes(`<h1>${escapedTitle}</h1>`));
    assert.ok(html.includes('&lt;img src=x onerror=alert(9)&gt;'), 'generated_by is escaped');
    assert.ok(html.includes('&quot;&gt;&lt;svg onload=alert(1)&gt;'), 'note author is escaped');
    assert.ok(html.includes('&lt;/div&gt;&lt;script&gt;alert(&#39;note&#39;)&lt;/script&gt;'), 'note body is escaped');
    // Escaped forms of the hostile raw JSON fields.
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;u&quot;)&lt;/script&gt;'));
    assert.ok(html.includes('&lt;b&gt;bold&lt;/b&gt; &amp; &quot;double&quot; &#39;single&#39;'));
    // The verbatim raw record with the JSON-escaped quotes.
    const escapedRaw = escapeHtml(XSS_RAW);
    assert.ok(html.includes(`<pre class="raw">${escapedRaw}</pre>`), 'raw record is embedded verbatim (escaped) inside <pre>');
    assert.ok(html.includes('&lt;script&gt;alert(\\&quot;u\\&quot;)&lt;/script&gt;'));

    // Required report sections and framing.
    for (const id of ['summary', 'findings', 'timeline', 'events', 'notes', 'methodology']) {
      assert.ok(html.includes(`<section id="${id}">`), `section #${id} present`);
    }
    assert.ok(html.includes('Evidence vs. conclusions:'));
    assert.ok(html.includes('1. Summary'));
    assert.ok(html.includes('2. Automated findings and explanations'));
    assert.ok(html.includes('This section contains <strong>automated conclusions</strong>'));
    assert.ok(html.includes('3. Timeline'));
    assert.ok(html.includes('4. Raw log evidence'));
    assert.ok(html.includes('5. Analyst notes'));
    assert.ok(html.includes('6. Methodology, sources, and limitations'));
    assert.ok(html.includes('Automated explanation (not a confirmed conclusion):'));
    assert.ok(html.includes('Verbatim raw log record'));
    assert.ok(html.includes('Supporting raw evidence:'));

    // Summary statistics rendered as text.
    assert.ok(html.includes('<div class="num">8</div><div class="lbl">Normalized events in scope</div>'));
    assert.ok(html.includes('<div class="num">2</div><div class="lbl">Automated findings (2 active)</div>'));
    assert.ok(html.includes('This report covers investigation'));
    assert.ok(html.includes('LogLens is an educational and lab-oriented analysis tool'));

    // Anchors link findings, timeline, and raw evidence together.
    assert.ok(html.includes(`id="detection-${brute.id}"`));
    assert.ok(html.includes(`id="detection-${success.id}"`));
    assert.ok(html.includes(`id="event-${successEvent.id}"`));
    assert.ok(html.includes(`id="event-${jsonEvent.id}"`));
    assert.ok(html.includes(`href="#event-${firstEventIdOf(report, brute.id)}"`), 'findings link to supporting raw evidence');
    assert.ok(html.includes(`href="#detection-${brute.id}"`), 'timeline events link back to findings');
    // Every raw evidence record is present.
    for (const raw of AUTH_LINES) assert.ok(html.includes(escapeHtml(raw)));
    for (const e of events) assert.ok(html.includes(`id="event-${e.id}"`));
    // Notes: evil note rendered escaped in the notes section; all notes counted.
    assert.ok(html.includes('note-body">&lt;/div&gt;&lt;script&gt;'));
    assert.equal((html.match(/<article class="card note">/g) || []).length, 6);
    // No truncation warning when everything fits.
    assert.equal(html.includes('Only the first 5000 events'), false);
    // Self-contained: no external references.
    assert.equal(/(?:src|href)\s*=\s*["']https?:/i.test(html), false, 'no external resources');
    assert.ok(notes);
  } finally {
    ctx.cleanup();
  }
});

function firstEventIdOf(report, detectionId) {
  return report.detections.find((d) => d.id === detectionId).evidence_event_ids[0];
}

test('renderReportHtml handles empty investigations and detection-scope reports without evidence links', async () => {
  const ctx = await makeContext();
  try {
    // Empty investigation renders cleanly with explicit empty states.
    const empty = buildReport(ctx.db, ctx.config, ctx.inv.id);
    const emptyHtml = renderReportHtml(empty);
    assert.equal(/<script/i.test(emptyHtml), false);
    assert.ok(emptyHtml.includes('LogLens generated no automated detection findings for the events in scope.'));
    assert.ok(emptyHtml.includes('No automated findings were generated for the events in scope.'));
    assert.ok(emptyHtml.includes('No events in scope.'));
    assert.ok(emptyHtml.includes('No analyst notes were recorded for this scope.'));
    assert.ok(emptyHtml.includes('<div class="num">0</div><div class="lbl">Normalized events in scope</div>'));
    assert.ok(emptyHtml.includes('<p class="muted">No findings.</p>'));
    assert.ok(emptyHtml.includes('<p class="muted">No events.</p>'));
    assert.ok(emptyHtml.includes('No imports recorded.'));

    // Detection-scope rendering: no "Supporting raw evidence" links, only the evidence in scope.
    const { ctx: ctx2, brute, success, events, jsonEvent } = await makeFixture();
    try {
      const bruteReport = buildReport(ctx2.db, ctx2.config, ctx2.inv.id, { scope: 'detection', detectionId: brute.id });
      const bruteHtml = renderReportHtml(bruteReport);
      assert.equal(/<script/i.test(bruteHtml), false);
      assert.ok(bruteHtml.includes('Detection finding report'));
      assert.ok(bruteHtml.includes('Automated explanation (not a confirmed conclusion):'));
      assert.equal(bruteHtml.includes('Supporting raw evidence:'), false, 'detection reports omit evidence link lists');
      for (const e of events) {
        // Only the six failure events belong in the brute-force detection report.
        const inScope = e.action === 'ssh_login_failed';
        assert.equal(bruteHtml.includes(`id="event-${e.id}"`), inScope, `event ${e.id} presence matches scope`);
        assert.equal(bruteHtml.includes(`href="#event-${e.id}"`), inScope, `timeline link for event ${e.id} matches scope`);
      }
      assert.equal(bruteHtml.includes('No analyst notes were recorded for this scope.'), false);
      assert.ok(bruteHtml.includes('Detection note for brute force'), 'detection-scoped notes are rendered');
      assert.ok(bruteHtml.includes('Failure event note: first failed attempt'));
      assert.equal(bruteHtml.includes('Investigation-wide note'), false, 'investigation-wide notes are excluded');
      assert.equal(bruteHtml.includes('Unrelated note on the harmless JSON event'), false, 'notes on events outside scope are excluded');
      assert.ok(bruteHtml.includes('href="#event-'), true, 'timeline still links to the raw evidence records in scope');

      const successReport = buildReport(ctx2.db, ctx2.config, ctx2.inv.id, { scope: 'detection', detectionId: success.id });
      const successHtml = renderReportHtml(successReport);
      assert.equal(successHtml.includes('Supporting raw evidence:'), false);
      assert.equal(successHtml.includes(`id="event-${jsonEvent.id}"`), false);
      assert.ok(successHtml.includes('Successful login for'));
    } finally {
      ctx2.cleanup();
    }
  } finally {
    ctx.cleanup();
  }
});

// ---------------------------------------------------------------------------
// createReport / getReport / listReports / reportFilename
// ---------------------------------------------------------------------------

test('createReport stores metadata, JSON, and HTML in the database and mirrors them to disk', async () => {
  const { ctx, brute, success } = await makeFixture();
  try {
    ctx.config.now = '2026-12-30T10:00:00.000Z';
    const created = createReport(ctx.db, ctx.config, ctx.inv.id, { generatedBy: 'Jordan' });
    const report = created.report;
    assert.equal(created.meta.id, report.id);
    assert.equal(created.meta.investigation_id, ctx.inv.id);
    assert.equal(created.meta.detection_id, null);
    assert.equal(created.meta.title, 'Investigation report: Test Investigation');
    assert.equal(created.meta.scope, 'investigation');
    assert.equal(created.meta.severity, null);
    assert.equal(created.meta.summary, report.summary.summary_text);
    assert.equal(created.meta.created_at, '2026-12-30T10:00:00.000Z');
    assert.equal(created.meta.created_by, 'Jordan');
    assert.equal(report.generated_at, '2026-12-30T10:00:00.000Z');
    assert.deepEqual(Object.keys(created.meta).sort(), [
      'created_at', 'created_by', 'detection_id', 'id', 'investigation_id', 'scope', 'severity', 'summary', 'title',
    ].sort());

    // Files on disk mirror the stored report.
    const jsonFile = path.join(ctx.config.reportsDir, `${report.id}.json`);
    const htmlFile = path.join(ctx.config.reportsDir, `${report.id}.html`);
    assert.equal(fs.existsSync(jsonFile), true);
    assert.equal(fs.existsSync(htmlFile), true);
    assert.deepEqual(JSON.parse(fs.readFileSync(jsonFile, 'utf8')), report);
    const html = renderReportHtml(report);
    assert.equal(fs.readFileSync(htmlFile, 'utf8'), html);

    // A detection report stores the detection id and severity and can overlap in time.
    ctx.config.now = '2026-12-30T11:00:00.000Z';
    const detCreated = createReport(ctx.db, ctx.config, ctx.inv.id, {
      scope: 'detection', detectionId: success.id, title: 'RDP finding report', generatedBy: 'Sam',
    });
    assert.equal(detCreated.meta.scope, 'detection');
    assert.equal(detCreated.meta.detection_id, success.id);
    assert.equal(detCreated.meta.severity, 'high');
    assert.equal(detCreated.meta.title, 'RDP finding report');
    assert.equal(detCreated.meta.created_at, '2026-12-30T11:00:00.000Z');
    assert.equal(detCreated.report.events.length, 7);
    assert.equal(fs.existsSync(path.join(ctx.config.reportsDir, `${detCreated.report.id}.json`)), true);
    assert.equal(fs.existsSync(path.join(ctx.config.reportsDir, `${detCreated.report.id}.html`)), true);

    // getReport returns metadata by default and full payloads on request.
    const plain = getReport(ctx.db, report.id);
    assert.equal(plain.id, report.id);
    assert.equal(Object.hasOwn(plain, 'html_content'), false);
    assert.equal(Object.hasOwn(plain, 'json_data'), false);
    const full = getReport(ctx.db, report.id, { includeHtml: true, includeJson: true });
    assert.equal(full.html_content, html);
    assert.deepEqual(full.json_data, report);
    assert.equal(full.created_by, 'Jordan');
    const detFull = getReport(ctx.db, detCreated.report.id, { includeHtml: true, includeJson: true });
    assert.equal(detFull.scope, 'detection');
    assert.equal(detFull.html_content, renderReportHtml(detCreated.report));
    assert.equal(detFull.json_data.detections.length, 1);
    assert.equal(getReport(ctx.db, 'rpt_missing'), null);
    assert.equal(getReportMeta(ctx.db, 'rpt_missing'), null);

    // Listing: newest first for the investigation, isolated per investigation, global list works.
    const invList = listReports(ctx.db, ctx.inv.id);
    assert.equal(invList.length, 2);
    assert.deepEqual(invList.map((r) => r.id), [detCreated.report.id, report.id]);
    assert.deepEqual(invList.map((r) => r.scope), ['detection', 'investigation']);
    assert.equal(Object.hasOwn(invList[0], 'html_content'), false);
    const globalList = listReports(ctx.db);
    assert.equal(globalList.length, 2);
    assert.deepEqual(globalList.map((r) => r.id), [detCreated.report.id, report.id]);
    const other = addInvestigation(ctx, 'Empty investigation');
    assert.deepEqual(listReports(ctx.db, other.id), []);
    assert.equal(listReports(ctx.db).length, 2);

    // Report metadata row count is exactly two, and a second investigation's report does not leak in.
    assert.equal(countRows(ctx.db, 'reports'), 2);

    // Deleting the investigation cascades report rows and removes the mirrored files.
    ctx.config.now = '2026-12-30T12:00:00.000Z';
    deleteInvestigationService(ctx.db, ctx.config, ctx.inv.id);
    assert.equal(countRows(ctx.db, 'reports'), 0);
    assert.equal(countRows(ctx.db, 'detections'), 0);
    assert.equal(fs.existsSync(jsonFile), false);
    assert.equal(fs.existsSync(htmlFile), false);
    assert.equal(fs.existsSync(path.join(ctx.config.reportsDir, `${detCreated.report.id}.html`)), false);
    assert.equal(getReport(ctx.db, report.id), null);
  } finally {
    ctx.cleanup();
  }
});

test('reportFilename strips unsafe characters and always yields a safe, flat download name', () => {
  assert.equal(reportFilename({ title: 'RDP finding report', id: 'rpt_abc' }, 'html'), 'RDP_finding_report-rpt_abc.html');
  assert.equal(reportFilename({ title: 'Investigation report: Test Investigation', id: 'rpt_1' }, 'json'), 'Investigation_report_Test_Investigation-rpt_1.json');
  assert.equal(reportFilename({ title: '', id: 'rpt_2' }, 'html'), 'loglens-report-rpt_2.html');
  assert.equal(reportFilename({ id: 'rpt_3' }, 'html'), 'loglens-report-rpt_3.html');
  assert.equal(reportFilename({ title: '///', id: 'rpt_4' }, 'html'), 'loglens-report-rpt_4.html');

  const evil = reportFilename({ title: '../../etc/passwd <script>alert(1)</script>', id: 'rpt_evil' }, 'html');
  assert.equal(evil, '.._.._etc_passwd_script_alert_1_script-rpt_evil.html');
  assert.equal(/[/\\]/.test(evil), false, 'no path separators survive');
  assert.equal(evil.includes('<') || evil.includes('>') || evil.includes(' '), false);
  assert.match(evil, /^[A-Za-z0-9._-]+-rpt_evil\.html$/);
  // Even a title full of traversal segments collapses to a single flat filename.
  const traversal = reportFilename({ title: '..\\..\\..\\Windows\\System32\\config', id: 'rpt_t' }, 'json');
  assert.equal(traversal.includes('\\') || traversal.includes('/'), false);
  assert.match(traversal, /-rpt_t\.json$/);

  // Long titles are truncated so the stored filename stays comfortably short.
  const long = reportFilename({ title: 'A'.repeat(300), id: 'rpt_long' }, 'html');
  assert.equal(long, `${'A'.repeat(80)}-rpt_long.html`);
  assert.ok(long.length < 120);
});

// ---------------------------------------------------------------------------
// Event cap / truncation
// ---------------------------------------------------------------------------

test('buildReport caps investigation reports at MAX_REPORT_EVENTS and documents the truncation', async () => {
  assert.equal(MAX_REPORT_EVENTS, 5000);
  const ctx = await makeContext({ now: '2026-12-30T12:00:00.000Z' });
  try {
    const base = Date.parse('2026-12-28T00:00:00.000Z');
    const insert = ctx.db.prepare(`
      INSERT INTO events (investigation_id, fingerprint, timestamp, ts_ms, source_type, raw, ingested_at)
      VALUES (?, ?, ?, ?, 'json', ?, '2026-12-30T00:00:00.000Z')
    `);
    ctx.db.exec('BEGIN IMMEDIATE');
    try {
      for (let i = 0; i < MAX_REPORT_EVENTS + 5; i++) {
        const ts = base + i * 1000;
        insert.run(ctx.inv.id, `fp-${i}`, new Date(ts).toISOString(), ts, `raw-${i}`);
      }
      ctx.db.exec('COMMIT');
    } catch (err) {
      ctx.db.exec('ROLLBACK');
      throw err;
    }

    const report = buildReport(ctx.db, ctx.config, ctx.inv.id);
    assert.equal(report.events.length, MAX_REPORT_EVENTS);
    assert.equal(report.timeline.length, MAX_REPORT_EVENTS);
    assert.equal(report.events[0].raw, 'raw-0');
    assert.equal(report.events[MAX_REPORT_EVENTS - 1].raw, `raw-${MAX_REPORT_EVENTS - 1}`);
    assert.equal(report.events.some((e) => e.raw === 'raw-5004'), false);
    assert.deepEqual(report.limitations, {
      events_truncated: true,
      events_total: MAX_REPORT_EVENTS + 5,
      events_included: MAX_REPORT_EVENTS,
      note: `Only the first ${MAX_REPORT_EVENTS} events (chronological) are included in this report. Use the investigation UI or filtered exports for the remaining events.`,
    });
    assert.equal(report.summary.event_count, MAX_REPORT_EVENTS, 'summary counts describe the events included in scope');
    assert.equal(report.summary.event_severity.info, MAX_REPORT_EVENTS);

    // The rendered HTML carries the explicit truncation note so readers know events were omitted.
    const html = renderReportHtml(report);
    assert.ok(html.includes('Only the first 5000 events (chronological) are included in this report.'));
    assert.ok(html.includes('id="event-'));
    assert.equal(/<script/i.test(html), false);

    // The stored JSON records the truncation state and stays parseable.
    const created = createReport(ctx.db, ctx.config, ctx.inv.id, { title: 'Large investigation' });
    assert.equal(created.meta.scope, 'investigation');
    const full = getReport(ctx.db, created.meta.id, { includeJson: true });
    assert.equal(full.json_data.limitations.events_truncated, true);
    assert.equal(full.json_data.events.length, MAX_REPORT_EVENTS);
    const onDisk = JSON.parse(fs.readFileSync(path.join(ctx.config.reportsDir, `${created.meta.id}.json`), 'utf8'));
    assert.equal(onDisk.limitations.events_total, MAX_REPORT_EVENTS + 5);
  } finally {
    ctx.cleanup();
  }
});
