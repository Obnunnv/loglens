import fs from 'node:fs';
import path from 'node:path';
import { getInvestigation, getEventById, hydrateEvent } from '../db.js';
import { httpError, newId, nowIso, SEVERITY_RANK, confidenceLabel, parseJsonSafe } from '../util.js';

export const MAX_REPORT_EVENTS = 5000;
export const REPORT_SCOPES = ['investigation', 'detection'];

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDuration(ms) {
  const v = Math.max(0, Number(ms) || 0);
  if (v < 1000) return `${v} ms`;
  const s = v / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s % 60)}s`;
}

function eventEvidenceRows(db, detectionIds) {
  if (!detectionIds.length) return [];
  const placeholders = detectionIds.map(() => '?').join(',');
  return db.prepare(`
    SELECT detection_id, event_id, role, sequence FROM detection_events
    WHERE detection_id IN (${placeholders}) ORDER BY detection_id, sequence, event_id
  `).all(...detectionIds);
}

function detectionFromRow(row, evidenceIds = []) {
  return {
    id: row.id,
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
    last_seen: row.last_seen,
    event_count: row.event_count,
    evidence_event_ids: evidenceIds,
    triaged_at: row.triaged_at,
    updated_at: row.updated_at,
  };
}

function summarize(db, investigation, events, detections) {
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const statusCounts = { open: 0, investigating: 0, confirmed: 0, false_positive: 0, closed: 0 };
  const ruleCounts = new Map();
  for (const d of detections) {
    severityCounts[d.severity] = (severityCounts[d.severity] || 0) + 1;
    statusCounts[d.status] = (statusCounts[d.status] || 0) + 1;
    ruleCounts.set(d.rule_id, (ruleCounts.get(d.rule_id) || 0) + 1);
  }
  const active = detections.filter((d) => !['false_positive', 'closed'].includes(d.status));
  const confirmed = detections.filter((d) => d.status === 'confirmed');
  const eventSeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const e of events) eventSeverity[e.severity] = (eventSeverity[e.severity] || 0) + 1;
  const imports = db.prepare(`
    SELECT id, filename, format, status, total_records, imported_count, duplicate_count, malformed_count, created_at, completed_at
    FROM imports WHERE investigation_id = ? ORDER BY created_at
  `).all(investigation.id);
  const topDetections = [...detections]
    .sort((a, b) => b.priority_score - a.priority_score || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.event_count - a.event_count)
    .slice(0, 5);
  const activeHigh = active.filter((d) => ['high', 'critical'].includes(d.severity));
  const summaryText = [
    `This report covers investigation "${investigation.name}" and ${events.length} normalized event(s) from ${imports.length} import(s).`,
    detections.length
      ? `LogLens generated ${detections.length} automated detection finding(s): ${active.length} currently active, ${activeHigh.length} rated high or critical, ${confirmed.length} marked confirmed by an analyst, and ${statusCounts.false_positive} marked false positive.`
      : 'LogLens generated no automated detection findings for the events in scope.',
    topDetections.length
      ? `Highest-priority automated leads: ${topDetections.map((d) => `"${d.title}" (${d.priority_label}, confidence ${d.confidence}%)`).join('; ')}.`
      : '',
    'Automated findings are heuristic leads derived from log patterns. They are not confirmed security incidents unless an analyst has explicitly triaged and confirmed them. Validate conclusions against the raw log evidence, change records, and endpoint or network context.',
  ].filter(Boolean).join(' ');

  return {
    event_count: events.length,
    detection_count: detections.length,
    active_detection_count: active.length,
    confirmed_detection_count: confirmed.length,
    false_positive_count: statusCounts.false_positive,
    import_count: imports.length,
    event_severity: eventSeverity,
    detection_severity: severityCounts,
    detection_status: statusCounts,
    detections_by_rule: [...ruleCounts.entries()].map(([rule_id, count]) => ({ rule_id, count })),
    imports: imports.map((i) => ({ ...i })),
    summary_text: summaryText,
    top_findings: topDetections.map((d) => ({ id: d.id, title: d.title, severity: d.severity, priority_label: d.priority_label, confidence: d.confidence, status: d.status })),
  };
}

export function buildReport(db, config, investigationId, opts = {}) {
  const investigation = getInvestigation(db, investigationId);
  if (!investigation) throw httpError(404, 'INVESTIGATION_NOT_FOUND', 'Investigation not found.');
  const scope = opts.scope === 'detection' ? 'detection' : 'investigation';
  const generatedAt = nowIso(config);
  const generatedBy = String(opts.generatedBy || 'Analyst').trim().slice(0, 80) || 'Analyst';
  const reportId = newId('rpt');

  let detectionRow = null;
  let detections = [];
  let events = [];
  let eventTotal = 0;
  let truncated = false;
  let title = String(opts.title || '').trim().slice(0, 200);

  if (scope === 'detection') {
    const detId = Number(opts.detectionId);
    if (!Number.isInteger(detId) || detId <= 0) throw httpError(400, 'DETECTION_REQUIRED', 'A detectionId is required for a detection report.');
    detectionRow = db.prepare('SELECT * FROM detections WHERE id = ? AND investigation_id = ?').get(detId, investigationId);
    if (!detectionRow) throw httpError(404, 'DETECTION_NOT_FOUND', 'Detection not found in this investigation.');
    const rows = db.prepare(`
      SELECT e.* FROM detection_events de JOIN events e ON e.id = de.event_id
      WHERE de.detection_id = ? ORDER BY de.sequence, e.ts_ms, e.id
    `).all(detId);
    const evidenceIds = rows.map((r) => r.id);
    events = rows.map((r) => hydrateEvent(r));
    eventTotal = events.length;
    detections = [detectionFromRow(detectionRow, evidenceIds)];
    if (!title) title = `Detection report: ${detectionRow.title}`;
  } else {
    const totalRow = db.prepare('SELECT COUNT(*) AS n FROM events WHERE investigation_id = ?').get(investigationId);
    eventTotal = Number(totalRow?.n || 0);
    const rows = db.prepare('SELECT * FROM events WHERE investigation_id = ? ORDER BY ts_ms, id LIMIT ?').all(investigationId, MAX_REPORT_EVENTS);
    truncated = eventTotal > rows.length;
    events = rows.map((r) => hydrateEvent(r));
    const detRows = db.prepare('SELECT * FROM detections WHERE investigation_id = ? ORDER BY priority_score DESC, last_seen_ms DESC, id').all(investigationId);
    const evidenceRows = eventEvidenceRows(db, detRows.map((d) => d.id));
    const byDetection = new Map();
    for (const r of evidenceRows) {
      if (!byDetection.has(r.detection_id)) byDetection.set(r.detection_id, []);
      byDetection.get(r.detection_id).push(r.event_id);
    }
    detections = detRows.map((d) => detectionFromRow(d, byDetection.get(d.id) || []));
    if (!title) title = `Investigation report: ${investigation.name}`;
  }

  const eventById = new Map(events.map((e) => [e.id, e]));
  const detectionById = new Map(detections.map((d) => [d.id, d]));
  const eventDetections = new Map();
  for (const d of detections) {
    for (const eid of d.evidence_event_ids) {
      if (!eventDetections.has(eid)) eventDetections.set(eid, []);
      eventDetections.get(eid).push({ id: d.id, title: d.title, severity: d.severity, rule_id: d.rule_id });
    }
  }

  const noteRows = scope === 'detection'
    ? db.prepare(`
        SELECT * FROM notes WHERE investigation_id = ? AND (detection_id = ? OR event_id IN (SELECT event_id FROM detection_events WHERE detection_id = ?))
        ORDER BY created_at
      `).all(investigationId, detectionRow.id, detectionRow.id)
    : db.prepare('SELECT * FROM notes WHERE investigation_id = ? ORDER BY created_at').all(investigationId);
  const notes = noteRows.map((n) => ({
    id: n.id,
    author: n.author,
    body: n.body,
    event_id: n.event_id,
    detection_id: n.detection_id,
    event_summary: n.event_id && eventById.get(n.event_id) ? `${eventById.get(n.event_id).timestamp} ${eventById.get(n.event_id).action || 'event'}` : null,
    detection_title: n.detection_id && detectionById.get(n.detection_id) ? detectionById.get(n.detection_id).title : null,
    created_at: n.created_at,
    updated_at: n.updated_at,
  }));

  const timeline = events.map((e) => ({
    event_id: e.id,
    timestamp: e.timestamp,
    ts_ms: e.ts_ms,
    event_type: e.event_type,
    action: e.action,
    outcome: e.outcome,
    severity: e.severity,
    username: e.username,
    actor: e.actor,
    target_user: e.target_user,
    hostname: e.hostname,
    source_ip: e.source_ip,
    destination_ip: e.destination_ip,
    service_name: e.service_name,
    process_name: e.process_name,
    summary: e.message || e.action || 'Event',
    detections: (eventDetections.get(e.id) || []).map((d) => ({ id: d.id, title: d.title, severity: d.severity })),
  }));

  const evidenceEvents = events.map((e) => ({
    id: e.id,
    timestamp: e.timestamp,
    timestamp_raw: e.timestamp_raw,
    source_type: e.source_type,
    source: e.source,
    hostname: e.hostname,
    username: e.username,
    actor: e.actor,
    target_user: e.target_user,
    source_ip: e.source_ip,
    destination_ip: e.destination_ip,
    source_port: e.source_port,
    destination_port: e.destination_port,
    action: e.action,
    outcome: e.outcome,
    event_type: e.event_type,
    severity: e.severity,
    event_id: e.event_id,
    logon_type: e.logon_type,
    process_name: e.process_name,
    command: e.command,
    service_name: e.service_name,
    message: e.message,
    review_status: e.review_status,
    line_number: e.line_number,
    fields: e.fields,
    raw: e.raw,
    detections: (eventDetections.get(e.id) || []).map((d) => ({ id: d.id, title: d.title, severity: d.severity })),
  }));

  const summary = summarize(db, investigation, events, detections);

  const report = {
    schema: 'loglens.report/v1',
    id: reportId,
    title,
    scope,
    generated_at: generatedAt,
    generated_by: generatedBy,
    evidence_vs_conclusions: {
      evidence: 'Raw log evidence consists of the original imported files (preserved byte-for-byte in evidence storage) and the verbatim raw records shown in the Evidence section. Normalized event fields are a convenience interpretation of those records.',
      conclusions: 'Automated conclusions consist of detection findings, explanations, confidence, priority, and summaries produced by LogLens rules. They are heuristic leads, not confirmed facts. Only an analyst can confirm an incident, and analyst triage status is shown alongside each finding.',
    },
    investigation: {
      id: investigation.id,
      name: investigation.name,
      description: investigation.description,
      status: investigation.status,
      correlation_window_minutes: investigation.correlation_window_minutes,
      created_at: investigation.created_at,
      updated_at: investigation.updated_at,
    },
    summary,
    detections,
    timeline,
    events: evidenceEvents,
    notes,
    limitations: {
      events_truncated: truncated,
      events_total: eventTotal,
      events_included: events.length,
      note: truncated ? `Only the first ${MAX_REPORT_EVENTS} events (chronological) are included in this report. Use the investigation UI or filtered exports for the remaining events.` : null,
    },
  };
  return report;
}

function badge(text, kind = 'neutral') {
  return `<span class="badge badge-${escapeHtml(kind)}">${escapeHtml(text)}</span>`;
}

function severityBadge(sev) {
  return badge(String(sev || 'info').toUpperCase(), `sev-${sev || 'info'}`);
}

function statusBadge(status) {
  return badge(String(status || 'open').replace(/_/g, ' '), `status-${status || 'open'}`);
}

function renderBar(label, count, total, cls) {
  const pct = total > 0 ? Math.round((count / total) * 100) : 0;
  return `<div class="bar-row"><span class="bar-label">${escapeHtml(label)}</span><span class="bar-track"><span class="bar-fill ${escapeHtml(cls)}" style="width:${pct}%"></span></span><span class="bar-value">${count}</span></div>`;
}

function renderDetection(d, includeEvidenceLinks) {
  const entities = d.entities || {};
  const entityGroups = [
    ['Usernames', entities.usernames],
    ['IP addresses', entities.ips],
    ['Hosts', entities.hosts],
    ['Services', entities.services],
    ['Processes', entities.processes],
  ].filter(([, list]) => Array.isArray(list) && list.length);
  return `
  <article class="card detection" id="detection-${d.id}">
    <div class="detection-head">
      <div>
        <div class="eyebrow">Automated finding · ${escapeHtml(d.rule_id)}</div>
        <h3>${escapeHtml(d.title)}</h3>
      </div>
      <div class="badges">${severityBadge(d.severity)} ${badge(d.priority_label, 'priority')} ${statusBadge(d.status)}</div>
    </div>
    <div class="meta-grid">
      <div><span class="meta-label">Confidence</span><span>${escapeHtml(String(d.confidence))}% (${escapeHtml(d.confidence_label)})</span></div>
      <div><span class="meta-label">First seen</span><span>${escapeHtml(d.first_seen)}</span></div>
      <div><span class="meta-label">Last seen</span><span>${escapeHtml(d.last_seen)}</span></div>
      <div><span class="meta-label">Evidence events</span><span>${escapeHtml(String(d.event_count))}</span></div>
    </div>
    <p class="callout automated"><strong>Automated explanation (not a confirmed conclusion):</strong> ${escapeHtml(d.explanation)}</p>
    <p><strong>Evidence summary:</strong> ${escapeHtml(d.evidence_summary)}</p>
    <p class="muted"><strong>Rule description:</strong> ${escapeHtml(d.description)}</p>
    ${entityGroups.length ? `<div class="entity-list">${entityGroups.map(([label, list]) => `<div><span class="meta-label">${escapeHtml(label)}</span> ${list.map((v) => badge(v, 'entity')).join(' ')}</div>`).join('')}</div>` : ''}
    ${includeEvidenceLinks && d.evidence_event_ids.length ? `<p class="evidence-links"><strong>Supporting raw evidence:</strong> ${d.evidence_event_ids.map((id) => `<a href="#event-${id}">Event #${id}</a>`).join(', ')}</p>` : ''}
  </article>`;
}

function renderTimeline(timeline) {
  if (!timeline.length) return '<p class="muted">No events in scope.</p>';
  return `<ol class="timeline">${timeline.map((t) => `
    <li>
      <div class="timeline-time">${escapeHtml(t.timestamp)}</div>
      <div class="timeline-body">
        <div class="timeline-title"><a href="#event-${t.event_id}">${escapeHtml(t.action || 'event')}</a> ${severityBadge(t.severity)} <span class="muted">#${t.event_id} · ${escapeHtml(t.event_type || 'other')} · ${escapeHtml(t.outcome || 'info')}</span></div>
        <div>${escapeHtml(t.summary)}</div>
        <div class="muted small">${[t.username ? `user: ${t.username}` : null, t.actor && t.actor !== t.username ? `actor: ${t.actor}` : null, t.target_user ? `target: ${t.target_user}` : null, t.hostname ? `host: ${t.hostname}` : null, t.source_ip ? `src: ${t.source_ip}` : null, t.destination_ip ? `dst: ${t.destination_ip}${t.destination_port ? `:${t.destination_port}` : ''}` : null, t.service_name ? `service: ${t.service_name}` : null].filter(Boolean).map(escapeHtml).join(' · ')}</div>
        ${t.detections.length ? `<div class="timeline-detections">${t.detections.map((d) => `<a class="det-chip" href="#detection-${d.id}">${escapeHtml(d.title)}</a>`).join(' ')}</div>` : ''}
      </div>
    </li>`).join('')}</ol>`;
}

function renderEvents(events) {
  if (!events.length) return '<p class="muted">No events in scope.</p>';
  return events.map((e) => `
  <article class="card evidence" id="event-${e.id}">
    <div class="evidence-head">
      <div>
        <div class="eyebrow">Raw evidence · Event #${e.id} · line ${escapeHtml(e.line_number ?? '—')}</div>
        <h3>${escapeHtml(e.timestamp)} · ${escapeHtml(e.action || 'event')}</h3>
      </div>
      <div class="badges">${severityBadge(e.severity)} ${badge(`${e.event_type || 'other'} / ${e.outcome || 'info'}`, 'neutral')}</div>
    </div>
    <div class="meta-grid">
      <div><span class="meta-label">Source</span><span>${escapeHtml(e.source || '—')} (${escapeHtml(e.source_type || '—')})</span></div>
      <div><span class="meta-label">Host</span><span>${escapeHtml(e.hostname || '—')}</span></div>
      <div><span class="meta-label">User / actor / target</span><span>${escapeHtml([e.username, e.actor, e.target_user].filter(Boolean).join(' / ') || '—')}</span></div>
      <div><span class="meta-label">Network</span><span>${escapeHtml([e.source_ip ? `${e.source_ip}${e.source_port ? `:${e.source_port}` : ''}` : null, e.destination_ip ? `${e.destination_ip}${e.destination_port ? `:${e.destination_port}` : ''}` : null].filter(Boolean).join(' → ') || '—')}</span></div>
      <div><span class="meta-label">Process / service</span><span>${escapeHtml([e.process_name, e.service_name].filter(Boolean).join(' / ') || '—')}</span></div>
      <div><span class="meta-label">Review status</span><span>${escapeHtml(String(e.review_status || 'unreviewed').replace(/_/g, ' '))}</span></div>
    </div>
    ${e.command ? `<p><span class="meta-label">Command</span> <code>${escapeHtml(e.command)}</code></p>` : ''}
    ${e.message ? `<p><span class="meta-label">Normalized message</span> ${escapeHtml(e.message)}</p>` : ''}
    ${e.detections.length ? `<p class="evidence-links"><strong>Referenced by automated findings:</strong> ${e.detections.map((d) => `<a href="#detection-${d.id}">${escapeHtml(d.title)}</a>`).join('; ')}</p>` : ''}
    <details>
      <summary>Verbatim raw log record</summary>
      <pre class="raw">${escapeHtml(e.raw)}</pre>
    </details>
  </article>`).join('');
}

export function renderReportHtml(report) {
  const s = report.summary;
  const totalSev = Object.values(s.detection_severity).reduce((a, b) => a + b, 0);
  const totalEvents = s.event_count;
  const eventTypeCounts = new Map();
  for (const e of report.events) eventTypeCounts.set(e.event_type || 'other', (eventTypeCounts.get(e.event_type || 'other') || 0) + 1);
  const topEventTypes = [...eventTypeCounts.entries()].sort((a, b) => b[1] - a[1]);
  const includeEvidenceLinks = report.scope === 'investigation';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(report.title)} — LogLens Report</title>
<style>
  :root { --ink:#17212b; --muted:#5b6b7b; --line:#d8e0e8; --bg:#f4f6f8; --card:#ffffff; --brand:#0f5c8c; --brand-ink:#0b3f61; --soft:#eef4f8; --warn:#8a4b00; --crit:#a51d2d; --ok:#1f6b3a; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:14px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif; }
  .page { max-width: 1040px; margin: 0 auto; padding: 28px 22px 60px; }
  header.cover { background: linear-gradient(135deg, #0d2b45, #124e78); color:#fff; border-radius: 14px; padding: 28px 30px; margin-bottom: 22px; }
  header.cover .brand { font-size: 12px; letter-spacing: .14em; text-transform: uppercase; opacity: .8; }
  header.cover h1 { margin: 6px 0 8px; font-size: 27px; line-height: 1.2; }
  header.cover .sub { opacity: .9; }
  .cover-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 18px; }
  .cover-grid div { background: rgba(255,255,255,.1); border:1px solid rgba(255,255,255,.18); border-radius: 8px; padding: 9px 11px; }
  .cover-grid span { display:block; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; opacity: .75; }
  nav.toc { background: var(--card); border:1px solid var(--line); border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; }
  nav.toc a { color: var(--brand); text-decoration: none; margin-right: 16px; white-space: nowrap; }
  section { margin: 26px 0; }
  h2 { font-size: 19px; margin: 0 0 4px; color: var(--brand-ink); border-bottom: 2px solid var(--line); padding-bottom: 7px; }
  .section-note { color: var(--muted); margin: 6px 0 14px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; margin: 12px 0; }
  h3 { font-size: 15px; margin: 3px 0 8px; }
  .eyebrow { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .08em; font-weight: 600; }
  .badges { display:flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; }
  .badge { display:inline-block; border-radius: 999px; padding: 2px 9px; font-size: 11px; font-weight: 700; letter-spacing: .02em; background: var(--soft); color: var(--brand-ink); border: 1px solid var(--line); }
  .badge-sev-critical { background:#fbe4e7; color:#8f1424; border-color:#f0b8c0; }
  .badge-sev-high { background:#fdeadd; color:#8a3b00; border-color:#f2c4a0; }
  .badge-sev-medium { background:#fff4cc; color:#6d5200; border-color:#ecd88a; }
  .badge-sev-low { background:#e6f2fb; color:#14517a; border-color:#b9d7ec; }
  .badge-sev-info { background:#edf1f5; color:#425466; border-color:#cfd9e2; }
  .badge-status-confirmed { background:#fbe4e7; color:#8f1424; }
  .badge-status-false_positive, .badge-status-closed { background:#e8f3ec; color:#1c5b33; }
  .badge-priority { background:#e8eefc; color:#24418f; }
  .card.detection { border-left: 4px solid var(--brand); }
  .card.evidence { border-left: 4px solid #9fb3c5; }
  .detection-head, .evidence-head { display:flex; justify-content:space-between; gap: 14px; align-items:flex-start; }
  .meta-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px 18px; margin: 10px 0; font-size: 13px; }
  .meta-label { display:block; font-size: 10px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); font-weight: 700; }
  .callout { padding: 10px 12px; border-radius: 8px; background: var(--soft); }
  .callout.automated { background:#fff8e8; border:1px solid #f0dfb2; color:#4c3a0b; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .entity-list { display:grid; gap: 5px; font-size: 13px; margin-top: 8px; }
  .evidence-links a, .timeline a { color: var(--brand); }
  details { margin-top: 10px; }
  summary { cursor: pointer; font-weight: 600; color: var(--brand-ink); }
  pre.raw { background:#0f1b26; color:#dbe7f0; padding: 12px 14px; border-radius: 8px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font: 12px/1.5 Consolas, "Cascadia Mono", monospace; margin: 8px 0 0; }
  code { background:#eef2f6; padding: 1px 5px; border-radius: 4px; font: 12px Consolas, monospace; word-break: break-word; }
  .stats-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
  .stat { background: var(--card); border:1px solid var(--line); border-radius: 10px; padding: 13px 15px; }
  .stat .num { font-size: 25px; font-weight: 800; color: var(--brand-ink); line-height: 1.1; }
  .stat .lbl { color: var(--muted); font-size: 12px; }
  .two-col { display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
  .bar-row { display:grid; grid-template-columns: 92px 1fr 34px; gap: 8px; align-items:center; margin: 5px 0; font-size: 12px; }
  .bar-track { height: 9px; background:#e8eef3; border-radius: 99px; overflow:hidden; }
  .bar-fill { display:block; height:100%; background: var(--brand); border-radius: 99px; }
  .bar-fill.sev-critical { background:#b42336; } .bar-fill.sev-high { background:#d9641c; } .bar-fill.sev-medium { background:#c79a12; } .bar-fill.sev-low { background:#3d7eaa; } .bar-fill.sev-info { background:#8798a8; }
  .bar-value { text-align:right; font-weight: 700; }
  ol.timeline { list-style:none; padding:0; margin: 10px 0 0; border-left: 2px solid var(--line); margin-left: 8px; }
  ol.timeline li { position: relative; padding: 0 0 16px 18px; }
  ol.timeline li::before { content:""; position:absolute; left:-6px; top:5px; width:10px; height:10px; border-radius:50%; background: var(--brand); border:2px solid #fff; }
  .timeline-time { font: 12px Consolas, monospace; color: var(--muted); }
  .timeline-title { font-weight: 600; }
  .timeline-detections { margin-top: 5px; }
  .det-chip { display:inline-block; background:#fff3d6; border:1px solid #ecd28f; color:#5f4500 !important; border-radius: 999px; padding: 1px 8px; font-size: 11px; text-decoration:none; margin: 2px 4px 0 0; }
  table { width:100%; border-collapse: collapse; font-size: 12.5px; background: var(--card); border:1px solid var(--line); border-radius: 8px; overflow:hidden; }
  th, td { text-align:left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { background: var(--soft); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
  .note { border-left: 4px solid #7a8fa3; }
  .note-meta { color: var(--muted); font-size: 12px; margin-bottom: 5px; }
  .note-body { white-space: pre-wrap; }
  .disclaimer { background:#fff8e8; border:1px solid #f0dfb2; border-radius: 10px; padding: 12px 16px; font-size: 13px; color:#4c3a0b; }
  footer { margin-top: 32px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
  @media print { body { background:#fff; } .page { max-width:none; padding: 0; } .card, .stat, nav.toc { break-inside: avoid; } details { display:block; } details > summary { display:none; } pre.raw { background:#f4f6f8; color:#111; border:1px solid #ccc; } header.cover { -webkit-print-color-adjust: exact; print-color-adjust: exact; } }
</style>
</head>
<body>
<div class="page">
  <header class="cover">
    <div class="brand">LogLens · Security Log Analysis Report</div>
    <h1>${escapeHtml(report.title)}</h1>
    <div class="sub">${escapeHtml(report.investigation.name)} · ${report.scope === 'detection' ? 'Detection finding report' : 'Investigation report'}</div>
    <div class="cover-grid">
      <div><span>Report ID</span>${escapeHtml(report.id)}</div>
      <div><span>Generated (UTC)</span>${escapeHtml(report.generated_at)}</div>
      <div><span>Generated by</span>${escapeHtml(report.generated_by)}</div>
      <div><span>Scope</span>${escapeHtml(report.scope)}</div>
    </div>
  </header>

  <nav class="toc" aria-label="Report contents">
    <a href="#summary">Summary</a><a href="#findings">Automated findings</a><a href="#timeline">Timeline</a><a href="#events">Raw evidence</a><a href="#notes">Analyst notes</a><a href="#methodology">Methodology &amp; scope</a>
  </nav>

  <div class="disclaimer"><strong>Evidence vs. conclusions:</strong> ${escapeHtml(report.evidence_vs_conclusions.evidence)} ${escapeHtml(report.evidence_vs_conclusions.conclusions)}</div>

  <section id="summary">
    <h2>1. Summary</h2>
    <p>${escapeHtml(s.summary_text)}</p>
    <div class="stats-grid">
      <div class="stat"><div class="num">${s.event_count}</div><div class="lbl">Normalized events in scope</div></div>
      <div class="stat"><div class="num">${s.detection_count}</div><div class="lbl">Automated findings (${s.active_detection_count} active)</div></div>
      <div class="stat"><div class="num">${s.active_detection_count - s.confirmed_detection_count > 0 ? s.active_detection_count - s.confirmed_detection_count : 0}</div><div class="lbl">Active findings awaiting confirmation</div></div>
      <div class="stat"><div class="num">${s.false_positive_count}</div><div class="lbl">Findings marked false positive</div></div>
    </div>
    <div class="two-col" style="margin-top:14px">
      <div class="card">
        <h3>Automated findings by severity</h3>
        ${totalSev ? ['critical', 'high', 'medium', 'low', 'info'].map((sev) => renderBar(sev, s.detection_severity[sev] || 0, totalSev, `sev-${sev}`)).join('') : '<p class="muted">No findings.</p>'}
        <h3 style="margin-top:14px">Finding triage status</h3>
        ${s.detection_count ? ['open', 'investigating', 'confirmed', 'false_positive', 'closed'].map((st) => renderBar(st.replace(/_/g, ' '), s.detection_status[st] || 0, s.detection_count, '')).join('') : '<p class="muted">No findings.</p>'}
      </div>
      <div class="card">
        <h3>Events in scope by severity</h3>
        ${totalEvents ? ['critical', 'high', 'medium', 'low', 'info'].map((sev) => renderBar(sev, s.event_severity[sev] || 0, totalEvents, `sev-${sev}`)).join('') : '<p class="muted">No events.</p>'}
        <h3 style="margin-top:14px">Events by type</h3>
        ${topEventTypes.length ? topEventTypes.map(([type, count]) => renderBar(type, count, totalEvents, '')).join('') : '<p class="muted">No events.</p>'}
      </div>
    </div>
  </section>

  <section id="findings">
    <h2>2. Automated findings and explanations</h2>
    <p class="section-note">This section contains <strong>automated conclusions</strong> produced by detection rules. Each finding lists its confidence, priority, explanation, evidence summary, and analyst triage status. None of these findings should be treated as a confirmed incident without analyst validation.</p>
    ${report.detections.length ? report.detections.map((d) => renderDetection(d, includeEvidenceLinks)).join('') : '<div class="card"><p class="muted">No automated findings were generated for the events in scope.</p></div>'}
  </section>

  <section id="timeline">
    <h2>3. Timeline</h2>
    <p class="section-note">Chronological view of normalized events in scope, with links to the raw evidence records and any automated findings that reference them. Times are UTC.</p>
    <div class="card">${renderTimeline(report.timeline)}</div>
  </section>

  <section id="events">
    <h2>4. Raw log evidence</h2>
    <p class="section-note">Each item below shows normalized fields alongside the <strong>verbatim raw record</strong> preserved from the original upload. Raw records are escaped and displayed as text; they are never executed or interpreted as markup.${report.limitations.events_truncated ? ` <strong>Note:</strong> ${escapeHtml(report.limitations.note)}` : ''}</p>
    ${renderEvents(report.events)}
  </section>

  <section id="notes">
    <h2>5. Analyst notes</h2>
    ${report.notes.length ? report.notes.map((n) => `
      <article class="card note">
        <div class="note-meta"><strong>${escapeHtml(n.author)}</strong> · ${escapeHtml(n.created_at)}${n.detection_title ? ` · finding: ${escapeHtml(n.detection_title)}` : ''}${n.event_summary ? ` · event: ${escapeHtml(n.event_summary)}` : ''}</div>
        <div class="note-body">${escapeHtml(n.body)}</div>
      </article>`).join('') : '<div class="card"><p class="muted">No analyst notes were recorded for this scope.</p></div>'}
  </section>

  <section id="methodology">
    <h2>6. Methodology, sources, and limitations</h2>
    <div class="card">
      <p><strong>Investigation:</strong> ${escapeHtml(report.investigation.name)} (status: ${escapeHtml(report.investigation.status)}; correlation window: ${escapeHtml(String(report.investigation.correlation_window_minutes))} minutes). ${report.investigation.description ? escapeHtml(report.investigation.description) : ''}</p>
      <p><strong>Timestamp handling:</strong> all event timestamps are normalized to UTC ISO-8601. Timestamps without an explicit timezone are interpreted as UTC; classic syslog entries without a year infer the year from the analysis date and roll back one year when the date would be in the future.</p>
      <p><strong>Normalization:</strong> normalized fields and action labels are derived from source-specific parsers (Linux auth/syslog, Windows JSON/XML/EVTX, JSON, CSV/TSV, key=value) and do not replace the original raw record.</p>
      <table>
        <thead><tr><th>Import</th><th>Format</th><th>Status</th><th>Records</th><th>Imported</th><th>Duplicates</th><th>Malformed</th></tr></thead>
        <tbody>${s.imports.length ? s.imports.map((i) => `<tr><td>${escapeHtml(i.filename)}</td><td>${escapeHtml(i.format || '—')}</td><td>${escapeHtml(i.status)}</td><td>${i.total_records}</td><td>${i.imported_count}</td><td>${i.duplicate_count}</td><td>${i.malformed_count}</td></tr>`).join('') : '<tr><td colspan="7" class="muted">No imports recorded.</td></tr>'}</tbody>
      </table>
      <p class="muted small" style="margin-top:10px">LogLens is an educational and lab-oriented analysis tool. Detection rules encode heuristics with configurable thresholds; they can produce false positives and false negatives. This report does not replace expert judgment, forensic preservation procedures, or an incident response plan.</p>
    </div>
  </section>

  <footer>
    Generated by LogLens at ${escapeHtml(report.generated_at)} (UTC). Report ID ${escapeHtml(report.id)}. This document is self-contained and contains no executable scripts.
  </footer>
</div>
</body>
</html>`;
}

export function createReport(db, config, investigationId, opts = {}) {
  const report = buildReport(db, config, investigationId, opts);
  const html = renderReportHtml(report);
  db.prepare(`
    INSERT INTO reports (id, investigation_id, detection_id, title, scope, severity, summary, json_data, html_content, created_at, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    report.id, investigationId, opts.scope === 'detection' ? Number(opts.detectionId) : null, report.title, report.scope,
    report.scope === 'detection' ? (report.detections[0]?.severity || null) : null,
    report.summary.summary_text, JSON.stringify(report), html, report.generated_at, report.generated_by,
  );
  try {
    fs.mkdirSync(config.reportsDir, { recursive: true });
    fs.writeFileSync(path.join(config.reportsDir, `${report.id}.json`), JSON.stringify(report, null, 2), 'utf8');
    fs.writeFileSync(path.join(config.reportsDir, `${report.id}.html`), html, 'utf8');
  } catch {
    // Report remains stored in the database even if the optional filesystem copy cannot be written.
  }
  return { report, meta: getReportMeta(db, report.id) };
}

export function hydrateReportMeta(row) {
  if (!row) return null;
  return {
    id: row.id,
    investigation_id: row.investigation_id,
    detection_id: row.detection_id,
    title: row.title,
    scope: row.scope,
    severity: row.severity,
    summary: row.summary,
    created_at: row.created_at,
    created_by: row.created_by,
  };
}

export function getReportMeta(db, id) {
  return hydrateReportMeta(db.prepare('SELECT id, investigation_id, detection_id, title, scope, severity, summary, created_at, created_by FROM reports WHERE id = ?').get(id));
}

export function listReports(db, investigationId = null) {
  const rows = investigationId
    ? db.prepare('SELECT id, investigation_id, detection_id, title, scope, severity, summary, created_at, created_by FROM reports WHERE investigation_id = ? ORDER BY created_at DESC, id DESC').all(investigationId)
    : db.prepare('SELECT id, investigation_id, detection_id, title, scope, severity, summary, created_at, created_by FROM reports ORDER BY created_at DESC, id DESC').all();
  return rows.map(hydrateReportMeta);
}

export function getReport(db, id, { includeHtml = false, includeJson = false } = {}) {
  const row = db.prepare('SELECT * FROM reports WHERE id = ?').get(id);
  if (!row) return null;
  const out = hydrateReportMeta(row);
  if (includeJson) out.json_data = parseJsonSafe(row.json_data, null);
  if (includeHtml) out.html_content = row.html_content;
  return out;
}

export function reportFilename(row, ext) {
  const base = String(row.title || 'loglens-report').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'loglens-report';
  return `${base}-${row.id}.${ext}`;
}
