// Event detail drawer: evidence, parsed fields, linked detections, correlated events, notes, and review actions.
import { api } from './api.js';
import { setPendingEventFilter, navigate } from './store.js';
import { openImportModal } from './imports-shared.js';
import {
  html, raw, setHtml, esc, icon, toast, openOverlay, fmtDateTime, fmtRelative, fmtNumber, fmtDelta,
  sevBadge, reviewBadge, detStatusBadge, humanLabel, copyText, confidenceText, prioKey,
} from './ui.js';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'evidence', label: 'Raw evidence' },
  { id: 'fields', label: 'Parsed fields' },
  { id: 'detections', label: 'Detections' },
  { id: 'correlated', label: 'Correlated' },
  { id: 'notes', label: 'Notes' },
];

function kvRow(key, value, opts = {}) {
  if (value === null || value === undefined || value === '' || value === '-') return '';
  return html`
    <div class="kv-item ${opts.wide ? 'wide' : ''}">
      <div class="kv-key">${key}</div>
      <div class="kv-val ${opts.mono ? 'mono' : ''} ${opts.cls || ''}">${opts.rawHtml ? raw(value) : value}</div>
    </div>`;
}

function eventPivotButtons(ev) {
  const pivots = [];
  if (ev.source_ip) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="source_ip" data-value="${ev.source_ip}" title="Filter explorer by source IP">${icon('search', 12)} ${esc(ev.source_ip)}</button>`);
  if (ev.destination_ip) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="destination_ip" data-value="${ev.destination_ip}" title="Filter explorer by destination IP">${icon('search', 12)} ${esc(ev.destination_ip)}</button>`);
  if (ev.username) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="username" data-value="${ev.username}" title="Filter explorer by username">${icon('user', 12)} ${esc(ev.username)}</button>`);
  if (ev.hostname) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="hostname" data-value="${ev.hostname}" title="Filter explorer by host">${icon('server', 12)} ${esc(ev.hostname)}</button>`);
  if (ev.service_name) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="service_name" data-value="${ev.service_name}" title="Filter explorer by service">${icon('cpu', 12)} ${esc(ev.service_name)}</button>`);
  if (ev.action) pivots.push(html`<button type="button" class="btn btn-xs" data-pivot="action" data-value="${ev.action}" title="Filter explorer by action">${icon('tag', 12)} ${esc(humanLabel(ev.action))}</button>`);
  return pivots;
}

function overviewTab(data) {
  const ev = data.event;
  const fields = ev.fields || {};
  const supportFlags = [];
  if (fields.support_only) supportFlags.push('support_only');
  if (fields.duplicate) supportFlags.push('duplicate');
  const rows = [
    kvRow('Timestamp', fmtDateTime(ev.timestamp, true), { mono: true }),
    kvRow('Raw timestamp', ev.timestamp_raw ? String(ev.timestamp_raw) : '', { mono: true }),
    kvRow('Event type', humanLabel(ev.event_type), { rawHtml: false }),
    kvRow('Outcome', ev.outcome ? humanLabel(ev.outcome) : '', { cls: `outcome-${ev.outcome || 'info'}` }),
    kvRow('Source', `${ev.source_type || '—'}${ev.source ? ` · ${ev.source}` : ''}`),
    kvRow('Hostname', ev.hostname || '', { mono: true }),
    kvRow('Username', ev.username || ''),
    kvRow('Actor', ev.actor || ''),
    kvRow('Target user', ev.target_user || ''),
    kvRow('Source IP', ev.source_ip ? `${ev.source_ip}${ev.source_port ? `:${ev.source_port}` : ''}` : '', { mono: true }),
    kvRow('Destination', ev.destination_ip ? `${ev.destination_ip}${ev.destination_port ? `:${ev.destination_port}` : ''}` : '', { mono: true }),
    kvRow('Action', humanLabel(ev.action || ''), { mono: true }),
    kvRow('Severity', ev.severity),
    kvRow('Event ID', ev.event_id ? String(ev.event_id) : ''),
    kvRow('Logon type', ev.logon_type || ''),
    kvRow('Service', ev.service_name || ''),
    kvRow('Process', ev.process_name || ''),
    kvRow('Line number', ev.line_number !== null && ev.line_number !== undefined ? String(ev.line_number) : ''),
    kvRow('Import', data.import ? `${data.import.filename} · ${data.import.format_label || data.import.format || ''}` : ''),
    kvRow('Ingested', `${fmtDateTime(ev.ingested_at)} (${fmtRelative(ev.ingested_at)})`),
    kvRow('Review status', reviewBadge(ev.review_status)),
    kvRow('Command', ev.command || '', { wide: true, mono: true }),
    kvRow('Message', ev.message || '', { wide: true }),
  ].filter(Boolean);
  const extra = Object.entries(fields).filter(([k]) => !['support_only', 'duplicate'].includes(k) && k !== 'fields');
  const extraRows = extra.map(([k, v]) => kvRow(humanLabel(k), typeof v === 'object' ? JSON.stringify(v) : String(v), { mono: true }));
  return html`
    <div class="stack">
      ${ev.severity && ['high', 'critical'].includes(ev.severity) ? html`
        <div class="callout warn"><span class="callout-ico">${icon('alert-triangle', 16)}</span>
        <div>This event is tagged <b>${esc(ev.severity)}</b> by the parser. Review the raw evidence and any linked detections before drawing conclusions.</div></div>` : ''}
      <div class="kv">${rows}</div>
      ${supportFlags.length ? html`<div class="callout"><span class="callout-ico">${icon('info', 16)}</span><div>Parser flags: ${supportFlags.map((f) => html`<span class="tag mono">${f}</span> `).join('')} — these records support context and are excluded from some detection heuristics.</div></div>` : ''}
      ${extraRows.length ? html`<div class="col"><div class="code-label">${icon('layers', 13)} Additional parsed fields</div><div class="kv">${extraRows}</div></div>` : ''}
      <div class="row wrap">${eventPivotButtons(ev)}</div>
    </div>`;
}

function evidenceTab(data) {
  const ev = data.event;
  return html`
    <div class="col">
      <div class="callout"><span class="callout-ico">${icon('shield', 16)}</span><div>Raw evidence preserved byte-for-byte at import time (truncated to the record limit). Nothing in this view is modified by LogLens.</div></div>
      <div>
        <div class="code-label">${icon('terminal', 13)} Original log record${ev.line_number ? ` · line ${ev.line_number}` : ''}</div>
        <pre class="raw tall">${ev.raw || '(no raw record stored)'}</pre>
      </div>
      <div class="row wrap">
        <button type="button" class="btn btn-sm" data-action="copy-raw">${icon('copy', 14)} Copy raw record</button>
        ${data.import?.evidence_available ? html`<button type="button" class="btn btn-sm" data-action="open-import">${icon('external-link', 14)} Open import details</button>` : ''}
      </div>
    </div>`;
}

function fieldsTab(data) {
  const ev = data.event;
  const fields = ev.fields || {};
  const payload = { timestamp: ev.timestamp, source_type: ev.source_type, source: ev.source, hostname: ev.hostname, username: ev.username, actor: ev.actor, target_user: ev.target_user, source_ip: ev.source_ip, source_port: ev.source_port, destination_ip: ev.destination_ip, destination_port: ev.destination_port, action: ev.action, outcome: ev.outcome, event_type: ev.event_type, severity: ev.severity, event_id: ev.event_id, logon_type: ev.logon_type, process_name: ev.process_name, command: ev.command, service_name: ev.service_name, message: ev.message, fields };
  return html`
    <div class="col">
      <div class="callout info"><span class="callout-ico">${icon('layers', 16)}</span><div>Normalized record produced by LogLens parsers. Detection rules operate on these normalized fields; raw evidence is never modified.</div></div>
      <pre class="raw tall">${JSON.stringify(payload, null, 2)}</pre>
      <div><button type="button" class="btn btn-sm" data-action="copy-fields">${icon('copy', 14)} Copy normalized JSON</button></div>
    </div>`;
}

function detectionsTab(data, ctx) {
  if (!data.detections.length) {
    return html`<div class="callout good"><span class="callout-ico">${icon('check-circle', 16)}</span><div>No detections reference this event. It may still be contextually relevant — use the pivot buttons on the Overview tab to explore nearby activity.</div></div>`;
  }
  return html`<div class="stack">${data.detections.map((d) => html`
    <div class="card" style="cursor:pointer" data-open-detection="${d.id}">
      <div class="det-card">
        <div class="det-card-top">
          ${sevBadge(d.severity)}
          ${detStatusBadge(d.status)}
          <span class="spacer"></span>
          <span class="prio prio-${prioKey(d.priority_label)}">${prioKey(d.priority_label)}${d.priority_score !== undefined ? html` · ${d.priority_score}` : ''}</span>
        </div>
        <div class="det-card-title">${d.title}</div>
        <div class="det-card-summary">${d.description || d.explanation || ''}</div>
        <div class="det-card-foot">
          <span class="tag">${d.rule_id}</span>
          <span class="metric-inline">${icon('activity', 13)} Confidence <b>${d.confidence}%</b></span>
          <span class="metric-inline">${icon('clock', 13)} ${fmtDateTime(d.first_seen || d.timestamp || '')}</span>
          <span class="spacer"></span>
          <span class="btn btn-xs" data-open-detection="${d.id}">Open detection ${icon('chevron-right', 12)}</span>
        </div>
      </div>
    </div>`)}</div>`;
}

function correlatedTab(data) {
  if (!data.correlated.length) {
    return html`<div class="callout"><span class="callout-ico">${icon('git-branch', 16)}</span><div>No correlated events in the configured window. Correlation uses shared indicators (IP, username, hostname, event type) and the investigation window.</div></div>`;
  }
  return html`<div class="stack">${data.correlated.map((c) => {
    const ev = c.event;
    return html`
      <div class="tl-card" data-open-event="${ev.id}" style="cursor:pointer">
        <div class="tl-card-top">
          ${sevBadge(ev.severity)}
          <span class="tl-card-action">${humanLabel(ev.action || ev.event_type || 'event')}</span>
          ${ev.username ? html`<span class="tag mono">${ev.username}</span>` : ''}
          <span class="spacer"></span>
          <span class="small muted">${c.direction === 'before' ? html`- ${fmtDelta(c.delta_ms)}` : `+ ${fmtDelta(c.delta_ms)}`}</span>
        </div>
        <div class="tl-card-msg">${ev.message || ''}</div>
        <div class="tl-card-meta">
          <span>${fmtDateTime(ev.timestamp, true)}</span>
          ${ev.hostname ? html`<span>${icon('server', 12)} ${ev.hostname}</span>` : ''}
          ${ev.source_ip ? html`<span>${icon('globe', 12)} ${ev.source_ip}</span>` : ''}
          ${ev.destination_ip ? html`<span>${icon('arrow-right', 12)} ${ev.destination_ip}</span>` : ''}
          <span>${icon('link', 12)} weight ${c.weight}${c.indicators.length ? ` · ${c.indicators.map((i) => esc(i.type)).join(', ')}` : ''}</span>
        </div>
      </div>`;
  })}</div>`;
}

function notesTab(data, ctx) {
  const notes = data.notes || [];
  return html`
    <div class="stack">
      <div class="compose">
        <textarea class="textarea" id="drawer-note" maxlength="8000" placeholder="Add an analyst note for this event (observations, questions, next steps)…"></textarea>
        <div class="compose-row">
          <button type="button" class="btn btn-primary btn-sm" data-action="add-note">${icon('plus', 14)} Save note</button>
          <span class="muted small">Notes are stored locally with this investigation and included in generated reports.</span>
        </div>
      </div>
      ${notes.length ? html`<div class="code-label">${icon('edit', 13)} ${notes.length} note${notes.length === 1 ? '' : 's'} on this event</div>` : ''}
      ${notes.map((n) => html`
        <div class="note-card" data-note-id="${n.id}">
          <div class="note-head">
            <span class="note-author">${esc(n.author || 'Analyst')}</span>
            <span>${fmtDateTime(n.created_at)}</span>
            ${n.created_at !== n.updated_at ? html`<span class="muted">· edited ${fmtRelative(n.updated_at)}</span>` : ''}
            <span class="spacer"></span>
            <button type="button" class="btn btn-xs btn-ghost" data-edit-note="${n.id}" title="Edit note">${icon('edit', 12)}</button>
            <button type="button" class="btn btn-xs btn-ghost" data-delete-note="${n.id}" title="Delete note" style="color:#ff8fa3">${icon('trash-2', 12)}</button>
          </div>
          <div class="note-body">${esc(n.body)}</div>
        </div>`)}
      ${!notes.length ? html`<div class="muted small">No notes yet for this event.</div>` : ''}
    </div>`;
}

export async function openEventDrawer(eventId, ctx, opts = {}) {
  const startTab = opts.tab || 'overview';
  let activeTab = TABS.some((t) => t.id === startTab) ? startTab : 'overview';
  let data = null;
  let loading = true;
  let error = null;

  const handle = openOverlay({
    kind: 'drawer',
    size: opts.size || 'drawer-lg',
    dismissible: true,
    content: html`<div class="drawer-head"><h3>Loading event…</h3></div><div class="drawer-body"></div>`,
    onClose: () => { if (opts.onClose) opts.onClose(); },
  });

  function tabCounts() {
    if (!data) return {};
    return { detections: data.detections.length, correlated: data.correlated.length, notes: (data.notes || []).length };
  }

  function renderHead() {
    const head = handle.panel.querySelector('.drawer-head');
    if (!head) return;
    if (loading) { setHtml(head, html`<div class="grow"><h3>Event #${eventId}</h3><div class="sub">Loading record…</div></div><button type="button" class="icon-btn" data-close aria-label="Close">${icon('x', 18)}</button>`); return; }
    if (error) { setHtml(head, html`<div class="grow"><h3>Event unavailable</h3><div class="sub">${esc(error)}</div></div><button type="button" class="icon-btn" data-close aria-label="Close">${icon('x', 18)}</button>`); return; }
    const ev = data.event;
    setHtml(head, html`
      <div class="grow" style="min-width:0">
        <div class="row wrap" style="gap:8px">
          ${sevBadge(ev.severity)}
          <h3 class="truncate" style="max-width:100%">${humanLabel(ev.action || ev.event_type || 'Event')} · #${ev.id}</h3>
          ${reviewBadge(ev.review_status)}
        </div>
        <div class="sub">
          <span>${icon('clock', 13)} ${fmtDateTime(ev.timestamp, true)} (${fmtRelative(ev.timestamp)})</span>
          ${ev.hostname ? html`<span>${icon('server', 13)} ${esc(ev.hostname)}</span>` : ''}
          ${ev.username ? html`<span>${icon('user', 13)} ${esc(ev.username)}</span>` : ''}
          ${ev.source_ip ? html`<span>${icon('globe', 13)} ${esc(ev.source_ip)}</span>` : ''}
        </div>
      </div>
      <button type="button" class="icon-btn" data-close aria-label="Close panel">${icon('x', 18)}</button>`);
  }

  function renderTabs() {
    const el = handle.panel.querySelector('.drawer-tabs');
    if (!el) return;
    const counts = tabCounts();
    setHtml(el, html`<div class="tabs" role="tablist">${TABS.map((t) => html`
      <button type="button" class="tab ${activeTab === t.id ? 'active' : ''}" data-tab="${t.id}" role="tab" aria-selected="${activeTab === t.id ? raw('true') : raw('false')}">
        ${t.label}${counts[t.id] !== undefined && counts[t.id] > 0 ? html`<span class="count">${counts[t.id]}</span>` : ''}
      </button>`)}</div>`);
  }

  function renderBody() {
    const el = handle.panel.querySelector('.drawer-body');
    if (!el) return;
    if (loading) { setHtml(el, html`<div class="empty"><div class="boot-mark" style="width:26px;height:26px;border-width:2px"></div><div class="empty-text">Loading event…</div></div>`); return; }
    if (error) {
      setHtml(el, html`<div class="empty"><div class="empty-ico">${icon('alert-triangle', 22)}</div><div class="empty-title">Could not load event</div><div class="empty-text">${esc(error)}</div><div class="empty-actions"><button type="button" class="btn btn-sm" data-action="retry">${icon('refresh', 14)} Retry</button></div></div>`);
      return;
    }
    let content = '';
    switch (activeTab) {
      case 'evidence': content = evidenceTab(data); break;
      case 'fields': content = fieldsTab(data); break;
      case 'detections': content = detectionsTab(data, ctx); break;
      case 'correlated': content = correlatedTab(data); break;
      case 'notes': content = notesTab(data, ctx); break;
      default: content = overviewTab(data); break;
    }
    setHtml(el, content);
  }

  function renderFooter() {
    const el = handle.panel.querySelector('.drawer-foot');
    if (!el) return;
    if (!data) { setHtml(el, html`<span class="muted small">Loading…</span>`); return; }
    const ev = data.event;
    const statuses = [
      ['reviewed', 'Reviewed', 'check-circle', 'btn-success'],
      ['suspicious', 'Suspicious', 'alert-triangle', 'btn-warn'],
      ['false_positive', 'False positive', 'x-circle', 'btn'],
      ['unreviewed', 'Reset review', 'rotate-ccw', 'btn-ghost'],
    ];
    setHtml(el, html`
      <span class="small muted" style="margin-right:4px">Review:</span>
      ${statuses.map(([value, label, ic, cls]) => html`
        <button type="button" class="btn btn-sm ${cls}" data-review="${value}" ${ev.review_status === value ? raw('disabled') : ''}>${icon(ic, 14)} ${label}</button>`)}
      <span class="spacer"></span>
      ${data.import ? html`<button type="button" class="btn btn-sm btn-ghost" data-action="open-import" title="Open the source import">${icon('folder', 14)} Import</button>` : ''}
      <button type="button" class="btn btn-sm btn-ghost" data-action="copy-id" title="Copy event reference">${icon('copy', 14)} #${ev.id}</button>`);
  }

  function renderAll() {
    if (!handle.panel.querySelector('.drawer-tabs')) {
      handle.setContent(html`
        <div class="drawer-head"></div>
        <div class="drawer-tabs"></div>
        <div class="drawer-body"></div>
        <div class="drawer-foot"></div>`);
    }
    renderHead();
    renderTabs();
    renderBody();
    renderFooter();
  }

  async function load() {
    loading = true;
    error = null;
    renderAll();
    try {
      data = await api.event(eventId);
      loading = false;
      renderAll();
    } catch (err) {
      loading = false;
      error = err.message || 'Request failed.';
      renderAll();
    }
  }

  renderAll();
  await load();

  handle.panel.addEventListener('click', async (e) => {
    const closeBtn = e.target.closest('[data-close]');
    if (closeBtn) { handle.close(); return; }
    const tabBtn = e.target.closest('[data-tab]');
    if (tabBtn) { activeTab = tabBtn.dataset.tab; renderTabs(); renderBody(); return; }
    const openDet = e.target.closest('[data-open-detection]');
    if (openDet) { handle.close(); ctx.openDetection(Number(openDet.dataset.openDetection)); return; }
    const openEv = e.target.closest('[data-open-event]');
    if (openEv) { handle.close(); openEventDrawer(Number(openEv.dataset.openEvent), ctx); return; }
    const pivot = e.target.closest('[data-pivot]');
    if (pivot) {
      handle.close();
      setPendingEventFilter({ [pivot.dataset.pivot]: pivot.dataset.value });
      navigate('events');
      return;
    }
    const review = e.target.closest('[data-review]');
    if (review) {
      const status = review.dataset.review;
      try {
        data = await api.reviewEvent(eventId, status);
        toast(`Event marked ${status}.`, 'success', 2500);
        renderAll();
        if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
      } catch (err) { toast(err.message, 'error'); }
      return;
    }
    const action = e.target.closest('[data-action]');
    if (action) {
      const kind = action.dataset.action;
      if (kind === 'retry') { load(); return; }
      if (kind === 'copy-raw' && data) { copyText(data.event.raw || '', 'Raw record copied.'); return; }
      if (kind === 'copy-id' && data) { copyText(`Event #${data.event.id} — ${data.event.timestamp} — ${data.event.message || ''}`, 'Event reference copied.'); return; }
      if (kind === 'copy-fields' && data) {
        copyText(JSON.stringify({ event: data.event }, null, 2), 'Normalized record copied.');
        return;
      }
      if (kind === 'open-import' && data?.import) {
        openImportModal(data.import.id);
        return;
      }
      if (kind === 'add-note' && data) {
        const box = handle.panel.querySelector('#drawer-note');
        const body = (box?.value || '').trim();
        if (!body) { box?.focus(); toast('Write a note before saving.', 'warn', 2600); return; }
        action.disabled = true;
        try {
          await api.createNote(ctx.state.invId, { body, event_id: data.event.id, author: 'Analyst' });
          data = await api.event(eventId);
          toast('Note saved.', 'success', 2200);
          renderAll();
        } catch (err) { toast(err.message, 'error'); }
        action.disabled = false;
        return;
      }
      return;
    }
    const editNote = e.target.closest('[data-edit-note]');
    if (editNote) {
      const id = Number(editNote.dataset.editNote);
      const note = (data.notes || []).find((n) => n.id === id);
      if (!note) return;
      const next = await ctx.openPrompt({ title: 'Edit note', label: 'Note', value: note.body, required: true, confirmLabel: 'Save note' });
      if (next === null) return;
      try {
        await api.updateNote(id, { body: next });
        data = await api.event(eventId);
        renderAll();
        toast('Note updated.', 'success', 2200);
      } catch (err) { toast(err.message, 'error'); }
      return;
    }
    const deleteNote = e.target.closest('[data-delete-note]');
    if (deleteNote) {
      const id = Number(deleteNote.dataset.deleteNote);
      const ok = await ctx.confirmDialog({ title: 'Delete note?', danger: true, confirmLabel: 'Delete', message: 'This note will be permanently removed.' });
      if (!ok) return;
      try {
        await api.deleteNote(id);
        data = await api.event(eventId);
        renderAll();
        toast('Note deleted.', 'success', 2200);
      } catch (err) { toast(err.message, 'error'); }
    }
  });

  return handle;
}
