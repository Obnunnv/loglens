// Detection detail drawer: explanation, evidence timeline, triage, notes, related detections, report action.
import { api } from './api.js';
import {
  html, raw, setHtml, esc, icon, toast, openOverlay, openModal, fmtDateTime, fmtRelative, fmtNumber,
  sevBadge, detStatusBadge, humanLabel, copyText, confidenceText, prioKey,
} from './ui.js';
import { openEventDrawer } from './event-drawer.js';

const TRIAGE = [
  ['open', 'Reopen', 'rotate-ccw', 'btn'],
  ['investigating', 'Investigating', 'search', 'btn'],
  ['confirmed', 'Confirmed', 'alert-octagon', 'btn-danger'],
  ['false_positive', 'False positive', 'x-circle', 'btn'],
  ['closed', 'Close finding', 'check', 'btn-success'],
];

function ruleInfoCard(rule) {
  if (!rule) return '';
  return html`
    <div class="rule-config-block">
      <div class="row wrap" style="gap:8px">
        <span class="tag">${esc(rule.id)}</span>
        <b style="font-size:13px">${esc(rule.name)}</b>
        ${rule.category ? html`<span class="tag">${esc(rule.category)}</span>` : ''}
        ${rule.mitre ? html`<span class="tag mono">${esc(rule.mitre)}</span>` : ''}
      </div>
      <div class="muted small" style="line-height:1.5">${esc(rule.description || '')}</div>
      <div class="rule-meta">
        <span class="metric-inline">Rule severity <b>${esc(rule.severity)}</b></span>
        <span class="metric-inline">Confidence <b>${rule.confidence}%</b></span>
        <span class="metric-inline">Version <b>${rule.version || 1}</b></span>
        ${rule.enabled === false ? html`<span class="badge sev-medium">disabled</span>` : ''}
      </div>
    </div>`;
}

export async function openDetectionDrawer(detectionId, ctx) {
  let data = null;
  let loading = true;
  let error = null;

  const handle = openOverlay({
    kind: 'drawer',
    size: 'drawer-lg',
    content: html`<div class="drawer-head"><h3>Loading detection…</h3></div><div class="drawer-body"></div><div class="drawer-foot"></div>`,
  });

  function renderHead() {
    const head = handle.panel.querySelector('.drawer-head');
    if (!head) return;
    if (loading) { setHtml(head, html`<div class="grow"><h3>Detection #${detectionId}</h3><div class="sub">Loading…</div></div><button type="button" class="icon-btn" data-close aria-label="Close">${icon('x', 18)}</button>`); return; }
    if (error) { setHtml(head, html`<div class="grow"><h3>Detection unavailable</h3><div class="sub">${esc(error)}</div></div><button type="button" class="icon-btn" data-close aria-label="Close">${icon('x', 18)}</button>`); return; }
    const d = data.detection;
    setHtml(head, html`
      <div class="grow" style="min-width:0">
        <div class="row wrap" style="gap:8px">
          ${sevBadge(d.severity)}
          <span class="prio prio-${prioKey(d.priority_label)}" title="${esc(d.priority_label || '')}">${prioKey(d.priority_label)}${d.priority_score !== undefined ? html` · ${d.priority_score}` : ''}</span>
          ${detStatusBadge(d.status)}
          <h3 class="truncate" style="max-width:100%">${d.title}</h3>
        </div>
        <div class="sub">
          <span>${icon('clock', 13)} ${fmtDateTime(d.first_seen)} → ${fmtDateTime(d.last_seen)}</span>
          <span>${icon('activity', 13)} ${fmtNumber(d.event_count)} evidence event${d.event_count === 1 ? '' : 's'}</span>
          <span>${icon('shield', 13)} ${esc(d.rule_name)} · ${d.confidence}% confidence</span>
        </div>
      </div>
      <button type="button" class="icon-btn" data-close aria-label="Close panel">${icon('x', 18)}</button>`);
  }

  function renderBody() {
    const el = handle.panel.querySelector('.drawer-body');
    if (!el) return;
    if (loading) { setHtml(el, html`<div class="empty"><div class="boot-mark" style="width:26px;height:26px;border-width:2px"></div><div class="empty-text">Loading detection…</div></div>`); return; }
    if (error) {
      setHtml(el, html`<div class="empty"><div class="empty-ico">${icon('alert-triangle', 22)}</div><div class="empty-title">Could not load detection</div><div class="empty-text">${esc(error)}</div><div class="empty-actions"><button type="button" class="btn btn-sm" data-action="retry">${icon('refresh', 14)} Retry</button></div></div>`);
      return;
    }
    const d = data.detection;
    const entities = d.entities || {};
    const entityEntries = Object.entries(entities).filter(([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length));
    setHtml(el, html`
      <div class="stack">
        <div class="callout warn">
          <span class="callout-ico">${icon('info', 16)}</span>
          <div><b>Automated lead — not a confirmed attack.</b> This finding was produced by heuristic rule <span class="mono">${esc(d.rule_id)}</span> (confidence ${d.confidence}%, ${confidenceText(d.confidence)}). Validate it against the raw evidence, change records, and account context before escalating. False positives are expected and should be triaged.</div>
        </div>
        <div>
          <div class="code-label">${icon('help-circle', 13)} Why this fired</div>
          <div class="muted" style="line-height:1.6;white-space:pre-wrap">${esc(d.description || d.explanation || '')}</div>
        </div>
        ${entityEntries.length ? html`
          <div>
            <div class="code-label">${icon('target', 13)} Key entities</div>
            <div class="row wrap" style="gap:6px">
              ${entityEntries.map(([k, v]) => html`
                <button type="button" class="tag clickable mono" data-entity="${k}" title="Pivot explorer to ${esc(humanLabel(k))}: ${esc(String(Array.isArray(v) ? v.join(', ') : v))}">${esc(humanLabel(k))}: ${esc(Array.isArray(v) ? v.slice(0, 3).join(', ') : String(v))}${Array.isArray(v) && v.length > 3 ? html` +${v.length - 3}` : ''}</button>`)}
            </div>
          </div>` : ''}
        ${ruleInfoCard(data.rule)}
        <div>
          <div class="code-label">${icon('list', 13)} Evidence timeline (${fmtNumber(d.event_count)} event${d.event_count === 1 ? '' : 's'})</div>
          <div class="stack" style="gap:7px">
            ${(data.detection.evidence_events || []).map((ev) => html`
              <div class="tl-card" data-open-event="${ev.id}" style="cursor:pointer">
                <div class="tl-card-top">
                  ${sevBadge(ev.severity)}
                  <span class="tl-card-action">${humanLabel(ev.action || ev.event_type || 'event')}</span>
                  ${ev.username ? html`<span class="tag mono">${esc(ev.username)}</span>` : ''}
                  <span class="spacer"></span>
                  <span class="small muted">${ev.evidence_role ? esc(humanLabel(ev.evidence_role)) : ''}</span>
                </div>
                <div class="tl-card-msg">${esc(ev.message || '')}</div>
                <div class="tl-card-meta">
                  <span>${fmtDateTime(ev.timestamp, true)}</span>
                  ${ev.hostname ? html`<span>${icon('server', 12)} ${esc(ev.hostname)}</span>` : ''}
                  ${ev.source_ip ? html`<span>${icon('globe', 12)} ${esc(ev.source_ip)}</span>` : ''}
                  ${ev.destination_ip ? html`<span>${icon('arrow-right', 12)} ${esc(ev.destination_ip)}</span>` : ''}
                </div>
              </div>`)}
          </div>
        </div>
        ${data.related_detections.length ? html`
          <div>
            <div class="code-label">${icon('link', 13)} Related detections sharing evidence</div>
            <div class="stack" style="gap:7px">
              ${data.related_detections.map((r) => html`
                <div class="tl-card" data-open-detection="${r.id}" style="cursor:pointer">
                  <div class="tl-card-top">
                    ${sevBadge(r.severity)}
                    <span class="tl-card-action">${esc(r.title)}</span>
                    <span class="spacer"></span>
                    ${detStatusBadge(r.status)}
                  </div>
                  <div class="tl-card-meta"><span>${esc(r.rule_id)}</span><span>${fmtNumber(r.shared_events)} shared event${r.shared_events === 1 ? '' : 's'}</span></div>
                </div>`)}
            </div>
          </div>` : ''}
        <div>
          <div class="code-label">${icon('edit', 13)} Analyst notes (${(data.notes || []).length})</div>
          <div class="compose">
            <textarea class="textarea" id="det-note" maxlength="8000" placeholder="Record what you checked, who you contacted, and what was decided…"></textarea>
            <div class="compose-row">
              <button type="button" class="btn btn-primary btn-sm" data-action="add-note">${icon('plus', 14)} Save note</button>
              <span class="muted small">Notes appear on the case-notes page and in generated reports.</span>
            </div>
          </div>
          ${(data.notes || []).length ? html`<div class="stack mt-8" style="gap:8px">
            ${data.notes.map((n) => html`
              <div class="note-card">
                <div class="note-head">
                  <span class="note-author">${esc(n.author || 'Analyst')}</span>
                  <span>${fmtDateTime(n.created_at)}</span>
                  <span class="spacer"></span>
                  <button type="button" class="btn btn-xs btn-ghost" data-delete-note="${n.id}" title="Delete note" style="color:#ff8fa3">${icon('trash-2', 12)}</button>
                </div>
                <div class="note-body">${esc(n.body)}</div>
              </div>`)}
          </div>` : ''}
        </div>
      </div>`);
  }

  function renderFooter() {
    const el = handle.panel.querySelector('.drawer-foot');
    if (!el) return;
    if (!data) { setHtml(el, html`<span class="muted small">Loading…</span>`); return; }
    const d = data.detection;
    setHtml(el, html`
      <span class="small muted" style="margin-right:2px">Triage:</span>
      ${TRIAGE.map(([value, label, ic, cls]) => html`
        <button type="button" class="btn btn-sm ${cls}" data-triage="${value}" ${d.status === value ? raw('disabled') : ''}>${icon(ic, 14)} ${label}</button>`)}
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm" data-action="report">${icon('file-text', 14)} Report</button>
      <button type="button" class="btn btn-sm btn-ghost" data-action="copy-summary" title="Copy finding summary">${icon('copy', 14)} Summary</button>`);
  }

  function renderAll() { renderHead(); renderBody(); renderFooter(); }

  async function load() {
    loading = true;
    error = null;
    renderAll();
    try {
      data = await api.detection(detectionId);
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
    const retry = e.target.closest('[data-action="retry"]');
    if (retry) { load(); return; }
    const openEv = e.target.closest('[data-open-event]');
    if (openEv) { openEventDrawer(Number(openEv.dataset.openEvent), ctx, { tab: 'evidence' }); return; }
    const openDet = e.target.closest('[data-open-detection]');
    if (openDet) { handle.close(); openDetectionDrawer(Number(openDet.dataset.openDetection), ctx); return; }
    const entity = e.target.closest('[data-entity]');
    if (entity) {
      const key = entity.dataset.entity;
      const value = Array.isArray(data.detection.entities?.[key]) ? data.detection.entities[key].join(',') : String(data.detection.entities?.[key] ?? '');
      handle.close();
      const { setPendingEventFilter, navigate } = await import('./store.js');
      const field = key.includes('ip') ? (key.includes('dest') ? 'destination_ip' : 'source_ip') : key;
      setPendingEventFilter({ [field]: value });
      navigate('events');
      return;
    }
    const triage = e.target.closest('[data-triage]');
    if (triage) {
      const status = triage.dataset.triage;
      triage.disabled = true;
      try {
        data = await api.updateDetection(detectionId, status);
        toast(`Finding marked ${humanLabel(status)}.`, 'success', 2500);
        renderAll();
        if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
      } catch (err) { toast(err.message, 'error'); }
      triage.disabled = false;
      return;
    }
    const action = e.target.closest('[data-action]');
    if (action) {
      const kind = action.dataset.action;
      if (kind === 'copy-summary') {
        const d = data.detection;
        copyText(`${d.title} [${d.severity}/${d.priority_label} · ${d.confidence}%] — ${d.evidence_summary}\nRule: ${d.rule_id}. Window: ${d.first_seen} → ${d.last_seen}. Automated lead, not confirmed.`, 'Finding summary copied.');
        return;
      }
      if (kind === 'add-note') {
        const box = handle.panel.querySelector('#det-note');
        const body = (box?.value || '').trim();
        if (!body) { box?.focus(); toast('Write a note before saving.', 'warn', 2600); return; }
        action.disabled = true;
        try {
          await api.createNote(ctx.state.invId, { body, detection_id: data.detection.id, author: 'Analyst' });
          data = await api.detection(detectionId);
          toast('Note saved.', 'success', 2200);
          renderAll();
        } catch (err) { toast(err.message, 'error'); }
        action.disabled = false;
        return;
      }
      if (kind === 'report') {
        const modal = openModal({
          title: 'Generate detection report',
          iconName: 'file-text',
          body: html`
            <div class="field"><label for="rp-title">Title</label><input id="rp-title" class="input" maxlength="200" value="Detection report: ${esc(data.detection.title)}" /></div>
            <div class="field"><label for="rp-analyst">Generated by</label><input id="rp-analyst" class="input" maxlength="80" value="Analyst" /></div>
            <div class="callout"><span class="callout-ico">${icon('info', 16)}</span><div>The report includes the finding explanation, evidence timeline, raw log records, and analyst notes. Automated conclusions are visually separated from raw evidence.</div></div>`,
          footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-go>${icon('file-text', 15)} Generate</button>`,
          onMount: (panel, h) => {
            panel.querySelector('[data-cancel]').addEventListener('click', () => h.close());
            panel.querySelector('[data-go]').addEventListener('click', async () => {
              const btn = panel.querySelector('[data-go]');
              btn.disabled = true;
              try {
                const res = await api.createReport(ctx.state.invId, {
                  scope: 'detection',
                  detection_id: data.detection.id,
                  title: panel.querySelector('#rp-title').value.trim() || undefined,
                  generated_by: panel.querySelector('#rp-analyst').value.trim() || undefined,
                });
                h.close();
                handle.close();
                toast('Report generated.', 'success');
                const { navigate: nav } = await import('./store.js');
                nav('reports', res.report.id);
              } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
            });
          },
        });
        modal.panel.addEventListener('mousedown', (e) => e.stopPropagation());
        return;
      }
      return;
    }
    const del = e.target.closest('[data-delete-note]');
    if (del) {
      const ok = await ctx.confirmDialog({ title: 'Delete note?', danger: true, confirmLabel: 'Delete', message: 'This note will be permanently removed.' });
      if (!ok) return;
      try {
        await api.deleteNote(Number(del.dataset.deleteNote));
        data = await api.detection(detectionId);
        renderAll();
        toast('Note deleted.', 'success', 2200);
      } catch (err) { toast(err.message, 'error'); }
    }
  });

  return handle;
}
