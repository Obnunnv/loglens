// Detections view: filterable list of findings with triage shortcuts and drill-down.
import { state, takePendingDetectionFilter, navigate } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, toast, fmtNumber, fmtDateTime, fmtRelative,
  sevBadge, detStatusBadge, humanLabel, titleCase, emptyState, errorBlock, loadingBlock, debounce, prioKey,
} from '../ui.js';

const STATUS_TABS = [
  { id: '', label: 'All' },
  { id: 'active', label: 'Active' },
  { id: 'open', label: 'Open' },
  { id: 'investigating', label: 'Investigating' },
  { id: 'confirmed', label: 'Confirmed' },
  { id: 'false_positive', label: 'False positive' },
  { id: 'closed', label: 'Closed' },
];

export async function render(ctx, root) {
  const invId = state.invId;
  const filters = {
    status: 'active',
    severity: '',
    rule_id: '',
    q: '',
    sort: 'priority',
    page: 1,
    page_size: 100,
  };
  const pending = takePendingDetectionFilter();
  if (pending) {
    if (pending.status) filters.status = pending.status;
    if (pending.severity) filters.severity = pending.severity;
    if (pending.rule_id) filters.rule_id = pending.rule_id;
    if (pending.q) filters.q = pending.q;
  }
  let data = null;
  let error = null;
  let rules = [];
  try { rules = (await api.rules(invId)).rules || []; } catch { /* rule names are only used for the filter select */ }

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  function filterControls() {
    return html`
      <div class="card">
        <div class="card-body">
          <div class="row wrap" style="gap:10px;align-items:flex-end">
            <div class="field grow" style="min-width:220px">
              <label for="det-q">Search findings</label>
              <div class="search-box">
                <span class="search-ico">${icon('search', 14)}</span>
                <input id="det-q" class="input" placeholder="Title, explanation, rule, or evidence text…" value="${esc(filters.q)}" autocomplete="off" />
              </div>
            </div>
            <div class="field narrow">
              <label for="det-sev">Severity</label>
              <select id="det-sev" class="select">
                <option value="">All severities</option>
                ${['critical', 'high', 'medium', 'low', 'info'].map((s) => html`<option value="${s}" ${filters.severity === s ? raw('selected') : ''}>${titleCase(s)}</option>`)}
              </select>
            </div>
            <div class="field narrow">
              <label for="det-rule">Rule</label>
              <select id="det-rule" class="select">
                <option value="">All rules</option>
                ${ruleOptions()}
              </select>
            </div>
            <div class="field narrow">
              <label for="det-sort">Sort</label>
              <select id="det-sort" class="select">
                <option value="priority" ${filters.sort === 'priority' ? raw('selected') : ''}>Priority score</option>
                <option value="severity" ${filters.sort === 'severity' ? raw('selected') : ''}>Severity</option>
                <option value="newest" ${filters.sort === 'newest' ? raw('selected') : ''}>Most recent</option>
                <option value="oldest" ${filters.sort === 'oldest' ? raw('selected') : ''}>Oldest</option>
              </select>
            </div>
            <button type="button" class="btn btn-sm" id="det-clear">${icon('x', 14)} Reset</button>
          </div>
          <div class="row wrap mt-12" style="gap:6px" id="det-status-tabs">
            ${STATUS_TABS.map((t) => html`
              <button type="button" class="btn btn-xs ${filters.status === t.id ? 'active' : ''}" data-status="${t.id}">${t.label}${t.id === 'active' ? html` <span class="muted small">(not FP/closed)</span>` : ''}</button>`)}
          </div>
        </div>
      </div>`;
  }

  function ruleOptions() {
    const seen = new Set();
    const options = [];
    for (const r of rules) {
      if (seen.has(r.id)) continue;
      seen.add(r.id);
      options.push(html`<option value="${r.id}" ${filters.rule_id === r.id ? raw('selected') : ''}>${esc(r.name)}</option>`);
    }
    for (const id of [...new Set((data?.detections || []).map((d) => d.rule_id))].sort()) {
      if (seen.has(id)) continue;
      options.push(html`<option value="${id}" ${filters.rule_id === id ? raw('selected') : ''}>${esc(id)}</option>`);
    }
    return options;
  }

  function summaryStrip() {
    const counts = data?.status_counts || {};
    const total = data?.total || 0;
    const active = Object.entries(counts).reduce((s, [k, v]) => (['false_positive', 'closed'].includes(k) ? s : s + v), 0);
    return html`
      <div class="row wrap" style="gap:10px;align-items:center">
        <span class="badge sev-info">${fmtNumber(total)} finding${total === 1 ? '' : 's'} match</span>
        <span class="badge ${active > 0 ? 'sev-high' : 'sev-info'}">${fmtNumber(active)} active</span>
        ${counts.confirmed ? html`<span class="badge sev-critical">${fmtNumber(counts.confirmed)} confirmed</span>` : ''}
        ${counts.false_positive ? html`<span class="badge sev-info">${fmtNumber(counts.false_positive)} false positive</span>` : ''}
        <span class="spacer"></span>
        <span class="muted small">Findings are automated leads. Confidence combines rule weight, corroboration, and context.</span>
      </div>`;
  }

  function listHtml() {
    if (!data) return loadingBlock('Loading detections…');
    if (error) return errorBlock(error, 'retry');
    if (!data.detections.length) {
      return emptyState({
        iconName: 'check-circle',
        title: filters.status === 'active' ? 'No active findings' : 'No findings match these filters',
        text: 'Detections appear here automatically after logs are ingested. Try clearing filters, or adjust rule thresholds on the Rules page.',
        actions: html`<button type="button" class="btn btn-sm" data-action="clear">${icon('x', 14)} Clear filters</button><button type="button" class="btn btn-sm btn-primary" data-goto="rules">${icon('sliders', 14)} Tune rules</button>`,
      });
    }
    return html`
      <div class="card">
        <div class="det-list">
          ${data.detections.map((d) => html`
            <div class="det-row" data-open-detection="${d.id}">
              <div class="det-sev-col">
                ${sevBadge(d.severity)}
                <span class="prio prio-${prioKey(d.priority_label)}" title="${esc(d.priority_label || '')}">${prioKey(d.priority_label)}</span>
              </div>
              <div style="min-width:0">
                <div class="det-title">${esc(d.title)}</div>
                <div class="det-summary">${esc(d.evidence_summary)}</div>
                <div class="det-meta">
                  <span class="rule-tag">${esc(d.rule_name)}</span>
                  <span class="tag mono">${esc(d.rule_id)}</span>
                  ${detStatusBadge(d.status)}
                  <span>${icon('activity', 12)} ${fmtNumber(d.event_count)} event${d.event_count === 1 ? '' : 's'}</span>
                  <span>${icon('clock', 12)} ${fmtDateTime(d.first_seen)} → ${fmtDateTime(d.last_seen)}</span>
                </div>
              </div>
              <div class="det-side">
                <span class="when">${fmtRelative(d.last_seen)}</span>
                <div class="row" style="gap:4px">
                  <button type="button" class="btn btn-xs btn-ghost" data-triage="investigating" data-id="${d.id}" title="Mark as investigating">${icon('search', 12)}</button>
                  <button type="button" class="btn btn-xs btn-ghost" data-triage="confirmed" data-id="${d.id}" title="Mark as confirmed" style="color:#ff8fa3">${icon('alert-octagon', 12)}</button>
                  <button type="button" class="btn btn-xs btn-ghost" data-triage="false_positive" data-id="${d.id}" title="Mark as false positive">${icon('x-circle', 12)}</button>
                </div>
              </div>
            </div>`)}
        </div>
        ${pager()}
      </div>`;
  }

  function pager() {
    if (!data || data.total_pages <= 1) return '';
    return html`
      <div class="pager">
        <button type="button" class="btn btn-sm btn-icon" data-page="${data.page - 1}" ${data.page <= 1 ? raw('disabled') : ''}>${icon('chevron-left', 14)}</button>
        <span class="pager-info">Page ${data.page} of ${data.total_pages} · ${fmtNumber(data.total)} findings</span>
        <button type="button" class="btn btn-sm btn-icon" data-page="${data.page + 1}" ${data.page >= data.total_pages ? raw('disabled') : ''}>${icon('chevron-right', 14)}</button>
      </div>`;
  }

  function paint() {
    setHtml(page, html`
      ${filterControls()}
      <div class="row wrap" style="gap:10px">${summaryStrip()}</div>
      <div id="det-list">${listHtml()}</div>`);
    bind();
  }

  async function load() {
    try {
      error = null;
      data = await api.detections(invId, {
        status: filters.status || undefined,
        severity: filters.severity || undefined,
        rule_id: filters.rule_id || undefined,
        q: filters.q || undefined,
        sort: filters.sort,
        page: filters.page,
        page_size: filters.page_size,
      });
    } catch (err) {
      error = err.message;
      data = null;
    }
    paint();
  }

  function bind() {
    const qInput = page.querySelector('#det-q');
    const runSearch = debounce(() => { filters.q = qInput.value.trim(); filters.page = 1; load(); }, 350);
    qInput?.addEventListener('input', runSearch);
    qInput?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { filters.q = qInput.value.trim(); filters.page = 1; load(); } });
    page.querySelector('#det-sev')?.addEventListener('change', (e) => { filters.severity = e.target.value; filters.page = 1; load(); });
    page.querySelector('#det-rule')?.addEventListener('change', (e) => { filters.rule_id = e.target.value; filters.page = 1; load(); });
    page.querySelector('#det-sort')?.addEventListener('change', (e) => { filters.sort = e.target.value; filters.page = 1; load(); });
    page.querySelector('#det-clear')?.addEventListener('click', () => {
      filters.status = 'active'; filters.severity = ''; filters.rule_id = ''; filters.q = ''; filters.sort = 'priority'; filters.page = 1;
      load();
    });
    page.querySelectorAll('#det-status-tabs [data-status]').forEach((btn) => {
      btn.addEventListener('click', () => { filters.status = btn.dataset.status; filters.page = 1; load(); });
    });
    page.querySelectorAll('[data-page]').forEach((btn) => {
      btn.addEventListener('click', () => { const p = Number(btn.dataset.page); if (p >= 1) { filters.page = p; load(); page.scrollIntoView({ behavior: 'smooth', block: 'start' }); } });
    });
    page.querySelectorAll('[data-triage]').forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const id = Number(btn.dataset.id);
        btn.disabled = true;
        try {
          await api.updateDetection(id, btn.dataset.triage);
          toast(`Finding marked ${humanLabel(btn.dataset.triage)}.`, 'success', 2500);
          if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
          load();
        } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
      });
    });
    page.querySelectorAll('[data-action="clear"]').forEach((btn) => {
      btn.addEventListener('click', () => { filters.status = ''; filters.severity = ''; filters.rule_id = ''; filters.q = ''; filters.page = 1; load(); });
    });
  }

  await load();
}
