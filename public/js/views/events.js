// Event explorer: search, multi-filter, bulk triage, pagination, and drill-down to event details.
import { state, takePendingEventFilter } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, toast, fmtNumber, fmtDateTime, titleCase, humanLabel,
  sevBadge, reviewBadge, detStatusBadge, emptyState, errorBlock, loadingBlock, debounce,
} from '../ui.js';

const FILTER_FIELDS = [
  { key: 'severity', label: 'Severity', type: 'select', options: ['critical', 'high', 'medium', 'low', 'info'] },
  { key: 'event_type', label: 'Type', type: 'select', options: ['authentication', 'account', 'privilege', 'process', 'network', 'service', 'system', 'audit', 'other'] },
  { key: 'outcome', label: 'Outcome', type: 'select', options: ['success', 'failure', 'info'] },
  { key: 'review_status', label: 'Review', type: 'select', options: ['unreviewed', 'reviewed', 'suspicious', 'false_positive'] },
  { key: 'source_type', label: 'Source type', type: 'select', options: ['linux_auth', 'linux_syslog', 'windows_event', 'json', 'generic_text'] },
];
const TEXT_FIELDS = [
  { key: 'username', label: 'Username', icon: 'user', list: 'usernames' },
  { key: 'ip', label: 'IP (src or dst)', icon: 'globe', list: 'ips' },
  { key: 'hostname', label: 'Hostname', icon: 'server', list: 'hostnames' },
  { key: 'action', label: 'Action', icon: 'tag', list: 'actions' },
  { key: 'service_name', label: 'Service', icon: 'cpu', list: 'services' },
  { key: 'source', label: 'Source', icon: 'layers', list: '' },
];

export async function render(ctx, root) {
  const invId = state.invId;
  const filters = {
    q: '', severity: '', event_type: '', outcome: '', review_status: '', source_type: '',
    username: '', ip: '', hostname: '', action: '', service_name: '', source: '',
    from: '', to: '', sort: 'time_desc', page: 1, page_size: 50,
  };
  const pending = takePendingEventFilter();
  if (pending) Object.assign(filters, pending, { page: 1 });
  let data = null;
  let error = null;
  let options = { usernames: [], ips: [], hostnames: [], sources: [], actions: [], services: [], event_types: [] };
  let selected = new Set();

  try { options = await api.eventFilterOptions(invId); } catch { /* suggestions are optional */ }

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  function datalists() {
    return html`
      <datalist id="usernames">${(options.usernames || []).map((o) => html`<option value="${esc(o.v)}">${esc(String(o.count))}</option>`)}</datalist>
      <datalist id="ips">${(options.ips || []).map((o) => html`<option value="${esc(o.ip)}">${esc(String(o.count))}</option>`)}</datalist>
      <datalist id="hostnames">${(options.hostnames || []).map((o) => html`<option value="${esc(o.v)}">${esc(String(o.count))}</option>`)}</datalist>
      <datalist id="actions">${(options.actions || []).map((o) => html`<option value="${esc(o.v)}">${esc(String(o.count))}</option>`)}</datalist>
      <datalist id="services">${(options.services || []).map((o) => html`<option value="${esc(o.v)}">${esc(String(o.count))}</option>`)}</datalist>`;
  }

  function chips() {
    const chips = [];
    for (const f of FILTER_FIELDS) {
      if (!filters[f.key]) continue;
      chips.push({ key: f.key, label: `${f.label}: ${titleCase(filters[f.key])}` });
    }
    for (const f of TEXT_FIELDS) {
      if (!filters[f.key]) continue;
      chips.push({ key: f.key, label: `${f.label}: ${filters[f.key]}` });
    }
    if (filters.q) chips.push({ key: 'q', label: `Search: ${filters.q}` });
    if (filters.from) chips.push({ key: 'from', label: `From: ${filters.from}` });
    if (filters.to) chips.push({ key: 'to', label: `To: ${filters.to}` });
    if (!chips.length) return '';
    return html`
      <div class="active-filters">
        <span class="small muted">${icon('filter', 12)} Active filters:</span>
        ${chips.map((c) => html`<span class="filter-chip">${esc(c.label)}<button type="button" data-chip="${c.key}" aria-label="Remove filter">${icon('x', 12)}</button></span>`)}
        <button type="button" class="btn btn-xs btn-ghost" data-clear-filters>Clear all</button>
      </div>`;
  }

  function filterBar() {
    return html`
      <div class="card">
        <div class="card-body">
          <div class="filter-bar">
            <div class="field grow" style="min-width:240px">
              <label for="ev-q">Search</label>
              <div class="search-box">
                <span class="search-ico">${icon('search', 14)}</span>
                <input id="ev-q" class="input" placeholder="Search messages, users, commands, IPs, raw text…" value="${esc(filters.q)}" autocomplete="off" />
              </div>
            </div>
            ${FILTER_FIELDS.map((f) => html`
              <div class="field narrow">
                <label for="ev-${f.key}">${f.label}</label>
                <select id="ev-${f.key}" class="select">
                  <option value="">All</option>
                  ${f.options.map((o) => html`<option value="${o}" ${filters[f.key] === o ? raw('selected') : ''}>${titleCase(o)}</option>`)}
                </select>
              </div>`)}
          </div>
          <div class="filter-bar mt-12">
            ${TEXT_FIELDS.map((f) => html`
              <div class="field narrow">
                <label for="ev-${f.key}">${f.label}</label>
                <input id="ev-${f.key}" class="input input-sm" list="${f.list || undefined}" value="${esc(filters[f.key])}" placeholder="Any" autocomplete="off" />
              </div>`)}
            <div class="field narrow"><label for="ev-from">From (UTC)</label><input id="ev-from" type="date" class="input input-sm" value="${esc(filters.from)}" /></div>
            <div class="field narrow"><label for="ev-to">To (UTC)</label><input id="ev-to" type="date" class="input input-sm" value="${esc(filters.to)}" /></div>
            <div class="field narrow">
              <label for="ev-sort">Sort</label>
              <select id="ev-sort" class="select input-sm">
                <option value="time_desc" ${filters.sort === 'time_desc' ? raw('selected') : ''}>Newest first</option>
                <option value="time_asc" ${filters.sort === 'time_asc' ? raw('selected') : ''}>Oldest first</option>
                <option value="severity_desc" ${filters.sort === 'severity_desc' ? raw('selected') : ''}>Severity</option>
              </select>
            </div>
            <button type="button" class="btn btn-sm" id="ev-clear">${icon('x', 14)} Reset</button>
          </div>
          <div class="mt-12">${chips()}</div>
          ${datalists()}
        </div>
      </div>`;
  }

  function bulkBar() {
    if (!selected.size) return '';
    return html`
      <div class="bulk-bar">
        ${icon('check', 14)} <b>${selected.size}</b> selected
        <span class="spacer"></span>
        <button type="button" class="btn btn-xs btn-success" data-bulk="reviewed">${icon('check-circle', 12)} Reviewed</button>
        <button type="button" class="btn btn-xs btn-warn" data-bulk="suspicious">${icon('alert-triangle', 12)} Suspicious</button>
        <button type="button" class="btn btn-xs" data-bulk="false_positive">${icon('x-circle', 12)} False positive</button>
        <button type="button" class="btn btn-xs btn-ghost" data-bulk="unreviewed">${icon('rotate-ccw', 12)} Reset review</button>
        <button type="button" class="btn btn-xs btn-ghost" data-clear-selection>Clear selection</button>
      </div>`;
  }

  function resultsHtml() {
    if (error) return errorBlock(error, 'ev-retry');
    if (!data) return loadingBlock('Searching events…');
    if (!data.events.length) {
      return emptyState({
        iconName: 'search',
        title: 'No events match these filters',
        text: 'Try widening the date range, clearing filters, or searching for a different term. Malformed records from imports are preserved on the Imports & data page.',
        actions: html`<button type="button" class="btn btn-sm" data-clear-filters>Clear filters</button>`,
      });
    }
    const allSelected = data.events.length > 0 && data.events.every((e) => selected.has(e.id));
    return html`
      <div class="card">
        <div class="table-wrap">
          <table class="data">
            <thead>
              <tr>
                <th class="tight" style="width:34px"><input type="checkbox" id="ev-select-all" ${allSelected ? raw('checked') : ''} aria-label="Select all on page" /></th>
                <th>Time (UTC)</th>
                <th>Severity</th>
                <th>Action / type</th>
                <th>User</th>
                <th>Host</th>
                <th>Source → destination</th>
                <th>Message</th>
                <th>Review</th>
                <th>Findings</th>
              </tr>
            </thead>
            <tbody>
              ${data.events.map((ev) => html`
                <tr class="clickable ${selected.has(ev.id) ? 'selected' : ''}" data-event="${ev.id}">
                  <td class="tight"><input type="checkbox" data-select="${ev.id}" ${selected.has(ev.id) ? raw('checked') : ''} aria-label="Select event ${ev.id}" /></td>
                  <td class="cell-time"><span class="time">${esc(fmtDateTime(ev.timestamp).slice(11))}</span><span class="date">${esc(fmtDateTime(ev.timestamp).slice(0, 10))}</span></td>
                  <td>${sevBadge(ev.severity)}</td>
                  <td><div class="cell-action">${esc(humanLabel(ev.action || '—'))}</div><div class="muted small">${esc(humanLabel(ev.event_type || ''))}${ev.outcome ? ` · ${esc(ev.outcome)}` : ''}</div></td>
                  <td class="mono">${esc(ev.username || '—')}${ev.actor ? html`<div class="muted small">by ${esc(ev.actor)}</div>` : ''}</td>
                  <td class="small">${esc(ev.hostname || '—')}${ev.source ? html`<div class="muted small">${esc(ev.source)}</div>` : ''}</td>
                  <td class="mono small">${esc(ev.source_ip || '—')}${ev.source_port ? html`<span class="muted">:${esc(String(ev.source_port))}</span>` : ''}${ev.destination_ip ? html` → ${esc(ev.destination_ip)}${ev.destination_port ? html`<span class="muted">:${esc(String(ev.destination_port))}</span>` : ''}` : ''}</td>
                  <td class="cell-main"><div class="cell-msg">${esc(ev.message || '')}</div>${ev.service_name ? html`<div class="muted small">${icon('cpu', 11)} ${esc(ev.service_name)}</div>` : ''}</td>
                  <td>${reviewBadge(ev.review_status)}</td>
                  <td>${ev.detections.length ? html`<span class="badge ${ev.detections.some((d) => ['high', 'critical'].includes(d.severity)) ? 'sev-high' : 'sev-info'}">${icon('shield-alert', 11)} ${ev.detections.length}</span>` : html`<span class="muted small">—</span>`}</td>
                </tr>`)}
            </tbody>
          </table>
        </div>
        ${pager()}
      </div>`;
  }

  function pager() {
    if (!data) return '';
    const from = data.total === 0 ? 0 : (data.page - 1) * data.page_size + 1;
    const to = Math.min(data.total, data.page * data.page_size);
    return html`
      <div class="pager">
        <span class="pager-info">Showing ${fmtNumber(from)}–${fmtNumber(to)} of ${fmtNumber(data.total)} events</span>
        <span class="spacer"></span>
        <button type="button" class="btn btn-sm btn-icon" data-page="${data.page - 1}" ${data.page <= 1 ? raw('disabled') : ''} aria-label="Previous page">${icon('chevron-left', 14)}</button>
        <span class="pager-info">Page ${fmtNumber(data.page)} / ${fmtNumber(Math.max(1, data.total_pages))}</span>
        <button type="button" class="btn btn-sm btn-icon" data-page="${data.page + 1}" ${data.page >= data.total_pages ? raw('disabled') : ''} aria-label="Next page">${icon('chevron-right', 14)}</button>
      </div>`;
  }

  function paint() {
    setHtml(page, html`
      <div class="row wrap" style="gap:10px;align-items:center">
        <span class="badge sev-info">${fmtNumber(data?.total || 0)} event${(data?.total || 0) === 1 ? '' : 's'} match</span>
        <span class="muted small">All timestamps shown in UTC. Click any row to open the full event with raw evidence, correlated events, and notes.</span>
      </div>
      ${filterBar()}
      <div id="ev-bulk">${bulkBar()}</div>
      <div id="ev-results">${resultsHtml()}</div>`);
    bind();
  }

  async function load() {
    try {
      error = null;
      data = await api.events(invId, {
        q: filters.q || undefined,
        severity: filters.severity || undefined,
        event_type: filters.event_type || undefined,
        outcome: filters.outcome || undefined,
        review_status: filters.review_status || undefined,
        source_type: filters.source_type || undefined,
        username: filters.username || undefined,
        ip: filters.ip || undefined,
        hostname: filters.hostname || undefined,
        action: filters.action || undefined,
        service_name: filters.service_name || undefined,
        source: filters.source || undefined,
        from: filters.from || undefined,
        to: filters.to || undefined,
        sort: filters.sort,
        page: filters.page,
        page_size: filters.page_size,
      });
      selected = new Set([...selected].filter((id) => (data.events || []).some((e) => e.id === id)));
    } catch (err) {
      error = err.message;
      data = null;
    }
    paint();
  }

  function bind() {
    const qInput = page.querySelector('#ev-q');
    qInput?.addEventListener('input', debounce(() => { filters.q = qInput.value.trim(); filters.page = 1; load(); }, 380));
    qInput?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { filters.q = qInput.value.trim(); filters.page = 1; load(); } });
    for (const f of FILTER_FIELDS) {
      page.querySelector(`#ev-${f.key}`)?.addEventListener('change', (e) => { filters[f.key] = e.target.value; filters.page = 1; load(); });
    }
    for (const f of TEXT_FIELDS) {
      const input = page.querySelector(`#ev-${f.key}`);
      input?.addEventListener('change', (e) => { filters[f.key] = e.target.value.trim(); filters.page = 1; load(); });
      input?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { filters[f.key] = e.target.value.trim(); filters.page = 1; load(); } });
    }
    const fromInput = page.querySelector('#ev-from');
    const toInput = page.querySelector('#ev-to');
    fromInput?.addEventListener('change', (e) => { filters.from = e.target.value; filters.page = 1; load(); });
    toInput?.addEventListener('change', (e) => { filters.to = e.target.value; filters.page = 1; load(); });
    page.querySelector('#ev-sort')?.addEventListener('change', (e) => { filters.sort = e.target.value; filters.page = 1; load(); });
    page.querySelector('#ev-clear')?.addEventListener('click', () => {
      Object.assign(filters, { q: '', severity: '', event_type: '', outcome: '', review_status: '', source_type: '', username: '', ip: '', hostname: '', action: '', service_name: '', source: '', from: '', to: '', sort: 'time_desc', page: 1 });
      load();
    });
    page.querySelectorAll('[data-chip]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.chip;
        filters[key] = key === 'q' ? '' : '';
        if (key === 'q') { const el = page.querySelector('#ev-q'); if (el) el.value = ''; }
        else { const el = page.querySelector(`#ev-${key}`); if (el) el.value = ''; }
        filters.page = 1;
        load();
      });
    });
    page.querySelectorAll('[data-clear-filters]').forEach((btn) => {
      btn.addEventListener('click', () => {
        Object.assign(filters, { q: '', severity: '', event_type: '', outcome: '', review_status: '', source_type: '', username: '', ip: '', hostname: '', action: '', service_name: '', source: '', from: '', to: '', page: 1 });
        load();
      });
    });
    page.querySelectorAll('[data-page]').forEach((btn) => {
      btn.addEventListener('click', () => { const p = Number(btn.dataset.page); if (p >= 1) { filters.page = p; load(); } });
    });
    page.querySelector('#ev-select-all')?.addEventListener('change', (e) => {
      if (e.target.checked) (data?.events || []).forEach((ev) => selected.add(ev.id));
      else (data?.events || []).forEach((ev) => selected.delete(ev.id));
      paint();
    });
    page.querySelectorAll('[data-select]').forEach((box) => {
      box.addEventListener('click', (e) => e.stopPropagation());
      box.addEventListener('change', (e) => {
        const id = Number(box.dataset.select);
        if (e.target.checked) selected.add(id); else selected.delete(id);
        paint();
      });
    });
    page.querySelectorAll('[data-bulk]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const status = btn.dataset.bulk;
        const ids = [...selected];
        page.querySelectorAll('[data-bulk]').forEach((b) => { b.disabled = true; });
        try {
          const res = await api.bulkReviewEvents(ids, status);
          toast(`${fmtNumber(res.updated)} event(s) marked ${status}.`, 'success');
          selected = new Set();
          if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
          load();
        } catch (err) {
          toast(err.message, 'error');
          page.querySelectorAll('[data-bulk]').forEach((b) => { b.disabled = false; });
        }
      });
    });
    page.querySelector('[data-clear-selection]')?.addEventListener('click', () => { selected = new Set(); paint(); });
    page.querySelector('[data-action="ev-retry"]')?.addEventListener('click', () => load());
    page.querySelectorAll('tbody tr[data-event]').forEach((row) => {
      row.addEventListener('click', (e) => {
        if (e.target.closest('input')) return;
        ctx.openEvent(Number(row.dataset.event));
      });
    });
  }

  await load();
}
