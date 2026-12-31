// Timeline view: chronological event stream with detection markers and hour grouping.
import { state } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, fmtNumber, fmtDateTime, fmtTime, titleCase, humanLabel,
  sevBadge, detStatusBadge, emptyState, errorBlock, loadingBlock, debounce,
} from '../ui.js';

export async function render(ctx, root) {
  const invId = state.invId;
  const filters = { from: '', to: '', severity: '', review_status: '', q: '', detection_only: false, high_only: false, limit: 1200 };
  let data = null;
  let error = null;

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  function filterBar() {
    return html`
      <div class="card">
        <div class="card-body">
          <div class="filter-bar">
            <div class="field grow" style="min-width:220px">
              <label for="tl-q">Filter events</label>
              <div class="search-box">
                <span class="search-ico">${icon('search', 14)}</span>
                <input id="tl-q" class="input" placeholder="Message, user, IP, command…" value="${esc(filters.q)}" autocomplete="off" />
              </div>
            </div>
            <div class="field narrow"><label for="tl-from">From (UTC)</label><input id="tl-from" type="date" class="input input-sm" value="${esc(filters.from)}" /></div>
            <div class="field narrow"><label for="tl-to">To (UTC)</label><input id="tl-to" type="date" class="input input-sm" value="${esc(filters.to)}" /></div>
            <div class="field narrow">
              <label for="tl-sev">Severity</label>
              <select id="tl-sev" class="select input-sm">
                <option value="">All</option>
                ${['critical', 'high', 'medium', 'low', 'info'].map((s) => html`<option value="${s}" ${filters.severity === s ? raw('selected') : ''}>${titleCase(s)}</option>`)}
              </select>
            </div>
            <div class="field narrow">
              <label for="tl-review">Review</label>
              <select id="tl-review" class="select input-sm">
                <option value="">All</option>
                ${['unreviewed', 'reviewed', 'suspicious', 'false_positive'].map((s) => html`<option value="${s}" ${filters.review_status === s ? raw('selected') : ''}>${titleCase(s)}</option>`)}
              </select>
            </div>
            <button type="button" class="btn btn-sm" id="tl-clear">${icon('x', 14)} Reset</button>
          </div>
          <div class="row wrap mt-12" style="gap:14px">
            <label class="checkbox-row"><input type="checkbox" id="tl-det-only" ${filters.detection_only ? raw('checked') : ''} /> Only events that triggered detections</label>
            <label class="checkbox-row"><input type="checkbox" id="tl-high-only" ${filters.high_only ? raw('checked') : ''} /> Only high/critical events</label>
            <span class="spacer"></span>
            <span class="muted small" id="tl-status">${data ? `${fmtNumber(data.included)} of ${fmtNumber(data.total)} events shown` : ''}</span>
          </div>
        </div>
      </div>`;
  }

  function detectionBands() {
    const dets = (data?.detections || []).filter((d) => !['false_positive', 'closed'].includes(d.status));
    if (!dets.length) return '';
    return html`
      <div class="card">
        <div class="card-head"><h3>${icon('flag', 15)} Detection bands</h3><span class="card-sub">Click a finding to open its evidence</span></div>
        <div class="card-body">
          <div class="stack" style="gap:7px">
            ${dets.slice(0, 12).map((d) => html`
              <div class="tl-card ${['high', 'critical'].includes(d.severity) ? 'high-importance' : ''}" data-open-detection="${d.id}" style="cursor:pointer">
                <div class="tl-card-top">
                  ${sevBadge(d.severity)}
                  <span class="tl-card-action">${esc(d.title)}</span>
                  <span class="spacer"></span>
                  ${detStatusBadge(d.status)}
                </div>
                <div class="tl-card-meta">
                  <span>${icon('clock', 12)} ${fmtDateTime(d.first_seen)} → ${fmtDateTime(d.last_seen)}</span>
                  <span>${icon('list', 12)} ${fmtNumber(d.event_count)} evidence event${d.event_count === 1 ? '' : 's'}</span>
                  <span class="mono">${esc(d.rule_id)}</span>
                </div>
              </div>`)}
          </div>
        </div>
      </div>`;
  }

  function timelineHtml() {
    if (error) return errorBlock(error, 'tl-retry');
    if (!data) return loadingBlock('Building timeline…');
    if (!data.events.length) {
      return emptyState({
        iconName: 'clock', title: 'No events in this time range',
        text: 'Adjust the filters or date range. The timeline shows up to 1200 events per view, oldest first.',
      });
    }
    const groups = [];
    let currentHour = null;
    for (const ev of data.events) {
      const hour = String(ev.timestamp).slice(0, 13);
      if (hour !== currentHour) {
        currentHour = hour;
        groups.push({ hour, items: [] });
      }
      groups[groups.length - 1].items.push(ev);
    }
    return html`
      <div class="card">
        <div class="card-body">
          <div class="tl">
            ${groups.map((g) => html`
              <div class="tl-hour">${esc(fmtDateTime(`${g.hour}:00:00.000Z`).slice(0, 13))}:00 UTC</div>
              ${g.items.map((ev) => html`
                <div class="tl-item">
                  <div class="tl-time"><b>${esc(fmtTime(ev.timestamp))}</b>${ev.timestamp_raw && ev.timestamp_raw !== ev.timestamp ? html`<span class="muted" style="font-size:10.5px">src: ${esc(String(ev.timestamp_raw).slice(0, 24))}</span>` : ''}</div>
                  <div class="tl-rail"><span class="tl-dot sev-${['critical', 'high', 'medium', 'low', 'info'].includes(ev.severity) ? ev.severity : 'info'}"></span></div>
                  <div class="tl-card ${['high', 'critical'].includes(ev.severity) ? 'high-importance' : ''}" data-open-event="${ev.id}">
                    <div class="tl-card-top">
                      ${sevBadge(ev.severity)}
                      <span class="tl-card-action">${esc(humanLabel(ev.action || ev.event_type || 'event'))}</span>
                      ${ev.outcome === 'failure' ? html`<span class="badge sev-medium">failure</span>` : ''}
                      ${(ev.detections || []).slice(0, 2).map((d) => html`<button type="button" class="tag clickable" data-open-detection="${d.id}" title="${esc(d.title)}">${icon('shield-alert', 11)} ${esc(humanLabel(d.rule_id))}</button>`)}
                      ${ev.link_count ? html`<span class="tag" title="Correlated events">${icon('git-branch', 11)} ${ev.link_count}</span>` : ''}
                      <span class="spacer"></span>
                      <span class="muted small mono">${esc(ev.source_type || '')}</span>
                    </div>
                    <div class="tl-card-msg">${esc(ev.message || '')}</div>
                    <div class="tl-card-meta">
                      ${ev.hostname ? html`<span>${icon('server', 12)} ${esc(ev.hostname)}</span>` : ''}
                      ${ev.username ? html`<span>${icon('user', 12)} ${esc(ev.username)}</span>` : ''}
                      ${ev.actor ? html`<span>${icon('user', 12)} actor ${esc(ev.actor)}</span>` : ''}
                      ${ev.source_ip ? html`<span>${icon('globe', 12)} ${esc(ev.source_ip)}</span>` : ''}
                      ${ev.destination_ip ? html`<span>${icon('arrow-right', 12)} ${esc(ev.destination_ip)}${ev.destination_port ? `:${esc(String(ev.destination_port))}` : ''}</span>` : ''}
                      ${ev.service_name ? html`<span>${icon('cpu', 12)} ${esc(ev.service_name)}</span>` : ''}
                    </div>
                  </div>
                </div>`)}
            `)}
          </div>
          ${data.truncated ? html`<div class="callout warn mt-16"><span class="callout-ico">${icon('alert-triangle', 16)}</span><div>Showing the first ${fmtNumber(data.included)} of ${fmtNumber(data.total)} matching events (oldest first). Narrow the filters or date range to see later events.</div></div>` : ''}
        </div>
      </div>`;
  }

  function paint() {
    setHtml(page, html`
      ${filterBar()}
      <div id="tl-bands">${detectionBands()}</div>
      <div id="tl-list">${timelineHtml()}</div>`);
    bind();
  }

  async function load() {
    try {
      error = null;
      const params = {
        from: filters.from || undefined,
        to: filters.to || undefined,
        severity: filters.severity || undefined,
        review_status: filters.review_status || undefined,
        q: filters.q || undefined,
        limit: filters.limit,
      };
      data = await api.timeline(invId, params);
      if (filters.detection_only) {
        const evidenceIds = new Set();
        for (const d of data.detections) for (const id of d.evidence_event_ids || []) evidenceIds.add(id);
        data.events = data.events.filter((e) => evidenceIds.has(e.id));
        data.included = data.events.length;
      }
      if (filters.high_only) {
        data.events = data.events.filter((e) => ['high', 'critical'].includes(e.severity));
        data.included = data.events.length;
      }
    } catch (err) {
      error = err.message;
      data = null;
    }
    paint();
  }

  function bind() {
    const q = page.querySelector('#tl-q');
    q?.addEventListener('input', debounce(() => { filters.q = q.value.trim(); load(); }, 380));
    q?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { filters.q = q.value.trim(); load(); } });
    page.querySelector('#tl-from')?.addEventListener('change', (e) => { filters.from = e.target.value; load(); });
    page.querySelector('#tl-to')?.addEventListener('change', (e) => { filters.to = e.target.value; load(); });
    page.querySelector('#tl-sev')?.addEventListener('change', (e) => { filters.severity = e.target.value; load(); });
    page.querySelector('#tl-review')?.addEventListener('change', (e) => { filters.review_status = e.target.value; load(); });
    page.querySelector('#tl-det-only')?.addEventListener('change', (e) => { filters.detection_only = e.target.checked; load(); });
    page.querySelector('#tl-high-only')?.addEventListener('change', (e) => { filters.high_only = e.target.checked; load(); });
    page.querySelector('#tl-clear')?.addEventListener('click', () => {
      Object.assign(filters, { q: '', from: '', to: '', severity: '', review_status: '', detection_only: false, high_only: false });
      load();
    });
    page.querySelector('[data-action="tl-retry"]')?.addEventListener('click', () => load());
  }

  await load();
}
