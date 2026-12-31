// Correlations view: shared-indicator summary and strongest linked event pairs.
import { state, setPendingEventFilter, navigate } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, fmtNumber, fmtDateTime, fmtDelta, fmtRelative, titleCase, humanLabel,
  sevBadge, emptyState, errorBlock, loadingBlock,
} from '../ui.js';

const INDICATOR_ICONS = { ip: 'globe', username: 'user', hostname: 'server', event_type: 'layers', action: 'tag', service: 'cpu', process: 'terminal' };

function indicatorIcon(type) {
  return icon(INDICATOR_ICONS[type] || 'link', 12);
}

export async function render(ctx, root) {
  const invId = state.invId;
  let data = null;
  let error = null;
  let typeFilter = '';

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  function summaryCards() {
    const indicators = data?.indicators || [];
    const byType = new Map();
    for (const ind of indicators) byType.set(ind.type, (byType.get(ind.type) || 0) + 1);
    return html`
      <div class="grid grid-4">
        <div class="kpi">
          <div class="kpi-top"><span class="kpi-ico">${icon('clock', 15)}</span>Correlation window</div>
          <div class="kpi-value">${data?.window_minutes ?? '—'}<small>min</small></div>
          <div class="kpi-sub">Adjustable per investigation</div>
        </div>
        <div class="kpi cyan">
          <div class="kpi-top"><span class="kpi-ico">${icon('git-branch', 15)}</span>Linked pairs</div>
          <div class="kpi-value">${fmtNumber(data?.link_count || 0)}</div>
          <div class="kpi-sub">Event pairs sharing indicators in-window</div>
        </div>
        <div class="kpi warn">
          <div class="kpi-top"><span class="kpi-ico">${icon('target', 15)}</span>Shared indicators</div>
          <div class="kpi-value">${fmtNumber(indicators.length)}</div>
          <div class="kpi-sub">Top indicators by link count</div>
        </div>
        <div class="kpi good">
          <div class="kpi-top"><span class="kpi-ico">${icon('layers', 15)}</span>Indicator types</div>
          <div class="kpi-value">${byType.size}</div>
          <div class="kpi-sub">${[...byType.entries()].slice(0, 3).map(([t, n]) => `${t} (${n})`).join(' · ') || 'None yet'}</div>
        </div>
      </div>`;
  }

  function indicatorCard() {
    const indicators = data?.indicators || [];
    const filtered = typeFilter ? indicators.filter((i) => i.type === typeFilter) : indicators;
    const types = [...new Set(indicators.map((i) => i.type))];
    return html`
      <div class="card">
        <div class="card-head">
          <h3>${icon('target', 15)} Shared indicators</h3>
          <span class="card-actions">
            <button type="button" class="btn btn-xs ${typeFilter === '' ? 'active' : ''}" data-type="">All</button>
            ${types.map((t) => html`<button type="button" class="btn btn-xs ${typeFilter === t ? 'active' : ''}" data-type="${t}">${titleCase(t)}</button>`)}
          </span>
        </div>
        <div class="card-body">
          ${filtered.length ? html`
            <div class="row wrap" style="gap:7px">
              ${filtered.map((ind) => html`
                <button type="button" class="tag clickable" data-indicator="${esc(ind.type)}" data-value="${esc(ind.value)}" title="Filter the event explorer by this indicator">
                  ${indicatorIcon(ind.type)} ${esc(ind.value)} <span class="muted">×${fmtNumber(ind.links)}</span>
                </button>`)}
            </div>
            <div class="muted small mt-12">Click an indicator to pivot the event explorer to events involving it. Indicator counts reflect how many linked pairs share it.</div>`
            : html`<div class="muted small">No correlated indicators yet. Correlation runs automatically after each import and rule change.</div>`}
        </div>
      </div>`;
  }

  function linkCard() {
    const links = (data?.links || []).filter((l) => {
      if (!typeFilter) return true;
      return (l.indicators || []).some((i) => i.type === typeFilter);
    });
    if (!links.length) {
      return html`
        <div class="card">
          <div class="card-head"><h3>${icon('link', 15)} Linked event pairs</h3></div>
          <div class="card-body">
            ${emptyState({
              iconName: 'git-branch',
              title: 'No correlated pairs yet',
              text: 'Correlation links events that share an IP address, username, hostname, event type, or action within the investigation window. Import more logs or widen the correlation window on the investigation settings.',
            })}
          </div>
        </div>`;
    }
    return html`
      <div class="card">
        <div class="card-head"><h3>${icon('link', 15)} Linked event pairs</h3><span class="card-sub">Strongest links first · click an event to inspect it</span></div>
        <div class="card-body flush">
          <div class="stack" style="padding:6px 0">
            ${links.slice(0, 60).map((l) => html`
              <div style="padding:6px 16px">
                <div class="tl-card">
                  <div class="tl-card-top">
                    <span class="badge sev-info">${icon('clock', 11)} Δ ${esc(fmtDelta(l.delta_ms))}</span>
                    <span class="tag">weight ${l.weight}</span>
                    ${(l.indicators || []).map((ind) => html`<span class="tag mono">${indicatorIcon(ind.type)} ${esc(ind.value)}</span>`)}
                    <span class="spacer"></span>
                    <span class="muted small">${esc(fmtRelative(l.event_a.timestamp))}</span>
                  </div>
                  <div class="row" style="gap:8px;margin-top:8px;align-items:stretch">
                    <div class="grow" data-open-event="${l.event_a.id}" style="cursor:pointer;min-width:0">
                      <div class="row wrap" style="gap:6px">
                        ${sevBadge(l.event_a.severity)}
                        <b class="small">${esc(humanLabel(l.event_a.action || l.event_a.event_type || 'event'))}</b>
                        ${l.event_a.username ? html`<span class="tag mono">${esc(l.event_a.username)}</span>` : ''}
                      </div>
                      <div class="muted small">${esc(fmtDateTime(l.event_a.timestamp, true))}${l.event_a.hostname ? ` · ${esc(l.event_a.hostname)}` : ''}${l.event_a.source_ip ? ` · ${esc(l.event_a.source_ip)}` : ''}${l.event_a.destination_ip ? ` → ${esc(l.event_a.destination_ip)}` : ''}</div>
                    </div>
                    <div style="align-self:center;color:var(--muted)">${icon('arrow-right', 16)}</div>
                    <div class="grow" data-open-event="${l.event_b.id}" style="cursor:pointer;min-width:0">
                      <div class="row wrap" style="gap:6px">
                        ${sevBadge(l.event_b.severity)}
                        <b class="small">${esc(humanLabel(l.event_b.action || l.event_b.event_type || 'event'))}</b>
                        ${l.event_b.username ? html`<span class="tag mono">${esc(l.event_b.username)}</span>` : ''}
                      </div>
                      <div class="muted small">${esc(fmtDateTime(l.event_b.timestamp, true))}${l.event_b.hostname ? ` · ${esc(l.event_b.hostname)}` : ''}${l.event_b.source_ip ? ` · ${esc(l.event_b.source_ip)}` : ''}${l.event_b.destination_ip ? ` → ${esc(l.event_b.destination_ip)}` : ''}</div>
                    </div>
                  </div>
                </div>
              </div>`)}
          </div>
          ${links.length > 60 ? html`<div class="pager"><span class="pager-info">Showing the 60 strongest of ${fmtNumber(links.length)} pairs${typeFilter ? ` for ${esc(titleCase(typeFilter))}` : ''}.</span></div>` : ''}
        </div>
      </div>`;
  }

  function paint() {
    if (error) { setHtml(page, errorBlock(error, 'corr-retry')); return; }
    if (!data) { setHtml(page, loadingBlock('Loading correlations…')); return; }
    setHtml(page, html`
      <div class="row wrap" style="gap:10px">
        <span class="badge sev-info">${icon('info', 12)} Correlation is contextual: shared indicators help connect related activity, but do not prove causation.</span>
      </div>
      ${summaryCards()}
      <div class="grid grid-main-side">
        <div class="stack">${linkCard()}</div>
        <div class="stack">${indicatorCard()}
          <div class="card">
            <div class="card-head"><h3>${icon('help-circle', 15)} How correlation works</h3></div>
            <div class="card-body muted small" style="line-height:1.6">
              Events are compared pairwise within a sliding window (${data.window_minutes} minutes by default). Pairs are linked when they share at least one indicator — source/destination IP, username, actor, hostname, event type, or action — with link weight based on how many indicators overlap and how close the timestamps are. Links feed the event drawer's "Correlated" tab and the investigation timeline.
            </div>
          </div>
        </div>
      </div>`);
    bind();
  }

  async function load() {
    try {
      error = null;
      data = await api.correlations(invId, 300);
    } catch (err) {
      error = err.message;
      data = null;
    }
    paint();
  }

  function bind() {
    page.querySelectorAll('[data-type]').forEach((btn) => {
      btn.addEventListener('click', () => { typeFilter = btn.dataset.type; paint(); });
    });
    page.querySelectorAll('[data-indicator]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const type = btn.dataset.indicator;
        const value = btn.dataset.value;
        const field = type === 'ip' ? 'ip' : type === 'username' ? 'username' : type === 'hostname' ? 'hostname' : type === 'event_type' ? 'event_type' : type === 'action' ? 'action' : type === 'service' ? 'service_name' : 'q';
        setPendingEventFilter({ [field]: value });
        navigate('events');
      });
    });
    page.querySelector('[data-action="corr-retry"]')?.addEventListener('click', () => load());
  }

  await load();
}
