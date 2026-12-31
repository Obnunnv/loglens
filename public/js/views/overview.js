// Overview dashboard: KPIs, volume chart, severity/status breakdowns, top entities, recent activity.
import { state } from '../store.js';
import { mountVolumeChart, donutChart, barRows } from '../charts.js';
import {
  html, raw, setHtml, esc, icon, fmtNumber, fmtDateTime, fmtRelative, fmtDelta, titleCase, humanLabel,
  sevBadge, detStatusBadge, importStatusBadge, reviewBadge, emptyState, prioKey,
} from '../ui.js';
import { SEVERITY_ORDER, SEVERITY_COLORS, STATUS_COLORS } from '../ui.js';

function kpiCard({ label, value, sub, iconName, tone = '', action, actionAttr }) {
  return html`
    <div class="kpi ${tone} ${action ? 'clickable' : ''}" ${actionAttr ? raw(actionAttr) : ''} ${action ? '' : ''}>
      <div class="kpi-top"><span class="kpi-ico">${icon(iconName, 15)}</span>${label}</div>
      <div class="kpi-value">${value}</div>
      ${sub ? html`<div class="kpi-sub">${sub}</div>` : ''}
    </div>`;
}

export async function render(ctx, root) {
  const ov = state.overview;
  if (!ov) {
    setHtml(root, emptyState({ iconName: 'database', title: 'No overview available', text: 'Select or create an investigation first.' }));
    return;
  }
  const inv = ov.investigation;
  const c = ov.counts;
  const range = ov.range;

  const severitySegments = SEVERITY_ORDER.map((s) => ({ label: s, value: ov.detection_severity?.[s] || 0, color: SEVERITY_COLORS[s] }));
  const statusSegments = [
    { label: 'Open', value: ov.detection_status?.open || 0 },
    { label: 'Investigating', value: ov.detection_status?.investigating || 0 },
    { label: 'Confirmed', value: ov.detection_status?.confirmed || 0 },
    { label: 'False positive', value: ov.detection_status?.false_positive || 0 },
    { label: 'Closed', value: ov.detection_status?.closed || 0 },
  ].map((s) => ({ ...s, color: STATUS_COLORS[s.label.toLowerCase().replace(' ', '_')] || '#7f8da6' }));

  const volumePoints = ov.volume?.points || [];
  const rangeText = range.first_event && range.last_event
    ? `${fmtDateTime(range.first_event)} → ${fmtDateTime(range.last_event)}`
    : 'No events ingested yet';

  const page = document.createElement('div');
  page.className = 'page';
  setHtml(page, html`
    <div>
      <div class="hero-strip">
        <span class="hero-title grow" style="min-width:220px">${icon('folder', 16)} ${esc(inv.name)}</span>
        <div class="hero-meta">
          <span>Status <b>${esc(inv.status || 'open')}</b></span>
          <span>Window <b>${inv.correlation_window_minutes} min</b></span>
          <span>Range <b>${rangeText}</b></span>
          <span>Opened <b>${fmtRelative(inv.created_at)}</b></span>
        </div>
        <div class="row" style="gap:7px">
          <button type="button" class="btn btn-sm" data-goto="imports">${icon('upload-cloud', 14)} Import logs</button>
          <button type="button" class="btn btn-sm" data-goto="reports">${icon('file-text', 14)} Generate report</button>
        </div>
      </div>

      <div class="grid grid-5">
        ${kpiCard({ label: 'Events', value: fmtNumber(c.events), sub: html`<span>${fmtNumber(c.imports)} import${c.imports === 1 ? '' : 's'}</span>`, iconName: 'database' })}
        ${kpiCard({
          label: 'Active findings', value: fmtNumber(c.active_detections), tone: c.active_high_critical > 0 ? 'crit' : '',
          sub: html`<span>${fmtNumber(c.open_detections)} open/investigating · ${fmtNumber(c.confirmed_detections)} confirmed · ${fmtNumber(c.false_positive_detections)} FP</span>`,
          iconName: 'shield-alert', actionAttr: 'data-goto="detections?status=active"',
        })}
        ${kpiCard({
          label: 'High / critical', value: fmtNumber(c.active_high_critical), tone: c.active_high_critical > 0 ? 'warn' : 'good',
          sub: html`<span>Severity-weighted priority leads</span>`,
          iconName: 'alert-triangle', actionAttr: 'data-goto="detections?severity=high,critical&status=active"',
        })}
        ${kpiCard({
          label: 'Correlated links', value: fmtNumber(c.correlation_links), tone: 'cyan',
          sub: html`<span>Shared indicators within ${inv.correlation_window_minutes} min</span>`,
          iconName: 'git-branch', actionAttr: 'data-goto="correlations"',
        })}
        ${kpiCard({
          label: 'Data quality', value: fmtNumber(c.malformed_records + c.duplicate_records), tone: c.malformed_records + c.duplicate_records > 0 ? 'warn' : 'good',
          sub: html`<span>${fmtNumber(c.malformed_records)} malformed · ${fmtNumber(c.duplicate_records)} duplicate</span>`,
          iconName: 'layers', actionAttr: 'data-goto="imports"',
        })}
      </div>

      <div class="grid grid-main-side">
        <div class="stack">
          <div class="card">
            <div class="card-head">
              <h3>${icon('activity', 15)} Event activity</h3>
              <span class="card-sub">${ov.volume?.bucket_minutes ? `aggregated per ${ov.volume.bucket_minutes >= 1440 ? `${Math.round(ov.volume.bucket_minutes / 1440)} day` : `${ov.volume.bucket_minutes} min`}` : ''}</span>
              <span class="card-actions">
                <span class="chart-legend">
                  <span><span class="legend-dot" style="background:#5d9bff"></span>All events</span>
                  <span><span class="legend-dot" style="background:#ff9150"></span>High / critical</span>
                </span>
              </span>
            </div>
            <div class="card-body"><div id="volume-chart"></div></div>
          </div>

          <div class="card">
            <div class="card-head"><h3>${icon('globe', 15)} Top source addresses</h3><span class="card-sub">By event volume and failure count</span></div>
            <div class="card-body flush">
              <div class="table-wrap"><table class="data"><thead><tr><th>Source IP</th><th class="right">Events</th><th class="right">Failures</th><th class="right">High/crit</th><th></th></tr></thead><tbody>
                ${ov.top_source_ips.length ? ov.top_source_ips.map((ip) => html`
                  <tr class="clickable" data-goto="events?ip=${esc(ip.ip)}">
                    <td class="mono">${esc(ip.ip)}</td>
                    <td class="right">${fmtNumber(ip.count)}</td>
                    <td class="right ${Number(ip.failures) > 0 ? 'outcome-failure' : 'muted'}">${fmtNumber(ip.failures)}</td>
                    <td class="right">${fmtNumber(ip.high)}</td>
                    <td class="right">${icon('chevron-right', 14)}</td>
                  </tr>`) : html`<tr><td colspan="5" class="muted center">No source IP data.</td></tr>`}
              </tbody></table></div>
            </div>
          </div>

          <div class="card">
            <div class="card-head"><h3>${icon('users', 15)} Top accounts</h3><span class="card-sub">Success and failure mix</span></div>
            <div class="card-body flush">
              <div class="table-wrap"><table class="data"><thead><tr><th>Username</th><th class="right">Events</th><th class="right">Success</th><th class="right">Failures</th><th></th></tr></thead><tbody>
                ${ov.top_usernames.length ? ov.top_usernames.map((u) => html`
                  <tr class="clickable" data-goto="events?username=${esc(u.username)}">
                    <td class="mono">${esc(u.username)}</td>
                    <td class="right">${fmtNumber(u.count)}</td>
                    <td class="right outcome-success">${fmtNumber(u.successes)}</td>
                    <td class="right ${Number(u.failures) > 0 ? 'outcome-failure' : 'muted'}">${fmtNumber(u.failures)}</td>
                    <td class="right">${icon('chevron-right', 14)}</td>
                  </tr>`) : html`<tr><td colspan="5" class="muted center">No username data.</td></tr>`}
              </tbody></table></div>
            </div>
          </div>
        </div>

        <div class="stack">
          <div class="card">
            <div class="card-head"><h3>${icon('shield', 15)} Detection severity</h3></div>
            <div class="card-body">
              <div class="donut-wrap">
                ${donutChart(severitySegments, { centerLabel: 'findings', centerValue: fmtNumber(c.detections) })}
                <div class="donut-legend">
                  ${severitySegments.map((s) => html`
                    <div class="donut-legend-row">
                      <span class="legend-dot" style="background:${s.color}"></span>${titleCase(s.label)}<b>${fmtNumber(s.value)}</b>
                    </div>`)}
                </div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-head"><h3>${icon('flag', 15)} Finding status</h3></div>
            <div class="card-body">
              ${barRows(statusSegments.map((s) => ({ label: s.label, value: s.value, colorClass: s.label === 'Confirmed' ? 'sev-critical' : s.label === 'False positive' ? 'sev-info' : '' })))}
              <div class="muted small mt-12">${icon('info', 12)} False positives are normal in a tuning phase; triage them so future reports stay focused.</div>
            </div>
          </div>

          <div class="card">
            <div class="card-head"><h3>${icon('layers', 15)} Data quality</h3></div>
            <div class="card-body">
              <div class="kv">
                <div class="kv-item"><div class="kv-key">Malformed records</div><div class="kv-val">${fmtNumber(c.malformed_records)}</div></div>
                <div class="kv-item"><div class="kv-key">Duplicate records</div><div class="kv-val">${fmtNumber(c.duplicate_records)}</div></div>
                <div class="kv-item"><div class="kv-key">Imports</div><div class="kv-val">${fmtNumber(c.imports)}</div></div>
                <div class="kv-item"><div class="kv-key">Notes</div><div class="kv-val">${fmtNumber(c.notes)}</div></div>
              </div>
              <div class="muted small mt-8">Malformed and duplicate records are always preserved for review — nothing is silently discarded.</div>
            </div>
          </div>
        </div>
      </div>

      <div class="grid grid-2">
        <div class="card">
          <div class="card-head"><h3>${icon('sliders', 15)} Findings by rule</h3><span class="card-sub">Click a rule to inspect its findings</span></div>
          <div class="card-body flush">
            <div class="table-wrap"><table class="data"><thead><tr><th>Rule</th><th class="right">Findings</th><th class="right">Active</th><th class="right">FP</th><th class="right">Top priority</th></tr></thead><tbody>
              ${ov.detection_by_rule.length ? ov.detection_by_rule.map((r) => html`
                <tr class="clickable" data-goto="detections?rule_id=${esc(r.rule_id)}">
                  <td>${esc(r.rule_name)}<div class="muted small mono">${esc(r.rule_id)}</div></td>
                  <td class="right">${fmtNumber(r.total)}</td>
                  <td class="right">${fmtNumber(r.active)}</td>
                  <td class="right ${Number(r.false_positive) > 0 ? 'muted' : ''}">${fmtNumber(r.false_positive)}</td>
                  <td class="right"><span class="prio prio-${r.max_priority >= 70 ? 'P1' : r.max_priority >= 45 ? 'P2' : r.max_priority >= 25 ? 'P3' : 'P4'}">${r.max_priority >= 70 ? 'P1' : r.max_priority >= 45 ? 'P2' : r.max_priority >= 25 ? 'P3' : 'P4'}</span></td>
                </tr>`) : html`<tr><td colspan="5" class="muted center">No detections yet. Import logs or re-run analysis.</td></tr>`}
            </tbody></table></div>
          </div>
        </div>

        <div class="card">
          <div class="card-head"><h3>${icon('shield-alert', 15)} Recent findings</h3><span class="card-actions"><button type="button" class="btn btn-xs btn-ghost" data-goto="detections">View all ${icon('chevron-right', 12)}</button></span></div>
          <div class="det-list">
            ${ov.recent_detections.length ? ov.recent_detections.map((d) => html`
              <div class="det-row" data-open-detection="${d.id}">
                <div class="det-sev-col">${sevBadge(d.severity)}<span class="prio prio-${prioKey(d.priority_label)}" title="${esc(d.priority_label || '')}">${prioKey(d.priority_label)}</span></div>
                <div style="min-width:0">
                  <div class="det-title">${esc(d.title)}</div>
                  <div class="det-summary">${esc(d.evidence_summary)}</div>
                  <div class="det-meta"><span class="rule-tag">${esc(d.rule_id)}</span><span>${fmtNumber(d.event_count)} events</span>${detStatusBadge(d.status)}</div>
                </div>
                <div class="det-side"><span class="when">${fmtRelative(d.last_seen)}</span></div>
              </div>`) : html`<div class="empty" style="padding:26px"><div class="empty-ico">${icon('check-circle', 22)}</div><div class="empty-title">No detections yet</div><div class="empty-text">Findings appear here after analysis runs on imported logs.</div></div>`}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3>${icon('list', 15)} Latest events</h3><span class="card-actions"><button type="button" class="btn btn-xs btn-ghost" data-goto="events">Open explorer ${icon('chevron-right', 12)}</button></span></div>
        <div class="card-body flush">
          <div class="table-wrap"><table class="data"><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Action</th><th>User / host</th><th>Source → destination</th><th>Message</th></tr></thead><tbody>
            ${ov.recent_events.length ? ov.recent_events.map((ev) => html`
              <tr class="clickable" data-open-event="${ev.id}">
                <td class="cell-time"><span class="time">${esc(fmtDateTime(ev.timestamp).slice(11))}</span><span class="date">${esc(fmtDateTime(ev.timestamp).slice(0, 10))}</span></td>
                <td>${sevBadge(ev.severity)}</td>
                <td><span class="cell-action">${esc(humanLabel(ev.action || '—'))}</span><div class="muted small">${esc(humanLabel(ev.event_type || ''))}</div></td>
                <td><div class="mono">${esc(ev.username || '—')}</div><div class="muted small">${esc(ev.hostname || '')}</div></td>
                <td class="mono small">${esc(ev.source_ip || '—')}${ev.destination_ip ? html` → ${esc(ev.destination_ip)}` : ''}</td>
                <td class="cell-main"><div class="cell-msg">${esc(ev.message || '')}</div></td>
              </tr>`) : html`<tr><td colspan="6" class="muted center">No events yet. <button type="button" class="btn btn-xs" data-goto="imports">Import logs</button></td></tr>`}
          </tbody></table></div>
        </div>
      </div>
    </div>`);

  root.replaceChildren(page);
  const volumeEl = page.querySelector('#volume-chart');
  if (volumeEl) mountVolumeChart(volumeEl, volumePoints, { bucketMinutes: ov.volume?.bucket_minutes || 60 });
}
