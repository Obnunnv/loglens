// Lightweight dependency-free SVG charts. All labels are inserted with esc()/html``.
import { html, raw, esc, fmtNumber, fmtDate, fmtTime, icon } from './ui.js';

function niceMax(value) {
  const v = Math.max(1, Number(value) || 0);
  const pow = 10 ** Math.floor(Math.log10(v));
  const n = v / pow;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return step * pow;
}

export function sparkline(values, { width = 120, height = 30, color = '#4c8dff' } = {}) {
  const nums = values.map((v) => Number(v) || 0);
  if (!nums.length) return raw('');
  const max = Math.max(1, ...nums);
  const step = nums.length > 1 ? width / (nums.length - 1) : width;
  const pts = nums.map((v, i) => `${(i * step).toFixed(1)},${(height - 3 - (v / max) * (height - 6)).toFixed(1)}`);
  const line = `M${pts.join(' L')}`;
  const area = `${line} L${width},${height} L0,${height} Z`;
  return raw(`<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" aria-hidden="true"><path d="${area}" fill="${color}" opacity="0.12"/><path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/></svg>`);
}

function axisLabel(ts, bucketMinutes) {
  const iso = new Date(ts).toISOString();
  if (bucketMinutes >= 1440) return iso.slice(5, 10);
  return iso.slice(11, 16);
}

// Renders an event-volume chart (stacked: total / high+critical) with hover tooltips.
export function mountVolumeChart(container, points, { bucketMinutes = 60 } = {}) {
  const data = Array.isArray(points) ? points : [];
  if (!data.length) {
    container.innerHTML = html`<div class="empty" style="padding:28px 10px"><div class="empty-icon">${icon('bar-chart', 20)}</div><div class="empty-text">No events in this investigation yet. Import logs to populate the timeline.</div></div>`.value;
    return;
  }
  const W = 940, H = 232, ML = 40, MR = 12, MT = 16, MB = 28;
  const plotW = W - ML - MR, plotH = H - MT - MB;
  const n = data.length;
  const maxTotal = niceMax(Math.max(...data.map((p) => p.total), 1));
  const yTicks = 4;
  const band = plotW / n;
  const barW = Math.max(1.5, Math.min(26, band * 0.68));
  const y = (v) => MT + plotH - (v / maxTotal) * plotH;
  const xCenter = (i) => ML + band * i + band / 2;

  let grid = '';
  for (let t = 0; t <= yTicks; t++) {
    const val = (maxTotal / yTicks) * t;
    const yy = y(val);
    grid += `<line x1="${ML}" y1="${yy.toFixed(1)}" x2="${W - MR}" y2="${yy.toFixed(1)}" stroke="#1c2940" stroke-width="1" ${t === 0 ? '' : 'stroke-dasharray="3 5"'}/>`;
    grid += `<text x="${ML - 8}" y="${(yy + 3.5).toFixed(1)}" text-anchor="end" fill="#586780" font-size="10.5" font-family="Segoe UI, sans-serif">${esc(fmtNumber(Math.round(val)))}</text>`;
  }
  const labelEvery = Math.max(1, Math.ceil(n / 8));
  let xLabels = '';
  let bars = '';
  let hot = '';
  data.forEach((p, i) => {
    if (i % labelEvery === 0 || i === n - 1) {
      const anchor = i === n - 1 && n > 1 ? 'end' : i === 0 ? 'start' : 'middle';
      xLabels += `<text x="${xCenter(i).toFixed(1)}" y="${H - 8}" text-anchor="${anchor}" fill="#586780" font-size="10.5" font-family="Segoe UI, sans-serif">${esc(axisLabel(p.t, bucketMinutes))}</text>`;
    }
    const total = Number(p.total) || 0;
    const high = Math.min(total, Number(p.high) || 0);
    if (total <= 0) return;
    const x = xCenter(i) - barW / 2;
    const yTop = y(total);
    const hTotal = (total / maxTotal) * plotH;
    bars += `<rect x="${x.toFixed(2)}" y="${yTop.toFixed(2)}" width="${barW.toFixed(2)}" height="${Math.max(1, hTotal).toFixed(2)}" rx="${Math.min(3, barW / 2).toFixed(2)}" fill="url(#volGrad)"/>`;
    if (high > 0) {
      const hHigh = (high / maxTotal) * plotH;
      bars += `<rect x="${x.toFixed(2)}" y="${(MT + plotH - hHigh).toFixed(2)}" width="${barW.toFixed(2)}" height="${Math.max(1.5, hHigh).toFixed(2)}" rx="${Math.min(3, barW / 2).toFixed(2)}" fill="#ff9150"/>`;
    }
    hot += `<rect data-idx="${i}" x="${(ML + band * i).toFixed(2)}" y="${MT}" width="${band.toFixed(2)}" height="${plotH}" fill="transparent"/>`;
  });

  container.innerHTML = `
    <div class="chart-wrap" data-chart="volume">
      <svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Event volume over time">
        <defs>
          <linearGradient id="volGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stop-color="#5d9bff" stop-opacity="0.95"/>
            <stop offset="1" stop-color="#2f6be0" stop-opacity="0.7"/>
          </linearGradient>
        </defs>
        ${grid}
        ${bars}
        <line class="hover-line" x1="0" y1="${MT}" x2="0" y2="${MT + plotH}" stroke="#8ab4ff" stroke-width="1" stroke-dasharray="3 3" opacity="0"/>
        ${xLabels}
        ${hot}
      </svg>
      <div class="chart-tip" hidden></div>
    </div>`;

  const wrap = container.querySelector('.chart-wrap');
  const tip = wrap.querySelector('.chart-tip');
  const hoverLine = wrap.querySelector('.hover-line');
  const svg = wrap.querySelector('svg');
  const move = (ev) => {
    const rect = svg.getBoundingClientRect();
    const sx = ((ev.clientX - rect.left) / rect.width) * W;
    const idx = Math.floor((sx - ML) / band);
    if (idx < 0 || idx >= n) { tip.hidden = true; hoverLine.setAttribute('opacity', '0'); return; }
    const p = data[idx];
    const x = xCenter(idx);
    hoverLine.setAttribute('x1', x.toFixed(1));
    hoverLine.setAttribute('x2', x.toFixed(1));
    hoverLine.setAttribute('opacity', '0.8');
    const bucketMs = bucketMinutes * 60000;
    const start = new Date(p.t);
    const end = new Date(p.t + bucketMs);
    const sameDay = start.toISOString().slice(0, 10) === end.toISOString().slice(0, 10);
    let range;
    if (bucketMinutes >= 1440) range = start.toISOString().slice(0, 10);
    else range = `${start.toISOString().slice(11, 16)}–${end.toISOString().slice(11, 16)} UTC${sameDay ? '' : ` (+1d)`}`;
    tip.innerHTML = `<div class="muted" style="margin-bottom:2px">${esc(start.toISOString().slice(0, 10))} · ${esc(range)}</div><div><span class="legend-dot" style="background:#5d9bff"></span><b>${esc(fmtNumber(p.total))}</b> events</div><div><span class="legend-dot" style="background:#ff9150"></span><b>${esc(fmtNumber(p.high || 0))}</b> high / critical</div>`;
    tip.hidden = false;
    const px = (x / W) * rect.width;
    tip.style.left = `${Math.max(70, Math.min(rect.width - 70, px))}px`;
    tip.style.top = `${Math.max(40, (MT / H) * rect.height + 6)}px`;
  };
  wrap.addEventListener('mousemove', move);
  wrap.addEventListener('mouseleave', () => { tip.hidden = true; hoverLine.setAttribute('opacity', '0'); });
}

// Donut chart. segments: [{ label, value, color }]
export function donutChart(segments, { size = 148, stroke = 16, centerLabel = '', centerValue = '' } = {}) {
  const total = segments.reduce((s, x) => s + (Number(x.value) || 0), 0);
  const r = (size - stroke) / 2;
  const c = size / 2;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  let arcs = '';
  if (total <= 0) {
    arcs = `<circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke="#1c2940" stroke-width="${stroke}"/>`;
  } else {
    for (const seg of segments) {
      const v = Number(seg.value) || 0;
      if (v <= 0) continue;
      const len = (v / total) * circ;
      arcs += `<circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke="${esc(seg.color)}" stroke-width="${stroke}" stroke-dasharray="${(len - 1.6).toFixed(2)} ${(circ - len + 1.6).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${c} ${c})" stroke-linecap="butt"><title>${esc(seg.label)}: ${esc(fmtNumber(v))}</title></circle>`;
      offset += len;
    }
  }
  return html`
    <div style="position:relative;width:${size}px;height:${size}px;flex:none">
      <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="${centerLabel || 'Distribution'}">
        ${raw(arcs)}
      </svg>
      <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;pointer-events:none">
        <div style="font-size:21px;font-weight:720;letter-spacing:-0.4px;line-height:1.1">${centerValue !== '' ? centerValue : fmtNumber(total)}</div>
        <div style="font-size:10.5px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px;font-weight:650;margin-top:2px">${centerLabel}</div>
      </div>
    </div>`;
}

// Horizontal bar list. items: [{ label, value, colorClass, sub, action }]
export function barRows(items, { max } = {}) {
  if (!items.length) return html`<div class="muted small">No data yet.</div>`;
  const top = Math.max(1, max || Math.max(...items.map((i) => Number(i.value) || 0)));
  return html`<div class="bar-list">${items.map((it) => html`
    <div class="bar-row">
      <div class="bar-label" title="${it.label}">${it.labelHtml || it.label}</div>
      <div class="bar-track"><div class="bar-fill ${it.colorClass || ''}" style="width:${Math.max(2, ((Number(it.value) || 0) / top) * 100).toFixed(1)}%"></div></div>
      <div class="bar-val">${fmtNumber(it.value)}</div>
    </div>`)}</div>`;
}
