// Safe templating, icons, formatting, and overlay primitives.
// Every interpolation in html`` is escaped unless it is already SafeHtml (raw``).

export function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export class SafeHtml {
  constructor(value) { this.value = String(value ?? ''); }
  toString() { return this.value; }
}

export function raw(value) {
  return value instanceof SafeHtml ? value : new SafeHtml(value == null ? '' : String(value));
}

function interpolate(value) {
  if (value instanceof SafeHtml) return value.value;
  if (Array.isArray(value)) return value.map(interpolate).join('');
  if (value === null || value === undefined || value === false) return '';
  return esc(value);
}

export function html(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i++) out += interpolate(values[i]) + strings[i + 1];
  return new SafeHtml(out);
}

export function setHtml(el, content) {
  if (!el) return;
  el.innerHTML = content instanceof SafeHtml ? content.value : String(content ?? '');
}

export function clear(el) { if (el) el.replaceChildren(); }

// ---------------------------------------------------------------------------
// Icons (24x24 stroke icons)
// ---------------------------------------------------------------------------
const ICON_PATHS = {
  activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
  'alert-triangle': '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  'alert-octagon': '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  'arrow-right': '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
  'arrow-up-right': '<line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/>',
  'bar-chart': '<line x1="12" y1="20" x2="12" y2="10"/><line x1="18" y1="20" x2="18" y2="4"/><line x1="6" y1="20" x2="6" y2="16"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
  check: '<polyline points="20 6 9 17 4 12"/>',
  'check-circle': '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
  'chevron-down': '<polyline points="6 9 12 15 18 9"/>',
  'chevron-right': '<polyline points="9 18 15 12 9 6"/>',
  'chevron-left': '<polyline points="15 18 9 12 15 6"/>',
  'chevrons-left': '<polyline points="11 17 6 12 11 7"/><polyline points="18 17 13 12 18 7"/>',
  'chevrons-right': '<polyline points="13 7 18 12 13 17"/><polyline points="6 7 11 12 6 17"/>',
  clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  cpu: '<rect x="4" y="4" width="16" height="16" rx="2" ry="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>',
  crosshair: '<circle cx="12" cy="12" r="10"/><line x1="22" y1="12" x2="18" y2="12"/><line x1="6" y1="12" x2="2" y2="12"/><line x1="12" y1="6" x2="12" y2="2"/><line x1="12" y1="22" x2="12" y2="18"/>',
  database: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
  'external-link': '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
  eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
  'file-text': '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/>',
  filter: '<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>',
  flag: '<path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/>',
  folder: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
  'git-branch': '<line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>',
  globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>',
  'help-circle': '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  inbox: '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
  info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
  layers: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  list: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  'log-in': '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" y1="12" x2="3" y2="12"/>',
  menu: '<line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
  network: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>',
  plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  refresh: '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  'rotate-ccw': '<polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/>',
  save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>',
  search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
  server: '<rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  'shield-alert': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
  tag: '<path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>',
  target: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
  'trash-2': '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>',
  'upload-cloud': '<polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/>',
  user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  'x-circle': '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
  zap: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
};

export function icon(name, size = 18, extraClass = '') {
  const body = ICON_PATHS[name] || ICON_PATHS.info;
  return raw(`<svg class="ico ${extraClass}" width="${Number(size)}" height="${Number(size)}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`);
}

// ---------------------------------------------------------------------------
// Formatting helpers (all timestamps are presented in UTC)
// ---------------------------------------------------------------------------
export function fmtDate(iso) {
  if (!iso) return '—';
  const s = String(iso);
  return s.length >= 10 ? s.slice(0, 10) : s;
}
export function fmtTime(iso, withMs = false) {
  if (!iso) return '—';
  const s = String(iso);
  const t = s.length >= 19 ? s.slice(11, 19) : s;
  return withMs && s.length > 20 ? `${t}.${s.slice(20, 23)}` : t;
}
export function fmtDateTime(iso, withMs = false) {
  if (!iso) return '—';
  return `${fmtDate(iso)} ${fmtTime(iso, withMs)} UTC`;
}
export function fmtRelative(iso) {
  if (!iso) return '';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return '';
  const diff = Date.now() - ms;
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? 'ago' : 'from now';
  if (abs < 45000) return 'just now';
  const mins = Math.round(abs / 60000);
  if (mins < 60) return `${mins}m ${suffix}`;
  const hrs = Math.round(mins / 60);
  if (hrs < 36) return `${hrs}h ${suffix}`;
  const days = Math.round(hrs / 24);
  if (days < 45) return `${days}d ${suffix}`;
  return `${Math.round(days / 30)}mo ${suffix}`;
}
export function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(2)} MB`;
}
export function fmtDuration(ms) {
  const v = Math.max(0, Number(ms) || 0);
  if (v < 1000) return `${v} ms`;
  if (v < 60000) return `${(v / 1000).toFixed(1)} s`;
  const m = Math.floor(v / 60000);
  const s = Math.round((v % 60000) / 1000);
  return `${m}m ${s}s`;
}
export function fmtNumber(n) {
  return Number(n || 0).toLocaleString('en-US');
}
export function fmtDelta(ms) {
  const v = Math.abs(Number(ms) || 0);
  if (v < 1000) return `${v} ms`;
  if (v < 60000) return `${(v / 1000).toFixed(v < 10000 ? 1 : 0)} s`;
  if (v < 3600000) return `${Math.floor(v / 60000)}m ${Math.round((v % 60000) / 1000)}s`;
  return `${Math.floor(v / 3600000)}h ${Math.round((v % 3600000) / 60000)}m`;
}
export function titleCase(s) {
  return String(s ?? '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}
export function humanLabel(s) {
  return String(s ?? '').replace(/[_.]+/g, ' ').replace(/\s+/g, ' ').trim();
}
export function shortSha(sha) {
  return sha ? String(sha).slice(0, 12) : '—';
}
export function truncate(s, n = 120) {
  const str = String(s ?? '');
  return str.length > n ? `${str.slice(0, n - 1)}…` : str;
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_COLORS = { critical: '#fb5a76', high: '#ff914d', medium: '#f6c343', low: '#4bb8f5', info: '#8fa1bb' };
export const STATUS_COLORS = { open: '#f6c343', investigating: '#4c8dff', confirmed: '#fb5a76', false_positive: '#7f8da6', closed: '#586780' };

export function sevBadge(sev) {
  const s = SEVERITY_ORDER.includes(sev) ? sev : 'info';
  return html`<span class="badge sev-${s}"><span class="dot"></span>${s}</span>`;
}
export function prioKey(label) {
  const m = /P[1-4]/.exec(String(label ?? ''));
  return m ? m[0] : 'P4';
}
export function prioBadge(label, score) {
  const l = prioKey(label);
  return html`<span class="prio prio-${l}" title="Priority score ${score}">${l}${score !== undefined ? html` · ${score}` : ''}</span>`;
}
export function detStatusBadge(status) {
  return html`<span class="status-badge st-${status || 'open'}">${humanLabel(status || 'open')}</span>`;
}
export function reviewBadge(status) {
  return html`<span class="status-badge st-${status || 'unreviewed'}">${humanLabel(status || 'unreviewed')}</span>`;
}
export function importStatusBadge(status) {
  const cls = { completed: 'st-reviewed', completed_with_errors: 'st-open', failed: 'st-confirmed', duplicate: 'st-closed', processing: 'st-investigating' }[status] || 'st-closed';
  return html`<span class="status-badge ${cls}">${humanLabel(status)}</span>`;
}
export function investigationStatusBadge(status) {
  const cls = { open: 'st-investigating', monitoring: 'st-reviewed', closed: 'st-closed' }[status] || 'st-closed';
  return html`<span class="status-badge ${cls}">${status || 'open'}</span>`;
}

export function confidenceText(c) {
  if (c >= 85) return 'high confidence';
  if (c >= 65) return 'moderate confidence';
  if (c >= 45) return 'low-moderate confidence';
  return 'low confidence';
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------
export function toast(message, type = 'info', timeout = 4600) {
  const root = document.getElementById('toasts');
  if (!root) return;
  const icons = { success: 'check-circle', error: 'x-circle', warn: 'alert-triangle', info: 'info' };
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.setAttribute('role', type === 'error' ? 'alert' : 'status');
  setHtml(el, html`<span class="t-ico">${icon(icons[type] || 'info', 17)}</span><span class="t-msg">${message}</span><button type="button" aria-label="Dismiss">${icon('x', 15)}</button>`);
  const remove = () => el.remove();
  el.querySelector('button').addEventListener('click', remove);
  root.appendChild(el);
  if (timeout > 0) setTimeout(remove, timeout);
}

// ---------------------------------------------------------------------------
// Overlays: modals, drawers, confirm dialog, prompt
// ---------------------------------------------------------------------------
const overlayStack = [];

export function hasOpenOverlay() { return overlayStack.length > 0; }

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && overlayStack.length) {
    const top = overlayStack[overlayStack.length - 1];
    if (top.dismissible) { e.preventDefault(); top.close(); }
  }
});

export function openOverlay({ kind = 'modal', size = '', content, onClose, dismissible = true, className = '' }) {
  const root = document.getElementById('overlay-root');
  const backdrop = document.createElement('div');
  backdrop.className = `backdrop ${kind === 'drawer' ? 'drawer-backdrop' : 'modal-backdrop'} ${className}`;
  const panel = document.createElement(kind === 'drawer' ? 'aside' : 'div');
  panel.className = kind === 'drawer' ? `drawer ${size}` : `modal ${size}`;
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-modal', 'true');
  if (kind === 'drawer') panel.setAttribute('aria-label', 'Details panel');
  setHtml(panel, content);
  backdrop.appendChild(panel);
  root.appendChild(backdrop);
  document.body.classList.add('overlay-open');

  const prevFocus = document.activeElement;
  const handle = {
    backdrop, panel, kind, dismissible, closed: false,
    close() {
      if (handle.closed) return;
      handle.closed = true;
      const idx = overlayStack.indexOf(handle);
      if (idx >= 0) overlayStack.splice(idx, 1);
      backdrop.remove();
      if (!overlayStack.length) document.body.classList.remove('overlay-open');
      try { if (onClose) onClose(); } catch (err) { console.error(err); }
      try { if (prevFocus && typeof prevFocus.focus === 'function') prevFocus.focus(); } catch { /* ignore */ }
    },
    setContent(next) { setHtml(panel, next); },
    setDismissible(v) { handle.dismissible = v; },
  };
  backdrop.addEventListener('mousedown', (e) => {
    if (e.target === backdrop && handle.dismissible) handle.close();
  });
  overlayStack.push(handle);
  // Move focus into the panel for keyboard users.
  requestAnimationFrame(() => {
    const target = panel.querySelector('[autofocus], input:not([type=hidden]), textarea, select, button');
    try { if (target) target.focus({ preventScroll: true }); } catch { /* ignore */ }
  });
  return handle;
}

export function openModal({ title, body, footer, size = '', onMount, onClose, iconName, className = '' }) {
  const content = html`
    <div class="modal-head">
      <h3>${iconName ? html`<span style="vertical-align:-3px;margin-right:6px;color:var(--primary-2)">${icon(iconName, 18)}</span>` : ''}${title}</h3>
      <span class="spacer"></span>
      <button type="button" class="icon-btn" data-overlay-close aria-label="Close dialog">${icon('x', 18)}</button>
    </div>
    <div class="modal-body">${body}</div>
    ${footer ? html`<div class="modal-foot">${footer}</div>` : ''}
  `;
  const handle = openOverlay({ kind: 'modal', size, content, onClose, className });
  handle.panel.querySelector('[data-overlay-close]').addEventListener('click', () => handle.close());
  if (onMount) onMount(handle.panel, handle);
  return handle;
}

export function confirmDialog({ title = 'Are you sure?', message, confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false, iconName }) {
  return new Promise((resolve) => {
    let decided = false;
    const done = (value) => { if (decided) return; decided = true; resolve(value); };
    const handle = openModal({
      title,
      iconName: iconName || (danger ? 'alert-triangle' : 'help-circle'),
      size: '',
      body: html`<div class="callout ${danger ? 'danger' : 'info'}"><span class="callout-ico">${icon(danger ? 'alert-triangle' : 'info', 17)}</span><div>${message}</div></div>`,
      footer: html`<button type="button" class="btn" data-cancel>${cancelLabel}</button><button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-confirm>${confirmLabel}</button>`,
      onClose: () => done(false),
      onMount: (panel, h) => {
        panel.querySelector('[data-cancel]').addEventListener('click', () => { done(false); h.close(); });
        panel.querySelector('[data-confirm]').addEventListener('click', () => { done(true); h.close(); });
      },
    });
    return handle;
  });
}

export function openPrompt({ title, label, value = '', placeholder = '', confirmLabel = 'Save', help = '', required = false, type = 'text' }) {
  return new Promise((resolve) => {
    let decided = false;
    const done = (value) => { if (decided) return; decided = true; resolve(value); };
    const handle = openModal({
      title,
      size: '',
      body: html`
        <div class="field">
          <label for="prompt-input">${label}</label>
          <input id="prompt-input" class="input" type="${type}" value="${value}" placeholder="${placeholder}" autocomplete="off" />
          ${help ? html`<div class="help">${help}</div>` : ''}
        </div>`,
      footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-confirm>${confirmLabel}</button>`,
      onClose: () => done(null),
      onMount: (panel, h) => {
        const input = panel.querySelector('#prompt-input');
        const submit = () => {
          const v = input.value.trim();
          if (required && !v) { input.focus(); return; }
          done(v); h.close();
        };
        panel.querySelector('[data-cancel]').addEventListener('click', () => { done(null); h.close(); });
        panel.querySelector('[data-confirm]').addEventListener('click', submit);
        input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
        setTimeout(() => { input.focus(); input.select(); }, 30);
      },
    });
    return handle;
  });
}

// Copies text using the async clipboard API with a legacy fallback (works on http://127.0.0.1).
export async function copyText(text, label = 'Copied to clipboard') {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(String(text));
    } else {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(label, 'success', 2200);
  } catch {
    toast('Could not copy to clipboard. Select the text manually instead.', 'warn');
  }
}

export function emptyState({ iconName = 'inbox', title, text, actions }) {
  return html`
    <div class="empty">
      <div class="empty-ico">${icon(iconName, 22)}</div>
      <div class="empty-title">${title}</div>
      ${text ? html`<div class="empty-text">${text}</div>` : ''}
      ${actions ? html`<div class="empty-actions">${actions}</div>` : ''}
    </div>`;
}

export function debounce(fn, wait = 250) {
  let t;
  const wrapped = (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), wait); };
  wrapped.cancel = () => clearTimeout(t);
  return wrapped;
}

export function qs(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) continue;
    sp.set(k, Array.isArray(v) ? v.join(',') : String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export function loadingBlock(label = 'Loading…') {
  return html`<div class="empty"><div class="boot-mark" style="width:26px;height:26px;border-width:2px"></div><div class="empty-text">${label}</div></div>`;
}

export function errorBlock(message, retryAction = '') {
  return html`
    <div class="empty">
      <div class="empty-ico" style="color:var(--critical);border-color:rgba(251,90,118,.35)">${icon('alert-triangle', 22)}</div>
      <div class="empty-title">Something went wrong</div>
      <div class="empty-text">${message || 'The request could not be completed.'}</div>
      ${retryAction ? html`<div class="empty-actions"><button type="button" class="btn btn-sm" data-action="${retryAction}">${icon('refresh', 14)} Retry</button></div>` : ''}
    </div>`;
}
