// Application state, hash routing, and investigation management.
import { api } from './api.js';

export const INV_KEY = 'loglens_inv';

export const NAV = [
  { id: 'overview', label: 'Overview', icon: 'grid', title: 'Investigation overview', subtitle: 'Severity, detections, and activity at a glance' },
  { id: 'detections', label: 'Detections', icon: 'shield-alert', title: 'Detections', subtitle: 'Automated findings that need analyst review' },
  { id: 'events', label: 'Events', icon: 'list', title: 'Event explorer', subtitle: 'Search, filter, and triage ingested events' },
  { id: 'timeline', label: 'Timeline', icon: 'clock', title: 'Investigation timeline', subtitle: 'Chronological view with detection markers' },
  { id: 'correlations', label: 'Correlations', icon: 'git-branch', title: 'Correlations', subtitle: 'Events linked by shared indicators and time windows' },
  { id: 'rules', label: 'Rules', icon: 'sliders', title: 'Detection rules', subtitle: 'Tune thresholds, severity, confidence, and enabled state' },
  { id: 'notes', label: 'Case notes', icon: 'edit', title: 'Case notes & workspace', subtitle: 'Analyst notes tied to events, detections, and the investigation' },
  { id: 'reports', label: 'Reports', icon: 'file-text', title: 'Reports', subtitle: 'Generate evidence-based HTML and JSON reports' },
  { id: 'imports', label: 'Imports & data', icon: 'upload-cloud', title: 'Imports & data', subtitle: 'Upload log files and inspect evidence preservation' },
];

export const state = {
  meta: null,
  investigations: [],
  invId: null,
  inv: null,
  overview: null,
  route: { name: 'overview', param: null },
  busy: false,
};

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function emit(reason = 'change') {
  for (const fn of [...listeners]) {
    try { fn(reason, state); } catch (err) { console.error('[LogLens] listener error', err); }
  }
}

export function parseHash(hash = location.hash) {
  const raw = String(hash || '').replace(/^#\/?/, '');
  const parts = raw.split('/').filter(Boolean).map((p) => p.trim()).filter(Boolean);
  const name = parts[0] && NAV.some((n) => n.id === parts[0]) ? parts[0] : 'overview';
  return { name, param: parts[1] || null };
}

export function navigate(name, param = null) {
  const hash = `#/${name}${param !== null && param !== undefined ? `/${param}` : ''}`;
  if (location.hash === hash) {
    // Re-render even for the same route (useful for refresh actions).
    emit('route');
  } else {
    location.hash = hash;
  }
}

export async function loadMeta() {
  state.meta = await api.meta();
  return state.meta;
}

export async function loadInvestigations({ select = true } = {}) {
  const data = await api.listInvestigations();
  state.investigations = data.investigations || [];
  let stored = null;
  try { stored = localStorage.getItem(INV_KEY); } catch { stored = null; }
  if (!state.investigations.length) {
    state.invId = null;
    state.inv = null;
  } else if (!state.invId || !state.investigations.some((i) => i.id === state.invId) || (select && stored && state.investigations.some((i) => i.id === stored))) {
    state.invId = stored && state.investigations.some((i) => i.id === stored) ? stored : state.investigations[0].id;
  }
  state.inv = state.investigations.find((i) => i.id === state.invId) || null;
  return state.investigations;
}

export async function selectInvestigation(id) {
  state.invId = id;
  state.inv = state.investigations.find((i) => i.id === id) || null;
  state.overview = null;
  try { if (id) localStorage.setItem(INV_KEY, id); else localStorage.removeItem(INV_KEY); } catch { /* ignore */ }
  emit('investigation');
}

export async function refreshOverview() {
  if (!state.invId) { state.overview = null; return null; }
  state.overview = await api.overview(state.invId);
  state.inv = state.overview.investigation;
  // Keep the sidebar investigation list counters fresh.
  const current = state.investigations.find((i) => i.id === state.invId);
  if (current) {
    current.event_count = state.overview.counts.events;
    current.active_detection_count = state.overview.counts.active_detections;
    current.high_critical_count = state.overview.counts.active_high_critical;
  }
  emit('overview');
  return state.overview;
}

export function navCount(id) {
  const c = state.overview?.counts;
  if (!c) return null;
  switch (id) {
    case 'detections': return c.active_detections || null;
    case 'events': return c.events || null;
    case 'notes': return c.notes || null;
    case 'reports': return c.reports || null;
    case 'imports': return c.imports || null;
    case 'correlations': return c.correlation_links || null;
    default: return null;
  }
}

export function hasInvestigation() {
  return Boolean(state.invId && state.inv);
}

// One-shot filter hand-off between views (e.g. pivot from an event drawer to the explorer).
export function setPendingEventFilter(filter) {
  state.pendingEventFilter = filter;
}
export function takePendingEventFilter() {
  const f = state.pendingEventFilter;
  state.pendingEventFilter = null;
  return f;
}

export function setPendingDetectionFilter(filter) {
  state.pendingDetectionFilter = filter;
}
export function takePendingDetectionFilter() {
  const f = state.pendingDetectionFilter;
  state.pendingDetectionFilter = null;
  return f;
}
