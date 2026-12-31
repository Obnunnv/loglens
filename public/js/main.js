// LogLens application shell: sidebar navigation, hash routing, auth gate, and global actions.
import { api, setToken, getToken, onUnauthorized } from './api.js';
import { state, subscribe, emit, NAV, parseHash, navigate, loadMeta, loadInvestigations, selectInvestigation, refreshOverview, navCount, hasInvestigation, setPendingEventFilter, setPendingDetectionFilter } from './store.js';
import { html, raw, setHtml, esc, icon, toast, openModal, openOverlay, confirmDialog, openPrompt, emptyState, errorBlock, loadingBlock, debounce, fmtNumber } from './ui.js';
import { openEventDrawer } from './event-drawer.js';
import { openDetectionDrawer } from './detection-drawer.js';

import { render as renderOverview } from './views/overview.js';
import { render as renderDetections } from './views/detections.js';
import { render as renderEvents } from './views/events.js';
import { render as renderTimeline } from './views/timeline.js';
import { render as renderCorrelations } from './views/correlations.js';
import { render as renderRules } from './views/rules.js';
import { render as renderNotes } from './views/notes.js';
import { render as renderReports } from './views/reports.js';
import { render as renderImports } from './views/imports.js';

const VIEWS = {
  overview: renderOverview,
  detections: renderDetections,
  events: renderEvents,
  timeline: renderTimeline,
  correlations: renderCorrelations,
  rules: renderRules,
  notes: renderNotes,
  reports: renderReports,
  imports: renderImports,
};

const app = document.getElementById('app');
let ctx = null;
let bootstrapped = false;

onUnauthorized(() => {
  const has = Boolean(getToken());
  const handle = openModal({
    title: 'Authentication required',
    iconName: 'lock',
    body: html`
      <p class="muted" style="margin:0">LogLens is running with access-token protection (LOGLENS_AUTH_TOKEN). Enter the token configured on the server. It is kept in this browser tab's session storage only.</p>
      <div class="field">
        <label for="token-input">Access token</label>
        <input id="token-input" class="input" type="password" autocomplete="off" placeholder="Server access token" />
      </div>
      ${has ? html`<div class="callout warn"><span class="callout-ico">${icon('alert-triangle', 16)}</span><div>The previously entered token was rejected.</div></div>` : ''}`,
    footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-save>${icon('log-in', 15)} Unlock</button>`,
    onClose: () => { if (!bootstrapped) { state.invId = null; emit('auth-dismissed'); } },
    onMount: (panel, h) => {
      const input = panel.querySelector('#token-input');
      const save = () => {
        const value = input.value.trim();
        if (!value) { input.focus(); return; }
        setToken(value);
        h.close();
        bootstrap({ force: true }).catch((err) => toast(err.message, 'error'));
      };
      panel.querySelector('[data-cancel]').addEventListener('click', () => h.close());
      panel.querySelector('[data-save]').addEventListener('click', save);
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') save(); });
      setTimeout(() => input.focus(), 40);
    },
  });
  handle.panel.addEventListener('mousedown', (e) => e.stopPropagation());
});

function shellHtml() {
  const route = state.route;
  const navMeta = NAV.find((n) => n.id === route.name) || NAV[0];
  return html`
    <aside class="sidebar" id="sidebar">
      <div class="brand">
        <div class="brand-mark">${icon('crosshair', 19)}</div>
        <div>
          <div class="brand-name">LogLens</div>
          <div class="brand-sub">SOC workspace</div>
        </div>
      </div>
      <div class="inv-switcher" id="inv-switcher"></div>
      <nav class="nav" aria-label="Main">
        <div class="nav-label">Investigation</div>
        ${NAV.map((n) => {
          const count = navCount(n.id);
          const alert = n.id === 'detections' && (state.overview?.counts?.active_high_critical || 0) > 0;
          return html`
            <a class="nav-item ${route.name === n.id ? 'active' : ''}" href="#/${n.id}" data-nav="${n.id}">
              <span class="nav-ico">${icon(n.icon, 17)}</span>
              <span class="grow">${n.label}</span>
              ${count ? html`<span class="nav-badge ${alert ? 'alert' : ''}">${count > 9999 ? `${Math.floor(count / 1000)}k+` : count}</span>` : ''}
            </a>`;
        })}
        <div class="nav-label">Session</div>
        <a class="nav-item" href="#" data-action="about"><span class="nav-ico">${icon('info', 17)}</span><span class="grow">About LogLens</span></a>
      </nav>
      <div class="sidebar-foot">
        <div class="side-stat"><span>Server</span><b>v${state.meta?.version || '—'}</b></div>
        <div class="side-stat"><span>Events</span><b>${fmtNumber(state.overview?.counts?.events || 0)}</b></div>
        <div class="side-stat"><span>Upload limit</span><b>${state.meta?.max_upload_mb || 0} MB</b></div>
        <div class="local-note">${icon('lock', 13)} Local-first · data stays on this machine</div>
      </div>
    </aside>
    <div class="main">
      <header class="topbar">
        <button type="button" class="btn btn-icon btn-ghost menu-toggle" data-action="toggle-nav" aria-label="Toggle navigation">${icon('menu', 18)}</button>
        <div class="grow" style="min-width:0">
          <div class="topbar-title">${navMeta.title}</div>
          <div class="topbar-sub">${navMeta.subtitle}</div>
        </div>
        <div class="topbar-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-action="refresh" title="Reload current view">${icon('refresh', 15)}<span class="btn-label">Refresh</span></button>
          <button type="button" class="btn btn-sm" data-action="rerun" title="Re-run detection rules and correlation">${icon('zap', 15)}<span class="btn-label">Re-run analysis</span></button>
        </div>
      </header>
      <main class="content" id="view-root" tabindex="-1"></main>
    </div>`;
}

function renderInvSwitcher() {
  const el = document.getElementById('inv-switcher');
  if (!el) return;
  if (!state.investigations.length) {
    setHtml(el, html`<button type="button" class="inv-btn" data-action="new-investigation">${icon('plus', 16)}<span class="inv-btn-name">Create investigation</span></button>`);
    return;
  }
  const inv = state.inv || state.investigations[0];
  setHtml(el, html`
    <button type="button" class="inv-btn" data-action="toggle-inv-menu" aria-haspopup="true" aria-expanded="false">
      <span class="inv-dot ${inv.status || 'open'}"></span>
      <span class="grow" style="min-width:0">
        <span class="inv-btn-name truncate" style="display:block">${inv.name}</span>
        <span class="inv-btn-meta">${inv.status || 'open'} · ${fmtNumber(inv.event_count || 0)} events</span>
      </span>
      ${icon('chevron-down', 15)}
    </button>`);
}

function openInvMenu() {
  const anchor = document.querySelector('#inv-switcher');
  if (!anchor || anchor.querySelector('.inv-menu')) return;
  const menu = document.createElement('div');
  menu.className = 'inv-menu';
  const items = state.investigations.map((inv) => html`
    <button type="button" class="inv-menu-item" data-inv="${inv.id}">
      <span class="inv-dot ${inv.status || 'open'}"></span>
      <span class="grow" style="min-width:0">
        <span class="inv-btn-name truncate" style="display:block">${inv.name}</span>
        <span class="inv-btn-meta">${inv.status || 'open'} · ${fmtNumber(inv.event_count || 0)} events · ${fmtNumber(inv.active_detection_count || 0)} active</span>
      </span>
      ${inv.id === state.invId ? icon('check', 15) : ''}
    </button>`);
  setHtml(menu, html`
    ${items}
    <div class="inv-menu-sep"></div>
    <button type="button" class="inv-menu-item" data-action="new-investigation">${icon('plus', 15)} New investigation</button>
    <button type="button" class="inv-menu-item" data-action="seed-demo">${icon('database', 15)} Seed bundled sample investigation</button>
    ${state.invId ? html`<button type="button" class="inv-menu-item" data-action="edit-investigation">${icon('edit', 15)} Edit current investigation</button>
    <button type="button" class="inv-menu-item" data-action="delete-investigation" style="color:#ff8fa3">${icon('trash-2', 15)} Delete current investigation</button>` : ''}`);
  anchor.appendChild(menu);
  const btn = anchor.querySelector('.inv-btn');
  if (btn) btn.setAttribute('aria-expanded', 'true');
  const close = (ev) => {
    if (!menu.contains(ev.target) && !btn.contains(ev.target)) {
      menu.remove();
      if (btn) btn.setAttribute('aria-expanded', 'false');
      document.removeEventListener('mousedown', close, true);
    }
  };
  setTimeout(() => document.addEventListener('mousedown', close, true), 0);
  menu.addEventListener('click', async (e) => {
    const btnEl = e.target.closest('button');
    if (!btnEl) return;
    if (btnEl.dataset.inv) {
      menu.remove();
      await selectInvestigation(btnEl.dataset.inv);
      emit('investigation-selected');
      rerender();
    }
  });
}

function closeInvMenu() {
  const menu = document.querySelector('.inv-menu');
  if (menu) menu.remove();
  const btn = document.querySelector('.inv-btn');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

async function newInvestigationDialog() {
  openModal({
    title: 'Create investigation',
    iconName: 'folder',
    body: html`
      <div class="field">
        <label for="inv-name">Name</label>
        <input id="inv-name" class="input" maxlength="120" placeholder="e.g. Branch office VPN review" autocomplete="off" />
      </div>
      <div class="field">
        <label for="inv-desc">Description (optional)</label>
        <textarea id="inv-desc" class="textarea" maxlength="4000" placeholder="What are you investigating? Scope, systems, and time range help future reviewers."></textarea>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="inv-status">Status</label>
          <select id="inv-status" class="select">
            <option value="open">Open</option>
            <option value="monitoring">Monitoring</option>
            <option value="closed">Closed</option>
          </select>
        </div>
        <div class="field">
          <label for="inv-window">Correlation window (minutes)</label>
          <input id="inv-window" class="input" type="number" min="1" max="1440" value="30" />
        </div>
      </div>`,
    footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-save>${icon('plus', 15)} Create investigation</button>`,
    onMount: (panel, handle) => {
      const name = panel.querySelector('#inv-name');
      const submit = async () => {
        const value = name.value.trim();
        if (!value) { name.focus(); return; }
        const saveBtn = panel.querySelector('[data-save]');
        saveBtn.disabled = true;
        try {
          const res = await api.createInvestigation({
            name: value,
            description: panel.querySelector('#inv-desc').value,
            status: panel.querySelector('#inv-status').value,
            correlation_window_minutes: Number(panel.querySelector('#inv-window').value) || 30,
          });
          handle.close();
          await loadInvestigations();
          await selectInvestigation(res.investigation.id);
          toast(`Investigation "${value}" created. Upload logs to get started.`, 'success');
          emit('investigation-created');
          rerender();
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          saveBtn.disabled = false;
        }
      };
      panel.querySelector('[data-cancel]').addEventListener('click', () => handle.close());
      panel.querySelector('[data-save]').addEventListener('click', submit);
      name.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
    },
  });
}

async function seedDemoDialog() {
  const handle = openModal({
    title: 'Seed bundled sample investigation',
    iconName: 'database',
    body: html`
      <p class="muted" style="margin:0">Creates a new investigation populated with the bundled lab datasets (Linux auth + syslog, Windows Security/System events, application/network JSON, CSV, and key=value logs) around 2026-12-28, then runs detection and correlation automatically.</p>
      <div class="field">
        <label for="seed-name">Investigation name</label>
        <input id="seed-name" class="input" maxlength="120" value="Operation Quiet Harbor — Lab Investigation" />
      </div>
      <div class="callout info"><span class="callout-ico">${icon('info', 16)}</span><div>Samples use RFC 5737 documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) and fictional hostnames. No real systems are involved.</div></div>`,
    footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-go>${icon('database', 15)} Seed investigation</button>`,
    onMount: (panel, h) => {
      panel.querySelector('[data-cancel]').addEventListener('click', () => h.close());
      panel.querySelector('[data-go]').addEventListener('click', async () => {
        const btn = panel.querySelector('[data-go]');
        btn.disabled = true;
        btn.innerHTML = `${icon('refresh', 15)} Seeding…`;
        try {
          const res = await api.seedDemo({ name: panel.querySelector('#seed-name').value.trim() || undefined });
          h.close();
          await loadInvestigations();
          await selectInvestigation(res.investigation.id);
          toast(`Sample investigation seeded: ${fmtNumber(res.imports.length)} imports, ${res.analysis?.detection?.findings ?? 0} detections.`, 'success');
          emit('demo-seeded');
          rerender();
        } catch (err) {
          toast(err.message, 'error');
          btn.disabled = false;
          btn.innerHTML = `${icon('database', 15)} Seed investigation`;
        }
      });
    },
  });
  handle.panel.addEventListener('mousedown', (e) => e.stopPropagation());
}

async function editInvestigationDialog() {
  if (!state.inv) return;
  const inv = state.inv;
  openModal({
    title: 'Edit investigation',
    iconName: 'edit',
    body: html`
      <div class="field"><label for="ei-name">Name</label><input id="ei-name" class="input" maxlength="120" value="${inv.name}" /></div>
      <div class="field"><label for="ei-desc">Description</label><textarea id="ei-desc" class="textarea" maxlength="4000">${inv.description || ''}</textarea></div>
      <div class="field-row">
        <div class="field"><label for="ei-status">Status</label>
          <select id="ei-status" class="select">
            ${['open', 'monitoring', 'closed'].map((s) => html`<option value="${s}" ${inv.status === s ? raw('selected') : ''}>${s}</option>`)}
          </select>
        </div>
        <div class="field"><label for="ei-window">Correlation window (minutes)</label><input id="ei-window" class="input" type="number" min="1" max="1440" value="${inv.correlation_window_minutes}" /></div>
      </div>`,
    footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-save>${icon('save', 15)} Save changes</button>`,
    onMount: (panel, handle) => {
      panel.querySelector('[data-cancel]').addEventListener('click', () => handle.close());
      panel.querySelector('[data-save]').addEventListener('click', async () => {
        const btn = panel.querySelector('[data-save]');
        btn.disabled = true;
        try {
          const res = await api.updateInvestigation(inv.id, {
            name: panel.querySelector('#ei-name').value.trim() || inv.name,
            description: panel.querySelector('#ei-desc').value,
            status: panel.querySelector('#ei-status').value,
            correlation_window_minutes: Number(panel.querySelector('#ei-window').value) || inv.correlation_window_minutes,
          });
          const found = state.investigations.find((i) => i.id === inv.id);
          if (found) Object.assign(found, res.investigation);
          state.inv = found;
          handle.close();
          toast('Investigation updated.', 'success');
          emit('investigation-updated');
          rerender();
        } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
      });
    },
  });
}

async function deleteInvestigationDialog() {
  if (!state.inv) return;
  const inv = state.inv;
  const ok = await confirmDialog({
    title: 'Delete investigation?',
    danger: true,
    confirmLabel: 'Delete permanently',
    message: html`This permanently deletes <b>${esc(inv.name)}</b>, its events, detections, notes, reports, and preserved evidence files. This cannot be undone.`,
  });
  if (!ok) return;
  try {
    await api.deleteInvestigation(inv.id);
    toast('Investigation deleted.', 'success');
    state.invId = null;
    await loadInvestigations();
    emit('investigation-deleted');
    rerender();
  } catch (err) { toast(err.message, 'error'); }
}

function aboutDialog() {
  openModal({
    title: 'About LogLens',
    iconName: 'info',
    body: html`
      <div class="col">
        <div><b>LogLens v${esc(state.meta?.version || '1.0.0')}</b> is a local-first security log analysis and investigation workspace for students, home labs, and security enthusiasts.</div>
        <div class="muted small">Everything runs on your machine: logs are parsed with built-in parsers, stored in a local SQLite database, and never sent to an external service. Detection findings are automated leads, not confirmed attacks — review the evidence yourself.</div>
        <div class="kv">
          <div class="kv-item"><div class="kv-key">Server</div><div class="kv-val mono">http://${esc(location.host)}</div></div>
          <div class="kv-item"><div class="kv-key">Auth</div><div class="kv-val">${state.meta?.auth_required ? 'Token protected' : 'No token (loopback default)'}</div></div>
          <div class="kv-item"><div class="kv-key">Investigations</div><div class="kv-val">${fmtNumber(state.investigations.length)}</div></div>
          <div class="kv-item"><div class="kv-key">Max upload</div><div class="kv-val">${state.meta?.max_upload_mb || '—'} MB per file</div></div>
        </div>
        <div class="callout"><span class="callout-ico">${icon('book', 16)}</span><div>See <span class="mono">README.md</span>, <span class="mono">DETECTION_RULES.md</span>, and <span class="mono">TROUBLESHOOTING.md</span> in the project folder for setup, rule tuning, and diagnostics.</div></div>
      </div>`,
    footer: html`<button type="button" class="btn btn-primary" data-close>Close</button>`,
    onMount: (panel, handle) => { panel.querySelector('[data-close]').addEventListener('click', () => handle.close()); },
  });
}

async function rerunAnalysis() {
  if (!state.invId) return;
  const btn = document.querySelector('[data-action="rerun"]');
  if (btn) { btn.disabled = true; }
  try {
    const res = await api.rerunRules(state.invId);
    const det = res.results?.[0]?.detection;
    const corr = res.results?.[0]?.correlation;
    toast(`Analysis complete: ${fmtNumber(det?.findings ?? 0)} detections, ${fmtNumber(corr?.links_created ?? 0)} correlation links (${res.duration_ms} ms).`, 'success');
    await refreshOverview();
    rerender();
  } catch (err) {
    toast(`Analysis failed: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function landingHtml() {
  return html`
    <div class="landing">
      <div class="landing-hero">
        <div class="brand-mark" style="width:52px;height:52px;border-radius:14px">${icon('crosshair', 28)}</div>
        <h1>LogLens SOC workspace</h1>
        <p>Ingest Linux, Windows, JSON, and generic security logs; run detection rules; correlate events; and document findings — entirely on your own machine. No cloud, no telemetry, no external services.</p>
      </div>
      <div class="landing-grid">
        <div class="landing-card"><span class="feature-ico">${icon('upload-cloud', 17)}</span><b>Flexible ingestion</b><span>Auth logs, syslog, Windows JSON/XML/EVTX, JSON/JSONL, CSV/TSV and key=value text — with malformed-record preservation and duplicate detection.</span></div>
        <div class="landing-card"><span class="feature-ico">${icon('shield-alert', 17)}</span><b>Eight tunable detections</b><span>Brute force, success-after-failure, account and admin abuse, privilege escalation, service and process anomalies, and suspicious network activity.</span></div>
        <div class="landing-card"><span class="feature-ico">${icon('git-branch', 17)}</span><b>Correlation & timeline</b><span>Events linked by shared IP, user, host, and action within configurable windows, with an investigation timeline for review.</span></div>
        <div class="landing-card"><span class="feature-ico">${icon('file-text', 17)}</span><b>Evidence-based reports</b><span>Self-contained HTML and JSON reports that clearly separate raw log evidence from automated conclusions.</span></div>
      </div>
      <div class="row" style="justify-content:center;gap:10px;flex-wrap:wrap">
        <button type="button" class="btn btn-primary" data-action="seed-demo">${icon('database', 16)} Load bundled sample investigation</button>
        <button type="button" class="btn" data-action="new-investigation">${icon('plus', 16)} Create empty investigation</button>
      </div>
      <div class="muted small center">Samples use fictional hosts and RFC 5737 documentation IP ranges (203.0.113.x, 198.51.100.x, 192.0.2.x). Detection findings are investigative leads, never confirmed attacks.</div>
    </div>`;
}

async function renderRoute() {
  const root = document.getElementById('view-root');
  if (!root) return;
  closeInvMenu();
  if (!hasInvestigation()) {
    setHtml(root, html`<div class="page" style="align-items:center">${landingHtml()}</div>`);
    return;
  }
  const route = state.route;
  const view = VIEWS[route.name] || renderOverview;
  setHtml(root, loadingBlock('Loading investigation data…'));
  try {
    if (!state.overview) await refreshOverview();
  } catch (err) {
    setHtml(root, errorBlock(err.message));
    return;
  }
  try {
    await view(ctx, root, route);
  } catch (err) {
    console.error('[LogLens] view error', err);
    setHtml(root, errorBlock(err.message));
  }
}

export function rerender() {
  renderRoute().catch((err) => console.error('[LogLens] render error', err));
}

function handleGlobalClick(e) {
  // Cross-view actions available from any rendered view (drawers, KPI drill-downs).
  const openDet = e.target.closest('[data-open-detection]');
  if (openDet && ctx) { ctx.openDetection(Number(openDet.dataset.openDetection)); return; }
  const openEv = e.target.closest('[data-open-event]');
  if (openEv && ctx) { ctx.openEvent(Number(openEv.dataset.openEvent)); return; }
  const goto = e.target.closest('[data-goto]');
  if (goto) {
    const [name, qs] = goto.dataset.goto.split('?');
    if (qs) {
      const params = new URLSearchParams(qs);
      if (name === 'events') setPendingEventFilter(Object.fromEntries(params.entries()));
      if (name === 'detections') setPendingDetectionFilter(Object.fromEntries(params.entries()));
    }
    navigate(name);
    return;
  }
  const navToggle = e.target.closest('[data-action="toggle-nav"]');
  if (navToggle) {
    app.classList.toggle('nav-open');
    const existing = document.querySelector('.nav-scrim');
    if (existing) existing.remove();
    else {
      const scrim = document.createElement('div');
      scrim.className = 'nav-scrim';
      scrim.addEventListener('click', () => { app.classList.remove('nav-open'); scrim.remove(); });
      app.appendChild(scrim);
    }
    return;
  }
  if (e.target.closest('.nav-scrim')) {
    app.classList.remove('nav-open');
    e.target.closest('.nav-scrim').remove();
    return;
  }
  const invToggle = e.target.closest('[data-action="toggle-inv-menu"]');
  if (invToggle) {
    const menu = document.querySelector('.inv-menu');
    if (menu) { menu.remove(); invToggle.setAttribute('aria-expanded', 'false'); return; }
    openInvMenu();
    return;
  }
  const about = e.target.closest('[data-action="about"]');
  if (about) { e.preventDefault(); aboutDialog(); return; }
  const seed = e.target.closest('[data-action="seed-demo"]');
  if (seed) { closeInvMenu(); seedDemoDialog(); return; }
  const newInv = e.target.closest('[data-action="new-investigation"]');
  if (newInv) { closeInvMenu(); newInvestigationDialog(); return; }
  const editInv = e.target.closest('[data-action="edit-investigation"]');
  if (editInv) { closeInvMenu(); editInvestigationDialog(); return; }
  const delInv = e.target.closest('[data-action="delete-investigation"]');
  if (delInv) { closeInvMenu(); deleteInvestigationDialog(); return; }
  const refresh = e.target.closest('[data-action="refresh"]');
  if (refresh) {
    refreshOverview().catch((err) => toast(err.message, 'error'));
    rerender();
    return;
  }
  const rerun = e.target.closest('[data-action="rerun"]');
  if (rerun) { rerunAnalysis(); return; }
  const aboutLink = e.target.closest('[data-action="about"]');
  if (aboutLink) e.preventDefault();
}

export function makeContext(root) {
  return {
    state,
    api,
    navigate,
    rerender,
    refreshOverview,
    openEvent: (id, opts) => openEventDrawer(id, ctx || makeContext(root), opts),
    openDetection: (id, opts) => openDetectionDrawer(id, ctx || makeContext(root), opts),
    toast,
    confirmDialog,
    openPrompt,
    openModal,
    esc,
    icon,
    html,
    setHtml,
    fmtNumber,
  };
}

export async function bootstrap({ force = false } = {}) {
  if (!bootstrapped || force) {
    try {
      await loadMeta();
    } catch (err) {
      if (err.status !== 401) throw err;
      setToken('');
    }
    try {
      await loadInvestigations();
      bootstrapped = true;
    } catch (err) {
      if (err.status === 401) { bootstrapped = false; throw err; }
      bootstrapped = true;
      toast(`Could not load investigations: ${err.message}`, 'error', 8000);
    }
  }
  state.route = parseHash();
  renderInvSwitcher();
  document.body.classList.add('loglens-ready');
  rerender();
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
setHtml(app, shellHtml());
ctx = makeContext(document.getElementById('view-root'));

app.addEventListener('click', (e) => {
  const nav = e.target.closest('[data-nav]');
  if (nav) {
    e.preventDefault();
    app.classList.remove('nav-open');
    const scrim = document.querySelector('.nav-scrim');
    if (scrim) scrim.remove();
    navigate(nav.dataset.nav);
  }
  handleGlobalClick(e);
});

window.addEventListener('hashchange', () => {
  state.route = parseHash();
  // Refresh nav active states + topbar copy.
  const route = state.route;
  const navMeta = NAV.find((n) => n.id === route.name) || NAV[0];
  const titleEl = document.querySelector('.topbar-title');
  const subEl = document.querySelector('.topbar-sub');
  if (titleEl) titleEl.textContent = navMeta.title;
  if (subEl) subEl.textContent = navMeta.subtitle;
  document.querySelectorAll('.nav-item[data-nav]').forEach((el) => el.classList.toggle('active', el.dataset.nav === route.name));
  renderInvSwitcher();
  rerender();
});

subscribe((reason) => {
  if (reason === 'overview') renderInvSwitcher();
  if (reason === 'overview' || reason === 'investigation' || reason === 'investigation-selected') {
    // Update sidebar counters/badges after data loads.
    const root = document.querySelector('.nav');
    if (root && hasInvestigation()) {
      document.querySelectorAll('.nav-item[data-nav]').forEach((el) => {
        const count = navCount(el.dataset.nav);
        let badge = el.querySelector('.nav-badge');
        if (count) {
          if (!badge) {
            badge = document.createElement('span');
            badge.className = 'nav-badge';
            el.appendChild(badge);
          }
          badge.textContent = count > 9999 ? `${Math.floor(count / 1000)}k+` : count;
          badge.classList.toggle('alert', el.dataset.nav === 'detections' && (state.overview?.counts?.active_high_critical || 0) > 0);
        } else if (badge) {
          badge.remove();
        }
      });
      const stats = document.querySelectorAll('.side-stat b');
      if (stats[1]) stats[1].textContent = fmtNumber(state.overview?.counts?.events || 0);
    }
  }
});

(async () => {
  try {
    await bootstrap();
  } catch {
    // 401 already surfaced by the unauthorized modal handler; render a neutral shell.
    renderInvSwitcher();
    rerender();
  }
})();
