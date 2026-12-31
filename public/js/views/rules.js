// Rules view: detection rule management with schema-driven editing, reruns, and reset.
import { state } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, toast, fmtNumber, fmtDateTime, titleCase, humanLabel,
  emptyState, errorBlock, loadingBlock, openModal, confirmDialog,
} from '../ui.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function fieldHtml(field, value) {
  const id = `rule-field-${field.key}`;
  if (field.type === 'boolean') {
    return html`
      <label class="checkbox-row" for="${id}">
        <input type="checkbox" id="${id}" data-field="${field.key}" ${value ? raw('checked') : ''} />
        <span>${esc(field.label || field.key)}</span>
      </label>
      ${field.help ? html`<div class="help">${esc(field.help)}</div>` : ''}`;
  }
  if (field.type === 'list') {
    const asText = Array.isArray(value) ? value.join(', ') : String(value ?? '');
    return html`
      <div class="field">
        <label for="${id}">${esc(field.label || field.key)}</label>
        <textarea id="${id}" class="textarea" data-field="${field.key}" data-type="list" rows="3" placeholder="comma or newline separated">${esc(asText)}</textarea>
        ${field.help ? html`<div class="help">${esc(field.help)}</div>` : ''}
      </div>`;
  }
  if (field.type === 'number') {
    return html`
      <div class="field">
        <label for="${id}">${esc(field.label || field.key)}${field.min !== undefined ? html` <span class="muted">(${field.min}–${field.max})</span>` : ''}</label>
        <input id="${id}" class="input" type="number" data-field="${field.key}" data-type="number" value="${esc(String(value ?? ''))}" ${field.min !== undefined ? raw(`min="${field.min}"`) : ''} ${field.max !== undefined ? raw(`max="${field.max}"`) : ''} />
        ${field.help ? html`<div class="help">${esc(field.help)}</div>` : ''}
      </div>`;
  }
  return html`
    <div class="field">
      <label for="${id}">${esc(field.label || field.key)}</label>
      <input id="${id}" class="input" data-field="${field.key}" value="${esc(String(value ?? ''))}" />
      ${field.help ? html`<div class="help">${esc(field.help)}</div>` : ''}
    </div>`;
}

function ruleCard(rule) {
  const stats = rule.stats || { total: 0, active: 0, false_positive: 0, confirmed: 0 };
  const cfg = rule.config || {};
  return html`
    <div class="rule-card ${rule.enabled ? '' : 'disabled'}">
      <div class="rule-head">
        <button type="button" class="switch ${rule.enabled ? 'on' : ''}" data-toggle="${rule.id}" role="switch" aria-checked="${rule.enabled ? raw('true') : raw('false')}" aria-label="Toggle rule ${esc(rule.id)}" title="${rule.enabled ? 'Disable rule' : 'Enable rule'}"></button>
        <div class="grow" style="min-width:0">
          <div class="rule-name">${esc(rule.name)}</div>
          <div class="muted small mono">${esc(rule.id)} · v${rule.version || 1}</div>
        </div>
        ${sevBadgeSafe(rule.severity)}
      </div>
      <div class="rule-desc">${esc(rule.description || '')}</div>
      <div class="rule-meta">
        <span class="tag">Confidence ${rule.confidence}%</span>
        ${rule.category ? html`<span class="tag">${esc(rule.category)}</span>` : ''}
        ${rule.mitre ? html`<span class="tag mono" title="${esc(rule.mitre)}">${esc(rule.mitre.split(';')[0].trim())}</span>` : ''}
        <span class="muted small">${esc(humanLabel(rule.id))}</span>
      </div>
      <div class="rule-stats">
        <span>Findings <b>${fmtNumber(stats.total)}</b></span>
        <span>Active <b>${fmtNumber(stats.active)}</b></span>
        <span>Confirmed <b>${fmtNumber(stats.confirmed)}</b></span>
        <span>FP <b>${fmtNumber(stats.false_positive)}</b></span>
      </div>
      <div class="rule-foot">
        <button type="button" class="btn btn-sm" data-edit="${rule.id}">${icon('sliders', 14)} Configure</button>
        <button type="button" class="btn btn-sm btn-ghost" data-reset="${rule.id}" title="Restore default configuration">${icon('rotate-ccw', 14)} Reset</button>
        <span class="spacer"></span>
        <span class="muted small">${rule.updatedAt ? `updated ${fmtDateTime(rule.updatedAt).slice(0, 10)}` : ''}</span>
      </div>
      <details class="mt-8">
        <summary class="muted small" style="cursor:pointer">Current settings</summary>
        <div class="kv mt-8">
          ${Object.entries(cfg).filter(([k]) => k !== 'severity' && k !== 'confidence').map(([k, v]) => html`
            <div class="kv-item ${Array.isArray(v) ? 'wide' : ''}">
              <div class="kv-key">${esc(humanLabel(k))}</div>
              <div class="kv-val mono">${esc(Array.isArray(v) ? v.join(', ') : String(v))}</div>
            </div>`)}
        </div>
      </details>
    </div>`;
}

function sevBadgeSafe(sev) {
  const cls = { critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low', info: 'sev-info' }[sev] || 'sev-info';
  return html`<span class="badge ${cls}">${esc(sev || 'info')}</span>`;
}

function editModal(rule, onSaved) {
  const schema = rule.configSchema || [];
  const cfg = { ...(rule.defaultConfig || {}), ...(rule.config || {}) };
  let busy = false;
  const handle = openModal({
    title: `Configure: ${rule.name}`,
    iconName: 'sliders',
    size: 'modal-lg',
    body: html`
      <div class="rule-config-block">
        <div class="muted small">${esc(rule.description || '')}</div>
        ${rule.mitre ? html`<div class="tag mono">${icon('target', 12)} ${esc(rule.mitre)}</div>` : ''}
      </div>
      <div class="field-row">
        <div class="field">
          <label for="rule-severity">Finding severity</label>
          <select id="rule-severity" class="select">
            ${SEVERITIES.map((s) => html`<option value="${s}" ${(cfg.severity || rule.severity) === s ? raw('selected') : ''}>${titleCase(s)}</option>`)}
          </select>
          <div class="help">Severity applied when this rule creates findings.</div>
        </div>
        <div class="field">
          <label for="rule-confidence">Base confidence (5–99)</label>
          <input id="rule-confidence" class="input" type="number" min="5" max="99" value="${rule.confidence}" />
          <div class="help">Higher confidence raises the priority score of findings.</div>
        </div>
      </div>
      <div class="field-row">
        <label class="checkbox-row"><input type="checkbox" id="rule-enabled" ${rule.enabled ? raw('checked') : ''} /> Rule enabled</label>
      </div>
      ${schema.length ? html`
        <div class="rule-config-block">
          <div class="code-label">${icon('sliders', 13)} Rule thresholds</div>
          ${schema.map((f) => fieldHtml(f, cfg[f.key]))}
        </div>` : html`<div class="muted small">This rule has no configurable thresholds.</div>`}
      <div class="callout warn"><span class="callout-ico">${icon('info', 16)}</span><div>Saving re-runs detection and correlation for the current investigation. Existing triage decisions (confirmed / false positive / closed) are preserved for findings whose evidence signature is unchanged.</div></div>`,
    footer: html`
      <button type="button" class="btn btn-ghost btn-sm" data-reset>Restore defaults</button>
      <span class="spacer"></span>
      <button type="button" class="btn" data-cancel>Cancel</button>
      <button type="button" class="btn btn-primary" data-save>${icon('save', 15)} Save & re-run</button>`,
    onMount: (panel, h) => {
      panel.querySelector('[data-cancel]').addEventListener('click', () => h.close());
      panel.querySelector('[data-reset]').addEventListener('click', async () => {
        if (busy) return;
        busy = true;
        try {
          const res = await api.resetRule(rule.id, state.invId);
          toast(`Rule "${rule.id}" restored to defaults and re-ran analysis.`, 'success');
          h.close();
          onSaved(res);
        } catch (err) { toast(err.message, 'error'); busy = false; }
      });
      panel.querySelector('[data-save]').addEventListener('click', async () => {
        if (busy) return;
        busy = true;
        const saveBtn = panel.querySelector('[data-save]');
        saveBtn.disabled = true;
        try {
          const configPatch = {};
          for (const f of schema) {
            const el = panel.querySelector(`[data-field="${f.key}"]`);
            if (!el) continue;
            if (f.type === 'boolean') configPatch[f.key] = el.checked;
            else if (f.type === 'number') configPatch[f.key] = el.value === '' ? undefined : Number(el.value);
            else if (f.type === 'list') configPatch[f.key] = el.value.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
            else configPatch[f.key] = el.value.trim();
          }
          for (const [k, v] of Object.entries(configPatch)) if (v === undefined) delete configPatch[k];
          const res = await api.updateRule(rule.id, {
            enabled: panel.querySelector('#rule-enabled').checked,
            severity: panel.querySelector('#rule-severity').value,
            confidence: Number(panel.querySelector('#rule-confidence').value),
            config: configPatch,
          }, state.invId);
          toast(`Rule saved. ${res.rerun?.results?.[0]?.detection?.findings ?? 0} findings after re-run.`, 'success');
          h.close();
          onSaved(res);
        } catch (err) {
          toast(err.message, 'error');
          saveBtn.disabled = false;
          busy = false;
        }
      });
    },
  });
  handle.panel.addEventListener('mousedown', (e) => e.stopPropagation());
  return handle;
}

export async function render(ctx, root) {
  const invId = state.invId;
  let rules = [];
  let error = null;

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  async function load() {
    try {
      error = null;
      rules = (await api.rules(invId)).rules || [];
    } catch (err) {
      error = err.message;
      rules = [];
    }
    paint();
  }

  function paint() {
    if (error) { setHtml(page, errorBlock(error, 'rules-retry')); bind(); return; }
    const enabled = rules.filter((r) => r.enabled).length;
    setHtml(page, html`
      <div class="row wrap" style="gap:10px;align-items:center">
        <span class="badge sev-info">${fmtNumber(rules.length)} built-in rules</span>
        <span class="badge ${enabled ? 'sev-low' : 'sev-medium'}">${fmtNumber(enabled)} enabled</span>
        <span class="spacer"></span>
        <button type="button" class="btn btn-sm" id="rules-rerun">${icon('zap', 14)} Re-run all analyses</button>
      </div>
      <div class="callout info">
        <span class="callout-ico">${icon('info', 16)}</span>
        <div>Detection rules are heuristic by design. Tune thresholds to reduce noise in your environment, but keep in mind that overly permissive settings can hide real activity. Every rule can be disabled or reset independently.</div>
      </div>
      <div class="rule-grid">
        ${rules.map((r) => ruleCard(r))}
      </div>`);
    bind();
  }

  function bind() {
    page.querySelector('#rules-rerun')?.addEventListener('click', async () => {
      const btn = page.querySelector('#rules-rerun');
      btn.disabled = true;
      try {
        const res = await api.rerunRules(invId);
        toast(`Re-ran ${res.investigations} investigation(s) in ${res.duration_ms} ms.`, 'success');
        if (ctx.refreshOverview) await ctx.refreshOverview();
        load();
      } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
    });
    page.querySelectorAll('[data-toggle]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const rule = rules.find((r) => r.id === btn.dataset.toggle);
        if (!rule) return;
        btn.disabled = true;
        try {
          await api.updateRule(rule.id, { enabled: !rule.enabled }, invId);
          toast(`Rule ${rule.enabled ? 'disabled' : 'enabled'}; analysis re-ran.`, 'success');
          if (ctx.refreshOverview) await ctx.refreshOverview();
          load();
        } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
      });
    });
    page.querySelectorAll('[data-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const rule = rules.find((r) => r.id === btn.dataset.edit);
        if (rule) editModal(rule, async () => { if (ctx.refreshOverview) await ctx.refreshOverview(); load(); });
      });
    });
    page.querySelectorAll('[data-reset]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.reset;
        const ok = await confirmDialog({ title: 'Reset rule?', confirmLabel: 'Reset to defaults', message: 'This restores the built-in defaults for this rule and re-runs analysis for the current investigation.' });
        if (!ok) return;
        try {
          await api.resetRule(id, invId);
          toast('Rule reset and analysis re-ran.', 'success');
          if (ctx.refreshOverview) await ctx.refreshOverview();
          load();
        } catch (err) { toast(err.message, 'error'); }
      });
    });
    page.querySelector('[data-action="rules-retry"]')?.addEventListener('click', () => load());
  }

  await load();
}
