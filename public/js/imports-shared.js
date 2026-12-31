// Shared import-detail modal used by the imports view and other views.
import { api } from './api.js';
import {
  html, raw, setHtml, esc, icon, toast, openOverlay, openModal, fmtDateTime, fmtRelative, fmtNumber,
  fmtBytes, fmtDuration, importStatusBadge, humanLabel, loadingBlock,
} from './ui.js';
import { downloadEvidence } from './api.js';

export async function openImportModal(importId, { onDeleted } = {}) {
  const handle = openOverlay({
    kind: 'modal',
    size: 'modal-lg',
    content: html`<div class="modal-head"><h3>Import details</h3><span class="spacer"></span><button type="button" class="icon-btn" data-close aria-label="Close">${icon('x', 18)}</button></div><div class="modal-body">${loadingBlock('Loading import…')}</div>`,
  });

  async function render() {
    let data;
    try {
      data = await api.importDetail(importId, { limit: 100 });
    } catch (err) {
      setHtml(handle.panel.querySelector('.modal-body'), html`<div class="callout danger"><span class="callout-ico">${icon('alert-triangle', 16)}</span><div>${esc(err.message)}</div></div>`);
      return;
    }
    const imp = data.import;
    const body = handle.panel.querySelector('.modal-body');
    setHtml(body, html`
      <div class="stack">
        <div class="row wrap" style="gap:10px">
          <div class="grow" style="min-width:220px">
            <div style="font-weight:650;font-size:14px">${esc(imp.filename)}</div>
            <div class="muted small">${esc(imp.format_label || imp.format)} · ${fmtBytes(imp.size_bytes)} · imported ${fmtDateTime(imp.created_at)} (${fmtRelative(imp.created_at)})</div>
          </div>
          ${importStatusBadge(imp.status)}
        </div>
        ${imp.error_message ? html`<div class="callout danger"><span class="callout-ico">${icon('alert-triangle', 16)}</span><div>${esc(imp.error_message)}</div></div>` : ''}
        ${imp.status === 'duplicate' ? html`<div class="callout warn"><span class="callout-ico">${icon('copy', 16)}</span><div>This file is a byte-level duplicate of an earlier import (SHA-256 ${esc((imp.sha256 || '').slice(0, 16))}…). Its records were still parsed and stored as duplicate records for review.</div></div>` : ''}
        <div class="kv">
          <div class="kv-item"><div class="kv-key">Status</div><div class="kv-val">${humanLabel(imp.status)}</div></div>
          <div class="kv-item"><div class="kv-key">Format detected</div><div class="kv-val">${esc(imp.format_label || imp.format || '—')}${imp.format_requested && imp.format_requested !== 'auto' ? html` <span class="muted small">(requested: ${esc(imp.format_requested)})</span>` : ''}</div></div>
          <div class="kv-item"><div class="kv-key">Records</div><div class="kv-val">${fmtNumber(imp.total_records)} total · <span class="outcome-success">${fmtNumber(imp.imported_count)} imported</span> · <span class="outcome-failure">${fmtNumber(imp.duplicate_count)} duplicate</span> · <span style="color:var(--medium)">${fmtNumber(imp.malformed_count)} malformed</span></div></div>
          <div class="kv-item"><div class="kv-key">Duration</div><div class="kv-val">${fmtDuration(imp.duration_ms)}</div></div>
          <div class="kv-item wide"><div class="kv-key">SHA-256</div><div class="kv-val mono">${esc(imp.sha256 || '—')}</div></div>
        </div>
        ${data.sources.length ? html`
          <div>
            <div class="code-label">${icon('layers', 13)} Parsed sources</div>
            <div class="table-wrap"><table class="data"><thead><tr><th>Source type</th><th>Source</th><th class="right">Events</th><th>First</th><th>Last</th></tr></thead><tbody>
              ${data.sources.map((s) => html`<tr>
                <td>${esc(s.source_type || '—')}</td>
                <td class="mono">${esc(s.source || '—')}</td>
                <td class="right">${fmtNumber(s.count)}</td>
                <td class="mono small">${esc((s.first_seen || '').slice(0, 19).replace('T', ' '))}</td>
                <td class="mono small">${esc((s.last_seen || '').slice(0, 19).replace('T', ' '))}</td>
              </tr>`)}
            </tbody></table></div>
          </div>` : ''}
        ${data.malformed_records.length ? html`
          <div>
            <div class="code-label">${icon('alert-triangle', 13)} Malformed records (${fmtNumber(imp.malformed_count)} total — none discarded)</div>
            <div class="stack" style="gap:8px">
              ${data.malformed_records.map((m) => html`
                <div class="import-record">
                  <div class="rec-meta"><span>Line ${esc(String(m.line_number ?? '?'))}</span><span>${esc(m.error)}</span><span>${fmtDateTime(m.created_at)}</span></div>
                  <pre>${esc(m.raw)}</pre>
                </div>`)}
            </div>
          </div>` : ''}
        ${data.duplicates.length ? html`
          <div>
            <div class="code-label">${icon('copy', 13)} Duplicate records (${fmtNumber(imp.duplicate_count)} total)</div>
            <div class="stack" style="gap:8px">
              ${data.duplicates.map((d) => html`
                <div class="import-record">
                  <div class="rec-meta">
                    <span>Line ${esc(String(d.line_number ?? '?'))}</span>
                    ${d.existing_event_id ? html`<span>Matches existing event #${esc(String(d.existing_event_id))}</span>` : ''}
                    ${d.existing_timestamp ? html`<span>Original: ${esc(String(d.existing_timestamp).slice(0, 19).replace('T', ' '))} UTC</span>` : ''}
                    ${d.existing_action ? html`<span class="mono">${esc(d.existing_action)}</span>` : ''}
                  </div>
                  <pre>${esc(d.raw)}</pre>
                </div>`)}
            </div>
          </div>` : ''}
        ${!data.malformed_records.length && !data.duplicates.length && imp.status === 'completed' ? html`
          <div class="callout good"><span class="callout-ico">${icon('check-circle', 16)}</span><div>All records in this import parsed successfully with no malformed or duplicate entries.</div></div>` : ''}
      </div>`);
  }

  const foot = document.createElement('div');
  foot.className = 'modal-foot';
  handle.panel.appendChild(foot);
  async function renderFoot() {
    let imp = null;
    try { imp = (await api.importDetail(importId, { limit: 1 })).import; } catch { imp = null; }
    setHtml(foot, html`
      ${imp?.evidence_available ? html`<button type="button" class="btn btn-sm" data-action="download-evidence">${icon('download', 14)} Download evidence copy</button>` : ''}
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm btn-ghost" data-close>Close</button>`);
  }
  foot.addEventListener('click', async (e) => {
    const closeBtn = e.target.closest('[data-close]');
    if (closeBtn) { handle.close(); return; }
    const dl = e.target.closest('[data-action="download-evidence"]');
    if (dl) {
      try {
        const imp = (await api.importDetail(importId, { limit: 1 })).import;
        await downloadEvidence(imp);
      } catch (err) { toast(err.message, 'error'); }
    }
  });

  handle.panel.querySelector('[data-close]').addEventListener('click', () => handle.close());
  await render();
  await renderFoot();
  return handle;
}
