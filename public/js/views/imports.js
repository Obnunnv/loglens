// Imports & data view: file upload with progress, import history, evidence management, and format help.
import { state } from '../store.js';
import { api, uploadImport, downloadEvidence } from '../api.js';
import { openImportModal } from '../imports-shared.js';
import {
  html, raw, setHtml, esc, icon, toast, fmtNumber, fmtDateTime, fmtRelative, fmtBytes, fmtDuration,
  titleCase, humanLabel, importStatusBadge, emptyState, errorBlock, loadingBlock,
} from '../ui.js';

const ALLOWED = ['.log', '.txt', '.out', '.auth', '.syslog', '.json', '.jsonl', '.ndjson', '.csv', '.tsv', '.xml', '.evtx'];

export async function render(ctx, root) {
  const invId = state.invId;
  let imports = [];
  let error = null;
  const queue = []; // { id, name, size, format, progress, status, error }

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  async function load() {
    try {
      error = null;
      imports = (await api.imports(invId)).imports || [];
    } catch (err) {
      error = err.message;
    }
    paint();
  }

  function uploadCard() {
    const meta = state.meta || {};
    return html`
      <div class="grid grid-main-side">
        <div class="card">
          <div class="card-head"><h3>${icon('upload-cloud', 15)} Upload log files</h3></div>
          <div class="card-body">
            <div class="dropzone" id="dropzone" tabindex="0" role="button" aria-label="Upload log files">
              <span class="dz-icon">${icon('upload-cloud', 20)}</span>
              <span class="dz-title">Drop log files here or click to browse</span>
              <span class="dz-sub">Allowed extensions: ${ALLOWED.join(', ')}. Maximum ${meta.max_upload_mb || 100} MB per file. Files are streamed to disk, hashed, and preserved as evidence before parsing.</span>
              <span class="row" style="gap:8px;margin-top:4px">
                <select id="up-format" class="select input-sm" style="width:auto">
                  ${(meta.formats || [{ id: 'auto', label: 'Auto-detect format' }]).map((f) => html`<option value="${f.id}">${esc(f.label)}</option>`)}
                </select>
                <input type="file" id="up-input" multiple class="hidden" />
                <button type="button" class="btn btn-sm btn-primary" id="up-browse">${icon('folder', 14)} Choose files</button>
              </span>
            </div>
            ${queue.length ? html`
              <div class="upload-queue mt-12" id="upload-queue">
                ${queue.map((q) => html`
                  <div class="upload-item">
                    <span class="up-name grow">${esc(q.name)}</span>
                    <span class="muted small">${esc(fmtBytes(q.size))}${q.format && q.format !== 'auto' ? ` · ${esc(humanLabel(q.format))}` : ''}</span>
                    ${q.status === 'uploading' ? html`<span class="badge sev-low">${q.progress}%</span>` : ''}
                    ${q.status === 'done' ? html`<span class="badge sev-info">${icon('check', 11)} imported</span>` : ''}
                    ${q.status === 'duplicate' ? html`<span class="badge sev-medium">duplicate</span>` : ''}
                    ${q.status === 'error' ? html`<span class="badge sev-critical" title="${esc(q.error || '')}">${icon('x-circle', 11)} failed</span>` : ''}
                  </div>
                  ${q.status === 'uploading' ? html`<div class="progress"><i style="width:${q.progress}%"></i></div>` : ''}
                  ${q.status === 'error' ? html`<div class="muted small" style="padding:0 4px 6px">${esc(q.error || '')}</div>` : ''}`)}
              </div>` : ''}
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-head"><h3>${icon('help-circle', 15)} Supported sources</h3></div>
            <div class="card-body muted small" style="line-height:1.6">
              <div class="stack" style="gap:7px">
                <div><b>Linux auth logs</b> — /var/log/auth.log, secure, sshd output (RFC 3164/5424, ISO timestamps).</div>
                <div><b>Linux system logs</b> — syslog with systemd, cron, kernel/UFW, auditd, su/sudo/useradd messages.</div>
                <div><b>Windows exports</b> — Security/System event JSON, JSONL, XML (<span class="mono">wevtutil</span> / Get-WinEvent), and .evtx files.</div>
                <div><b>JSON / JSONL</b> — application, network, and cloud audit logs with common field aliases.</div>
                <div><b>CSV / TSV / key=value</b> — generic structured text with a timestamp column or prefix.</div>
              </div>
              <div class="mt-12">Auto-detection inspects content and picks a parser; you can also force a format above. Malformed lines and duplicate records are always preserved for review.</div>
            </div>
          </div>
          <div class="card">
            <div class="card-head"><h3>${icon('database', 15)} Bundled samples</h3></div>
            <div class="card-body">
              <div class="muted small">A complete lab investigation (Linux + Windows + JSON + CSV/KV around 2026-12-28) can be seeded from the investigation switcher menu, or via <span class="mono">npm run seed</span>.</div>
              <div class="mt-8"><button type="button" class="btn btn-sm" id="seed-btn">${icon('database', 14)} Seed sample investigation</button></div>
            </div>
          </div>
        </div>
      </div>`;
  }

  function importsTable() {
    if (!imports.length) {
      return html`
        <div class="card">
          <div class="card-body">
            ${emptyState({
              iconName: 'inbox',
              title: 'No imports yet',
              text: 'Upload log files above, or seed the bundled sample investigation to explore detections, timelines, and reports.',
            })}
          </div>
        </div>`;
    }
    return html`
      <div class="card">
        <div class="card-head"><h3>${icon('layers', 15)} Import history (${fmtNumber(imports.length)})</h3><span class="card-sub">Evidence copies are preserved byte-for-byte</span></div>
        <div class="card-body flush">
          <div class="table-wrap">
            <table class="data">
              <thead><tr><th>File</th><th>Format</th><th>Status</th><th class="right">Records</th><th class="right">Imported</th><th class="right">Dup</th><th class="right">Malformed</th><th class="right">Size</th><th>When</th><th></th></tr></thead>
              <tbody>
                ${imports.map((imp) => html`
                  <tr class="clickable" data-import="${imp.id}">
                    <td class="cell-main"><div class="truncate" style="font-weight:600">${esc(imp.filename)}</div><div class="muted small mono">${esc(imp.id)}</div></td>
                    <td class="small">${esc(imp.format_label || imp.format || '—')}</td>
                    <td>${importStatusBadge(imp.status)}${imp.error_message ? html`<div class="muted small truncate" style="max-width:260px" title="${esc(imp.error_message)}">${esc(imp.error_message)}</div>` : ''}</td>
                    <td class="right">${fmtNumber(imp.total_records)}</td>
                    <td class="right outcome-success">${fmtNumber(imp.imported_count)}</td>
                    <td class="right">${fmtNumber(imp.duplicate_count)}</td>
                    <td class="right ${imp.malformed_count ? 'outcome-failure' : ''}">${fmtNumber(imp.malformed_count)}</td>
                    <td class="right small">${fmtBytes(imp.size_bytes)}</td>
                    <td class="small nowrap">${fmtRelative(imp.created_at)}</td>
                    <td class="right">
                      <span class="btn btn-xs btn-ghost" data-detail="${imp.id}" title="Import details">${icon('eye', 13)}</span>
                      ${imp.evidence_available ? html`<span class="btn btn-xs btn-ghost" data-evidence="${imp.id}" title="Download evidence copy">${icon('download', 13)}</span>` : ''}
                    </td>
                  </tr>`)}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;
  }

  function paint() {
    if (error) { setHtml(page, errorBlock(error, 'imports-retry')); return; }
    setHtml(page, html`
      ${uploadCard()}
      ${importsTable()}`);
    bind();
  }

  function updateQueueItem(id, patch) {
    const item = queue.find((q) => q.id === id);
    if (item) Object.assign(item, patch);
    const el = page.querySelector('#upload-queue');
    if (el) {
      // Re-render only the queue for lightweight progress updates.
      setHtml(el, html`
        ${queue.map((q) => html`
          <div class="upload-item">
            <span class="up-name grow">${esc(q.name)}</span>
            <span class="muted small">${esc(fmtBytes(q.size))}${q.format && q.format !== 'auto' ? ` · ${esc(humanLabel(q.format))}` : ''}</span>
            ${q.status === 'uploading' ? html`<span class="badge sev-low">${q.progress}%</span>` : ''}
            ${q.status === 'done' ? html`<span class="badge sev-info">${icon('check', 11)} imported</span>` : ''}
            ${q.status === 'duplicate' ? html`<span class="badge sev-medium">duplicate</span>` : ''}
            ${q.status === 'error' ? html`<span class="badge sev-critical" title="${esc(q.error || '')}">${icon('x-circle', 11)} failed</span>` : ''}
          </div>
          ${q.status === 'uploading' ? html`<div class="progress"><i style="width:${q.progress}%"></i></div>` : ''}
          ${q.status === 'error' ? html`<div class="muted small" style="padding:0 4px 6px">${esc(q.error || '')}</div>` : ''}`)}`);
    }
  }

  async function uploadFiles(files) {
    const list = [...files].slice(0, 20);
    if (!list.length) return;
    const format = page.querySelector('#up-format')?.value || 'auto';
    for (const file of list) {
      const ext = (file.name.match(/\.[^.]+$/)?.[0] || '').toLowerCase();
      if (!ALLOWED.includes(ext)) {
        toast(`"${file.name}": unsupported extension "${ext || '(none)'}". Allowed: ${ALLOWED.join(', ')}`, 'error', 7000);
        continue;
      }
      if (file.size > (state.meta?.max_upload_mb || 100) * 1024 * 1024) {
        toast(`"${file.name}" exceeds the ${state.meta?.max_upload_mb || 100} MB upload limit.`, 'error', 7000);
        continue;
      }
      const item = { id: `q-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, name: file.name, size: file.size, format, progress: 0, status: 'uploading' };
      queue.unshift(item);
      paint();
      try {
        const { promise } = uploadImport(invId, file, format, (pct) => { item.progress = pct; updateQueueItem(item.id, {}); });
        const res = await promise;
        const imp = res.import;
        item.status = imp?.status === 'duplicate' ? 'duplicate' : 'done';
        updateQueueItem(item.id, {});
        if (imp?.status === 'completed_with_errors') {
          toast(`"${file.name}" imported with ${imp.malformed_count} malformed record(s) preserved for review.`, 'warn', 7000);
        } else if (imp?.status === 'duplicate') {
          toast(`"${file.name}" is a duplicate of an earlier import; records stored as duplicates.`, 'info', 6000);
        } else {
          toast(`"${file.name}" imported: ${fmtNumber(imp.imported_count)} events, ${fmtNumber(imp.duplicate_count)} duplicates, ${fmtNumber(imp.malformed_count)} malformed.`, 'success', 6000);
        }
        await load();
        if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
      } catch (err) {
        item.status = 'error';
        item.error = err.message;
        updateQueueItem(item.id, {});
        toast(`Upload failed for "${file.name}": ${err.message}`, 'error', 8000);
      }
    }
  }

  function bind() {
    const dz = page.querySelector('#dropzone');
    const input = page.querySelector('#up-input');
    page.querySelector('#up-browse')?.addEventListener('click', (e) => { e.stopPropagation(); input.click(); });
    dz?.addEventListener('click', (e) => { if (e.target.closest('#up-format')) return; input.click(); });
    dz?.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
    input?.addEventListener('change', () => { if (input.files?.length) uploadFiles(input.files); input.value = ''; });
    ['dragenter', 'dragover'].forEach((evt) => dz?.addEventListener(evt, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach((evt) => dz?.addEventListener(evt, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
    dz?.addEventListener('drop', (e) => { if (e.dataTransfer?.files?.length) uploadFiles(e.dataTransfer.files); });
    page.querySelector('#seed-btn')?.addEventListener('click', () => {
      const evt = new CustomEvent('loglens:seed-demo');
      document.dispatchEvent(evt);
    });
    page.querySelectorAll('[data-import]').forEach((row) => {
      row.addEventListener('click', (e) => {
        if (e.target.closest('[data-detail]') || e.target.closest('[data-evidence]')) return;
        openImportModal(row.dataset.import);
      });
    });
    page.querySelectorAll('[data-detail]').forEach((el) => {
      el.addEventListener('click', (e) => { e.stopPropagation(); openImportModal(el.dataset.detail); });
    });
    page.querySelectorAll('[data-evidence]').forEach((el) => {
      el.addEventListener('click', async (e) => {
        e.stopPropagation();
        const imp = imports.find((i) => i.id === el.dataset.evidence);
        if (!imp) return;
        try { await downloadEvidence(imp); } catch (err) { toast(err.message, 'error'); }
      });
    });
    page.querySelector('[data-action="imports-retry"]')?.addEventListener('click', () => load());
  }

  await load();
}

document.addEventListener('loglens:seed-demo', () => {
  const btn = document.querySelector('[data-action="seed-demo"]');
  if (btn) btn.click();
});
