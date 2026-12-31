// Case notes workspace: investigation-level and entity-linked analyst notes.
import { state } from '../store.js';
import { api } from '../api.js';
import {
  html, raw, setHtml, esc, icon, toast, fmtNumber, fmtDateTime, fmtRelative, titleCase,
  emptyState, errorBlock, openModal, investigationStatusBadge,
} from '../ui.js';

const FILTERS = [
  { id: 'all', label: 'All notes' },
  { id: 'event', label: 'On events' },
  { id: 'detection', label: 'On detections' },
  { id: 'investigation', label: 'Investigation-level' },
];

export async function render(ctx, root) {
  const invId = state.invId;
  let notes = [];
  let detections = [];
  let error = null;
  let filter = 'all';
  let editingId = null;

  const page = document.createElement('div');
  page.className = 'page';
  root.replaceChildren(page);

  async function load() {
    try {
      error = null;
      notes = (await api.notes(invId)).notes || [];
      const detRes = await api.detections(invId, { status: 'active', page_size: 100 });
      detections = detRes.detections || [];
    } catch (err) {
      error = err.message;
    }
    paint();
  }

  function invCard() {
    const inv = state.overview?.investigation || state.inv;
    if (!inv) return '';
    return html`
      <div class="card">
        <div class="card-head">
          <h3>${icon('folder', 15)} Investigation</h3>
          <span class="card-actions">
            <button type="button" class="btn btn-xs" id="inv-edit">${icon('edit', 12)} Edit details</button>
          </span>
        </div>
        <div class="card-body">
          <div class="row wrap" style="gap:10px">
            <div class="grow" style="min-width:220px">
              <div style="font-weight:650;font-size:14px">${esc(inv.name)}</div>
              <div class="muted small">${esc(inv.description || 'No description recorded.')}</div>
            </div>
            ${investigationStatusBadge(inv.status)}
          </div>
          <div class="kv mt-12">
            <div class="kv-item"><div class="kv-key">Correlation window</div><div class="kv-val">${inv.correlation_window_minutes} minutes</div></div>
            <div class="kv-item"><div class="kv-key">Created</div><div class="kv-val">${fmtDateTime(inv.created_at)} (${fmtRelative(inv.created_at)})</div></div>
            <div class="kv-item"><div class="kv-key">Status</div><div class="kv-val">${esc(inv.status || 'open')}</div></div>
            <div class="kv-item"><div class="kv-key">Last updated</div><div class="kv-val">${fmtDateTime(inv.updated_at)}</div></div>
          </div>
        </div>
      </div>`;
  }

  function noteCard(n) {
    const isEditing = editingId === n.id;
    return html`
      <div class="note-card" data-note="${n.id}">
        <div class="note-head">
          <span class="note-author">${esc(n.author || 'Analyst')}</span>
          <span>${fmtDateTime(n.created_at)}</span>
          ${n.created_at !== n.updated_at ? html`<span class="muted">· edited ${fmtRelative(n.updated_at)}</span>` : ''}
          <span class="spacer"></span>
          ${n.event_id ? html`<button type="button" class="tag clickable" data-open-event="${n.event_id}" title="Open the linked event">${icon('list', 11)} Event #${n.event_id}</button>` : ''}
          ${n.detection_id ? html`<button type="button" class="tag clickable" data-open-detection="${n.detection_id}" title="Open the linked detection">${icon('shield-alert', 11)} ${esc(n.detection_title || `Detection #${n.detection_id}`)}</button>` : ''}
          <button type="button" class="btn btn-xs btn-ghost" data-edit="${n.id}" title="Edit note">${icon('edit', 12)}</button>
          <button type="button" class="btn btn-xs btn-ghost" data-delete="${n.id}" title="Delete note" style="color:#ff8fa3">${icon('trash-2', 12)}</button>
        </div>
        ${isEditing ? html`
          <textarea class="textarea" data-edit-body="${n.id}" maxlength="8000">${esc(n.body)}</textarea>
          <div class="compose-row">
            <button type="button" class="btn btn-sm btn-primary" data-save-edit="${n.id}">${icon('save', 14)} Save</button>
            <button type="button" class="btn btn-sm btn-ghost" data-cancel-edit>Cancel</button>
          </div>`
          : html`<div class="note-body">${esc(n.body)}</div>`}
      </div>`;
  }

  function filtered() {
    if (filter === 'event') return notes.filter((n) => n.event_id);
    if (filter === 'detection') return notes.filter((n) => n.detection_id);
    if (filter === 'investigation') return notes.filter((n) => !n.event_id && !n.detection_id);
    return notes;
  }

  function paint() {
    if (error) { setHtml(page, errorBlock(error, 'notes-retry')); return; }
    const list = filtered();
    setHtml(page, html`
      ${invCard()}
      <div class="grid grid-main-side">
        <div class="stack">
          <div class="card">
            <div class="card-head">
              <h3>${icon('edit', 15)} Add a note</h3>
              <span class="card-actions">
                <select id="note-scope" class="select input-sm" style="max-width:280px">
                  <option value="">Investigation-level note</option>
                  ${detections.length ? html`<optgroup label="Link to a detection">
                    ${detections.slice(0, 40).map((d) => html`<option value="det:${d.id}">${esc(d.title.slice(0, 70))} (${esc(d.rule_id)})</option>`)}
                  </optgroup>` : ''}
                </select>
              </span>
            </div>
            <div class="card-body">
              <div class="compose">
                <textarea class="textarea" id="note-body" maxlength="8000" placeholder="Record observations, questions, contacted owners, and decisions. Notes are included in generated reports."></textarea>
                <div class="compose-row">
                  <input id="note-author" class="input input-sm" style="max-width:200px" placeholder="Author (default: Analyst)" maxlength="80" />
                  <button type="button" class="btn btn-primary btn-sm" id="note-add">${icon('plus', 14)} Save note</button>
                  <span class="muted small">${fmtNumber(notes.length)} note${notes.length === 1 ? '' : 's'} in this investigation</span>
                </div>
              </div>
            </div>
          </div>
          <div class="card">
            <div class="card-head"><h3>${icon('list', 15)} Notes (${fmtNumber(list.length)})</h3></div>
            <div class="card-body">
              <div class="row wrap" style="gap:6px" id="note-filters">
                ${FILTERS.map((f) => html`<button type="button" class="btn btn-xs ${filter === f.id ? 'active' : ''}" data-filter="${f.id}">${f.label}</button>`)}
              </div>
              <div class="stack mt-12" style="gap:9px" id="note-list">
                ${list.length ? list.map((n) => noteCard(n)) : emptyState({
                  iconName: 'edit',
                  title: 'No notes in this view',
                  text: 'Add investigation-level notes here, or attach notes to events and detections from their detail panels.',
                })}
              </div>
            </div>
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-head"><h3>${icon('help-circle', 15)} Note guidance</h3></div>
            <div class="card-body muted small" style="line-height:1.6">
              <ul style="margin:0;padding-left:18px;display:flex;flex-direction:column;gap:6px">
                <li>Record <b>what</b> you checked, <b>who</b> you contacted, and <b>what</b> was decided — future reviewers rely on this.</li>
                <li>Attach notes to a detection when triaging (open the detection → Notes tab) so the decision appears on the detection and in reports.</li>
                <li>Use investigation-level notes for scope, hypotheses, and next steps.</li>
                <li>Notes are stored locally and are never uploaded anywhere.</li>
              </ul>
            </div>
          </div>
          <div class="card">
            <div class="card-head"><h3>${icon('layers', 15)} Workspace stats</h3></div>
            <div class="card-body">
              <div class="kv">
                <div class="kv-item"><div class="kv-key">Total notes</div><div class="kv-val">${fmtNumber(notes.length)}</div></div>
                <div class="kv-item"><div class="kv-key">Event-linked</div><div class="kv-val">${fmtNumber(notes.filter((n) => n.event_id).length)}</div></div>
                <div class="kv-item"><div class="kv-key">Detection-linked</div><div class="kv-val">${fmtNumber(notes.filter((n) => n.detection_id).length)}</div></div>
                <div class="kv-item"><div class="kv-key">Investigation-level</div><div class="kv-val">${fmtNumber(notes.filter((n) => !n.event_id && !n.detection_id).length)}</div></div>
              </div>
            </div>
          </div>
        </div>
      </div>`);
    bind();
  }

  function bind() {
    page.querySelector('#note-add')?.addEventListener('click', async () => {
      const body = page.querySelector('#note-body').value.trim();
      const author = page.querySelector('#note-author').value.trim() || 'Analyst';
      const scope = page.querySelector('#note-scope').value;
      if (!body) { page.querySelector('#note-body').focus(); toast('Write the note before saving.', 'warn', 2600); return; }
      const payload = { body, author };
      if (scope.startsWith('det:')) payload.detection_id = Number(scope.slice(4));
      try {
        await api.createNote(invId, payload);
        toast('Note saved.', 'success', 2200);
        if (ctx.refreshOverview) ctx.refreshOverview().catch(() => {});
        load();
      } catch (err) { toast(err.message, 'error'); }
    });
    page.querySelectorAll('[data-filter]').forEach((btn) => {
      btn.addEventListener('click', () => { filter = btn.dataset.filter; paint(); });
    });
    page.querySelectorAll('[data-edit]').forEach((btn) => {
      btn.addEventListener('click', () => { editingId = Number(btn.dataset.edit); paint(); });
    });
    page.querySelectorAll('[data-cancel-edit]').forEach((btn) => {
      btn.addEventListener('click', () => { editingId = null; paint(); });
    });
    page.querySelectorAll('[data-save-edit]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.dataset.saveEdit);
        const body = page.querySelector(`[data-edit-body="${id}"]`).value.trim();
        if (!body) { toast('Note body cannot be empty.', 'warn'); return; }
        btn.disabled = true;
        try {
          await api.updateNote(id, { body });
          toast('Note updated.', 'success', 2200);
          editingId = null;
          load();
        } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
      });
    });
    page.querySelectorAll('[data-delete]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.dataset.delete);
        const ok = await ctx.confirmDialog({ title: 'Delete note?', danger: true, confirmLabel: 'Delete', message: 'This note will be permanently removed.' });
        if (!ok) return;
        try {
          await api.deleteNote(id);
          toast('Note deleted.', 'success', 2200);
          load();
        } catch (err) { toast(err.message, 'error'); }
      });
    });
    page.querySelector('#inv-edit')?.addEventListener('click', () => {
      const inv = state.overview?.investigation || state.inv;
      if (!inv) return;
      openModal({
        title: 'Edit investigation',
        iconName: 'edit',
        body: html`
          <div class="field"><label for="nv-name">Name</label><input id="nv-name" class="input" maxlength="120" value="${esc(inv.name)}" /></div>
          <div class="field"><label for="nv-desc">Description</label><textarea id="nv-desc" class="textarea" maxlength="4000">${esc(inv.description || '')}</textarea></div>
          <div class="field-row">
            <div class="field"><label for="nv-status">Status</label>
              <select id="nv-status" class="select">
                ${['open', 'monitoring', 'closed'].map((s) => html`<option value="${s}" ${inv.status === s ? raw('selected') : ''}>${titleCase(s)}</option>`)}
              </select>
            </div>
            <div class="field"><label for="nv-window">Correlation window (minutes)</label><input id="nv-window" class="input" type="number" min="1" max="1440" value="${inv.correlation_window_minutes}" /></div>
          </div>`,
        footer: html`<button type="button" class="btn" data-cancel>Cancel</button><button type="button" class="btn btn-primary" data-save>${icon('save', 15)} Save</button>`,
        onMount: (panel, handle) => {
          panel.querySelector('[data-cancel]').addEventListener('click', () => handle.close());
          panel.querySelector('[data-save]').addEventListener('click', async () => {
            const btn = panel.querySelector('[data-save]');
            btn.disabled = true;
            try {
              const res = await api.updateInvestigation(inv.id, {
                name: panel.querySelector('#nv-name').value.trim() || inv.name,
                description: panel.querySelector('#nv-desc').value,
                status: panel.querySelector('#nv-status').value,
                correlation_window_minutes: Number(panel.querySelector('#nv-window').value) || inv.correlation_window_minutes,
              });
              Object.assign(state.inv || {}, res.investigation);
              if (state.overview) state.overview.investigation = res.investigation;
              handle.close();
              toast('Investigation updated.', 'success');
              load();
            } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
          });
        },
      });
    });
    page.querySelector('[data-action="notes-retry"]')?.addEventListener('click', () => load());
  }

  await load();
}
