// API client: same-origin JSON requests with CSRF header, optional bearer token, and upload progress.

const TOKEN_KEY = 'loglens_token';

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message || 'Request failed');
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'REQUEST_FAILED';
    this.details = details;
  }
}

let authToken = '';
let unauthorizedHandler = null;

try { authToken = sessionStorage.getItem(TOKEN_KEY) || ''; } catch { authToken = ''; }

export function getToken() { return authToken; }

export function setToken(token) {
  authToken = String(token || '').trim();
  try {
    if (authToken) sessionStorage.setItem(TOKEN_KEY, authToken);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch { /* storage may be unavailable */ }
}

export function onUnauthorized(handler) { unauthorizedHandler = handler; }

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  return headers;
}

async function parseError(res) {
  let payload = null;
  try { payload = await res.json(); } catch { /* non-JSON error */ }
  const err = payload?.error;
  return new ApiError(res.status, err?.code, err?.message || `Request failed with HTTP ${res.status}.`, err?.details);
}

async function request(method, url, body, opts = {}) {
  const headers = authHeaders({ Accept: 'application/json' });
  const init = { method, headers, cache: 'no-store' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  if (!['GET', 'HEAD'].includes(method)) headers['X-LogLens-Request'] = '1';
  let res;
  try {
    res = await fetch(url, init);
  } catch (err) {
    throw new ApiError(0, 'NETWORK_ERROR', 'Could not reach the LogLens server. Make sure it is running, then try again.');
  }
  if (res.status === 401) {
    const err = await parseError(res);
    if (unauthorizedHandler) unauthorizedHandler(err);
    throw err;
  }
  if (!res.ok) throw await parseError(res);
  if (opts.rawResponse) return res;
  const text = await res.text();
  if (!text) return {};
  try { return JSON.parse(text); } catch { return { text }; }
}

async function requestText(url) {
  let res;
  try {
    res = await fetch(url, { headers: authHeaders({ Accept: '*/*' }), cache: 'no-store' });
  } catch {
    throw new ApiError(0, 'NETWORK_ERROR', 'Could not reach the LogLens server. Make sure it is running, then try again.');
  }
  if (res.status === 401) {
    const err = await parseError(res);
    if (unauthorizedHandler) unauthorizedHandler(err);
    throw err;
  }
  if (!res.ok) throw await parseError(res);
  return res.text();
}

export const api = {
  meta() { return request('GET', '/api/meta'); },
  health() { return request('GET', '/api/health'); },

  listInvestigations() { return request('GET', '/api/investigations'); },
  getInvestigation(id) { return request('GET', `/api/investigations/${encodeURIComponent(id)}`); },
  createInvestigation(body) { return request('POST', '/api/investigations', body); },
  updateInvestigation(id, body) { return request('PATCH', `/api/investigations/${encodeURIComponent(id)}`, body); },
  deleteInvestigation(id) { return request('DELETE', `/api/investigations/${encodeURIComponent(id)}`); },
  seedDemo(body = {}) { return request('POST', '/api/demo/seed', body); },

  overview(id) { return request('GET', `/api/investigations/${encodeURIComponent(id)}/overview`); },
  events(id, params = {}) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) continue;
      q.set(k, Array.isArray(v) ? v.join(',') : String(v));
    }
    const s = q.toString();
    return request('GET', `/api/investigations/${encodeURIComponent(id)}/events${s ? `?${s}` : ''}`);
  },
  eventFilterOptions(id) { return request('GET', `/api/investigations/${encodeURIComponent(id)}/events/filter-options`); },
  event(id) { return request('GET', `/api/events/${id}`); },
  reviewEvent(id, reviewStatus) { return request('PATCH', `/api/events/${id}/review`, { review_status: reviewStatus }); },
  bulkReviewEvents(eventIds, reviewStatus) { return request('POST', '/api/events/review', { event_ids: eventIds, review_status: reviewStatus }); },

  detections(id, params = {}) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) continue;
      q.set(k, Array.isArray(v) ? v.join(',') : String(v));
    }
    const s = q.toString();
    return request('GET', `/api/investigations/${encodeURIComponent(id)}/detections${s ? `?${s}` : ''}`);
  },
  detection(id) { return request('GET', `/api/detections/${id}`); },
  updateDetection(id, status) { return request('PATCH', `/api/detections/${id}`, { status }); },

  rules(investigationId) { return request('GET', `/api/investigations/${encodeURIComponent(investigationId)}/rules`); },
  updateRule(ruleId, body, investigationId) {
    const q = investigationId ? `?investigation_id=${encodeURIComponent(investigationId)}` : '';
    return request('PUT', `/api/rules/${encodeURIComponent(ruleId)}${q}`, body);
  },
  resetRule(ruleId, investigationId) {
    return request('POST', `/api/rules/${encodeURIComponent(ruleId)}/reset`, { investigation_id: investigationId || null });
  },
  rerunRules(investigationId) {
    return request('POST', '/api/rules/rerun', { investigation_id: investigationId || null });
  },

  notes(investigationId, params = {}) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === '') continue;
      q.set(k, String(v));
    }
    const s = q.toString();
    return request('GET', `/api/investigations/${encodeURIComponent(investigationId)}/notes${s ? `?${s}` : ''}`);
  },
  createNote(investigationId, body) { return request('POST', `/api/investigations/${encodeURIComponent(investigationId)}/notes`, body); },
  updateNote(noteId, body) { return request('PATCH', `/api/notes/${noteId}`, body); },
  deleteNote(noteId) { return request('DELETE', `/api/notes/${noteId}`); },

  timeline(id, params = {}) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) continue;
      q.set(k, Array.isArray(v) ? v.join(',') : String(v));
    }
    const s = q.toString();
    return request('GET', `/api/investigations/${encodeURIComponent(id)}/timeline${s ? `?${s}` : ''}`);
  },
  correlations(id, limit = 200) { return request('GET', `/api/investigations/${encodeURIComponent(id)}/correlations?limit=${limit}`); },

  imports(id) { return request('GET', `/api/investigations/${encodeURIComponent(id)}/imports`); },
  importDetail(importId, params = {}) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null || v === '') continue;
      q.set(k, String(v));
    }
    const s = q.toString();
    return request('GET', `/api/imports/${encodeURIComponent(importId)}${s ? `?${s}` : ''}`);
  },

  reports(investigationId) {
    const s = investigationId ? `?investigation_id=${encodeURIComponent(investigationId)}` : '';
    return request('GET', `/api/reports${s}`);
  },
  createReport(investigationId, body) { return request('POST', `/api/investigations/${encodeURIComponent(investigationId)}/reports`, body); },
  deleteReport(reportId) { return request('DELETE', `/api/reports/${encodeURIComponent(reportId)}`); },
  reportHtml(reportId) { return requestText(`/api/reports/${encodeURIComponent(reportId)}/html`); },
};

// Downloads any authenticated endpoint as a file using a blob URL.
export async function downloadFrom(url, fallbackFilename = 'download.bin') {
  let res;
  try {
    res = await fetch(url, { headers: authHeaders(), cache: 'no-store' });
  } catch {
    throw new ApiError(0, 'NETWORK_ERROR', 'Could not reach the LogLens server.');
  }
  if (res.status === 401) {
    const err = await parseError(res);
    if (unauthorizedHandler) unauthorizedHandler(err);
    throw err;
  }
  if (!res.ok) throw await parseError(res);
  const blob = await res.blob();
  let filename = fallbackFilename;
  const cd = res.headers.get('Content-Disposition') || '';
  const m = /filename="?([^";]+)"?/i.exec(cd);
  if (m) { try { filename = decodeURIComponent(m[1]); } catch { filename = m[1]; } }
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);
}

export function downloadReport(reportId, format, title = 'report') {
  const base = String(title || 'loglens-report').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'loglens-report';
  return downloadFrom(`/api/reports/${encodeURIComponent(reportId)}/${format}${format === 'html' ? '?download=1' : ''}`, `${base}-${reportId}.${format}`);
}

export function downloadEvidence(importRow) {
  return downloadFrom(`/api/imports/${encodeURIComponent(importRow.id)}/evidence`, importRow.filename || 'evidence.bin');
}

// Raw upload with progress via XHR. Returns { promise, abort }.
export function uploadImport(investigationId, file, format, onProgress) {
  const xhr = new XMLHttpRequest();
  const promise = new Promise((resolve, reject) => {
    const headers = authHeaders({
      'X-LogLens-Request': '1',
      'X-Filename': encodeURIComponent(file.name),
      'X-Format': format || 'auto',
      'Content-Type': 'application/octet-stream',
    });
    xhr.open('POST', `/api/investigations/${encodeURIComponent(investigationId)}/imports`);
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
    xhr.upload.onprogress = (e) => { if (e.lengthComputable && onProgress) onProgress(Math.round((e.loaded / e.total) * 100)); };
    xhr.onload = () => {
      let data = null;
      try { data = JSON.parse(xhr.responseText || '{}'); } catch { data = null; }
      if (xhr.status >= 200 && xhr.status < 300) { resolve(data || {}); return; }
      const err = new ApiError(xhr.status, data?.error?.code, data?.error?.message || `Upload failed with HTTP ${xhr.status}.`);
      if (xhr.status === 401 && unauthorizedHandler) unauthorizedHandler(err);
      reject(err);
    };
    xhr.onerror = () => reject(new ApiError(0, 'NETWORK_ERROR', 'Upload failed: could not reach the LogLens server.'));
    xhr.onabort = () => reject(new ApiError(0, 'UPLOAD_ABORTED', 'Upload was cancelled.'));
    xhr.send(file);
  });
  return { promise, abort: () => xhr.abort() };
}
