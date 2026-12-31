import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadConfig, ensureDirs } from './config.js';
import { openDatabase } from './db.js';
import { httpError, sanitizeFilename, parseJsonSafe } from './util.js';
import { FORMAT_OPTIONS, FORMAT_LABELS, ALLOWED_EXTENSIONS } from './ingest/formats.js';
import { ingestFile, getImport, evidencePathFor, hydrateImport } from './ingest/service.js';
import { seedDemo, seedDemoIfNeeded, DEMO_SAMPLES } from './demo.js';
import {
  listInvestigationsService, createInvestigationService, updateInvestigationService, deleteInvestigationService,
  getOverview, queryEvents, getEventFilterOptions, getEventDetail, updateEventReviewService, bulkReviewEventsService,
  queryDetections, getDetectionDetail, updateDetectionStatusService, listRulesService, updateRuleService,
  resetRuleService, rerunAnalysisService, listNotesService, createNoteService, updateNoteService, deleteNoteService,
  getTimeline, getCorrelationSummary, listImportsService, getImportDetailPaginated, requireInvestigation,
} from './services.js';
import { createReport, listReports, getReport, reportFilename } from './reports/generate.js';

const __filename = fileURLToPath(import.meta.url);
const JSON_BODY_LIMIT = 1024 * 1024;
const FORMAT_OVERRIDES = new Set(FORMAT_OPTIONS.map((f) => f.id));

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

const APP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

function applySecurityHeaders(res, { csp = APP_CSP, frame = 'DENY' } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', frame);
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy', csp);
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res, err, config) {
  if (res.headersSent) {
    try { res.end(); } catch { /* ignore */ }
    return;
  }
  const status = Number.isInteger(err?.status) ? err.status : 500;
  const code = err?.code && typeof err.code === 'string' ? err.code : (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_FAILED');
  let message = err?.message || 'Unexpected error.';
  if (status >= 500 && !err?.expose) {
    message = 'An unexpected server error occurred. Check the server console for details.';
    if (!config.quiet) console.error('[LogLens] request error:', err);
  }
  const payload = { error: { code, message } };
  if (err?.details !== undefined) payload.error.details = err.details;
  sendJson(res, status, payload);
}

function readJsonBody(req, limit = JSON_BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    if (contentType && !contentType.startsWith('application/json')) {
      reject(httpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Request body must be JSON (Content-Type: application/json).'));
      req.resume();
      return;
    }
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) {
      reject(httpError(413, 'BODY_TOO_LARGE', `JSON request body exceeds ${Math.round(limit / 1024)} KB.`));
      req.resume();
      return;
    }
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > limit) {
        done = true;
        reject(httpError(413, 'BODY_TOO_LARGE', `JSON request body exceeds ${Math.round(limit / 1024)} KB.`));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) { resolve({}); return; }
      try {
        const parsed = JSON.parse(text);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(httpError(400, 'INVALID_JSON', 'JSON body must be an object.'));
          return;
        }
        resolve(parsed);
      } catch (err) {
        reject(httpError(400, 'INVALID_JSON', `Request body is not valid JSON: ${err.message}`));
      }
    });
    req.on('error', (err) => {
      if (done) return;
      done = true;
      reject(httpError(400, 'REQUEST_ABORTED', `Request body could not be read: ${err.message}`));
    });
  });
}

function safeDecode(value) {
  try { return decodeURIComponent(value); } catch { return null; }
}

function splitPath(rawPathname) {
  const raw = String(rawPathname || '/').split('/').slice(1);
  const out = [];
  for (const part of raw) {
    const decoded = safeDecode(part);
    if (decoded === null) return null;
    out.push(decoded);
  }
  if (out.length && out[out.length - 1] === '') out.pop();
  return out;
}

function timingSafeEqualString(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) {
    // Still compare a dummy buffer to reduce trivial timing differences.
    crypto.timingSafeEqual(ba, ba);
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

function isAuthorized(req, config) {
  if (!config.authToken) return true;
  const auth = String(req.headers.authorization || '');
  let supplied = '';
  if (auth.toLowerCase().startsWith('bearer ')) supplied = auth.slice(7).trim();
  else if (req.headers['x-loglens-token']) supplied = String(req.headers['x-loglens-token']).trim();
  if (!supplied) return false;
  return timingSafeEqualString(supplied, config.authToken);
}

function checkMutationGuard(req, config) {
  if (req.headers['x-loglens-request'] !== '1') {
    throw httpError(403, 'MISSING_REQUEST_HEADER', 'State-changing requests must include the X-LogLens-Request: 1 header.');
  }
  const origin = req.headers.origin;
  if (origin) {
    let parsed;
    try { parsed = new URL(origin); } catch { throw httpError(403, 'INVALID_ORIGIN', 'Request origin is not allowed.'); }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.host.toLowerCase() !== String(req.headers.host || '').toLowerCase()) {
      throw httpError(403, 'INVALID_ORIGIN', 'Cross-origin state-changing requests are not allowed.');
    }
  }
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && fetchSite === 'cross-site') {
    throw httpError(403, 'INVALID_ORIGIN', 'Cross-site state-changing requests are not allowed.');
  }
}

function serveStatic(req, res, config, pathname) {
  if (!['GET', 'HEAD'].includes(req.method)) {
    res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method not allowed');
    return;
  }
  let rel = pathname === '/' ? '/index.html' : pathname;
  const decodedParts = [];
  for (const part of rel.split('/')) {
    if (!part) continue;
    const d = safeDecode(part);
    if (d === null || d.includes('\0') || d === '..' || d === '.' || d.startsWith('.')) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    decodedParts.push(d);
  }
  const publicDir = path.resolve(config.publicDir);
  const filePath = path.resolve(publicDir, ...decodedParts);
  if (filePath !== publicDir && !filePath.startsWith(publicDir + path.sep)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }
  let stat;
  try { stat = fs.statSync(filePath); } catch { stat = null; }
  if (!stat || !stat.isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const type = MIME_TYPES[ext] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Length': stat.size,
    'Cache-Control': ext === '.html' ? 'no-cache' : 'no-cache',
  });
  if (req.method === 'HEAD') { res.end(); return; }
  const stream = fs.createReadStream(filePath);
  stream.on('error', () => { try { res.destroy(); } catch { /* ignore */ } });
  stream.pipe(res);
}

function requireId(value, label) {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) throw httpError(400, 'INVALID_ID', `${label} must be a positive integer.`);
  return n;
}

async function handleImportUpload(req, res, ctx, investigationId, url) {
  const { db, config } = ctx;
  requireInvestigation(db, investigationId);
  let filename = req.headers['x-filename'] || url.searchParams.get('filename') || '';
  filename = String(filename).trim();
  if (filename && /%[0-9A-Fa-f]{2}/.test(filename)) {
    const decoded = safeDecode(filename);
    if (decoded !== null) filename = decoded;
  }
  filename = filename.replace(/[\u0000-\u001F\u007F]/g, '').slice(0, 255);
  if (!filename) throw httpError(422, 'MISSING_FILENAME', 'A filename is required (send the URL-encoded X-Filename header).');
  const formatRequested = String(req.headers['x-format'] || url.searchParams.get('format') || 'auto').trim().toLowerCase();
  if (!FORMAT_OVERRIDES.has(formatRequested)) {
    throw httpError(422, 'UNSUPPORTED_FORMAT', `Unsupported format override "${formatRequested}". Allowed: ${[...FORMAT_OVERRIDES].join(', ')}.`);
  }
  const ext = path.extname(filename).toLowerCase();
  if (!ALLOWED_EXTENSIONS.includes(ext)) {
    throw httpError(422, 'UNSUPPORTED_EXTENSION', `Unsupported file extension "${ext || '(none)'}". Allowed extensions: ${ALLOWED_EXTENSIONS.join(', ')}.`);
  }
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > config.maxUploadBytes) {
    req.resume();
    throw httpError(413, 'FILE_TOO_LARGE', `File exceeds the configured upload limit of ${Math.round(config.maxUploadBytes / (1024 * 1024))} MB.`);
  }

  await fs.promises.mkdir(config.uploadsDir, { recursive: true });
  const tempPath = path.join(config.uploadsDir, `upload-${crypto.randomUUID()}.part`);
  const hash = crypto.createHash('sha256');
  let size = 0;
  let tooLarge = false;
  let aborted = false;

  await new Promise((resolve, reject) => {
    const out = fs.createWriteStream(tempPath, { flags: 'wx' });
    let finished = false;
    const finish = (err) => {
      if (finished) return;
      finished = true;
      if (err) reject(err); else resolve();
    };
    out.on('error', (err) => { aborted = true; req.unpipe(out); finish(err); });
    req.on('aborted', () => { aborted = true; out.destroy(); finish(httpError(400, 'UPLOAD_ABORTED', 'Upload was aborted before completion.')); });
    req.on('error', (err) => { aborted = true; out.destroy(); finish(httpError(400, 'UPLOAD_FAILED', `Upload failed: ${err.message}`)); });
    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > config.maxUploadBytes) {
        tooLarge = true;
        req.unpipe(out);
        out.destroy();
        finish(httpError(413, 'FILE_TOO_LARGE', `File exceeds the configured upload limit of ${Math.round(config.maxUploadBytes / (1024 * 1024))} MB.`));
        req.resume();
        return;
      }
      hash.update(chunk);
    });
    req.pipe(out);
    out.on('finish', () => {
      if (!tooLarge && !aborted) finish(null);
    });
  }).catch(async (err) => {
    await fs.promises.rm(tempPath, { force: true }).catch(() => {});
    throw err;
  });

  if (tooLarge || aborted) {
    await fs.promises.rm(tempPath, { force: true }).catch(() => {});
    if (aborted) throw httpError(400, 'UPLOAD_ABORTED', 'Upload was aborted before completion.');
    throw httpError(413, 'FILE_TOO_LARGE', `File exceeds the configured upload limit of ${Math.round(config.maxUploadBytes / (1024 * 1024))} MB.`);
  }
  try {
    const result = await ingestFile(db, config, {
      investigationId,
      sourcePath: tempPath,
      originalName: filename,
      formatRequested,
      sha256: hash.digest('hex'),
      sizeBytes: size,
      removeSource: true,
    });
    sendJson(res, 201, result);
  } catch (err) {
    await fs.promises.rm(tempPath, { force: true }).catch(() => {});
    throw err;
  }
}

function sendAttachment(res, buffer, filename, contentType) {
  const safe = sanitizeFilename(filename).replace(/"/g, '');
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buffer.length,
    'Content-Disposition': `attachment; filename="${safe}"`,
    'Cache-Control': 'no-store',
  });
  res.end(buffer);
}

async function handleApi(req, res, ctx, url, segments) {
  const { db, config } = ctx;
  const method = req.method;
  const query = Object.fromEntries(url.searchParams.entries());
  const isMutation = !['GET', 'HEAD', 'OPTIONS'].includes(method);

  // /api/health is available without authentication so the UI can discover whether a token is required.
  if (segments.length === 2 && segments[1] === 'health' && method === 'GET') {
    sendJson(res, 200, {
      status: 'ok', app: 'LogLens', version: config.version, auth_required: Boolean(config.authToken),
      time: new Date().toISOString(),
    });
    return;
  }

  if (!isAuthorized(req, config)) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="LogLens"');
    throw httpError(401, 'UNAUTHORIZED', 'A valid LogLens access token is required. Provide it as "Authorization: Bearer <token>" or "X-LogLens-Token".');
  }
  if (isMutation) checkMutationGuard(req, config);

  if (method === 'OPTIONS') {
    res.writeHead(204, { Allow: 'GET, POST, PUT, PATCH, DELETE, OPTIONS' });
    res.end();
    return;
  }

  const [, resource, a, b, c] = segments;
  const rest = segments.slice(3);
  const onlyGet = () => { if (method !== 'GET' && method !== 'HEAD') throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed for this endpoint.'); };

  // ---- meta ----
  if (resource === 'meta' && segments.length === 2) {
    onlyGet();
    sendJson(res, 200, {
      app: 'LogLens', version: config.version, auth_required: Boolean(config.authToken),
      max_upload_mb: Math.round(config.maxUploadBytes / (1024 * 1024)),
      formats: FORMAT_OPTIONS, format_labels: FORMAT_LABELS,
      demo_available: DEMO_SAMPLES.length > 0,
    });
    return;
  }

  // ---- investigations ----
  if (resource === 'investigations') {
    if (segments.length === 2) {
      if (method === 'GET') { sendJson(res, 200, { investigations: listInvestigationsService(db) }); return; }
      if (method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 201, { investigation: createInvestigationService(db, config, body) });
        return;
      }
      throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    }
    const invId = a;
    if (segments.length === 3) {
      if (method === 'GET') { sendJson(res, 200, { investigation: requireInvestigation(db, invId) }); return; }
      if (method === 'PATCH' || method === 'PUT') {
        const body = await readJsonBody(req);
        sendJson(res, 200, { investigation: updateInvestigationService(db, config, invId, body) });
        return;
      }
      if (method === 'DELETE') {
        sendJson(res, 200, deleteInvestigationService(db, config, invId));
        return;
      }
      throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    }
    const sub = b;
    if (segments.length === 4) {
      if (sub === 'overview') { onlyGet(); sendJson(res, 200, getOverview(db, invId)); return; }
      if (sub === 'events') { onlyGet(); sendJson(res, 200, queryEvents(db, invId, query)); return; }
      if (sub === 'detections') { onlyGet(); sendJson(res, 200, queryDetections(db, invId, query)); return; }
      if (sub === 'timeline') { onlyGet(); sendJson(res, 200, getTimeline(db, invId, query)); return; }
      if (sub === 'correlations') { onlyGet(); sendJson(res, 200, getCorrelationSummary(db, invId, query)); return; }
      if (sub === 'rules') { onlyGet(); sendJson(res, 200, { rules: listRulesService(db, invId) }); return; }
      if (sub === 'imports') {
        if (method === 'GET') { sendJson(res, 200, { imports: listImportsService(db, invId) }); return; }
        if (method === 'POST') { await handleImportUpload(req, res, ctx, invId, url); return; }
        throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      }
      if (sub === 'reports') {
        requireInvestigation(db, invId);
        if (method === 'GET') { sendJson(res, 200, { reports: listReports(db, invId) }); return; }
        if (method === 'POST') {
          const body = await readJsonBody(req);
          const scope = body.scope === 'detection' ? 'detection' : 'investigation';
          const detectionId = body.detection_id ?? body.detectionId;
          const { report, meta } = createReport(db, config, invId, {
            scope, detectionId, title: body.title, generatedBy: body.generated_by || body.generatedBy,
          });
          sendJson(res, 201, { report: meta, summary: report.summary.summary_text });
          return;
        }
        throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      }
      if (sub === 'notes') {
        if (method === 'GET') { sendJson(res, 200, { notes: listNotesService(db, invId, query) }); return; }
        if (method === 'POST') {
          const body = await readJsonBody(req);
          sendJson(res, 201, { note: createNoteService(db, config, invId, body) });
          return;
        }
        throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      }
      if (sub === 'analyze' || sub === 'rerun') {
        if (method !== 'POST') throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
        requireInvestigation(db, invId);
        sendJson(res, 200, rerunAnalysisService(db, config, { investigation_id: invId }));
        return;
      }
      throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
    }
    if (segments.length === 5 && sub === 'events' && c === 'filter-options') {
      onlyGet();
      sendJson(res, 200, getEventFilterOptions(db, invId));
      return;
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- events ----
  if (resource === 'events') {
    if (segments.length === 2) {
      if (method !== 'POST') throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      const body = await readJsonBody(req);
      sendJson(res, 200, bulkReviewEventsService(db, config, body));
      return;
    }
    if (segments.length === 3 && a === 'review' && method === 'POST') {
      const body = await readJsonBody(req);
      sendJson(res, 200, bulkReviewEventsService(db, config, body));
      return;
    }
    if (segments.length === 3) {
      const id = requireId(a, 'Event ID');
      if (method === 'GET') { sendJson(res, 200, getEventDetail(db, id, config)); return; }
      throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    }
    if (segments.length === 4 && b === 'review') {
      if (method !== 'PATCH' && method !== 'POST') throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      const id = requireId(a, 'Event ID');
      const body = await readJsonBody(req);
      sendJson(res, 200, updateEventReviewService(db, config, id, body));
      return;
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- detections ----
  if (resource === 'detections') {
    if (segments.length === 3) {
      const id = requireId(a, 'Detection ID');
      if (method === 'GET') { sendJson(res, 200, getDetectionDetail(db, id, config)); return; }
      if (method === 'PATCH' || method === 'PUT') {
        const body = await readJsonBody(req);
        sendJson(res, 200, updateDetectionStatusService(db, config, id, body));
        return;
      }
      throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- rules ----
  if (resource === 'rules') {
    if (segments.length === 2) {
      onlyGet();
      sendJson(res, 200, { rules: listRulesService(db, query.investigation_id || null) });
      return;
    }
    if (segments.length === 3 && a === 'rerun' && method === 'POST') {
      const body = await readJsonBody(req);
      sendJson(res, 200, rerunAnalysisService(db, config, { investigation_id: body.investigation_id || null }));
      return;
    }
    const ruleId = a;
    if (segments.length === 3) {
      if (method === 'GET') {
        const rule = listRulesService(db, query.investigation_id || null).find((r) => r.id === ruleId);
        if (!rule) throw httpError(404, 'RULE_NOT_FOUND', 'Detection rule not found.');
        sendJson(res, 200, { rule });
        return;
      }
      if (method === 'PUT' || method === 'PATCH') {
        const body = await readJsonBody(req);
        const result = updateRuleService(db, config, ruleId, body, {
          rerun: body.rerun !== false && query.rerun !== '0',
          investigation_id: query.investigation_id || body.investigation_id || null,
        });
        sendJson(res, 200, result);
        return;
      }
      throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    }
    if (segments.length === 4 && b === 'reset' && method === 'POST') {
      const body = await readJsonBody(req);
      const result = resetRuleService(db, config, ruleId, {
        rerun: body.rerun !== false,
        investigation_id: body.investigation_id || query.investigation_id || null,
      });
      sendJson(res, 200, result);
      return;
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- notes ----
  if (resource === 'notes' && segments.length === 3) {
    const id = requireId(a, 'Note ID');
    if (method === 'PATCH' || method === 'PUT') {
      const body = await readJsonBody(req);
      sendJson(res, 200, { note: updateNoteService(db, config, id, body) });
      return;
    }
    if (method === 'DELETE') { sendJson(res, 200, deleteNoteService(db, id)); return; }
    throw httpError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
  }

  // ---- imports ----
  if (resource === 'imports' && segments.length >= 3) {
    const importId = a;
    if (segments.length === 3) {
      onlyGet();
      sendJson(res, 200, getImportDetailPaginated(db, importId, query));
      return;
    }
    if (segments.length === 4 && b === 'evidence') {
      onlyGet();
      const row = db.prepare('SELECT * FROM imports WHERE id = ?').get(importId);
      if (!row) throw httpError(404, 'IMPORT_NOT_FOUND', 'Import not found.');
      const filePath = evidencePathFor(config, row);
      if (!filePath || !fs.existsSync(filePath)) throw httpError(404, 'EVIDENCE_NOT_FOUND', 'The preserved evidence file is not available on disk.');
      const stat = fs.statSync(filePath);
      const safe = sanitizeFilename(row.filename).replace(/"/g, '');
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': stat.size,
        'Content-Disposition': `attachment; filename="${safe}"`,
        'Cache-Control': 'no-store',
      });
      if (method === 'HEAD') { res.end(); return; }
      fs.createReadStream(filePath).pipe(res);
      return;
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- reports ----
  if (resource === 'reports') {
    if (segments.length === 2) {
      onlyGet();
      sendJson(res, 200, { reports: listReports(db, query.investigation_id || null) });
      return;
    }
    const reportId = a;
    if (segments.length === 3) {
      if (method === 'DELETE') {
        const existing = getReport(db, reportId);
        if (!existing) throw httpError(404, 'REPORT_NOT_FOUND', 'Report not found.');
        db.prepare('DELETE FROM reports WHERE id = ?').run(reportId);
        for (const ext of ['json', 'html']) {
          try { fs.rmSync(path.join(config.reportsDir, `${reportId}.${ext}`), { force: true }); } catch { /* ignore */ }
        }
        sendJson(res, 200, { deleted: true, id: reportId });
        return;
      }
      onlyGet();
      const report = getReport(db, reportId, { includeJson: query.include === 'json' });
      if (!report) throw httpError(404, 'REPORT_NOT_FOUND', 'Report not found.');
      sendJson(res, 200, { report });
      return;
    }
    if (segments.length === 4 && b === 'html') {
      onlyGet();
      const report = getReport(db, reportId, { includeHtml: true });
      if (!report) throw httpError(404, 'REPORT_NOT_FOUND', 'Report not found.');
      const html = report.html_content;
      const download = query.download === '1';
      const filename = reportFilename(report, 'html').replace(/"/g, '');
      applySecurityHeaders(res, { csp: REPORT_CSP, frame: 'SAMEORIGIN' });
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Length', Buffer.byteLength(html));
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Disposition', `${download ? 'attachment' : 'inline'}; filename="${filename}"`);
      res.end(html);
      return;
    }
    if (segments.length === 4 && b === 'json') {
      onlyGet();
      const report = getReport(db, reportId, { includeJson: true });
      if (!report) throw httpError(404, 'REPORT_NOT_FOUND', 'Report not found.');
      const body = Buffer.from(JSON.stringify(report.json_data, null, 2), 'utf8');
      sendAttachment(res, body, reportFilename(report, 'json'), 'application/json; charset=utf-8');
      return;
    }
    throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
  }

  // ---- demo seed ----
  if (resource === 'demo' && segments.length === 3 && a === 'seed' && method === 'POST') {
    const body = await readJsonBody(req);
    const result = await seedDemo(db, config, { name: body.name, skipIfExists: false });
    sendJson(res, 201, result);
    return;
  }

  throw httpError(404, 'NOT_FOUND', 'Endpoint not found.');
}

export function createRequestHandler(ctx) {
  const { config } = ctx;
  return async function requestHandler(req, res) {
    const started = Date.now();
    try {
      applySecurityHeaders(res);
      const rawUrl = req.url || '/';
      if (!rawUrl.startsWith('/')) throw httpError(400, 'INVALID_URL', 'Invalid request URL.');
      const url = new URL(rawUrl, 'http://localhost');
      const pathname = url.pathname;
      if (pathname === '/api' || pathname.startsWith('/api/')) {
        const segments = splitPath(pathname);
        if (!segments) throw httpError(400, 'INVALID_URL', 'Malformed URL encoding.');
        await handleApi(req, res, ctx, url, segments);
      } else {
        serveStatic(req, res, config, pathname);
      }
      if (!config.quiet && pathname.startsWith('/api/') && !['/api/health'].includes(pathname)) {
        // Concise access log; avoids logging request bodies, tokens, or raw log content.
        console.log(`[LogLens] ${req.method} ${pathname} ${res.statusCode} ${Date.now() - started}ms`);
      }
    } catch (err) {
      if (!req.readableEnded && !req.destroyed) req.resume();
      sendError(res, err, config);
    }
  };
}

export async function createLogLensServer(options = {}) {
  const config = options.config || loadConfig(options.configOverrides || {});
  await ensureDirs(config);
  const ownsDb = !options.db;
  const db = options.db || openDatabase(config.dbPath, config);
  if (options.autoSeed !== false) {
    try {
      await seedDemoIfNeeded(db, config);
    } catch (err) {
      if (!config.quiet) console.error('[LogLens] auto-seed failed:', err.message);
    }
  }
  const handler = createRequestHandler({ db, config });
  const server = http.createServer((req, res) => { handler(req, res); });
  server.requestTimeout = 0;
  server.headersTimeout = 30000;
  return {
    server, db, config, handler,
    async close() {
      await new Promise((resolve) => server.close(() => resolve()));
      if (ownsDb) { try { db.close(); } catch { /* ignore */ } }
    },
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const config = loadConfig();
  const app = await createLogLensServer({ config });
  app.server.listen(config.port, config.host, () => {
    if (!config.quiet) {
      console.log(`\n  LogLens v${config.version} is running at http://${config.host}:${config.port}`);
      console.log(`  Data directory: ${config.dataDir}`);
      if (config.authToken) console.log('  Access token protection: enabled');
      console.log('  Press Ctrl+C to stop.\n');
    }
  });
  app.server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') console.error(`[LogLens] Port ${config.port} is already in use. Set PORT to a different port.`);
    else console.error('[LogLens] Server error:', err.message);
    process.exitCode = 1;
  });
  const shutdown = async () => {
    if (!config.quiet) console.log('\n[LogLens] Shutting down…');
    try { await app.close(); } catch { /* ignore */ }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
