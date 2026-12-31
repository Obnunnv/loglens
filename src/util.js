import crypto from 'node:crypto';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
export const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const REVIEW_STATUSES = ['unreviewed', 'reviewed', 'suspicious', 'false_positive'];
export const DETECTION_STATUSES = ['open', 'investigating', 'confirmed', 'false_positive', 'closed'];
export const EVENT_TYPES = ['authentication', 'account', 'privilege', 'process', 'service', 'network', 'system', 'audit', 'other'];
export const OUTCOMES = ['success', 'failure', 'attempt', 'info', 'unknown'];
export const INVESTIGATION_STATUSES = ['open', 'monitoring', 'closed'];
export const SOURCE_TYPES = ['linux_auth', 'linux_syslog', 'windows_event', 'json', 'generic_text'];

export const SOURCE_TYPE_LABELS = {
  linux_auth: 'Linux auth log',
  linux_syslog: 'Linux system log',
  windows_event: 'Windows event export',
  json: 'JSON log',
  generic_text: 'Generic structured text',
};

export function nowIso(config = null) {
  if (config?.now) {
    const d = new Date(config.now);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return new Date().toISOString();
}

export function newId(prefix = '') {
  const id = crypto.randomUUID();
  return prefix ? `${prefix}_${id}` : id;
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

export function slugify(value, fallback = 'unknown') {
  const s = String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 80);
  return s || fallback;
}

export function cleanString(value, maxLen = 4096) {
  if (value === null || value === undefined) return null;
  let s;
  if (typeof value === 'object') {
    try { s = JSON.stringify(value); } catch { s = String(value); }
  } else {
    s = String(value);
  }
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  if (!s) return null;
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

export function toInt(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number.parseInt(String(value).replace(/^0x/i, ''), value && /^0x/i.test(String(value)) ? 16 : 10);
  return Number.isFinite(n) ? n : null;
}

export function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

export function normalizeUsername(value) {
  let s = cleanString(value, 256);
  if (!s) return null;
  // Strip common domain prefixes (DOMAIN\\user, user@domain) while keeping the account name.
  if (s.includes('\\')) s = s.split('\\').pop();
  if (s.includes('@') && !s.startsWith('@')) {
    // Preserve UPN local part; domain is captured separately where available.
    s = s.split('@')[0];
  }
  s = s.replace(/^["']|["']$/g, '').trim();
  if (!s || s === '-' || s === '(null)' || s.toLowerCase() === 'n/a') return null;
  return s.slice(0, 128);
}

export function normalizeIp(value) {
  if (value === null || value === undefined) return null;
  let s = String(value).trim().replace(/^["']|["']$/g, '');
  if (!s) return null;
  s = s.replace(/^::ffff:/i, '');
  // Strip brackets and port for [ipv6]:port, and port for IPv4:port
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 0) s = s.slice(1, end);
  } else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(s)) {
    s = s.split(':')[0];
  }
  if (s === '-' || s === '::1' || s === '0.0.0.0' || s === '::' || s === '') {
    if (s === '::1') return '::1';
    return null;
  }
  if (isValidIp(s)) return s.toLowerCase();
  return null;
}

export function isValidIp(value) {
  if (typeof value !== 'string') return false;
  const s = value.trim();
  if (!s) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (v4) {
    return v4.slice(1).every((part) => {
      if (part.length > 1 && part.startsWith('0')) return false;
      const n = Number(part);
      return n >= 0 && n <= 255;
    });
  }
  // IPv6 (loose but safe validation; reject whitespace and invalid characters)
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
  try {
    // URL parsing is a convenient strict-ish IPv6 validator.
    const u = new URL(`http://[${s}]/`);
    return u.hostname.startsWith('[');
  } catch {
    return false;
  }
}

export function isPublicIp(ip) {
  if (!ip) return false;
  if (ip.includes(':')) {
    const low = ip.toLowerCase();
    if (low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80')) return false;
    return true;
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a >= 224) return false;
  // Note: RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  // are intentionally treated as "external" so bundled lab samples behave like public addresses.
  return true;
}

export function sanitizeFilename(name) {
  const base = String(name || 'upload.log').replace(/\\/g, '/').split('/').pop() || 'upload.log';
  const cleaned = base.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '').slice(0, 120);
  return cleaned || 'upload.log';
}

export function parseJsonSafe(text, fallback = null) {
  try { return JSON.parse(text); } catch { return fallback; }
}

export function confidenceLabel(confidence) {
  const n = Number(confidence) || 0;
  if (n >= 85) return 'High';
  if (n >= 70) return 'Moderate';
  if (n >= 50) return 'Low–moderate';
  return 'Low';
}

export function priorityFrom(severity, confidence) {
  const weights = { info: 10, low: 28, medium: 55, high: 80, critical: 100 };
  const score = Math.round(((weights[severity] ?? 10) * clamp(Number(confidence) || 0, 0, 100)) / 100);
  let label = 'P4 – Low';
  if (score >= 70) label = 'P1 – Critical';
  else if (score >= 45) label = 'P2 – High';
  else if (score >= 25) label = 'P3 – Medium';
  return { score, label };
}

export function arrayify(value) {
  if (Array.isArray(value)) return value;
  if (value === null || value === undefined || value === '') return [];
  return [value];
}

export function uniqueStrings(values, max = 50) {
  const seen = new Set();
  const out = [];
  for (const v of values) {
    if (v === null || v === undefined) continue;
    const s = String(v);
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= max) break;
  }
  return out;
}

export function httpError(status, code, message, details = undefined) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}
