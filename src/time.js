// Timestamp normalization. All returned timestamps are UTC ISO-8601 strings.
// Naive timestamps (no timezone designator) are interpreted as UTC and documented as such.

const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
const MIN_YEAR = 1970;
const MAX_YEAR = 2100;

function validParts(y, mo, d, h, mi, s, ms = 0) {
  if (![y, mo, d, h, mi, s].every(Number.isFinite)) return null;
  if (y < MIN_YEAR || y > MAX_YEAR) return null;
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 60) return null;
  const dt = new Date(Date.UTC(y, mo - 1, d, h, mi, s, ms));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 || dt.getUTCDate() !== d) return null;
  return dt.getTime();
}

function fromNumber(n) {
  if (!Number.isFinite(n) || n <= 0) return null;
  let ms;
  if (n >= 1e17) ms = n / 1e6; // nanoseconds
  else if (n >= 1e15) ms = n / 1e3; // microseconds
  else if (n >= 1e11) ms = n; // milliseconds
  else if (n >= 1e8) ms = n * 1000; // seconds
  else return null;
  return rangeCheck(ms);
}

function rangeCheck(ms) {
  if (!Number.isFinite(ms)) return null;
  const y = new Date(ms).getUTCFullYear();
  if (y < MIN_YEAR || y > MAX_YEAR) return null;
  return Math.round(ms);
}

function parseOffsetMinutes(zone) {
  if (!zone || zone === 'Z' || zone === 'z') return 0;
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(zone);
  if (!m) return null;
  const hours = Number(m[2]);
  const mins = Number(m[3]);
  if (hours > 23 || mins > 59) return null;
  const minutes = hours * 60 + mins;
  return m[1] === '-' ? -minutes : minutes;
}

function parseIsoLike(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?)?\s*(Z|z|[+-]\d{2}:?\d{2})?$/.exec(s);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const h = m[4] !== undefined ? Number(m[4]) : 0;
  const mi = m[5] !== undefined ? Number(m[5]) : 0;
  const sec = m[6] !== undefined ? Number(m[6]) : 0;
  const frac = m[7] ? Number(m[7].padEnd(3, '0').slice(0, 3)) : 0;
  const offset = parseOffsetMinutes(m[8]);
  if (offset === null) return null;
  const base = validParts(y, mo, d, h, mi, sec, frac);
  if (base === null) return null;
  return rangeCheck(base - offset * 60000);
}

function parseUsDate(s) {
  // M/D/YYYY [H:mm[:ss[.sss]] [AM|PM]] — common in Windows/PowerShell CSV exports. Assumed UTC.
  const m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?\s*(AM|PM)?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i.exec(s);
  if (!m) return null;
  const mo = Number(m[1]);
  const d = Number(m[2]);
  const y = Number(m[3]);
  let h = m[4] !== undefined ? Number(m[4]) : 0;
  const mi = m[5] !== undefined ? Number(m[5]) : 0;
  const sec = m[6] !== undefined ? Number(m[6]) : 0;
  const frac = m[7] ? Number(m[7].padEnd(3, '0').slice(0, 3)) : 0;
  const ampm = m[8] ? m[8].toUpperCase() : null;
  const offset = parseOffsetMinutes(m[9]);
  if (offset === null) return null;
  if (ampm) {
    if (h < 1 || h > 12) return null;
    if (ampm === 'AM') h = h === 12 ? 0 : h;
    else h = h === 12 ? 12 : h + 12;
  }
  const base = validParts(y, mo, d, h, mi, sec, frac);
  if (base === null) return null;
  return rangeCheck(base - offset * 60000);
}

function parseSlashYmd(s) {
  const m = /^(\d{4})\/(\d{1,2})\/(\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$/.exec(s);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const h = m[4] !== undefined ? Number(m[4]) : 0;
  const mi = m[5] !== undefined ? Number(m[5]) : 0;
  const sec = m[6] !== undefined ? Number(m[6]) : 0;
  const frac = m[7] ? Number(m[7].padEnd(3, '0').slice(0, 3)) : 0;
  const offset = parseOffsetMinutes(m[8]);
  if (offset === null) return null;
  const base = validParts(y, mo, d, h, mi, sec, frac);
  if (base === null) return null;
  return rangeCheck(base - offset * 60000);
}

function parseRfc2822(s) {
  const re = /^(?:[A-Za-z]{3},\s*)?\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s+(?:[A-Z]{2,5}|[+-]\d{4}))?$/;
  if (!re.test(s)) return null;
  const hasZone = /(?:\s(?:[A-Z]{2,5}|[+-]\d{4}))$/.test(s);
  const parsed = Date.parse(hasZone ? s : `${s} GMT`);
  if (Number.isNaN(parsed)) return null;
  return rangeCheck(parsed);
}

export function parseSyslogTimestamp(text, nowMs = Date.now()) {
  const m = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?$/.exec(String(text || '').trim());
  if (!m) return null;
  const mo = MONTHS[m[1].toLowerCase()];
  if (!mo) return null;
  const d = Number(m[2]);
  const h = Number(m[3]);
  const mi = Number(m[4]);
  const sec = Number(m[5]);
  const frac = m[6] ? Number(m[6].padEnd(3, '0').slice(0, 3)) : 0;
  const nowYear = new Date(nowMs).getUTCFullYear();
  let ms = validParts(nowYear, mo, d, h, mi, sec, frac);
  if (ms === null) return null;
  // If the inferred date is more than 2 days in the future, it belongs to the previous year.
  if (ms > nowMs + 2 * 86400000) {
    ms = validParts(nowYear - 1, mo, d, h, mi, sec, frac);
  }
  return ms === null ? null : rangeCheck(ms);
}

/**
 * Parse a timestamp value in any supported format.
 * @returns {{ms:number, iso:string}|null}
 */
export function parseTimestamp(value, opts = {}) {
  const nowMs = opts.nowMs ?? Date.now();
  if (value === null || value === undefined) return null;
  let ms = null;
  if (value instanceof Date) {
    ms = rangeCheck(value.getTime());
  } else if (typeof value === 'number') {
    ms = fromNumber(value);
  } else {
    let s = String(value).trim().replace(/^["']|["']$/g, '');
    if (!s) return null;
    // Numeric string (epoch seconds/milliseconds/microseconds)
    if (/^\d{9,19}$/.test(s)) {
      ms = fromNumber(Number(s));
    }
    if (ms === null) {
      const msDate = /^\/Date\((-?\d+)(?:[+-]\d{4})?\)\/$/.exec(s);
      if (msDate) ms = fromNumber(Number(msDate[1]));
    }
    if (ms === null) ms = parseIsoLike(s);
    if (ms === null) ms = parseUsDate(s);
    if (ms === null) ms = parseSlashYmd(s);
    if (ms === null) ms = parseRfc2822(s);
    if (ms === null && opts.allowSyslog) ms = parseSyslogTimestamp(s, nowMs);
  }
  if (ms === null || ms === undefined) return null;
  return { ms, iso: new Date(ms).toISOString() };
}

export function isoFromMs(ms) {
  return ms === null || ms === undefined ? null : new Date(ms).toISOString();
}

export function parseRangeBoundary(value, endOfDay = false) {
  if (!value) return null;
  const s = String(value).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const start = parseTimestamp(s);
    if (!start) return null;
    return endOfDay ? start.ms + 86400000 - 1 : start.ms;
  }
  const ts = parseTimestamp(s);
  return ts ? ts.ms : null;
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${ms} ms`;
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return rem ? `${m}m ${rem}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  if (h < 24) return rm ? `${h}h ${rm}m` : `${h}h`;
  const d = Math.floor(h / 24);
  const rh = h % 24;
  return rh ? `${d}d ${rh}h` : `${d}d`;
}
