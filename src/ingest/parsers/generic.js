import { parseTimestamp } from '../../time.js';
import { normalizeGenericRecord, parseKeyValuePairs, finalizeEvent } from '../normalize.js';
import { streamLines } from '../lines.js';

const TIMESTAMP_HEADERS = new Set([
  'timestamp', 'time', 'ts', '@timestamp', 'datetime', 'date', 'event_time', 'eventtime', 'timecreated',
  'timegenerated', 'utc_time', 'utctime', 'occurred_at', 'created_at', 'eventtimestamp', 'event_timestamp', 'timestamp_utc',
]);

export function parseDelimitedLine(line, delimiter = ',') {
  const fields = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"' && cur === '') {
      inQuotes = true;
    } else if (ch === delimiter) {
      fields.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (inQuotes) throw new Error('Unterminated quoted field in delimited row.');
  fields.push(cur);
  return fields;
}

function headerTimestampIndex(headers) {
  return headers.findIndex((h) => TIMESTAMP_HEADERS.has(String(h || '').trim().toLowerCase()));
}

function parseDelimited(filePath, delimiter, ctx) {
  // Returns an async generator over parsed/malformed records.
  return (async function* () {
    let headers = null;
    let tsIndex = -1;
    for await (const { line, lineNumber } of streamLines(filePath)) {
      if (!line.trim()) continue;
      if (ctx.maxRecordBytes && Buffer.byteLength(line, 'utf8') > ctx.maxRecordBytes) {
        yield { malformed: true, raw: line.slice(0, 4096), error: `Record exceeds maximum size of ${ctx.maxRecordBytes} bytes.`, lineNumber };
        continue;
      }
      if (!headers) {
        try {
          headers = parseDelimitedLine(line, delimiter).map((h, i) => h.trim() || `column_${i + 1}`);
          // Deduplicate header names
          const seen = new Map();
          headers = headers.map((h) => {
            const count = (seen.get(h) || 0) + 1;
            seen.set(h, count);
            return count === 1 ? h : `${h}_${count}`;
          });
          tsIndex = headerTimestampIndex(headers);
          if (tsIndex < 0) {
            yield { malformed: true, raw: line, error: 'Delimited header does not contain a recognized timestamp column (for example timestamp, time, ts, @timestamp, datetime, date, event_time, TimeCreated).', lineNumber };
          }
        } catch (err) {
          yield { malformed: true, raw: line, error: err.message, lineNumber };
          headers = [];
          tsIndex = -1;
        }
        continue;
      }
      if (tsIndex < 0) {
        yield { malformed: true, raw: line, error: 'Delimited header does not contain a recognized timestamp column.', lineNumber };
        continue;
      }
      try {
        const values = parseDelimitedLine(line, delimiter);
        const obj = {};
        headers.forEach((h, idx) => { obj[h] = values[idx] !== undefined ? values[idx] : ''; });
        if (values.length > headers.length) obj._extra_columns = values.slice(headers.length);
        const event = normalizeGenericRecord(obj, { sourceType: 'generic_text', nowMs: ctx.nowMs });
        yield { event, raw: line, lineNumber };
      } catch (err) {
        yield { malformed: true, raw: line, error: err.message, lineNumber };
      }
    }
  })();
}

function parseKvObject(line, ctx) {
  const pairs = parseKeyValuePairs(line);
  const lower = {};
  for (const [k, v] of Object.entries(pairs)) lower[k.toLowerCase()] = v;
  const hasTs = ['timestamp', 'time', 'ts', '@timestamp', 'datetime', 'date', 'event_time', 'eventtime', 'timecreated', 'timegenerated', 'utc_time', 'occurred_at', 'created_at'].some((k) => lower[k] !== undefined);
  if (!hasTs) {
    // Look for a leading timestamp before the first key=value pair.
    const firstKv = line.search(/[A-Za-z_][A-Za-z0-9_.-]*=/);
    if (firstKv > 0) {
      const prefix = line.slice(0, firstKv).trim();
      const tokens = prefix.split(/\s+/);
      for (const token of tokens) {
        const parsed = parseTimestamp(token, { nowMs: ctx.nowMs });
        if (parsed) { pairs.timestamp = token; break; }
      }
    }
  }
  return normalizeGenericRecord(pairs, { sourceType: 'generic_text', nowMs: ctx.nowMs });
}

function parseKv(filePath, ctx) {
  return (async function* () {
    for await (const { line, lineNumber } of streamLines(filePath)) {
      if (!line.trim()) continue;
      if (ctx.maxRecordBytes && Buffer.byteLength(line, 'utf8') > ctx.maxRecordBytes) {
        yield { malformed: true, raw: line.slice(0, 4096), error: `Record exceeds maximum size of ${ctx.maxRecordBytes} bytes.`, lineNumber };
        continue;
      }
      try {
        if (!/[A-Za-z_][A-Za-z0-9_.-]*=/.test(line)) throw new Error('Expected key=value pairs (for example timestamp=... host=... user=... action=...).');
        const event = parseKvObject(line, ctx);
        yield { event, raw: line, lineNumber };
      } catch (err) {
        yield { malformed: true, raw: line, error: err.message, lineNumber };
      }
    }
  })();
}

export async function detectGenericSubformat(filePath, ctx = {}) {
  for await (const { line } of streamLines(filePath)) {
    if (!line.trim()) continue;
    const hasTab = line.includes('\t');
    const hasComma = line.includes(',');
    if (hasTab) {
      try {
        const headers = parseDelimitedLine(line, '\t');
        if (headerTimestampIndex(headers) >= 0) return 'tsv';
      } catch { /* fall through */ }
    }
    if (hasComma) {
      try {
        const headers = parseDelimitedLine(line, ',');
        if (headerTimestampIndex(headers) >= 0) return 'csv';
      } catch { /* fall through */ }
    }
    return 'kv';
  }
  return 'kv';
}

export async function* parseGenericStream(filePath, ctx = {}) {
  let format = ctx.format;
  if (!['csv', 'tsv', 'kv'].includes(format)) {
    format = await detectGenericSubformat(filePath, ctx);
  }
  if (format === 'csv') yield* parseDelimited(filePath, ',', ctx);
  else if (format === 'tsv') yield* parseDelimited(filePath, '\t', ctx);
  else yield* parseKv(filePath, ctx);
}

export { TIMESTAMP_HEADERS, parseKvObject };
