import fs from 'node:fs';
import readline from 'node:readline';
import { isPlainObject } from '../../util.js';
import { finalizeEvent, normalizeGenericRecord } from '../normalize.js';
import { looksLikeWindowsRecord, parseWindowsRecord } from './windows.js';

const WRAPPER_KEYS = ['events', 'Events', 'records', 'Records', 'logs', 'Logs', 'items', 'Items', 'data', 'Data'];

async function readSample(filePath, bytes = 65536) {
  const handle = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(bytes);
    const { bytesRead } = await handle.read(buf, 0, bytes, 0);
    return buf.subarray(0, bytesRead).toString('utf8').replace(/^\uFEFF/, '');
  } finally {
    await handle.close();
  }
}

async function* streamNdjson(filePath, { rawLimit = 8192 } = {}) {
  const input = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let lineNumber = 0;
  let first = true;
  try {
    for await (let line of rl) {
      lineNumber++;
      if (first) { line = line.replace(/^\uFEFF/, ''); first = false; }
      if (!line.trim()) continue;
      try {
        const value = JSON.parse(line);
        yield { value, raw: line, lineNumber };
      } catch (err) {
        yield { malformed: true, raw: line.length > rawLimit ? `${line.slice(0, rawLimit)}…` : line, error: `Invalid JSON on line ${lineNumber}: ${err.message}`, lineNumber };
      }
    }
  } finally {
    rl.close();
    input.destroy();
  }
}

function* unwrapParsed(parsed) {
  if (Array.isArray(parsed)) {
    for (let i = 0; i < parsed.length; i++) {
      const item = parsed[i];
      yield { value: item, raw: JSON.stringify(item), lineNumber: i + 1 };
    }
    return;
  }
  if (isPlainObject(parsed)) {
    for (const key of WRAPPER_KEYS) {
      if (Array.isArray(parsed[key])) {
        const arr = parsed[key];
        for (let i = 0; i < arr.length; i++) {
          const item = arr[i];
          yield { value: item, raw: JSON.stringify(item), lineNumber: i + 1 };
        }
        return;
      }
    }
    yield { value: parsed, raw: JSON.stringify(parsed), lineNumber: 1 };
    return;
  }
  yield { value: parsed, raw: JSON.stringify(parsed), lineNumber: 1 };
}

/**
 * Stream JSON records from NDJSON/JSONL, a top-level JSON array, a wrapper object with a records array,
 * or a single JSON object. Malformed lines/records are yielded as malformed items rather than dropped.
 */
export async function* streamJsonRecords(filePath, ctx = {}) {
  const sample = await readSample(filePath);
  const trimmed = sample.trimStart();
  const ext = (ctx.originalName || filePath || '').toLowerCase();
  const forceNdjson = ext.endsWith('.jsonl') || ext.endsWith('.ndjson');
  let ndjson = forceNdjson;
  if (!trimmed) return;
  if (!ndjson && trimmed.startsWith('{')) {
    const nl = trimmed.indexOf('\n');
    if (nl >= 0) {
      const rest = trimmed.slice(nl + 1).trimStart();
      if (rest.startsWith('{') || rest.startsWith('[')) ndjson = true;
    }
  }
  if (!ndjson && !trimmed.startsWith('[') && !trimmed.startsWith('{')) ndjson = true;

  if (ndjson) {
    yield* streamNdjson(filePath, ctx);
    return;
  }

  // Whole-document JSON (array, wrapper object, or single object). File size is bounded by the upload limit.
  let text;
  try {
    text = (await fs.promises.readFile(filePath, 'utf8')).replace(/^\uFEFF/, '');
  } catch (err) {
    yield { malformed: true, raw: '', error: `Unable to read JSON file: ${err.message}`, lineNumber: 1 };
    return;
  }
  try {
    const parsed = JSON.parse(text);
    yield* unwrapParsed(parsed);
  } catch (err) {
    // Recovery path: if most non-empty lines are independently valid JSON values, treat the file as NDJSON.
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    let valid = 0;
    for (const line of lines.slice(0, 50)) {
      try { JSON.parse(line); valid++; } catch { /* ignore */ }
    }
    if (lines.length > 1 && valid >= Math.ceil(Math.min(lines.length, 50) * 0.5)) {
      yield* streamNdjson(filePath, ctx);
      return;
    }
    yield { malformed: true, raw: text.slice(0, 8192), error: `Invalid JSON document: ${err.message}`, lineNumber: 1 };
  }
}

export async function* parseJsonStream(filePath, ctx = {}) {
  const nowMs = ctx.nowMs ?? Date.now();
  for await (const rec of streamJsonRecords(filePath, ctx)) {
    if (rec.malformed) { yield rec; continue; }
    try {
      if (!isPlainObject(rec.value)) throw new Error('Expected a JSON object record.');
      let event;
      if (!ctx.forceGeneric && (ctx.forceWindows || looksLikeWindowsRecord(rec.value))) {
        event = parseWindowsRecord(rec.value, { nowMs });
      } else {
        event = normalizeGenericRecord(rec.value, { sourceType: 'json', nowMs });
      }
      yield { event, raw: rec.raw, lineNumber: rec.lineNumber };
    } catch (err) {
      const raw = typeof rec.raw === 'string' ? rec.raw : JSON.stringify(rec.value);
      yield { malformed: true, raw: raw.length > 8192 ? `${raw.slice(0, 8192)}…` : raw, error: err.message, lineNumber: rec.lineNumber };
    }
  }
}

export { WRAPPER_KEYS };
