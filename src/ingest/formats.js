import fs from 'node:fs';
import { httpError } from '../util.js';
import { parseSyslogHeader, looksLikeAuthLine, parseLinuxStream } from './parsers/linux.js';
import { parseJsonStream } from './parsers/json.js';
import { parseWindowsXmlFile, parseWindowsEvtx } from './parsers/windows.js';
import { parseGenericStream, detectGenericSubformat } from './parsers/generic.js';

export const ALLOWED_EXTENSIONS = [
  '.log', '.txt', '.out', '.auth', '.syslog', '.json', '.jsonl', '.ndjson', '.csv', '.tsv', '.xml', '.evtx',
];

export const FORMAT_OPTIONS = [
  { id: 'auto', label: 'Auto-detect format' },
  { id: 'linux_auth', label: 'Linux authentication log' },
  { id: 'linux_syslog', label: 'Linux system log' },
  { id: 'windows_event', label: 'Windows event export (JSON / XML / EVTX)' },
  { id: 'json', label: 'JSON / JSONL log' },
  { id: 'generic_text', label: 'Generic structured text (CSV / TSV / key=value)' },
];

export const FORMAT_LABELS = {
  linux_auth: 'Linux auth log',
  linux_syslog: 'Linux syslog',
  windows_json: 'Windows event JSON',
  windows_jsonl: 'Windows event JSONL',
  windows_xml: 'Windows event XML',
  windows_evtx: 'Windows EVTX',
  json: 'JSON',
  jsonl: 'JSON Lines',
  csv: 'CSV structured text',
  tsv: 'TSV structured text',
  kv: 'Key=value structured text',
};

export const FORMAT_SOURCE_TYPES = {
  linux_auth: 'linux_auth',
  linux_syslog: 'linux_syslog',
  windows_json: 'windows_event',
  windows_jsonl: 'windows_event',
  windows_xml: 'windows_event',
  windows_evtx: 'windows_event',
  json: 'json',
  jsonl: 'json',
  csv: 'generic_text',
  tsv: 'generic_text',
  kv: 'generic_text',
};

const EVTX_MAGIC = Buffer.from('ElfFile\0', 'ascii');

export function extensionOf(filename) {
  const base = String(filename || '').toLowerCase();
  const idx = base.lastIndexOf('.');
  return idx >= 0 ? base.slice(idx) : '';
}

function hasWindowsJsonMarkers(text) {
  return /"(EventID|EventId|ProviderName|LogName|TimeCreated|EventRecordID|Channel)"\s*:/.test(text)
    && /"(EventID|EventId|Id|EventRecordID|TimeCreated|Properties|EventData|ProviderName|LogName)"\s*:/.test(text);
}

function looksLikeNdjson(text) {
  const t = text.trimStart();
  if (!t.startsWith('{')) return false;
  const nl = t.indexOf('\n');
  if (nl < 0) return false;
  const first = t.slice(0, nl).trim();
  if (!first.endsWith('}')) return false;
  const rest = t.slice(nl + 1).trimStart();
  return rest.startsWith('{') || rest.startsWith('[');
}

async function readSample(filePath, bytes = 65536) {
  const handle = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(bytes);
    const { bytesRead } = await handle.read(buf, 0, bytes, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

export async function sniffConcreteFormat(filePath, originalName, opts = {}) {
  const ext = extensionOf(originalName || filePath);
  const sampleBuf = await readSample(filePath, 65536);
  if (!sampleBuf.length) throw httpError(422, 'EMPTY_FILE', 'The uploaded file is empty.');
  if (sampleBuf.length >= 2 && sampleBuf[0] === 0xff && (sampleBuf[1] === 0xfe || sampleBuf[1] === 0xfd)) {
    throw httpError(422, 'UNSUPPORTED_ENCODING', 'UTF-16 encoded files are not supported. Re-export the log as UTF-8 text, JSON, or XML.');
  }
  const isEvtxMagic = sampleBuf.length >= EVTX_MAGIC.length && sampleBuf.subarray(0, EVTX_MAGIC.length).equals(EVTX_MAGIC);
  if (isEvtxMagic) return 'windows_evtx';
  if (ext === '.evtx') {
    throw httpError(422, 'INVALID_EVTX', 'File has a .evtx extension but does not start with a valid EVTX file header ("ElfFile").');
  }
  if (sampleBuf.includes(0)) {
    throw httpError(422, 'BINARY_FILE', 'File appears to be binary and is not a supported EVTX export. Upload UTF-8 text, JSON, XML, CSV, or EVTX logs.');
  }
  let text = sampleBuf.toString('utf8').replace(/^\uFEFF/, '');
  let controlCount = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c < 0x09) || (c > 0x0d && c < 0x20 && c !== 0x1b)) controlCount++;
  }
  if (text.length && controlCount / text.length > 0.02) {
    throw httpError(422, 'BINARY_FILE', 'File contains too many binary/control characters to be a supported text log.');
  }
  const trimmed = text.trimStart();

  if (ext === '.jsonl' || ext === '.ndjson') return hasWindowsJsonMarkers(text) ? 'windows_jsonl' : 'jsonl';
  if (ext === '.json') {
    if (looksLikeNdjson(text)) return hasWindowsJsonMarkers(text) ? 'windows_jsonl' : 'jsonl';
    return hasWindowsJsonMarkers(text) ? 'windows_json' : 'json';
  }
  if (ext === '.xml') {
    if (/<Event\b/.test(text)) return 'windows_xml';
    throw httpError(422, 'INVALID_XML_EXPORT', 'XML file does not contain Windows Event Log <Event> elements. Export events with Event Viewer ("Save Selected Events as XML") or "wevtutil qe <channel> /f:xml".');
  }
  if (ext === '.csv') return 'csv';
  if (ext === '.tsv') return 'tsv';

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    if (looksLikeNdjson(text) || ext === '.log' || ext === '.txt') {
      const firstLine = trimmed.split(/\r?\n/)[0].trim();
      if (firstLine.startsWith('{') && !trimmed.startsWith('[')) {
        try {
          JSON.parse(firstLine);
          return hasWindowsJsonMarkers(text) ? 'windows_jsonl' : 'jsonl';
        } catch { /* not JSONL; continue */ }
      }
    }
    return hasWindowsJsonMarkers(text) ? 'windows_json' : 'json';
  }

  const truncated = sampleBuf.length >= 65536;
  let lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (truncated && lines.length > 1) lines = lines.slice(0, -1);
  const sampleLines = lines.slice(0, 80);
  if (sampleLines.length) {
    let syslogParsed = 0;
    let authHits = 0;
    for (const line of sampleLines) {
      let ok = false;
      try { ok = Boolean(parseSyslogHeader(line, opts.nowMs ?? Date.now())); } catch { ok = false; }
      if (ok) {
        syslogParsed++;
        if (looksLikeAuthLine(line)) authHits++;
      }
    }
    const ratio = syslogParsed / sampleLines.length;
    if (ratio >= 0.5) {
      const nameHint = /(auth|secure)/i.test(originalName || '');
      if (nameHint && authHits >= 1) return 'linux_auth';
      if (authHits >= Math.max(1, Math.ceil(syslogParsed * 0.35))) return 'linux_auth';
      return 'linux_syslog';
    }
  }

  // Fall back to generic structured text: CSV/TSV with a timestamp header, else key=value.
  const sub = await detectGenericSubformat(filePath, opts);
  if (sub === 'csv' || sub === 'tsv') return sub;
  return 'kv';
}

export function resolveFormat(override, sniffed, originalName) {
  const fmt = override && override !== 'auto' ? String(override) : null;
  if (!fmt) return sniffed;
  if (fmt === 'linux_auth' || fmt === 'linux_syslog') return fmt;
  if (fmt === 'windows_event') {
    if (['windows_json', 'windows_jsonl', 'windows_xml', 'windows_evtx'].includes(sniffed)) return sniffed;
    const ext = extensionOf(originalName);
    if (ext === '.jsonl' || ext === '.ndjson') return 'windows_jsonl';
    if (ext === '.json') return 'windows_json';
    if (ext === '.xml') return 'windows_xml';
    if (ext === '.evtx') return 'windows_evtx';
    throw httpError(422, 'FORMAT_MISMATCH', 'The "Windows event export" override requires JSON, JSONL, XML, or EVTX content.');
  }
  if (fmt === 'json') return sniffed === 'jsonl' || sniffed === 'windows_jsonl' ? 'jsonl' : 'json';
  if (fmt === 'generic_text') {
    if (sniffed === 'csv' || sniffed === 'tsv' || sniffed === 'kv') return sniffed;
    return 'kv';
  }
  throw httpError(422, 'UNSUPPORTED_FORMAT', `Unsupported format override: ${fmt}`);
}

export async function validateUploadedFile(filePath, originalName, sizeBytes, config) {
  if (!originalName || !String(originalName).trim()) throw httpError(422, 'MISSING_FILENAME', 'A filename is required (send the X-Filename header).');
  const ext = extensionOf(originalName);
  if (!ALLOWED_EXTENSIONS.includes(ext)) {
    throw httpError(422, 'UNSUPPORTED_EXTENSION', `Unsupported file extension "${ext || '(none)'}". Allowed extensions: ${ALLOWED_EXTENSIONS.join(', ')}.`);
  }
  if (!sizeBytes) throw httpError(422, 'EMPTY_FILE', 'The uploaded file is empty.');
  if (sizeBytes > config.maxUploadBytes) {
    throw httpError(413, 'FILE_TOO_LARGE', `File exceeds the configured upload limit of ${Math.round(config.maxUploadBytes / (1024 * 1024))} MB.`);
  }
}

export async function* parseFile(filePath, format, ctx = {}) {
  switch (format) {
    case 'linux_auth':
      yield* parseLinuxStream(filePath, { ...ctx, mode: 'auth' });
      break;
    case 'linux_syslog':
      yield* parseLinuxStream(filePath, { ...ctx, mode: 'syslog' });
      break;
    case 'windows_xml':
      yield* parseWindowsXmlFile(filePath, ctx);
      break;
    case 'windows_evtx':
      yield* parseWindowsEvtx(filePath, ctx);
      break;
    case 'windows_json':
    case 'windows_jsonl':
      yield* parseJsonStream(filePath, { ...ctx, forceWindows: true });
      break;
    case 'json':
    case 'jsonl':
      yield* parseJsonStream(filePath, { ...ctx, forceGeneric: true });
      break;
    case 'csv':
    case 'tsv':
    case 'kv':
      yield* parseGenericStream(filePath, { ...ctx, format });
      break;
    default:
      throw httpError(422, 'UNSUPPORTED_FORMAT', `No parser available for format: ${format}`);
  }
}
