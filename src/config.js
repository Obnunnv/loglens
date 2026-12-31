import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const ROOT_DIR = path.resolve(__dirname, '..');

function boolEnv(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}

function intEnv(value, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

export function loadConfig(overrides = {}) {
  const dataDir = path.resolve(overrides.dataDir || process.env.LOGLENS_DATA_DIR || path.join(ROOT_DIR, 'data'));
  const config = {
    appName: 'LogLens',
    version: '1.0.0',
    host: overrides.host || process.env.HOST || '127.0.0.1',
    port: intEnv(overrides.port ?? process.env.PORT, 3000),
    dataDir,
    dbPath: overrides.dbPath || process.env.LOGLENS_DB_PATH || path.join(dataDir, 'loglens.db'),
    uploadsDir: path.join(dataDir, 'uploads'),
    evidenceDir: path.join(dataDir, 'evidence'),
    reportsDir: path.join(dataDir, 'reports'),
    publicDir: path.join(ROOT_DIR, 'public'),
    samplesDir: path.join(ROOT_DIR, 'samples'),
    maxUploadBytes: intEnv(overrides.maxUploadMb ?? process.env.LOGLENS_MAX_UPLOAD_MB, 100) * 1024 * 1024,
    maxRecordBytes: intEnv(overrides.maxRecordKb ?? process.env.LOGLENS_MAX_RECORD_KB, 512) * 1024,
    authToken: overrides.authToken ?? process.env.LOGLENS_AUTH_TOKEN ?? '',
    autoSeed: boolEnv(overrides.autoSeed ?? process.env.LOGLENS_AUTO_SEED, true),
    now: overrides.now || process.env.LOGLENS_NOW || null,
    quiet: boolEnv(overrides.quiet ?? process.env.LOGLENS_QUIET, false),
  };
  return config;
}

export function ensureDirs(config) {
  // fs is imported lazily so config can be imported from browser-free scripts safely.
  return import('node:fs').then((fs) => {
    for (const dir of [config.dataDir, config.uploadsDir, config.evidenceDir, config.reportsDir]) {
      fs.mkdirSync(dir, { recursive: true });
    }
  });
}
