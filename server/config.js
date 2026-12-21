import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

// Load .env without overriding env vars passed by desktop launcher / shell
const envPath = path.join(ROOT_DIR, '.env');
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined && val !== '') {
      process.env[key] = val;
    }
  }
}

export const DATA_DIR = path.resolve(process.env.VAULTOS_DATA_DIR || path.join(ROOT_DIR, 'data'));
export const STORAGE_DIR = path.join(DATA_DIR, 'storage');
export const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
export const TMP_DIR = path.join(DATA_DIR, 'tmp');
export const DB_PATH = path.join(DATA_DIR, 'vaultos.db');
export const DIST_DIR = path.join(ROOT_DIR, 'dist');

export const PORT = Number(process.env.PORT || 4000);
export const HOST = process.env.HOST || '127.0.0.1';

for (const dir of [DATA_DIR, STORAGE_DIR, BACKUPS_DIR, TMP_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

function loadOrCreateKey(envName, fileName, bytes = 32) {
  if (process.env[envName] && process.env[envName].length >= 16) {
    return crypto.createHash('sha256').update(process.env[envName]).digest();
  }
  const keyPath = path.join(DATA_DIR, fileName);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, 'utf8').trim();
    const buf = Buffer.from(raw, 'hex');
    if (buf.length === bytes) return buf;
  }
  const buf = crypto.randomBytes(bytes);
  fs.writeFileSync(keyPath, buf.toString('hex'), { mode: 0o600 });
  return buf;
}

export const MASTER_KEY = loadOrCreateKey('VAULTOS_MASTER_KEY', '.master.key', 32);
export const LICENSE_SECRET = process.env.VAULTOS_LICENSE_SECRET || 'vaultos-commercial-signing-secret-v1-change-in-prod';
export const SESSION_COOKIE_NAME = 'vaultos_session';
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export const APP_VERSION = '1.0.0';
