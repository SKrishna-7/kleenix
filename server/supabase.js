import os from 'node:os';
import { APP_VERSION } from './config.js';
import { getSetting, setSetting } from './db.js';

// Pre-bake your Supabase project values in .env (or enter them in the app setup screen).
export function getSupabaseConfig() {
  const url = String(process.env.SUPABASE_URL || getSetting('supabase_url', '') || '')
    .trim()
    .replace(/\/+$/, '');
  const anonKey = String(process.env.SUPABASE_ANON_KEY || getSetting('supabase_anon_key', '') || '').trim();
  return {
    url,
    anonKey,
    configured: Boolean(url && anonKey && /^https?:\/\//.test(url)),
  };
}

export function saveSupabaseConfig({ url, anonKey }) {
  const cleanUrl = String(url || '').trim().replace(/\/+$/, '');
  const cleanKey = String(anonKey || '').trim();
  if (!/^https:\/\/.+/.test(cleanUrl)) {
    throw new Error('Supabase URL must start with https:// (e.g. https://xxxx.supabase.co)');
  }
  if (cleanKey.length < 20) {
    throw new Error('Please paste your valid Supabase Anon Public Key.');
  }
  setSetting('supabase_url', cleanUrl);
  setSetting('supabase_anon_key', cleanKey);
  return getSupabaseConfig();
}

export function getVerifiedAccount() {
  const email = getSetting('verified_email', '');
  const userId = getSetting('verified_user_id', '');
  const verifiedAt = getSetting('verified_at', '');
  return {
    verified: Boolean(email),
    email: email || null,
    userId: userId || null,
    verifiedAt: verifiedAt || null,
  };
}

export function clearVerifiedAccount() {
  setSetting('verified_email', '');
  setSetting('verified_user_id', '');
  setSetting('verified_at', '');
  setSetting('supabase_access_token', '');
  setSetting('supabase_refresh_token', '');
}

async function supabaseFetch(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function buildAnonHeaders(anonKey) {
  const headers = {
    apikey: anonKey,
    'Content-Type': 'application/json',
  };
  // New sb_publishable_* keys use apikey header; legacy anon JWTs also work with Bearer
  if (String(anonKey || '').startsWith('eyJ')) {
    headers.Authorization = `Bearer ${anonKey}`;
  }
  return headers;
}

export async function sendEmailOtp(rawEmail) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) {
    throw new Error('Supabase is not configured yet. Add your Project URL and Anon Key first.');
  }
  const email = String(rawEmail || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('Please enter a valid email address.');
  }

  const resp = await supabaseFetch(`${cfg.url}/auth/v1/otp`, {
    method: 'POST',
    headers: buildAnonHeaders(cfg.anonKey),
    body: JSON.stringify({
      email,
      create_user: true,
    }),
  });

  if (!resp.ok) {
    const errBody = await resp.json().catch(() => ({}));
    throw new Error(errBody.msg || errBody.error_description || errBody.message || `Failed to send code (HTTP ${resp.status})`);
  }

  return { ok: true, email };
}

export async function verifyEmailOtp({ email: rawEmail, token: rawToken }) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) {
    throw new Error('Supabase is not configured yet.');
  }
  const email = String(rawEmail || '').trim().toLowerCase();
  const token = String(rawToken || '').trim().replace(/\s+/g, '');
  if (!email || !token) {
    throw new Error('Email and 6-digit verification code are required.');
  }

  const resp = await supabaseFetch(`${cfg.url}/auth/v1/verify`, {
    method: 'POST',
    headers: buildAnonHeaders(cfg.anonKey),
    body: JSON.stringify({
      email,
      token,
      type: 'email',
    }),
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.msg || data.error_description || data.message || 'Invalid or expired verification code.');
  }

  const user = data.user || {};
  const verifiedAt = new Date().toISOString();

  setSetting('verified_email', user.email || email);
  setSetting('verified_user_id', user.id || '');
  setSetting('verified_at', verifiedAt);
  if (data.access_token) setSetting('supabase_access_token', data.access_token);
  if (data.refresh_token) setSetting('supabase_refresh_token', data.refresh_token);

  // Best-effort user tracking row in public.kleenix_users (strict owner-only RLS)
  if (data.access_token && user.id) {
    try {
      await supabaseFetch(`${cfg.url}/rest/v1/kleenix_users?on_conflict=email`, {
        method: 'POST',
        headers: {
          apikey: cfg.anonKey,
          Authorization: `Bearer ${data.access_token}`,
          'Content-Type': 'application/json',
          Prefer: 'resolution=merge-duplicates,return=minimal',
        },
        body: JSON.stringify({
          user_id: user.id,
          email: (user.email || email).toLowerCase(),
          hostname: os.hostname(),
          platform: `${os.platform()}-${os.arch()}`,
          app_version: APP_VERSION,
          last_seen_at: verifiedAt,
        }),
      });
    } catch {
      // Non-fatal: Auth user is still recorded inside Supabase Auth -> Users
    }
  }

  return {
    verified: true,
    email: user.email || email,
    userId: user.id || null,
    verifiedAt,
  };
}

const UPDATE_CACHE_TTL_MS = 30 * 60 * 1000;
let cachedUpdateResult = null;
let cachedUpdateAt = 0;

export function compareVersions(a, b) {
  const parse = (v) =>
    String(v || '')
      .trim()
      .replace(/^[vV]/, '')
      .split('-')[0]
      .split('.')
      .map((part) => {
        const n = Number.parseInt(part, 10);
        return Number.isFinite(n) && n >= 0 ? n : 0;
      });
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

export async function checkForAppUpdate({ force = false } = {}) {
  const now = Date.now();
  if (!force && cachedUpdateResult && now - cachedUpdateAt < UPDATE_CACHE_TTL_MS) {
    return cachedUpdateResult;
  }

  const checkedAt = new Date(now).toISOString();
  const base = {
    currentVersion: APP_VERSION,
    latestVersion: APP_VERSION,
    updateAvailable: false,
    downloadUrl: null,
    notes: null,
    required: false,
    updatedAt: null,
    checkedAt,
  };

  const cfg = getSupabaseConfig();
  if (!cfg.configured) {
    return { ...base, configured: false };
  }

  try {
    const endpoint =
      `${cfg.url}/rest/v1/app_updates` +
      '?select=latest_version,download_url,notes,required,updated_at&id=eq.1&limit=1';
    const resp = await supabaseFetch(endpoint, {
      method: 'GET',
      headers: buildAnonHeaders(cfg.anonKey),
    });

    if (!resp.ok) {
      return { ...base, error: `Update check unavailable (HTTP ${resp.status})` };
    }

    const rows = await resp.json().catch(() => []);
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row) {
      cachedUpdateResult = base;
      cachedUpdateAt = now;
      return base;
    }

    const latestVersion = String(row.latest_version || APP_VERSION).trim().replace(/^[vV]/, '');
    const rawUrl = String(row.download_url || '').trim();
    const downloadUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : null;
    const notes = row.notes ? String(row.notes).trim() : null;
    const required = Boolean(row.required);
    const updateAvailable = compareVersions(latestVersion, APP_VERSION) > 0;

    const result = {
      currentVersion: APP_VERSION,
      latestVersion,
      updateAvailable,
      downloadUrl,
      notes,
      required,
      updatedAt: row.updated_at || null,
      checkedAt,
    };
    cachedUpdateResult = result;
    cachedUpdateAt = now;
    return result;
  } catch (err) {
    return { ...base, error: err?.message || 'Unable to reach update server' };
  }
}

