import crypto from 'node:crypto';
import { db, verifyPassword } from './db.js';
import { SESSION_COOKIE_NAME, SESSION_TTL_MS } from './config.js';

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function createSession(userId, req) {
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = sha256Hex(rawToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket?.remoteAddress || '';
  const ua = String(req.headers['user-agent'] || '').slice(0, 240);

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, ip, user_agent, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(tokenHash, userId, ip, ua, expiresAt, now.toISOString());

  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now.toISOString(), userId);
  return { rawToken, expiresAt };
}

export function deleteSession(rawToken) {
  if (!rawToken) return;
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256Hex(rawToken));
}

export function setSessionCookie(res, rawToken) {
  res.cookie(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.COOKIE_SECURE === 'true',
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
}

export function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
}

export function sanitizeUser(row) {
  if (!row) return null;
  const usedRow = db
    .prepare('SELECT COALESCE(SUM(size_bytes), 0) as used FROM files WHERE owner_id = ?')
    .get(row.id);
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    status: row.status,
    quotaBytes: row.quota_bytes,
    usedBytes: usedRow ? Number(usedRow.used) : 0,
    avatarColor: row.avatar_color,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
  };
}

export function extractAuth(req) {
  // 1. Check X-API-Key header
  const apiKey = req.headers['x-api-key'];
  if (apiKey && typeof apiKey === 'string') {
    const keyHash = sha256Hex(apiKey.trim());
    const keyRow = db
      .prepare('SELECT * FROM api_keys WHERE key_hash = ? AND revoked = 0')
      .get(keyHash);
    if (keyRow) {
      const user = db.prepare('SELECT * FROM users WHERE id = ? AND status = ?').get(keyRow.user_id, 'active');
      if (user) {
        db.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').run(new Date().toISOString(), keyRow.id);
        let scopes = ['read'];
        try {
          scopes = JSON.parse(keyRow.scopes_json);
        } catch {
          scopes = ['read'];
        }
        return { user, authType: 'apikey', apiKeyId: keyRow.id, scopes };
      }
    }
    return null;
  }

  // 2. Check Authorization Bearer or Cookie
  let token = req.cookies?.[SESSION_COOKIE_NAME];
  const authHeader = req.headers.authorization;
  if (!token && authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  }
  if (!token) return null;

  const session = db
    .prepare('SELECT * FROM sessions WHERE token_hash = ?')
    .get(sha256Hex(token));
  if (!session) return null;

  if (new Date(session.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.token_hash);
    return null;
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ? AND status = ?').get(session.user_id, 'active');
  if (!user) return null;

  return { user, authType: 'session', rawToken: token, scopes: ['read', 'write', 'admin'] };
}

function getLocalOwner() {
  return (
    db.prepare(`SELECT * FROM users WHERE role = 'admin' AND status = 'active' ORDER BY created_at ASC LIMIT 1`).get() ||
    db.prepare(`SELECT * FROM users WHERE status = 'active' ORDER BY created_at ASC LIMIT 1`).get() ||
    db.prepare(`SELECT * FROM users ORDER BY created_at ASC LIMIT 1`).get() ||
    null
  );
}

export function requireAuth(req, res, next) {
  const ctx = extractAuth(req);
  if (ctx) {
    req.user = ctx.user;
    req.authType = ctx.authType;
    req.scopes = ctx.scopes;
    req.rawToken = ctx.rawToken;
    return next();
  }
  // Desktop mode: automatically use local owner account (no login required)
  const localUser = getLocalOwner();
  if (!localUser) {
    return res.status(500).json({ error: 'Local workspace user not initialized' });
  }
  req.user = localUser;
  req.authType = 'local';
  req.scopes = ['read', 'write', 'admin'];
  req.rawToken = null;
  next();
}

export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Authentication required' });
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: `Forbidden: requires ${roles.join(' or ')} role` });
    }
    next();
  };
}

// Simple in-memory login rate limiter
const loginAttempts = new Map();
export function checkLoginRateLimit(ip) {
  const now = Date.now();
  const windowMs = 5 * 60 * 1000;
  const entry = loginAttempts.get(ip) || { count: 0, firstAt: now };
  if (now - entry.firstAt > windowMs) {
    loginAttempts.set(ip, { count: 1, firstAt: now });
    return true;
  }
  if (entry.count >= 25) return false;
  entry.count += 1;
  loginAttempts.set(ip, entry);
  return true;
}

export function getClientIp(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket?.remoteAddress || '';
}

export { verifyPassword };
