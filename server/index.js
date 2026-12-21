import express from 'express';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import archiver from 'archiver';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  PORT, HOST, TMP_DIR, BACKUPS_DIR, STORAGE_DIR, DIST_DIR, APP_VERSION, DB_PATH,
} from './config.js';
import {
  db, initDatabase, hashPassword, verifyPassword, getSetting, setSetting, logAudit,
} from './db.js';
import {
  createSession, deleteSession, setSessionCookie, clearSessionCookie,
  sanitizeUser, requireAuth, requireRole, checkLoginRateLimit, getClientIp, sha256Hex, extractAuth,
} from './auth.js';
import {
  classifyCategory, guessMimeType, writeFileBlobFromTemp, readFileBlobBuffer,
  removeBlobIfUnreferenced, getStorageStats,
} from './storage.js';
import { telemetry } from './telemetry.js';
import { PLANS, getPlan, generateLicenseKey, verifyLicenseKey } from './license.js';
import { dispatchWebhookEvent, sendSingleWebhook } from './webhooks.js';
import { scanner, initScannerTables, isProtectedPath, isSafeReadablePath } from './scanner.js';
import { cleaner } from './cleaner.js';
import {
  initInnovationTables,
  recordDiskSnapshotFromLatestScan,
  getTimeMachineReport,
  getAiModelsReport,
  scanProjectGraveyard,
  getLastGraveyardScan,
  cleanProjectArtifacts,
  getBoostCandidates,
  getHealthScore,
  quickSearch,
} from './innovations.js';
import {
  getSupabaseConfig,
  saveSupabaseConfig,
  getVerifiedAccount,
  clearVerifiedAccount,
  sendEmailOtp,
  verifyEmailOtp,
  checkForAppUpdate,
} from './supabase.js';

initDatabase();
initScannerTables();
initInnovationTables();
scanner.onScanComplete = () => recordDiskSnapshotFromLatestScan();
telemetry.start(getSetting('telemetry_interval_ms', 2000));

const app = express();
app.disable('x-powered-by');
app.use(cookieParser());
app.use(express.json({ limit: '5mb' }));

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Multer temporary disk upload handler
const upload = multer({
  dest: TMP_DIR,
  limits: {
    fileSize: Math.max(10, Number(getSetting('max_upload_mb', 1024))) * 1024 * 1024,
  },
});

function formatFileRow(row) {
  let tags = [];
  try {
    tags = JSON.parse(row.tags_json || '[]');
  } catch {
    tags = [];
  }
  const owner = row.owner_name ? { name: row.owner_name, email: row.owner_email, avatarColor: row.owner_color } : undefined;
  return {
    id: row.id,
    name: row.name,
    folderId: row.folder_id,
    ownerId: row.owner_id,
    owner,
    mimeType: row.mime_type,
    category: row.category,
    sizeBytes: Number(row.size_bytes),
    sha256: row.sha256,
    encrypted: Boolean(row.encrypted),
    starred: Boolean(row.starred),
    tags,
    description: row.description || '',
    version: Number(row.version),
    downloadCount: Number(row.download_count),
    isDeleted: Boolean(row.is_deleted),
    deletedAt: row.deleted_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function sendBufferWithRange(req, res, buf, mimeType, fileName, { download = false } = {}) {
  const safeName = encodeURIComponent(fileName).replace(/['()]/g, escape);
  res.setHeader('Content-Type', mimeType || 'application/octet-stream');
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader(
    'Content-Disposition',
    `${download ? 'attachment' : 'inline'}; filename="${fileName.replace(/["\\\r\n]/g, '_')}"; filename*=UTF-8''${safeName}`
  );
  const range = req.headers.range;
  if (range) {
    const match = /bytes=(\d*)-(\d*)/.exec(range);
    if (match) {
      const total = buf.length;
      const start = match[1] ? parseInt(match[1], 10) : 0;
      const end = match[2] ? Math.min(parseInt(match[2], 10), total - 1) : total - 1;
      if (start >= total || start > end) {
        res.status(416).setHeader('Content-Range', `bytes */${total}`).end();
        return;
      }
      res.status(206);
      res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
      res.setHeader('Content-Length', end - start + 1);
      res.end(buf.subarray(start, end + 1));
      return;
    }
  }
  res.setHeader('Content-Length', buf.length);
  res.end(buf);
}

// ======================= HEALTH =======================
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    version: APP_VERSION,
    uptimeSec: Math.round(process.uptime()),
    gpuAvailable: Boolean(telemetry.latest?.gpu?.available),
    timestamp: new Date().toISOString(),
  });
});

// ======================= AUTH =======================
app.post('/api/auth/login', (req, res) => {
  const ip = getClientIp(req);
  if (!checkLoginRateLimit(ip)) {
    return res.status(429).json({ error: 'Too many login attempts. Please try again later.' });
  }
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }
  const user = db.prepare('SELECT * FROM users WHERE lower(email) = lower(?)').get(String(email).trim());
  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  if (user.status !== 'active') {
    return res.status(403).json({ error: 'Account is suspended. Contact your administrator.' });
  }
  const { rawToken, expiresAt } = createSession(user.id, req);
  setSessionCookie(res, rawToken);
  logAudit({ actorId: user.id, actorEmail: user.email, action: 'auth.login', resourceType: 'user', resourceId: user.id, resourceName: user.email, ip });
  res.json({ user: sanitizeUser(user), token: rawToken, expiresAt });
});

app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || String(password).length < 8) {
    return res.status(400).json({ error: 'Name, valid email, and password (min 8 chars) are required' });
  }
  const currentPlan = getPlan(getSetting('plan', 'pro'));
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  if (userCount >= currentPlan.maxUsers) {
    return res.status(403).json({ error: `Seat limit (${currentPlan.maxUsers}) reached for ${currentPlan.name} plan.` });
  }
  const existing = db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').get(String(email).trim());
  if (existing) {
    return res.status(409).json({ error: 'An account with this email already exists' });
  }
  const colors = ['#4F46E5', '#0EA5E9', '#10B981', '#8B5CF6', '#F59E0B', '#EC4899'];
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const normalizedEmail = String(email).trim().toLowerCase();
  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, status, quota_bytes, avatar_color, created_at)
     VALUES (?, ?, ?, ?, 'editor', 'active', ?, ?, ?)`
  ).run(id, normalizedEmail, String(name).trim().slice(0, 80), hashPassword(password), 25 * 1024 ** 3, colors[userCount % colors.length], now);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  const { rawToken, expiresAt } = createSession(user.id, req);
  setSessionCookie(res, rawToken);
  logAudit({ actorId: user.id, actorEmail: user.email, action: 'auth.register', resourceType: 'user', resourceId: user.id, resourceName: user.email, ip: getClientIp(req) });
  res.status(201).json({ user: sanitizeUser(user), token: rawToken, expiresAt });
});

app.post('/api/auth/logout', (req, res) => {
  const ctx = extractAuth(req);
  if (ctx?.rawToken) deleteSession(ctx.rawToken);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  const planId = getSetting('plan', 'pro');
  res.json({
    user: sanitizeUser(req.user),
    workspaceName: getSetting('workspace_name', 'Kleenix Linux Node'),
    plan: getPlan(planId),
    encryptionDefault: Boolean(getSetting('encryption_default', true)),
  });
});

app.post('/api/auth/password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!currentPassword || !newPassword || String(newPassword).length < 8) {
    return res.status(400).json({ error: 'Current password and new password (min 8 chars) required' });
  }
  if (!verifyPassword(currentPassword, req.user.password_hash)) {
    return res.status(400).json({ error: 'Current password is incorrect' });
  }
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), req.user.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'auth.password_changed', resourceType: 'user', resourceId: req.user.id, ip: getClientIp(req) });
  res.json({ ok: true });
});

// ======================= TELEMETRY =======================
app.get('/api/telemetry/current', requireAuth, (req, res) => {
  res.json({
    latest: telemetry.latest,
    history: telemetry.history,
  });
});

app.get('/api/telemetry/stream', requireAuth, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  telemetry.addClient(res);
});

app.get('/api/telemetry/history', requireAuth, (req, res) => {
  const hours = Math.min(24, Math.max(1, Number(req.query.hours) || 1));
  const since = Date.now() - hours * 3600 * 1000;
  const rows = db
    .prepare('SELECT * FROM metrics_history WHERE ts >= ? ORDER BY ts ASC LIMIT 360')
    .all(since);
  res.json({
    points: rows.map((r) => ({
      ts: r.ts,
      label: new Date(r.ts).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' }),
      ramPercent: r.ram_percent,
      ramUsedGB: Number(((r.ram_used_bytes || 0) / 1024 ** 3).toFixed(2)),
      cpuPercent: r.cpu_percent,
      gpuPercent: r.gpu_percent,
      gpuVramPercent: r.gpu_vram_percent,
      gpuTemp: r.gpu_temp,
      diskPercent: r.disk_percent,
      diskReadMBs: Number(((r.disk_read_bps || 0) / 1024 ** 2).toFixed(2)),
      diskWriteMBs: Number(((r.disk_write_bps || 0) / 1024 ** 2).toFixed(2)),
      netRxKBs: Number(((r.net_rx_bps || 0) / 1024).toFixed(1)),
      netTxKBs: Number(((r.net_tx_bps || 0) / 1024).toFixed(1)),
    })),
  });
});

const PROTECTED_PROC_NAMES = new Set([
  'systemd', 'init', 'kthreadd', 'dbus-daemon', 'Xorg', 'Xwayland',
  'gdm', 'gdm-x-session', 'gdm-wayland-session', 'NetworkManager', 'sshd',
]);

app.post('/api/telemetry/process/kill', requireAuth, requireRole('admin'), async (req, res) => {
  const pid = Number(req.body?.pid);
  const sigType = req.body?.signal === 'KILL' ? 'SIGKILL' : 'SIGTERM';

  if (!Number.isInteger(pid) || pid <= 1) {
    return res.status(400).json({ error: 'Invalid or protected PID (cannot stop PID ≤ 1).' });
  }
  if (pid === process.pid || pid === process.ppid) {
    return res.status(403).json({ error: 'Cannot terminate Kleenix itself from inside the app.' });
  }

  let procName = `PID ${pid}`;
  try {
    const out = execFileSync('ps', ['-p', String(pid), '-o', 'comm='], { encoding: 'utf8', timeout: 1500 }).trim();
    if (out) procName = out;
  } catch {
    return res.status(404).json({ error: `Process ${pid} is no longer running.` });
  }

  if (PROTECTED_PROC_NAMES.has(procName)) {
    return res.status(403).json({ error: `Critical Linux system process "${procName}" is protected.` });
  }

  try {
    process.kill(pid, sigType);
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: sigType === 'SIGKILL' ? 'process.force_kill' : 'process.end_task',
      resourceType: 'process',
      resourceId: String(pid),
      resourceName: procName,
      details: { signal: sigType },
      ip: getClientIp(req),
    });
    // Refresh telemetry immediately so the table updates fast
    setTimeout(() => {
      telemetry.lastSlowPollTs = 0;
      telemetry.poll().catch(() => {});
    }, 350);
    res.json({ ok: true, pid, command: procName, signal: sigType });
  } catch (err) {
    if (err.code === 'ESRCH') {
      return res.status(404).json({ error: `Process ${pid} already exited.` });
    }
    if (err.code === 'EPERM') {
      return res.status(403).json({ error: `Permission denied to stop "${procName}" (PID ${pid}). Owned by another user/root.` });
    }
    res.status(500).json({ error: err.message });
  }
});

// ======================= DASHBOARD SUMMARY =======================
app.get('/api/dashboard', requireAuth, (req, res) => {
  const storageStats = getStorageStats();
  const activeAlerts = db.prepare(`SELECT * FROM alerts WHERE status = 'active' ORDER BY triggered_at DESC LIMIT 5`).all();
  const recentLogs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 8').all();
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  const plan = getPlan(getSetting('plan', 'pro'));
  const recentFiles = db
    .prepare(
      `SELECT f.*, u.name as owner_name, u.email as owner_email, u.avatar_color as owner_color
       FROM files f LEFT JOIN users u ON u.id = f.owner_id
       WHERE f.is_deleted = 0 ORDER BY f.updated_at DESC LIMIT 6`
    )
    .all()
    .map(formatFileRow);

  res.json({
    telemetry: telemetry.latest,
    history: telemetry.history.slice(-30),
    storage: storageStats,
    userCount,
    plan,
    licenseInfo: getSetting('license_info', null),
    activeAlerts,
    recentLogs: recentLogs.map((l) => ({
      id: l.id,
      actorEmail: l.actor_email,
      action: l.action,
      resourceType: l.resource_type,
      resourceName: l.resource_name,
      createdAt: l.created_at,
    })),
    recentFiles,
    healthScore: getHealthScore(),
  });
});

// ======================= FOLDERS =======================
app.get('/api/folders', requireAuth, (req, res) => {
  const rows = db
    .prepare(
      `SELECT fo.*,
         (SELECT COUNT(*) FROM files fi WHERE fi.folder_id = fo.id AND fi.is_deleted = 0) as file_count,
         (SELECT COALESCE(SUM(size_bytes), 0) FROM files fi WHERE fi.folder_id = fo.id AND fi.is_deleted = 0) as total_bytes
       FROM folders fo WHERE fo.is_deleted = 0 ORDER BY fo.name ASC`
    )
    .all();
  res.json({
    folders: rows.map((r) => ({
      id: r.id,
      name: r.name,
      parentId: r.parent_id,
      ownerId: r.owner_id,
      color: r.color,
      fileCount: Number(r.file_count),
      totalBytes: Number(r.total_bytes),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    })),
  });
});

app.post('/api/folders', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const { name, parentId = null, color = '#4F46E5' } = req.body || {};
  const cleanName = String(name || '').trim().replace(/[\/\\]/g, '').slice(0, 80);
  if (!cleanName) return res.status(400).json({ error: 'Folder name is required' });
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO folders (id, name, parent_id, owner_id, color, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, cleanName, parentId || null, req.user.id, color, now, now);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'folder.create', resourceType: 'folder', resourceId: id, resourceName: cleanName, ip: getClientIp(req) });
  res.status(201).json({ id, name: cleanName, parentId: parentId || null, color, fileCount: 0, totalBytes: 0, createdAt: now, updatedAt: now });
});

app.patch('/api/folders/:id', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const folder = db.prepare('SELECT * FROM folders WHERE id = ? AND is_deleted = 0').get(req.params.id);
  if (!folder) return res.status(404).json({ error: 'Folder not found' });
  const cleanName = req.body.name !== undefined ? String(req.body.name).trim().replace(/[\/\\]/g, '').slice(0, 80) : folder.name;
  const color = req.body.color || folder.color;
  const now = new Date().toISOString();
  db.prepare('UPDATE folders SET name = ?, color = ?, updated_at = ? WHERE id = ?').run(cleanName, color, now, folder.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'folder.rename', resourceType: 'folder', resourceId: folder.id, resourceName: cleanName, ip: getClientIp(req) });
  res.json({ ok: true, id: folder.id, name: cleanName, color });
});

app.delete('/api/folders/:id', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const folder = db.prepare('SELECT * FROM folders WHERE id = ?').get(req.params.id);
  if (!folder) return res.status(404).json({ error: 'Folder not found' });
  const now = new Date().toISOString();
  db.prepare('UPDATE files SET is_deleted = 1, deleted_at = ? WHERE folder_id = ?').run(now, folder.id);
  db.prepare('DELETE FROM folders WHERE id = ?').run(folder.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'folder.delete', resourceType: 'folder', resourceId: folder.id, resourceName: folder.name, ip: getClientIp(req) });
  res.json({ ok: true });
});

// ======================= FILES =======================
app.get('/api/files', requireAuth, (req, res) => {
  const {
    folderId, search, category, starred, encrypted, trash, sort = 'updated_at', order = 'desc',
  } = req.query;

  const where = [];
  const params = [];

  if (trash === 'true') {
    where.push('f.is_deleted = 1');
  } else {
    where.push('f.is_deleted = 0');
    if (folderId === 'root') {
      where.push('f.folder_id IS NULL');
    } else if (folderId && folderId !== 'all') {
      where.push('f.folder_id = ?');
      params.push(folderId);
    }
  }

  if (category && category !== 'all') {
    where.push('f.category = ?');
    params.push(category);
  }
  if (starred === 'true') where.push('f.starred = 1');
  if (encrypted === 'true') where.push('f.encrypted = 1');
  if (search && String(search).trim()) {
    const q = `%${String(search).trim()}%`;
    where.push('(f.name LIKE ? OR f.tags_json LIKE ? OR f.description LIKE ?)');
    params.push(q, q, q);
  }

  const sortMap = {
    name: 'f.name',
    size: 'f.size_bytes',
    updated_at: 'f.updated_at',
    created_at: 'f.created_at',
    category: 'f.category',
  };
  const col = sortMap[sort] || 'f.updated_at';
  const dir = order === 'asc' ? 'ASC' : 'DESC';

  const rows = db
    .prepare(
      `SELECT f.*, u.name as owner_name, u.email as owner_email, u.avatar_color as owner_color
       FROM files f
       LEFT JOIN users u ON u.id = f.owner_id
       WHERE ${where.join(' AND ')}
       ORDER BY ${col} ${dir}`
    )
    .all(...params);

  res.json({
    files: rows.map(formatFileRow),
    stats: getStorageStats(),
  });
});

app.post('/api/files/upload', requireAuth, requireRole('admin', 'editor'), upload.array('files', 30), (req, res) => {
  const uploaded = req.files || [];
  if (uploaded.length === 0) {
    return res.status(400).json({ error: 'No files provided' });
  }
  const folderId = req.body.folderId && req.body.folderId !== 'root' && req.body.folderId !== 'all' ? req.body.folderId : null;
  const encrypt = req.body.encrypt !== undefined
    ? req.body.encrypt === 'true' || req.body.encrypt === true
    : Boolean(getSetting('encryption_default', true));

  const userUsed = db.prepare('SELECT COALESCE(SUM(size_bytes), 0) as used FROM files WHERE owner_id = ?').get(req.user.id).used;
  const incomingTotal = uploaded.reduce((a, f) => a + f.size, 0);
  if (Number(userUsed) + incomingTotal > req.user.quota_bytes) {
    for (const f of uploaded) {
      try { fs.unlinkSync(f.path); } catch { /* ignore */ }
    }
    return res.status(413).json({ error: 'Upload exceeds your assigned storage quota.' });
  }

  const created = [];
  const now = new Date().toISOString();

  for (const f of uploaded) {
    const cleanName = path.basename(f.originalname || 'file').replace(/[\r\n]/g, '').slice(0, 180);
    const mimeType = guessMimeType(cleanName, f.mimetype);
    const category = classifyCategory(mimeType, cleanName);
    const blob = writeFileBlobFromTemp(f.path, { encrypt });

    // Check if same filename exists in same folder -> create new version!
    const existing = folderId
      ? db.prepare('SELECT * FROM files WHERE name = ? AND folder_id = ? AND is_deleted = 0').get(cleanName, folderId)
      : db.prepare('SELECT * FROM files WHERE name = ? AND folder_id IS NULL AND is_deleted = 0').get(cleanName);

    if (existing) {
      db.prepare(
        `INSERT INTO file_versions (id, file_id, version, size_bytes, storage_key, sha256, encrypted, encryption_iv, encryption_tag, uploaded_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        crypto.randomUUID(),
        existing.id,
        existing.version,
        existing.size_bytes,
        existing.storage_key,
        existing.sha256,
        existing.encrypted,
        existing.encryption_iv,
        existing.encryption_tag,
        existing.owner_id,
        existing.updated_at
      );

      const newVer = existing.version + 1;
      db.prepare(
        `UPDATE files SET mime_type = ?, category = ?, size_bytes = ?, storage_key = ?, sha256 = ?, encrypted = ?, encryption_iv = ?, encryption_tag = ?, version = ?, updated_at = ?
         WHERE id = ?`
      ).run(mimeType, category, blob.sizeBytes, blob.storageKey, blob.sha256, blob.encrypted, blob.iv, blob.tag, newVer, now, existing.id);

      const row = db.prepare('SELECT * FROM files WHERE id = ?').get(existing.id);
      created.push(formatFileRow(row));
      logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.version_upload', resourceType: 'file', resourceId: existing.id, resourceName: cleanName, details: { version: newVer, sizeBytes: blob.sizeBytes, encrypted: Boolean(blob.encrypted) }, ip: getClientIp(req) });
      dispatchWebhookEvent('file.upload', { id: existing.id, name: cleanName, version: newVer, sizeBytes: blob.sizeBytes }).catch(() => {});
    } else {
      const id = crypto.randomUUID();
      db.prepare(
        `INSERT INTO files (id, name, folder_id, owner_id, mime_type, category, size_bytes, storage_key, sha256, encrypted, encryption_iv, encryption_tag, starred, tags_json, description, version, download_count, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '[]', '', 1, 0, ?, ?)`
      ).run(id, cleanName, folderId, req.user.id, mimeType, category, blob.sizeBytes, blob.storageKey, blob.sha256, blob.encrypted, blob.iv, blob.tag, now, now);

      const row = db.prepare('SELECT * FROM files WHERE id = ?').get(id);
      created.push(formatFileRow(row));
      logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.upload', resourceType: 'file', resourceId: id, resourceName: cleanName, details: { sizeBytes: blob.sizeBytes, encrypted: Boolean(blob.encrypted) }, ip: getClientIp(req) });
      dispatchWebhookEvent('file.upload', { id, name: cleanName, version: 1, sizeBytes: blob.sizeBytes }).catch(() => {});
    }
  }

  res.status(201).json({ files: created });
});

app.get('/api/files/:id', requireAuth, (req, res) => {
  const row = db
    .prepare(
      `SELECT f.*, u.name as owner_name, u.email as owner_email, u.avatar_color as owner_color
       FROM files f LEFT JOIN users u ON u.id = f.owner_id WHERE f.id = ?`
    )
    .get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  const versions = db
    .prepare('SELECT * FROM file_versions WHERE file_id = ? ORDER BY version DESC')
    .all(row.id)
    .map((v) => ({
      id: v.id,
      version: v.version,
      sizeBytes: Number(v.size_bytes),
      sha256: v.sha256,
      encrypted: Boolean(v.encrypted),
      createdAt: v.created_at,
    }));
  const shares = db
    .prepare('SELECT id, token, allow_download, max_downloads, download_count, view_count, expires_at, revoked, password_hash, created_at FROM shares WHERE file_id = ? ORDER BY created_at DESC')
    .all(row.id)
    .map((s) => ({
      id: s.id,
      token: s.token,
      hasPassword: Boolean(s.password_hash),
      allowDownload: Boolean(s.allow_download),
      maxDownloads: s.max_downloads,
      downloadCount: s.download_count,
      viewCount: s.view_count,
      expiresAt: s.expires_at,
      revoked: Boolean(s.revoked),
      createdAt: s.created_at,
    }));
  res.json({ file: formatFileRow(row), versions, shares });
});

app.get('/api/files/:id/content', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  const download = req.query.download === 'true';
  try {
    const buf = readFileBlobBuffer(row);
    if (download) {
      db.prepare('UPDATE files SET download_count = download_count + 1 WHERE id = ?').run(row.id);
      logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.download', resourceType: 'file', resourceId: row.id, resourceName: row.name, ip: getClientIp(req) });
    }
    sendBufferWithRange(req, res, buf, row.mime_type, row.name, { download });
  } catch (err) {
    res.status(500).json({ error: `Failed to read file: ${err.message}` });
  }
});

app.get('/api/files/:id/text', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  try {
    const buf = readFileBlobBuffer(row);
    const maxBytes = 256 * 1024;
    const truncated = buf.length > maxBytes;
    const content = buf.subarray(0, maxBytes).toString('utf8');
    res.json({ content, truncated, sizeBytes: buf.length, mimeType: row.mime_type });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/files/:id', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const row = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  const name = req.body.name !== undefined ? path.basename(String(req.body.name).trim()).slice(0, 180) : row.name;
  const folderId = req.body.folderId !== undefined ? (req.body.folderId || null) : row.folder_id;
  const starred = req.body.starred !== undefined ? (req.body.starred ? 1 : 0) : row.starred;
  const tagsJson = req.body.tags !== undefined ? JSON.stringify(Array.isArray(req.body.tags) ? req.body.tags.slice(0, 12) : []) : row.tags_json;
  const description = req.body.description !== undefined ? String(req.body.description).slice(0, 500) : row.description;
  const mimeType = guessMimeType(name, row.mime_type);
  const category = classifyCategory(mimeType, name);
  const now = new Date().toISOString();

  db.prepare(
    `UPDATE files SET name = ?, folder_id = ?, mime_type = ?, category = ?, starred = ?, tags_json = ?, description = ?, updated_at = ?
     WHERE id = ?`
  ).run(name, folderId, mimeType, category, starred, tagsJson, description, now, row.id);

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.update', resourceType: 'file', resourceId: row.id, resourceName: name, ip: getClientIp(req) });
  res.json({ file: formatFileRow(db.prepare('SELECT * FROM files WHERE id = ?').get(row.id)) });
});

app.post('/api/files/:id/versions/:versionId/restore', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  const ver = db.prepare('SELECT * FROM file_versions WHERE id = ? AND file_id = ?').get(req.params.versionId, req.params.id);
  if (!file || !ver) return res.status(404).json({ error: 'File or version not found' });

  const now = new Date().toISOString();
  // Archive current version first
  db.prepare(
    `INSERT INTO file_versions (id, file_id, version, size_bytes, storage_key, sha256, encrypted, encryption_iv, encryption_tag, uploaded_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(), file.id, file.version, file.size_bytes, file.storage_key, file.sha256,
    file.encrypted, file.encryption_iv, file.encryption_tag, file.owner_id, file.updated_at
  );
  const nextVer = file.version + 1;
  db.prepare(
    `UPDATE files SET size_bytes = ?, storage_key = ?, sha256 = ?, encrypted = ?, encryption_iv = ?, encryption_tag = ?, version = ?, updated_at = ?
     WHERE id = ?`
  ).run(ver.size_bytes, ver.storage_key, ver.sha256, ver.encrypted, ver.encryption_iv, ver.encryption_tag, nextVer, now, file.id);

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.version_restore', resourceType: 'file', resourceId: file.id, resourceName: file.name, details: { restoredFrom: ver.version, newVersion: nextVer }, ip: getClientIp(req) });
  res.json({ file: formatFileRow(db.prepare('SELECT * FROM files WHERE id = ?').get(file.id)) });
});

app.post('/api/files/bulk-zip', requireAuth, (req, res) => {
  const { fileIds = [] } = req.body || {};
  if (!Array.isArray(fileIds) || fileIds.length === 0) {
    return res.status(400).json({ error: 'Select at least one file' });
  }
  const placeholders = fileIds.map(() => '?').join(',');
  const rows = db.prepare(`SELECT * FROM files WHERE id IN (${placeholders}) AND is_deleted = 0`).all(...fileIds);
  if (rows.length === 0) return res.status(404).json({ error: 'No files found' });

  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="vaultos-export-${Date.now()}.zip"`);
  const archive = archiver('zip', { zlib: { level: 6 } });
  archive.pipe(res);

  const usedNames = new Set();
  for (const row of rows) {
    try {
      const buf = readFileBlobBuffer(row);
      let entryName = row.name;
      let idx = 1;
      while (usedNames.has(entryName)) {
        const ext = path.extname(row.name);
        const base = path.basename(row.name, ext);
        entryName = `${base} (${idx++})${ext}`;
      }
      usedNames.add(entryName);
      archive.append(buf, { name: entryName });
    } catch {
      // skip unreadable blob
    }
  }
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.bulk_download', resourceType: 'file', resourceName: `${rows.length} files`, ip: getClientIp(req) });
  archive.finalize();
});

app.delete('/api/files/:id', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const row = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  const permanent = req.query.permanent === 'true';

  if (permanent) {
    const versions = db.prepare('SELECT storage_key FROM file_versions WHERE file_id = ?').all(row.id);
    db.prepare('DELETE FROM files WHERE id = ?').run(row.id);
    removeBlobIfUnreferenced(row.storage_key);
    for (const v of versions) removeBlobIfUnreferenced(v.storage_key);
    logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.purge', resourceType: 'file', resourceId: row.id, resourceName: row.name, ip: getClientIp(req) });
    return res.json({ ok: true, permanent: true });
  }

  db.prepare('UPDATE files SET is_deleted = 1, deleted_at = ? WHERE id = ?').run(new Date().toISOString(), row.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.trash', resourceType: 'file', resourceId: row.id, resourceName: row.name, ip: getClientIp(req) });
  dispatchWebhookEvent('file.delete', { id: row.id, name: row.name }).catch(() => {});
  res.json({ ok: true });
});

app.post('/api/files/:id/restore', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const row = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'File not found' });
  db.prepare('UPDATE files SET is_deleted = 0, deleted_at = NULL, updated_at = ? WHERE id = ?').run(new Date().toISOString(), row.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.restore', resourceType: 'file', resourceId: row.id, resourceName: row.name, ip: getClientIp(req) });
  res.json({ ok: true });
});

app.post('/api/trash/empty', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const trashed = db.prepare('SELECT id, storage_key FROM files WHERE is_deleted = 1').all();
  const keys = [];
  for (const t of trashed) {
    keys.push(t.storage_key);
    const vers = db.prepare('SELECT storage_key FROM file_versions WHERE file_id = ?').all(t.id);
    for (const v of vers) keys.push(v.storage_key);
  }
  db.prepare('DELETE FROM files WHERE is_deleted = 1').run();
  for (const k of keys) removeBlobIfUnreferenced(k);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'trash.empty', resourceType: 'trash', details: { purgedCount: trashed.length }, ip: getClientIp(req) });
  res.json({ ok: true, purgedCount: trashed.length });
});

// ======================= SHARES =======================
app.get('/api/shares', requireAuth, (req, res) => {
  const rows = db
    .prepare(
      `SELECT s.*, f.name as file_name, f.size_bytes, f.category, f.mime_type, u.name as creator_name
       FROM shares s
       JOIN files f ON f.id = s.file_id
       LEFT JOIN users u ON u.id = s.created_by
       ORDER BY s.created_at DESC`
    )
    .all();
  res.json({
    shares: rows.map((s) => ({
      id: s.id,
      token: s.token,
      fileId: s.file_id,
      fileName: s.file_name,
      fileSize: Number(s.size_bytes),
      fileCategory: s.category,
      creatorName: s.creator_name,
      hasPassword: Boolean(s.password_hash),
      allowDownload: Boolean(s.allow_download),
      maxDownloads: s.max_downloads,
      downloadCount: s.download_count,
      viewCount: s.view_count,
      expiresAt: s.expires_at,
      revoked: Boolean(s.revoked),
      createdAt: s.created_at,
    })),
  });
});

app.post('/api/shares', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const { fileId, password = '', allowDownload = true, maxDownloads = null, expiresInDays = null } = req.body || {};
  const file = db.prepare('SELECT * FROM files WHERE id = ? AND is_deleted = 0').get(fileId);
  if (!file) return res.status(404).json({ error: 'File not found' });

  const plan = getPlan(getSetting('plan', 'pro'));
  const activeCount = db.prepare('SELECT COUNT(*) as c FROM shares WHERE revoked = 0').get().c;
  if (activeCount >= plan.capabilities.maxShareLinks) {
    return res.status(403).json({ error: `Share link limit (${plan.capabilities.maxShareLinks}) reached on ${plan.name} plan.` });
  }

  const id = crypto.randomUUID();
  const token = crypto.randomBytes(9).toString('base64url');
  const now = new Date();
  const expiresAt = expiresInDays ? new Date(now.getTime() + Number(expiresInDays) * 86400e3).toISOString() : null;
  const pwdHash = password && String(password).trim() ? hashPassword(String(password).trim()) : null;

  db.prepare(
    `INSERT INTO shares (id, token, file_id, created_by, password_hash, allow_download, max_downloads, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, token, file.id, req.user.id, pwdHash, allowDownload ? 1 : 0, maxDownloads ? Number(maxDownloads) : null, expiresAt, now.toISOString());

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'file.share', resourceType: 'file', resourceId: file.id, resourceName: file.name, details: { token, protected: Boolean(pwdHash), expiresAt }, ip: getClientIp(req) });
  dispatchWebhookEvent('file.share', { fileId: file.id, fileName: file.name, token }).catch(() => {});

  res.status(201).json({
    id,
    token,
    fileId: file.id,
    fileName: file.name,
    hasPassword: Boolean(pwdHash),
    allowDownload: Boolean(allowDownload),
    maxDownloads: maxDownloads ? Number(maxDownloads) : null,
    expiresAt,
    revoked: false,
    createdAt: now.toISOString(),
  });
});

app.delete('/api/shares/:id', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  db.prepare('UPDATE shares SET revoked = 1 WHERE id = ?').run(req.params.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'share.revoke', resourceType: 'share', resourceId: req.params.id, ip: getClientIp(req) });
  res.json({ ok: true });
});

// Public share lookup & download (no auth)
app.get('/api/public/share/:token', (req, res) => {
  const s = db
    .prepare(
      `SELECT s.*, f.name as file_name, f.size_bytes, f.mime_type, f.category, f.description, f.sha256, f.encrypted
       FROM shares s JOIN files f ON f.id = s.file_id
       WHERE s.token = ? AND f.is_deleted = 0`
    )
    .get(req.params.token);
  if (!s || s.revoked) return res.status(404).json({ error: 'This share link does not exist or has been revoked.' });
  if (s.expires_at && new Date(s.expires_at).getTime() < Date.now()) {
    return res.status(410).json({ error: 'This share link has expired.' });
  }
  db.prepare('UPDATE shares SET view_count = view_count + 1 WHERE id = ?').run(s.id);
  res.json({
    token: s.token,
    fileName: s.file_name,
    sizeBytes: Number(s.size_bytes),
    mimeType: s.mime_type,
    category: s.category,
    description: s.description,
    sha256: s.sha256,
    encrypted: Boolean(s.encrypted),
    requiresPassword: Boolean(s.password_hash),
    allowDownload: Boolean(s.allow_download),
    maxDownloads: s.max_downloads,
    downloadCount: s.download_count,
    expiresAt: s.expires_at,
  });
});

app.post('/api/public/share/:token/download', (req, res) => {
  const s = db
    .prepare(`SELECT s.*, f.* , s.id as share_id, s.download_count as share_dl_count FROM shares s JOIN files f ON f.id = s.file_id WHERE s.token = ? AND f.is_deleted = 0`)
    .get(req.params.token);
  if (!s || s.revoked) return res.status(404).json({ error: 'Share link unavailable' });
  if (!s.allow_download) return res.status(403).json({ error: 'Downloads are disabled for this link' });
  if (s.expires_at && new Date(s.expires_at).getTime() < Date.now()) return res.status(410).json({ error: 'Share link expired' });
  if (s.max_downloads && s.share_dl_count >= s.max_downloads) return res.status(403).json({ error: 'Maximum download limit reached' });
  if (s.password_hash) {
    const pwd = req.body?.password || '';
    if (!verifyPassword(pwd, s.password_hash)) {
      return res.status(401).json({ error: 'Incorrect share password' });
    }
  }
  try {
    const buf = readFileBlobBuffer(s);
    db.prepare('UPDATE shares SET download_count = download_count + 1 WHERE id = ?').run(s.share_id);
    sendBufferWithRange(req, res, buf, s.mime_type, s.name, { download: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================= USERS & RBAC =======================
app.get('/api/users', requireAuth, requireRole('admin'), (req, res) => {
  const rows = db.prepare('SELECT * FROM users ORDER BY created_at ASC').all();
  res.json({ users: rows.map(sanitizeUser) });
});

app.post('/api/users', requireAuth, requireRole('admin'), (req, res) => {
  const { name, email, password, role = 'editor', quotaGB = 50 } = req.body || {};
  if (!name || !email || !password || String(password).length < 8) {
    return res.status(400).json({ error: 'Name, email, and password (min 8 chars) are required' });
  }
  const plan = getPlan(getSetting('plan', 'pro'));
  const count = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  if (count >= plan.maxUsers) {
    return res.status(403).json({ error: `Plan seat limit (${plan.maxUsers}) reached. Upgrade to add more users.` });
  }
  const cleanEmail = String(email).trim().toLowerCase();
  if (db.prepare('SELECT id FROM users WHERE lower(email) = ?').get(cleanEmail)) {
    return res.status(409).json({ error: 'Email already registered' });
  }
  const colors = ['#4F46E5', '#0EA5E9', '#10B981', '#8B5CF6', '#F59E0B', '#EC4899'];
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const safeRole = ['admin', 'editor', 'viewer'].includes(role) ? role : 'editor';
  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, status, quota_bytes, avatar_color, created_at)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
  ).run(id, cleanEmail, String(name).trim().slice(0, 80), hashPassword(password), safeRole, Math.max(1, Number(quotaGB)) * 1024 ** 3, colors[count % colors.length], now);

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'user.create', resourceType: 'user', resourceId: id, resourceName: cleanEmail, details: { role: safeRole, quotaGB }, ip: getClientIp(req) });
  res.status(201).json({ user: sanitizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id)) });
});

app.patch('/api/users/:id', requireAuth, requireRole('admin'), (req, res) => {
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });
  const role = ['admin', 'editor', 'viewer'].includes(req.body.role) ? req.body.role : target.role;
  const status = ['active', 'suspended'].includes(req.body.status) ? req.body.status : target.status;
  const quotaBytes = req.body.quotaGB !== undefined ? Math.max(1, Number(req.body.quotaGB)) * 1024 ** 3 : target.quota_bytes;
  db.prepare('UPDATE users SET role = ?, status = ?, quota_bytes = ? WHERE id = ?').run(role, status, quotaBytes, target.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'user.update', resourceType: 'user', resourceId: target.id, resourceName: target.email, details: { role, status, quotaGB: Math.round(quotaBytes / 1024 ** 3) }, ip: getClientIp(req) });
  res.json({ user: sanitizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(target.id)) });
});

app.delete('/api/users/:id', requireAuth, requireRole('admin'), (req, res) => {
  if (req.params.id === req.user.id) {
    return res.status(400).json({ error: 'Cannot delete your own admin account' });
  }
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });
  db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'user.delete', resourceType: 'user', resourceId: target.id, resourceName: target.email, ip: getClientIp(req) });
  res.json({ ok: true });
});

// ======================= API KEYS =======================
app.get('/api/apikeys', requireAuth, (req, res) => {
  const rows = req.user.role === 'admin'
    ? db.prepare('SELECT k.*, u.email as user_email FROM api_keys k LEFT JOIN users u ON u.id = k.user_id ORDER BY k.created_at DESC').all()
    : db.prepare('SELECT k.*, u.email as user_email FROM api_keys k LEFT JOIN users u ON u.id = k.user_id WHERE k.user_id = ? ORDER BY k.created_at DESC').all(req.user.id);
  res.json({
    apiKeys: rows.map((k) => ({
      id: k.id,
      name: k.name,
      prefix: k.prefix,
      userEmail: k.user_email,
      scopes: JSON.parse(k.scopes_json || '["read"]'),
      lastUsedAt: k.last_used_at,
      revoked: Boolean(k.revoked),
      createdAt: k.created_at,
    })),
  });
});

app.post('/api/apikeys', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const { name, scopes = ['read', 'write'] } = req.body || {};
  if (!name || !String(name).trim()) return res.status(400).json({ error: 'API key name is required' });
  const rawKey = `vos_${crypto.randomBytes(24).toString('base64url')}`;
  const prefix = rawKey.slice(0, 12);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO api_keys (id, name, prefix, key_hash, user_id, scopes_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, String(name).trim().slice(0, 60), prefix, sha256Hex(rawKey), req.user.id, JSON.stringify(scopes), now);

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'apikey.create', resourceType: 'apikey', resourceId: id, resourceName: name, ip: getClientIp(req) });
  res.status(201).json({ id, name, prefix, key: rawKey, scopes, createdAt: now });
});

app.delete('/api/apikeys/:id', requireAuth, (req, res) => {
  db.prepare('UPDATE api_keys SET revoked = 1 WHERE id = ?').run(req.params.id);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'apikey.revoke', resourceType: 'apikey', resourceId: req.params.id, ip: getClientIp(req) });
  res.json({ ok: true });
});

// ======================= ALERTS & RULES =======================
app.get('/api/alerts', requireAuth, (req, res) => {
  const alerts = db.prepare('SELECT * FROM alerts ORDER BY triggered_at DESC LIMIT 100').all();
  const rules = db.prepare('SELECT * FROM alert_rules ORDER BY created_at ASC').all();
  res.json({ alerts, rules });
});

app.post('/api/alerts/:id/ack', requireAuth, (req, res) => {
  db.prepare(`UPDATE alerts SET status = 'acknowledged' WHERE id = ?`).run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/alerts/:id/resolve', requireAuth, (req, res) => {
  db.prepare(`UPDATE alerts SET status = 'resolved', resolved_at = ? WHERE id = ?`).run(new Date().toISOString(), req.params.id);
  res.json({ ok: true });
});

app.post('/api/alert-rules', requireAuth, requireRole('admin'), (req, res) => {
  const { name, metric, operator = '>', threshold, severity = 'warning' } = req.body || {};
  if (!name || !metric || threshold === undefined) {
    return res.status(400).json({ error: 'Name, metric, and threshold are required' });
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO alert_rules (id, name, metric, operator, threshold, severity, enabled, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
  ).run(id, String(name).trim(), metric, operator === '<' ? '<' : '>', Number(threshold), severity, now);
  res.status(201).json({ id, name, metric, operator, threshold: Number(threshold), severity, enabled: 1, created_at: now });
});

app.patch('/api/alert-rules/:id', requireAuth, requireRole('admin'), (req, res) => {
  const rule = db.prepare('SELECT * FROM alert_rules WHERE id = ?').get(req.params.id);
  if (!rule) return res.status(404).json({ error: 'Rule not found' });
  const threshold = req.body.threshold !== undefined ? Number(req.body.threshold) : rule.threshold;
  const enabled = req.body.enabled !== undefined ? (req.body.enabled ? 1 : 0) : rule.enabled;
  db.prepare('UPDATE alert_rules SET threshold = ?, enabled = ? WHERE id = ?').run(threshold, enabled, rule.id);
  res.json({ ok: true });
});

app.delete('/api/alert-rules/:id', requireAuth, requireRole('admin'), (req, res) => {
  db.prepare('DELETE FROM alert_rules WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// ======================= WEBHOOKS =======================
app.get('/api/webhooks', requireAuth, requireRole('admin'), (req, res) => {
  const hooks = db.prepare('SELECT * FROM webhooks ORDER BY created_at DESC').all().map((h) => ({
    id: h.id,
    name: h.name,
    url: h.url,
    events: JSON.parse(h.events_json || '[]'),
    enabled: Boolean(h.enabled),
    lastTriggeredAt: h.last_triggered_at,
    lastStatus: h.last_status,
    secretPreview: `${h.secret.slice(0, 6)}••••`,
    createdAt: h.created_at,
  }));
  const deliveries = db.prepare('SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT 25').all();
  res.json({ webhooks: hooks, deliveries });
});

app.post('/api/webhooks', requireAuth, requireRole('admin'), (req, res) => {
  const { name, url, events = ['alert.triggered', 'file.upload', 'file.share'] } = req.body || {};
  if (!name || !url || !/^https?:\/\//.test(url)) {
    return res.status(400).json({ error: 'Valid name and http(s) URL required' });
  }
  const id = crypto.randomUUID();
  const secret = `whsec_${crypto.randomBytes(18).toString('hex')}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO webhooks (id, name, url, secret, events_json, enabled, created_at)
     VALUES (?, ?, ?, ?, ?, 1, ?)`
  ).run(id, String(name).trim(), url.trim(), secret, JSON.stringify(events), now);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'webhook.create', resourceType: 'webhook', resourceId: id, resourceName: name, ip: getClientIp(req) });
  res.status(201).json({ id, name, url, secret, events, enabled: true, createdAt: now });
});

app.post('/api/webhooks/:id/test', requireAuth, requireRole('admin'), async (req, res) => {
  const hook = db.prepare('SELECT * FROM webhooks WHERE id = ?').get(req.params.id);
  if (!hook) return res.status(404).json({ error: 'Webhook not found' });
  const result = await sendSingleWebhook(hook, 'vaultos.test', {
    message: 'Test event from Kleenix',
    triggeredBy: req.user.email,
  });
  res.json(result);
});

app.delete('/api/webhooks/:id', requireAuth, requireRole('admin'), (req, res) => {
  db.prepare('DELETE FROM webhooks WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// ======================= AUDIT LOGS =======================
app.get('/api/audit', requireAuth, requireRole('admin'), (req, res) => {
  const { search = '', action = '', limit = 150 } = req.query;
  const where = [];
  const params = [];
  if (search) {
    where.push('(actor_email LIKE ? OR resource_name LIKE ? OR action LIKE ?)');
    const q = `%${search}%`;
    params.push(q, q, q);
  }
  if (action && action !== 'all') {
    where.push('action LIKE ?');
    params.push(`${action}%`);
  }
  const sql = `SELECT * FROM audit_logs ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`;
  params.push(Math.min(500, Number(limit) || 150));
  const rows = db.prepare(sql).all(...params);
  res.json({ logs: rows });
});

app.get('/api/audit/export', requireAuth, requireRole('admin'), (req, res) => {
  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 2000').all();
  const escapeCsv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = ['id,created_at,actor_email,action,resource_type,resource_name,ip,details'];
  for (const r of rows) {
    lines.push([r.id, r.created_at, r.actor_email, r.action, r.resource_type, r.resource_name, r.ip, r.details_json].map(escapeCsv).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="vaultos-audit-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.send(lines.join('\n'));
});

// ======================= BACKUPS & SNAPSHOTS =======================
app.get('/api/backups', requireAuth, requireRole('admin'), (req, res) => {
  const rows = db.prepare('SELECT * FROM backups ORDER BY created_at DESC').all();
  res.json({ backups: rows });
});

app.post('/api/backups', requireAuth, requireRole('admin'), async (req, res) => {
  const note = String(req.body?.note || 'Manual snapshot').slice(0, 140);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `vaultos-snapshot-${stamp}.zip`;
  const outPath = path.join(BACKUPS_DIR, filename);

  const files = db.prepare('SELECT id, name, folder_id, size_bytes, sha256, encrypted, mime_type, version, created_at FROM files WHERE is_deleted = 0').all();
  const output = fs.createWriteStream(outPath);
  const archive = archiver('zip', { zlib: { level: 6 } });

  await new Promise((resolve, reject) => {
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);

    archive.append(
      JSON.stringify({ exportedAt: new Date().toISOString(), version: APP_VERSION, fileCount: files.length, files }, null, 2),
      { name: 'manifest.json' }
    );
    if (fs.existsSync(DB_PATH)) {
      archive.file(DB_PATH, { name: 'vaultos.db' });
    }
    if (fs.existsSync(STORAGE_DIR)) {
      archive.directory(STORAGE_DIR, 'storage');
    }
    archive.finalize();
  });

  const stat = fs.statSync(outPath);
  const sha = crypto.createHash('sha256').update(fs.readFileSync(outPath)).digest('hex');
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO backups (id, filename, size_bytes, file_count, sha256, note, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, filename, stat.size, files.length, sha, note, req.user.email, now);

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'backup.create', resourceType: 'backup', resourceId: id, resourceName: filename, details: { sizeBytes: stat.size }, ip: getClientIp(req) });
  res.status(201).json({ id, filename, size_bytes: stat.size, file_count: files.length, sha256: sha, note, created_by: req.user.email, created_at: now });
});

app.get('/api/backups/:id/download', requireAuth, requireRole('admin'), (req, res) => {
  const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Backup not found' });
  const fullPath = path.join(BACKUPS_DIR, path.basename(row.filename));
  if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'Backup file missing from disk' });
  res.download(path.basename(row.filename), row.filename, { root: BACKUPS_DIR });
});

app.delete('/api/backups/:id', requireAuth, requireRole('admin'), (req, res) => {
  const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Backup not found' });
  try {
    const fullPath = path.join(BACKUPS_DIR, path.basename(row.filename));
    if (fs.existsSync(fullPath)) fs.unlinkSync(fullPath);
  } catch { /* ignore */ }
  db.prepare('DELETE FROM backups WHERE id = ?').run(row.id);
  res.json({ ok: true });
});

// ======================= BILLING & LICENSE (COMMERCIAL) =======================
app.get('/api/billing', requireAuth, (req, res) => {
  const planId = getSetting('plan', 'pro');
  const invoices = db.prepare('SELECT * FROM invoices ORDER BY created_at DESC').all();
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  const stats = getStorageStats();
  res.json({
    plans: PLANS,
    currentPlan: getPlan(planId),
    billingInterval: getSetting('billing_interval', 'monthly'),
    licenseKey: getSetting('license_key', ''),
    licenseInfo: getSetting('license_info', null),
    usage: {
      users: userCount,
      storageBytes: stats.activeBytes,
      shares: stats.activeShares,
    },
    invoices,
  });
});

app.post('/api/billing/plan', requireAuth, requireRole('admin'), (req, res) => {
  const { planId, interval = 'monthly' } = req.body || {};
  const plan = PLANS.find((p) => p.id === planId);
  if (!plan) return res.status(400).json({ error: 'Invalid plan selected' });
  setSetting('plan', plan.id);
  setSetting('billing_interval', interval === 'annual' ? 'annual' : 'monthly');

  const lic = generateLicenseKey({
    customer: getSetting('workspace_name', 'Kleenix Customer'),
    email: req.user.email,
    plan: plan.id,
    maxSeats: plan.maxUsers,
    days: interval === 'annual' ? 365 : 30,
  });
  setSetting('license_key', lic.key);
  setSetting('license_info', lic.payload);

  if (plan.priceMonthly > 0) {
    const amount = interval === 'annual' ? plan.priceAnnual * 12 : plan.priceMonthly;
    const invId = `INV-${new Date().getFullYear()}-${String(Math.floor(1000 + Math.random() * 9000))}`;
    db.prepare(
      `INSERT INTO invoices (id, plan, amount_usd, interval, status, description, created_at)
       VALUES (?, ?, ?, ?, 'paid', ?, ?)`
    ).run(invId, plan.id, amount, interval, `Kleenix ${plan.name} License — ${interval === 'annual' ? 'Annual' : 'Monthly'}`, new Date().toISOString());
  }

  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'billing.plan_change', resourceType: 'license', resourceName: plan.name, details: { interval }, ip: getClientIp(req) });
  res.json({ currentPlan: plan, licenseKey: lic.key, licenseInfo: lic.payload });
});

app.post('/api/billing/activate', requireAuth, requireRole('admin'), (req, res) => {
  const { licenseKey } = req.body || {};
  const check = verifyLicenseKey(licenseKey);
  if (!check.valid) return res.status(400).json({ error: check.error });
  setSetting('license_key', licenseKey.trim());
  setSetting('license_info', check.payload);
  setSetting('plan', check.payload.plan);
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'license.activated', resourceType: 'license', resourceName: check.payload.id, details: check.payload, ip: getClientIp(req) });
  res.json({ ok: true, plan: getPlan(check.payload.plan), licenseInfo: check.payload });
});

app.post('/api/billing/generate-license', requireAuth, requireRole('admin'), (req, res) => {
  const { customer, email, plan = 'enterprise', maxSeats = 100, days = 365 } = req.body || {};
  const generated = generateLicenseKey({ customer, email, plan, maxSeats, days });
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'license.generated', resourceType: 'license', resourceName: generated.payload.id, details: { customer, plan, days }, ip: getClientIp(req) });
  res.json(generated);
});

// ======================= SETTINGS =======================
app.get('/api/settings', requireAuth, (req, res) => {
  res.json({
    workspaceName: getSetting('workspace_name', 'Kleenix Linux Node'),
    encryptionDefault: Boolean(getSetting('encryption_default', true)),
    trashRetentionDays: Number(getSetting('trash_retention_days', 30)),
    maxUploadMB: Number(getSetting('max_upload_mb', 1024)),
    telemetryIntervalMs: Number(getSetting('telemetry_interval_ms', 2000)),
    storagePath: STORAGE_DIR,
    version: APP_VERSION,
  });
});

app.patch('/api/settings', requireAuth, requireRole('admin'), (req, res) => {
  const b = req.body || {};
  if (b.workspaceName !== undefined) setSetting('workspace_name', String(b.workspaceName).trim().slice(0, 80) || 'Kleenix');
  if (b.encryptionDefault !== undefined) setSetting('encryption_default', Boolean(b.encryptionDefault));
  if (b.trashRetentionDays !== undefined) setSetting('trash_retention_days', Math.max(1, Math.min(365, Number(b.trashRetentionDays) || 30)));
  if (b.maxUploadMB !== undefined) setSetting('max_upload_mb', Math.max(10, Math.min(102400, Number(b.maxUploadMB) || 1024)));
  if (b.telemetryIntervalMs !== undefined) {
    const iv = Math.max(1000, Math.min(15000, Number(b.telemetryIntervalMs) || 2000));
    setSetting('telemetry_interval_ms', iv);
    telemetry.start(iv);
  }
  logAudit({ actorId: req.user.id, actorEmail: req.user.email, action: 'settings.update', resourceType: 'settings', ip: getClientIp(req) });
  res.json({ ok: true });
});

// ======================= SYSTEM STORAGE SCANNER & EXPLORER =======================
app.post('/api/system/scan', requireAuth, requireRole('admin'), (req, res) => {
  try {
    const {
      rootPath = os.homedir(),
      includeHidden = false,
      maxFiles = 250000,
      oneFileSystem = false,
    } = req.body || {};
    const status = scanner.startScan({ rootPath, includeHidden, maxFiles, oneFileSystem });
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'system.scan_started',
      resourceType: 'filesystem',
      resourceName: rootPath,
      details: { includeHidden, maxFiles, oneFileSystem },
      ip: getClientIp(req),
    });
    res.status(202).json(status);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/system/scan/status', requireAuth, (req, res) => {
  res.json({ ...scanner.getStatus(), homeDir: os.homedir() });
});

app.post('/api/system/scan/cancel', requireAuth, requireRole('admin'), (req, res) => {
  const cancelled = scanner.cancel();
  res.json({ ok: cancelled });
});

app.get('/api/system/overview', requireAuth, (req, res) => {
  res.json({ ...scanner.getOverview(), homeDir: os.homedir() });
});

app.get('/api/system/files', requireAuth, (req, res) => {
  const { search = '', category = 'all', ext = '', minSize = 0, dir = '', sort = 'size', order = 'desc', page = 1, limit = 50 } = req.query;
  res.json(scanner.queryFiles({ search, category, ext, minSize, dir, sort, order, page, limit }));
});

app.get('/api/system/dir-sizes', requireAuth, (req, res) => {
  res.json(scanner.getDirSizes(req.query.path));
});

app.get('/api/system/browse', requireAuth, async (req, res) => {
  try {
    const showHidden = req.query.hidden === 'true';
    const data = await scanner.browseDirectory(req.query.path || os.homedir(), { showHidden });
    res.json(data);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/system/file/content', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const target = String(req.query.path || '');
  if (!isSafeReadablePath(target)) {
    return res.status(403).json({ error: 'Access to virtual kernel path is blocked' });
  }
  const resolved = path.resolve(target);
  if (!fs.existsSync(resolved)) return res.status(404).json({ error: 'File not found' });
  try {
    const st = fs.statSync(resolved);
    if (!st.isFile()) return res.status(400).json({ error: 'Path is not a regular file' });
    const mime = guessMimeType(resolved);
    const download = req.query.download === 'true';
    const fileName = path.basename(resolved);
    const safeName = encodeURIComponent(fileName).replace(/['()]/g, escape);

    res.setHeader('Content-Type', mime);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader(
      'Content-Disposition',
      `${download ? 'attachment' : 'inline'}; filename="${fileName.replace(/["\\\r\n]/g, '_')}"; filename*=UTF-8''${safeName}`
    );

    const range = req.headers.range;
    if (range) {
      const m = /bytes=(\d*)-(\d*)/.exec(range);
      if (m) {
        const total = st.size;
        const start = m[1] ? parseInt(m[1], 10) : 0;
        const end = m[2] ? Math.min(parseInt(m[2], 10), total - 1) : total - 1;
        if (start >= total || start > end) {
          return res.status(416).setHeader('Content-Range', `bytes */${total}`).end();
        }
        res.status(206);
        res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
        res.setHeader('Content-Length', end - start + 1);
        return fs.createReadStream(resolved, { start, end }).pipe(res);
      }
    }
    res.setHeader('Content-Length', st.size);
    fs.createReadStream(resolved).pipe(res);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/system/file/text', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const target = String(req.query.path || '');
  if (!isSafeReadablePath(target)) {
    return res.status(403).json({ error: 'Access to virtual kernel path is blocked' });
  }
  const resolved = path.resolve(target);
  try {
    const st = fs.statSync(resolved);
    if (!st.isFile()) return res.status(400).json({ error: 'Not a regular file' });
    const maxBytes = 256 * 1024;
    const fd = fs.openSync(resolved, 'r');
    const len = Math.min(st.size, maxBytes);
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, 0);
    fs.closeSync(fd);
    res.json({
      path: resolved,
      content: buf.toString('utf8'),
      truncated: st.size > maxBytes,
      sizeBytes: st.size,
      mimeType: guessMimeType(resolved),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/system/file/import', requireAuth, requireRole('admin', 'editor'), (req, res) => {
  const { filePath, encrypt = true, folderId = null } = req.body || {};
  if (!isSafeReadablePath(filePath)) {
    return res.status(403).json({ error: 'Cannot import from virtual kernel path' });
  }
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) return res.status(404).json({ error: 'Source file not found' });
  try {
    const st = fs.statSync(resolved);
    if (!st.isFile()) return res.status(400).json({ error: 'Path is not a file' });
    if (st.size > 250 * 1024 * 1024) {
      return res.status(413).json({ error: 'Direct vault import capped at 250 MB per file' });
    }
    const tmpCopy = path.join(TMP_DIR, `import-${crypto.randomUUID()}`);
    fs.copyFileSync(resolved, tmpCopy);
    const blob = writeFileBlobFromTemp(tmpCopy, { encrypt: Boolean(encrypt) });
    const cleanName = path.basename(resolved);
    const mimeType = guessMimeType(cleanName);
    const category = classifyCategory(mimeType, cleanName);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO files (id, name, folder_id, owner_id, mime_type, category, size_bytes, storage_key, sha256, encrypted, encryption_iv, encryption_tag, starred, tags_json, description, version, download_count, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '["imported"]', ?, 1, 0, ?, ?)`
    ).run(id, cleanName, folderId || null, req.user.id, mimeType, category, blob.sizeBytes, blob.storageKey, blob.sha256, blob.encrypted, blob.iv, blob.tag, `Imported from ${resolved}`, now, now);

    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'system.file_imported',
      resourceType: 'file',
      resourceId: id,
      resourceName: cleanName,
      details: { sourcePath: resolved, encrypted: Boolean(encrypt) },
      ip: getClientIp(req),
    });
    res.status(201).json({ id, name: cleanName, sizeBytes: blob.sizeBytes, encrypted: Boolean(blob.encrypted) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/system/duplicates/scan', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const { minBytes = 1048576, maxGroups = 25 } = req.body || {};
    const result = await scanner.findDuplicates({ minBytes, maxGroups });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/system/file', requireAuth, requireRole('admin'), (req, res) => {
  const target = String(req.body?.path || req.query.path || '');
  if (!target) return res.status(400).json({ error: 'File path is required' });
  const resolved = path.resolve(target);
  if (isProtectedPath(resolved)) {
    return res.status(403).json({ error: 'Protected Linux OS path cannot be deleted from Kleenix.' });
  }
  if (!fs.existsSync(resolved)) return res.status(404).json({ error: 'File not found' });
  try {
    const st = fs.lstatSync(resolved);
    if (!st.isFile() && !st.isSymbolicLink()) {
      return res.status(400).json({ error: 'Only regular files can be deleted individually.' });
    }
    fs.unlinkSync(resolved);
    db.prepare('DELETE FROM sys_files WHERE path = ?').run(resolved);
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'system.file_deleted',
      resourceType: 'filesystem',
      resourceName: resolved,
      details: { sizeBytes: st.size },
      ip: getClientIp(req),
    });
    res.json({ ok: true, deleted: resolved, freedBytes: st.size });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================= JUNK FINDER & CLEANER =======================
app.get('/api/cleaner/last', requireAuth, (req, res) => {
  res.json({ scan: cleaner.getLastScan() });
});

app.post('/api/cleaner/scan', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const result = await cleaner.scan();
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'cleaner.scan',
      resourceType: 'filesystem',
      details: { reclaimableBytes: result.totalReclaimableBytes, items: result.totalItems },
      ip: getClientIp(req),
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/cleaner/clean', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const { itemIds = [] } = req.body || {};
    const result = await cleaner.cleanItems(itemIds);
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'cleaner.clean',
      resourceType: 'filesystem',
      details: { freedBytes: result.freedBytes, itemsCleaned: result.itemsCleaned, errorCount: result.errors.length },
      ip: getClientIp(req),
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ======================= UNIQUE INNOVATIONS SUITE =======================
// 1. AI Model Hub + Live GPU VRAM Fit Checker
app.get('/api/innovations/models', requireAuth, (req, res) => {
  res.json(getAiModelsReport());
});

// 2. Storage Time Machine ("What Ate My Disk?")
app.get('/api/innovations/time-machine', requireAuth, (req, res) => {
  res.json(getTimeMachineReport());
});

app.post('/api/innovations/time-machine/snapshot', requireAuth, requireRole('admin'), (req, res) => {
  try {
    const snap = recordDiskSnapshotFromLatestScan();
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'timemachine.snapshot',
      resourceType: 'snapshot',
      resourceId: snap.id,
      resourceName: snap.rootPath,
      details: { totalBytes: snap.totalBytes },
      ip: getClientIp(req),
    });
    res.status(201).json(getTimeMachineReport());
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// 3. Project Graveyard Cleaner (Dormant Dev Projects)
app.get('/api/innovations/graveyard/last', requireAuth, (req, res) => {
  res.json({ scan: getLastGraveyardScan() });
});

app.post('/api/innovations/graveyard/scan', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const result = await scanProjectGraveyard();
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'graveyard.scan',
      resourceType: 'filesystem',
      details: { projectCount: result.projectCount, reclaimableBytes: result.totalReclaimableBytes },
      ip: getClientIp(req),
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/innovations/graveyard/clean', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const { artifactIds = [] } = req.body || {};
    const result = await cleanProjectArtifacts(artifactIds);
    logAudit({
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'graveyard.clean',
      resourceType: 'filesystem',
      details: { freedBytes: result.freedBytes, cleanedCount: result.cleanedCount },
      ip: getClientIp(req),
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// 4. One-Click RAM / VRAM Boost Mode
app.get('/api/innovations/boost', requireAuth, (req, res) => {
  const mode = String(req.query.mode || 'ai');
  res.json(getBoostCandidates(mode));
});

app.post('/api/innovations/boost/run', requireAuth, requireRole('admin'), (req, res) => {
  const { pids = [] } = req.body || {};
  if (!Array.isArray(pids) || pids.length === 0) {
    return res.status(400).json({ error: 'Select at least one application to stop.' });
  }
  const stopped = [];
  const skipped = [];
  for (const rawPid of pids) {
    const pid = Number(rawPid);
    if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid || pid === process.ppid) {
      skipped.push({ pid, reason: 'Protected' });
      continue;
    }
    let name = `PID ${pid}`;
    try {
      name = execFileSync('ps', ['-p', String(pid), '-o', 'comm='], { encoding: 'utf8', timeout: 1200 }).trim() || name;
    } catch {
      skipped.push({ pid, reason: 'Already exited' });
      continue;
    }
    if (PROTECTED_PROC_NAMES.has(name)) {
      skipped.push({ pid, reason: 'Protected OS service' });
      continue;
    }
    try {
      process.kill(pid, 'SIGTERM');
      stopped.push({ pid, command: name });
    } catch (err) {
      skipped.push({ pid, reason: err.code === 'EPERM' ? 'Permission denied' : err.message });
    }
  }
  logAudit({
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'system.boost',
    resourceType: 'process',
    details: { stoppedCount: stopped.length, skippedCount: skipped.length },
    ip: getClientIp(req),
  });
  setTimeout(() => {
    telemetry.lastSlowPollTs = 0;
    telemetry.poll().catch(() => {});
  }, 400);
  res.json({ ok: true, stopped, skipped });
});

// 5. PC Health Score (0–100)
app.get('/api/innovations/health', requireAuth, (req, res) => {
  res.json(getHealthScore());
});

// 6. Ctrl+K Quick Search
app.get('/api/innovations/search', requireAuth, (req, res) => {
  res.json(quickSearch(req.query.q || ''));
});

// ======================= SUPABASE EMAIL OTP VERIFICATION =======================
app.get('/api/supabase/status', (req, res) => {
  const cfg = getSupabaseConfig();
  const acct = getVerifiedAccount();
  res.json({
    configured: cfg.configured,
    ...acct,
  });
});

app.post('/api/supabase/send-otp', async (req, res) => {
  try {
    const result = await sendEmailOtp(req.body?.email);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/supabase/verify-otp', async (req, res) => {
  try {
    const result = await verifyEmailOtp({ email: req.body?.email, token: req.body?.token });
    logAudit({
      actorEmail: result.email,
      action: 'auth.email_verified',
      resourceType: 'user',
      resourceName: result.email,
      details: { provider: 'supabase' },
      ip: getClientIp(req),
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/supabase/logout', (req, res) => {
  clearVerifiedAccount();
  res.json({ ok: true });
});

// ======================= APP UPDATE CHECK =======================
app.get('/api/app/update', async (req, res) => {
  const force = req.query.force === 'true';
  const info = await checkForAppUpdate({ force });
  res.json(info);
});

// Error handler for Multer / JSON errors
app.use((err, req, res, _next) => {
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'File exceeds configured max upload size.' });
  }
  console.error('Server error:', err);
  res.status(500).json({ error: err?.message || 'Internal server error' });
});

// Serve built React frontend in production
if (fs.existsSync(DIST_DIR)) {
  app.use(express.static(DIST_DIR));
  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    if (req.path.startsWith('/api/')) {
      return res.status(404).json({ error: 'API route not found' });
    }
    res.sendFile('index.html', { root: DIST_DIR });
  });
} else {
  app.get('/', (req, res) => {
    res.send('Kleenix API is running. Run `npm run build` to build the UI.');
  });
}

app.listen(PORT, HOST, () => {
  console.log(`\n  🚀 Kleenix v${APP_VERSION} running on http://localhost:${PORT}`);
  console.log(`  📁 Storage directory: ${STORAGE_DIR}`);
  console.log(`  🗄️  Database: ${DB_PATH}\n`);
});

if (process.env.KLEENIX_EXIT_ON_STDIN_CLOSE === '1') {
  process.stdin.resume();
  process.stdin.on('end', () => process.exit(0));
  process.stdin.on('close', () => process.exit(0));
}
