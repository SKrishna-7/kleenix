import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { STORAGE_DIR, MASTER_KEY } from './config.js';
import { db } from './db.js';

export function resolveSafeStoragePath(storageKey) {
  if (!storageKey || typeof storageKey !== 'string') {
    throw new Error('Invalid storage key');
  }
  const normalized = path.normalize(storageKey).replace(/^(\.\.(\/|\\|$))+/, '');
  const full = path.resolve(STORAGE_DIR, normalized);
  if (!full.startsWith(STORAGE_DIR + path.sep)) {
    throw new Error('Path traversal blocked');
  }
  return full;
}

export function classifyCategory(mimeType, fileName) {
  const mime = String(mimeType || '').toLowerCase();
  const ext = path.extname(String(fileName || '')).toLowerCase();
  if (mime.startsWith('image/') || ['.png', '.jpg', '.jpeg', '.webp', '.gif', '.svg', '.avif', '.ico'].includes(ext)) {
    return 'image';
  }
  if (mime.startsWith('video/') || ['.mp4', '.webm', '.mov', '.mkv', '.avi'].includes(ext)) {
    return 'video';
  }
  if (mime.startsWith('audio/') || ['.mp3', '.wav', '.ogg', '.flac', '.m4a'].includes(ext)) {
    return 'audio';
  }
  if (
    ['.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar', '.tgz', '.iso'].includes(ext) ||
    mime.includes('zip') ||
    mime.includes('tar') ||
    mime.includes('gzip') ||
    mime.includes('compressed')
  ) {
    return 'archive';
  }
  if (
    [
      '.js', '.jsx', '.ts', '.tsx', '.py', '.go', '.rs', '.java', '.c', '.cpp', '.h',
      '.json', '.yaml', '.yml', '.toml', '.xml', '.html', '.css', '.scss', '.sh',
      '.sql', '.conf', '.ini', '.env', '.dockerfile',
    ].includes(ext) ||
    mime.includes('json') ||
    mime.includes('javascript') ||
    mime.includes('shellscript')
  ) {
    return 'code';
  }
  if (
    mime.startsWith('text/') ||
    mime.includes('pdf') ||
    mime.includes('document') ||
    mime.includes('spreadsheet') ||
    mime.includes('presentation') ||
    ['.pdf', '.md', '.txt', '.csv', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.rtf'].includes(ext)
  ) {
    return 'document';
  }
  return 'other';
}

export function guessMimeType(fileName, fallback = 'application/octet-stream') {
  const ext = path.extname(String(fileName || '')).toLowerCase();
  const map = {
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.avif': 'image/avif',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.mov': 'video/quicktime',
    '.mp3': 'audio/mpeg',
    '.wav': 'audio/wav',
    '.ogg': 'audio/ogg',
    '.flac': 'audio/flac',
    '.pdf': 'application/pdf',
    '.txt': 'text/plain',
    '.log': 'text/plain',
    '.conf': 'text/plain',
    '.ini': 'text/plain',
    '.md': 'text/markdown',
    '.csv': 'text/csv',
    '.json': 'application/json',
    '.xml': 'application/xml',
    '.yaml': 'application/yaml',
    '.yml': 'application/yaml',
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'text/javascript',
    '.jsx': 'text/javascript',
    '.ts': 'text/typescript',
    '.py': 'text/x-python',
    '.sh': 'text/x-shellscript',
    '.sql': 'application/sql',
    '.zip': 'application/zip',
    '.gz': 'application/gzip',
    '.tar': 'application/x-tar',
  };
  return map[ext] || fallback || 'application/octet-stream';
}

export function writeFileBlobFromTemp(tempPath, { encrypt = false } = {}) {
  const storageKey = `${crypto.randomBytes(1).toString('hex')}/${crypto.randomBytes(1).toString('hex')}/${crypto.randomUUID()}.blob`;
  const destPath = resolveSafeStoragePath(storageKey);
  fs.mkdirSync(path.dirname(destPath), { recursive: true });

  const data = fs.readFileSync(tempPath);
  const sha256 = crypto.createHash('sha256').update(data).digest('hex');

  try {
    fs.unlinkSync(tempPath);
  } catch {
    // ignore cleanup error
  }

  if (encrypt) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.writeFileSync(destPath, encrypted);
    return {
      storageKey,
      sha256,
      sizeBytes: data.length,
      encrypted: 1,
      iv: iv.toString('hex'),
      tag: tag.toString('hex'),
    };
  }

  fs.writeFileSync(destPath, data);
  return {
    storageKey,
    sha256,
    sizeBytes: data.length,
    encrypted: 0,
    iv: null,
    tag: null,
  };
}

export function readFileBlobBuffer(record) {
  const fullPath = resolveSafeStoragePath(record.storage_key);
  const raw = fs.readFileSync(fullPath);
  if (record.encrypted) {
    const iv = Buffer.from(record.encryption_iv, 'hex');
    const tag = Buffer.from(record.encryption_tag, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(raw), decipher.final()]);
  }
  return raw;
}

export function removeBlobIfUnreferenced(storageKey) {
  if (!storageKey) return;
  const fCount = db.prepare('SELECT COUNT(*) as c FROM files WHERE storage_key = ?').get(storageKey).c;
  const vCount = db.prepare('SELECT COUNT(*) as c FROM file_versions WHERE storage_key = ?').get(storageKey).c;
  if (fCount === 0 && vCount === 0) {
    try {
      const fullPath = resolveSafeStoragePath(storageKey);
      if (fs.existsSync(fullPath)) fs.unlinkSync(fullPath);
    } catch {
      // ignore missing file
    }
  }
}

export function getStorageStats() {
  const totalActive = db
    .prepare('SELECT COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes FROM files WHERE is_deleted = 0')
    .get();
  const totalTrash = db
    .prepare('SELECT COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes FROM files WHERE is_deleted = 1')
    .get();
  const encryptedStats = db
    .prepare('SELECT COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes FROM files WHERE is_deleted = 0 AND encrypted = 1')
    .get();
  const versionsStats = db
    .prepare('SELECT COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes FROM file_versions')
    .get();
  const byCategory = db
    .prepare(
      `SELECT category, COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes
       FROM files WHERE is_deleted = 0 GROUP BY category ORDER BY bytes DESC`
    )
    .all();

  const totalFolders = db.prepare('SELECT COUNT(*) as count FROM folders WHERE is_deleted = 0').get().count;
  const totalShares = db.prepare('SELECT COUNT(*) as count FROM shares WHERE revoked = 0').get().count;
  const dedupRows = db
    .prepare(
      `SELECT sha256, COUNT(*) as cnt, MAX(size_bytes) as sz
       FROM files WHERE is_deleted = 0 GROUP BY sha256 HAVING COUNT(*) > 1`
    )
    .all();
  const duplicateBytes = dedupRows.reduce((acc, r) => acc + (r.cnt - 1) * r.sz, 0);

  return {
    activeFiles: Number(totalActive.count),
    activeBytes: Number(totalActive.bytes),
    trashFiles: Number(totalTrash.count),
    trashBytes: Number(totalTrash.bytes),
    encryptedFiles: Number(encryptedStats.count),
    encryptedBytes: Number(encryptedStats.bytes),
    versionCount: Number(versionsStats.count),
    versionBytes: Number(versionsStats.bytes),
    folderCount: Number(totalFolders),
    activeShares: Number(totalShares),
    duplicateBytes,
    byCategory: byCategory.map((r) => ({
      category: r.category,
      count: Number(r.count),
      bytes: Number(r.bytes),
    })),
  };
}
