import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { db } from './db.js';
import { classifyCategory, guessMimeType } from './storage.js';

// Pseudo/virtual Linux filesystems and noisy mount paths that should not be recursively scanned
const VIRTUAL_EXCLUDES = new Set([
  '/proc',
  '/sys',
  '/dev',
  '/run',
  '/snap',
  '/lost+found',
]);

// Critical OS paths protected from accidental deletion through the UI
const PROTECTED_ROOTS = [
  '/',
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/lib',
  '/lib32',
  '/lib64',
  '/libx32',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/snap',
  '/sys',
  '/usr',
  '/var/lib',
  '/var/run',
];

export function initScannerTables() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS sys_scans (
      id TEXT PRIMARY KEY,
      root_path TEXT NOT NULL,
      status TEXT NOT NULL, -- running | completed | cancelled | error
      files_scanned INTEGER NOT NULL DEFAULT 0,
      dirs_scanned INTEGER NOT NULL DEFAULT 0,
      total_bytes INTEGER NOT NULL DEFAULT 0,
      error_count INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      elapsed_ms INTEGER NOT NULL DEFAULT 0,
      note TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS sys_files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id TEXT NOT NULL,
      path TEXT NOT NULL,
      parent_dir TEXT NOT NULL,
      name TEXT NOT NULL,
      ext TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL DEFAULT 'other',
      size_bytes INTEGER NOT NULL DEFAULT 0,
      mtime_ms INTEGER NOT NULL DEFAULT 0,
      uid INTEGER DEFAULT 0,
      mode INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS sys_dirs (
      scan_id TEXT NOT NULL,
      path TEXT NOT NULL,
      parent_dir TEXT NOT NULL,
      name TEXT NOT NULL,
      own_bytes INTEGER NOT NULL DEFAULT 0,
      total_bytes INTEGER NOT NULL DEFAULT 0,
      file_count INTEGER NOT NULL DEFAULT 0,
      dir_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (scan_id, path)
    );

    CREATE INDEX IF NOT EXISTS idx_sys_files_scan_size ON sys_files(scan_id, size_bytes DESC);
    CREATE INDEX IF NOT EXISTS idx_sys_files_scan_cat ON sys_files(scan_id, category, size_bytes DESC);
    CREATE INDEX IF NOT EXISTS idx_sys_files_scan_parent ON sys_files(scan_id, parent_dir);
    CREATE INDEX IF NOT EXISTS idx_sys_files_scan_name ON sys_files(scan_id, name);
    CREATE INDEX IF NOT EXISTS idx_sys_dirs_scan_parent ON sys_dirs(scan_id, parent_dir, total_bytes DESC);
    CREATE INDEX IF NOT EXISTS idx_sys_dirs_scan_total ON sys_dirs(scan_id, total_bytes DESC);
  `);
}

function classifySystemCategory(fileName, ext) {
  const lowerExt = String(ext || '').toLowerCase();
  // Dedicated AI / ML models & datasets category for Linux GPU workstations
  if (
    ['.gguf', '.safetensors', '.ckpt', '.pt', '.pth', '.onnx', '.bin', '.pkl', '.h5', '.parquet', '.arrow', '.weights'].includes(lowerExt)
  ) {
    return 'model';
  }
  if (['.db', '.sqlite', '.sqlite3', '.mdb', '.dump', '.bak'].includes(lowerExt)) {
    return 'database';
  }
  if (['.log', '.out', '.journal'].includes(lowerExt)) {
    return 'log';
  }
  return classifyCategory(guessMimeType(fileName), fileName);
}

export function isProtectedPath(targetPath) {
  const resolved = path.resolve(String(targetPath || ''));
  if (resolved === '/') return true;
  for (const p of PROTECTED_ROOTS) {
    if (p === '/') continue;
    if (resolved === p || resolved.startsWith(p + '/')) return true;
  }
  return false;
}

export function isSafeReadablePath(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  const resolved = path.resolve(targetPath);
  if (!resolved.startsWith('/')) return false;
  // Block pseudo-device files that can hang or leak raw kernel memory
  for (const v of ['/proc', '/sys', '/dev']) {
    if (resolved === v || resolved.startsWith(v + '/')) return false;
  }
  return true;
}

function shouldSkipDir(fullPath, { includeHidden, rootPath, excludePaths }) {
  if (VIRTUAL_EXCLUDES.has(fullPath)) return true;
  for (const ex of excludePaths) {
    if (fullPath === ex || fullPath.startsWith(ex + '/')) return true;
  }
  const base = path.basename(fullPath);
  if (!includeHidden && fullPath !== rootPath && base.startsWith('.')) {
    return true;
  }
  // Skip extremely noisy Linux container/cache mounts inside /var/lib/docker if scanning root
  if (fullPath === '/var/lib/docker/overlay2' || fullPath === '/var/lib/containerd') return true;
  return false;
}

function formatModeOctal(mode) {
  if (!mode) return '—';
  return (mode & 0o777).toString(8).padStart(4, '0');
}

class SystemScanner {
  constructor() {
    this.active = null; // current job state
    this.cancelled = false;
  }

  getLatestCompletedScan() {
    return db
      .prepare(`SELECT * FROM sys_scans WHERE status = 'completed' ORDER BY completed_at DESC LIMIT 1`)
      .get() || null;
  }

  getLatestScan() {
    return db
      .prepare(`SELECT * FROM sys_scans ORDER BY started_at DESC LIMIT 1`)
      .get() || null;
  }

  getStatus() {
    const latestCompleted = this.getLatestCompletedScan();
    if (this.active) {
      return {
        ...this.active,
        elapsedMs: Date.now() - this.active.startedAtMs,
        latestCompleted,
      };
    }
    return {
      status: latestCompleted ? 'completed' : 'idle',
      filesScanned: latestCompleted?.files_scanned || 0,
      dirsScanned: latestCompleted?.dirs_scanned || 0,
      totalBytes: latestCompleted?.total_bytes || 0,
      errorCount: latestCompleted?.error_count || 0,
      rootPath: latestCompleted?.root_path || os.homedir(),
      currentPath: '',
      elapsedMs: latestCompleted?.elapsed_ms || 0,
      latestCompleted,
    };
  }

  cancel() {
    if (this.active && this.active.status === 'running') {
      this.cancelled = true;
      return true;
    }
    return false;
  }

  startScan({
    rootPath = '/',
    includeHidden = false,
    maxFiles = 250000,
    oneFileSystem = false,
    excludePaths = [],
  } = {}) {
    if (this.active && this.active.status === 'running') {
      throw new Error('A system scan is already running. Cancel it or wait for it to finish.');
    }

    const resolvedRoot = path.resolve(rootPath || '/');
    if (!fs.existsSync(resolvedRoot)) {
      throw new Error(`Path does not exist: ${resolvedRoot}`);
    }
    const stat = fs.statSync(resolvedRoot);
    if (!stat.isDirectory()) {
      throw new Error(`Path is not a directory: ${resolvedRoot}`);
    }

    const scanId = crypto.randomUUID();
    const startedAt = new Date().toISOString();
    const startedAtMs = Date.now();

    db.prepare(
      `INSERT INTO sys_scans (id, root_path, status, started_at) VALUES (?, ?, 'running', ?)`
    ).run(scanId, resolvedRoot, startedAt);

    this.cancelled = false;
    this.active = {
      id: scanId,
      rootPath: resolvedRoot,
      status: 'running',
      filesScanned: 0,
      dirsScanned: 0,
      totalBytes: 0,
      errorCount: 0,
      currentPath: resolvedRoot,
      startedAt,
      startedAtMs,
      includeHidden: Boolean(includeHidden),
      truncated: false,
    };

    // Fire asynchronously without blocking HTTP response
    this._runScan(scanId, resolvedRoot, {
      includeHidden: Boolean(includeHidden),
      maxFiles: Math.max(1000, Math.min(500000, Number(maxFiles) || 250000)),
      oneFileSystem: Boolean(oneFileSystem),
      rootDev: stat.dev,
      excludePaths: Array.isArray(excludePaths) ? excludePaths.map((p) => path.resolve(p)) : [],
    }).catch((err) => {
      console.error('System scan error:', err);
      if (this.active?.id === scanId) {
        this.active.status = 'error';
        this.active.error = err.message;
      }
      db.prepare(`UPDATE sys_scans SET status = 'error', completed_at = ?, note = ? WHERE id = ?`)
        .run(new Date().toISOString(), String(err.message).slice(0, 200), scanId);
    });

    return this.getStatus();
  }

  async _runScan(scanId, rootPath, opts) {
    const startMs = Date.now();
    const fileBatch = [];
    const dirMap = new Map(); // path -> { parentDir, name, ownBytes, fileCount, dirCount, totalBytes }
    const BATCH_SIZE = 800;

    const insertFileStmt = db.prepare(
      `INSERT INTO sys_files (scan_id, path, parent_dir, name, ext, category, size_bytes, mtime_ms, uid, mode)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const flushFiles = () => {
      if (fileBatch.length === 0) return;
      db.exec('BEGIN TRANSACTION');
      try {
        for (const r of fileBatch) {
          insertFileStmt.run(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9]);
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
      fileBatch.length = 0;
    };

    const ensureDir = (dirPath) => {
      if (!dirMap.has(dirPath)) {
        const parentDir = dirPath === '/' ? '' : path.dirname(dirPath);
        const name = dirPath === '/' ? '/' : path.basename(dirPath);
        dirMap.set(dirPath, { path: dirPath, parentDir, name, ownBytes: 0, totalBytes: 0, fileCount: 0, dirCount: 0 });
      }
      return dirMap.get(dirPath);
    };

    // Iterative DFS stack to avoid recursion depth overflow
    const stack = [rootPath];
    ensureDir(rootPath);

    let filesScanned = 0;
    let dirsScanned = 0;
    let totalBytes = 0;
    let errorCount = 0;
    let truncated = false;
    let tick = 0;

    while (stack.length > 0) {
      if (this.cancelled) break;
      if (filesScanned >= opts.maxFiles) {
        truncated = true;
        break;
      }

      const currentDir = stack.pop();
      if (this.active) this.active.currentPath = currentDir;
      dirsScanned += 1;

      const dEntry = ensureDir(currentDir);

      let dir;
      try {
        dir = await fsp.opendir(currentDir);
      } catch {
        errorCount += 1;
        continue;
      }

      try {
        for await (const dirent of dir) {
          if (this.cancelled) break;
          if (filesScanned >= opts.maxFiles) {
            truncated = true;
            break;
          }

          const fullPath = currentDir === '/' ? `/${dirent.name}` : `${currentDir}/${dirent.name}`;
          if (!opts.includeHidden && dirent.name.startsWith('.')) {
            continue;
          }

          if (dirent.isSymbolicLink()) continue;

          if (dirent.isDirectory()) {
            if (shouldSkipDir(fullPath, { includeHidden: opts.includeHidden, rootPath, excludePaths: opts.excludePaths })) {
              continue;
            }
            if (opts.oneFileSystem) {
              try {
                const ds = await fsp.lstat(fullPath);
                if (ds.dev !== opts.rootDev) continue;
              } catch {
                errorCount += 1;
                continue;
              }
            }
            dEntry.dirCount += 1;
            ensureDir(fullPath);
            stack.push(fullPath);
          } else if (dirent.isFile()) {
            try {
              const st = await fsp.lstat(fullPath);
              const size = Number(st.size) || 0;
              const ext = path.extname(dirent.name).toLowerCase();
              const cat = classifySystemCategory(dirent.name, ext);

              dEntry.ownBytes += size;
              dEntry.fileCount += 1;
              totalBytes += size;
              filesScanned += 1;

              fileBatch.push([
                scanId,
                fullPath,
                currentDir,
                dirent.name,
                ext,
                cat,
                size,
                Math.round(st.mtimeMs || 0),
                st.uid || 0,
                st.mode || 0,
              ]);

              if (fileBatch.length >= BATCH_SIZE) {
                flushFiles();
              }
            } catch {
              errorCount += 1;
            }
          }

          // Periodically yield to event loop so SSE telemetry & API stay super responsive
          tick += 1;
          if (tick % 400 === 0) {
            if (this.active) {
              this.active.filesScanned = filesScanned;
              this.active.dirsScanned = dirsScanned;
              this.active.totalBytes = totalBytes;
              this.active.errorCount = errorCount;
            }
            await new Promise((r) => setImmediate(r));
          }
        }
      } catch {
        errorCount += 1;
      }
    }

    flushFiles();

    // Bottom-up roll-up of recursive directory totalBytes & fileCount
    const allDirs = Array.from(dirMap.values()).sort((a, b) => b.path.length - a.path.length);
    for (const d of allDirs) {
      d.totalBytes += d.ownBytes;
      if (d.path !== rootPath && d.parentDir && dirMap.has(d.parentDir)) {
        const parent = dirMap.get(d.parentDir);
        parent.totalBytes += d.totalBytes;
        parent.fileCount += d.fileCount;
      }
    }

    // Store dirs in SQLite
    const insertDirStmt = db.prepare(
      `INSERT OR REPLACE INTO sys_dirs (scan_id, path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    db.exec('BEGIN TRANSACTION');
    try {
      for (const d of allDirs) {
        insertDirStmt.run(scanId, d.path, d.parentDir, d.name, d.ownBytes, d.totalBytes, d.fileCount, d.dirCount);
      }
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }

    const elapsedMs = Date.now() - startMs;
    const finalStatus = this.cancelled ? 'cancelled' : 'completed';
    const note = truncated ? `Indexed first ${opts.maxFiles.toLocaleString()} files (safety cap)` : '';

    db.prepare(
      `UPDATE sys_scans SET status = ?, files_scanned = ?, dirs_scanned = ?, total_bytes = ?, error_count = ?, completed_at = ?, elapsed_ms = ?, note = ?
       WHERE id = ?`
    ).run(finalStatus, filesScanned, dirsScanned, totalBytes, errorCount, new Date().toISOString(), elapsedMs, note, scanId);

    // Keep only the latest 2 completed scans so DB stays compact
    const oldScans = db
      .prepare(`SELECT id FROM sys_scans WHERE status != 'running' AND id != ? ORDER BY started_at DESC`)
      .all(scanId);
    for (let i = 1; i < oldScans.length; i++) {
      db.prepare('DELETE FROM sys_files WHERE scan_id = ?').run(oldScans[i].id);
      db.prepare('DELETE FROM sys_dirs WHERE scan_id = ?').run(oldScans[i].id);
      db.prepare('DELETE FROM sys_scans WHERE id = ?').run(oldScans[i].id);
    }

    if (this.active?.id === scanId) {
      this.active = {
        ...this.active,
        status: finalStatus,
        filesScanned,
        dirsScanned,
        totalBytes,
        errorCount,
        elapsedMs,
        truncated,
        currentPath: '',
        note,
      };
    }
    if (finalStatus === 'completed' && typeof this.onScanComplete === 'function') {
      try {
        this.onScanComplete(scanId);
      } catch {
        // ignore snapshot hook error
      }
    }
  }

  getOverview() {
    const scan = this.getLatestCompletedScan();
    if (!scan) {
      return { hasScan: false, scan: null, status: this.getStatus() };
    }

    const byCategory = db
      .prepare(
        `SELECT category, COUNT(*) as count, COALESCE(SUM(size_bytes), 0) as bytes
         FROM sys_files WHERE scan_id = ? GROUP BY category ORDER BY bytes DESC`
      )
      .all(scan.id)
      .map((r) => ({ category: r.category, count: Number(r.count), bytes: Number(r.bytes) }));

    const topFiles = db
      .prepare(
        `SELECT path, parent_dir, name, ext, category, size_bytes, mtime_ms, uid, mode
         FROM sys_files WHERE scan_id = ? ORDER BY size_bytes DESC LIMIT 20`
      )
      .all(scan.id)
      .map((r) => ({
        path: r.path,
        parentDir: r.parent_dir,
        name: r.name,
        ext: r.ext,
        category: r.category,
        sizeBytes: Number(r.size_bytes),
        mtimeMs: Number(r.mtime_ms),
        protected: isProtectedPath(r.path),
        permissions: formatModeOctal(r.mode),
      }));

    const topDirs = db
      .prepare(
        `SELECT path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count
         FROM sys_dirs WHERE scan_id = ? AND parent_dir = ? ORDER BY total_bytes DESC LIMIT 25`
      )
      .all(scan.id, scan.root_path)
      .map((d) => ({
        path: d.path,
        parentDir: d.parent_dir,
        name: d.name,
        ownBytes: Number(d.own_bytes),
        totalBytes: Number(d.total_bytes),
        fileCount: Number(d.file_count),
        dirCount: Number(d.dir_count),
      }));

    const buckets = db
      .prepare(
        `SELECT
           SUM(CASE WHEN size_bytes >= 1073741824 THEN 1 ELSE 0 END) as gt_1gb_c,
           SUM(CASE WHEN size_bytes >= 1073741824 THEN size_bytes ELSE 0 END) as gt_1gb_b,
           SUM(CASE WHEN size_bytes >= 104857600 AND size_bytes < 1073741824 THEN 1 ELSE 0 END) as mb100_1gb_c,
           SUM(CASE WHEN size_bytes >= 104857600 AND size_bytes < 1073741824 THEN size_bytes ELSE 0 END) as mb100_1gb_b,
           SUM(CASE WHEN size_bytes >= 10485760 AND size_bytes < 104857600 THEN 1 ELSE 0 END) as mb10_100_c,
           SUM(CASE WHEN size_bytes >= 10485760 AND size_bytes < 104857600 THEN size_bytes ELSE 0 END) as mb10_100_b,
           SUM(CASE WHEN size_bytes < 10485760 THEN 1 ELSE 0 END) as lt_10mb_c,
           SUM(CASE WHEN size_bytes < 10485760 THEN size_bytes ELSE 0 END) as lt_10mb_b
         FROM sys_files WHERE scan_id = ?`
      )
      .get(scan.id);

    const dupSummary = db
      .prepare(
        `SELECT COUNT(*) as groups_count, COALESCE(SUM(extra_bytes), 0) as reclaim_bytes
         FROM (
           SELECT (COUNT(*) - 1) * size_bytes as extra_bytes
           FROM sys_files WHERE scan_id = ? AND size_bytes >= 1048576
           GROUP BY size_bytes HAVING COUNT(*) > 1
         )`
      )
      .get(scan.id);

    return {
      hasScan: true,
      scan,
      status: this.getStatus(),
      byCategory,
      topFiles,
      topDirs,
      sizeBuckets: [
        { label: '> 1 GB', count: Number(buckets.gt_1gb_c || 0), bytes: Number(buckets.gt_1gb_b || 0), color: '#ef4444' },
        { label: '100 MB – 1 GB', count: Number(buckets.mb100_1gb_c || 0), bytes: Number(buckets.mb100_1gb_b || 0), color: '#f59e0b' },
        { label: '10 – 100 MB', count: Number(buckets.mb10_100_c || 0), bytes: Number(buckets.mb10_100_b || 0), color: '#4f46e5' },
        { label: '< 10 MB', count: Number(buckets.lt_10mb_c || 0), bytes: Number(buckets.lt_10mb_b || 0), color: '#10b981' },
      ],
      duplicatePotential: {
        candidateGroups: Number(dupSummary.groups_count || 0),
        reclaimableBytes: Number(dupSummary.reclaim_bytes || 0),
      },
    };
  }

  queryFiles({ search = '', category = 'all', ext = '', minSize = 0, dir = '', sort = 'size', order = 'desc', page = 1, limit = 50 }) {
    const scan = this.getLatestCompletedScan();
    if (!scan) return { hasScan: false, files: [], total: 0, page: 1, limit };

    const where = ['scan_id = ?'];
    const params = [scan.id];

    if (search && search.trim()) {
      const q = `%${search.trim()}%`;
      where.push('(name LIKE ? OR path LIKE ?)');
      params.push(q, q);
    }
    if (category && category !== 'all') {
      where.push('category = ?');
      params.push(category);
    }
    if (ext && ext.trim()) {
      const cleanExt = ext.trim().toLowerCase().startsWith('.') ? ext.trim().toLowerCase() : `.${ext.trim().toLowerCase()}`;
      where.push('ext = ?');
      params.push(cleanExt);
    }
    if (Number(minSize) > 0) {
      where.push('size_bytes >= ?');
      params.push(Number(minSize));
    }
    if (dir && dir.trim()) {
      const d = path.resolve(dir.trim());
      where.push('(parent_dir = ? OR parent_dir LIKE ?)');
      params.push(d, d === '/' ? '/%' : `${d}/%`);
    }

    const sortMap = {
      size: 'size_bytes',
      mtime: 'mtime_ms',
      name: 'name',
      category: 'category',
    };
    const col = sortMap[sort] || 'size_bytes';
    const sqlDir = order === 'asc' ? 'ASC' : 'DESC';
    const safeLimit = Math.max(10, Math.min(200, Number(limit) || 50));
    const safePage = Math.max(1, Number(page) || 1);
    const offset = (safePage - 1) * safeLimit;

    const total = db.prepare(`SELECT COUNT(*) as c FROM sys_files WHERE ${where.join(' AND ')}`).get(...params).c;
    const rows = db
      .prepare(
        `SELECT path, parent_dir, name, ext, category, size_bytes, mtime_ms, uid, mode
         FROM sys_files WHERE ${where.join(' AND ')}
         ORDER BY ${col} ${sqlDir}
         LIMIT ? OFFSET ?`
      )
      .all(...params, safeLimit, offset);

    return {
      hasScan: true,
      scanId: scan.id,
      rootPath: scan.root_path,
      total: Number(total),
      page: safePage,
      limit: safeLimit,
      files: rows.map((r) => ({
        path: r.path,
        parentDir: r.parent_dir,
        name: r.name,
        ext: r.ext,
        category: r.category,
        sizeBytes: Number(r.size_bytes),
        mtimeMs: Number(r.mtime_ms),
        permissions: formatModeOctal(r.mode),
        protected: isProtectedPath(r.path),
      })),
    };
  }

  getDirSizes(targetPath) {
    const scan = this.getLatestCompletedScan();
    if (!scan) return { hasScan: false, current: null, children: [] };
    const resolved = path.resolve(targetPath || scan.root_path);
    const current = db.prepare(`SELECT * FROM sys_dirs WHERE scan_id = ? AND path = ?`).get(scan.id, resolved);
    const children = db
      .prepare(`SELECT * FROM sys_dirs WHERE scan_id = ? AND parent_dir = ? ORDER BY total_bytes DESC LIMIT 50`)
      .all(scan.id, resolved)
      .map((d) => ({
        path: d.path,
        parentDir: d.parent_dir,
        name: d.name,
        ownBytes: Number(d.own_bytes),
        totalBytes: Number(d.total_bytes),
        fileCount: Number(d.file_count),
        dirCount: Number(d.dir_count),
      }));

    // Also include top direct files in this directory
    const files = db
      .prepare(`SELECT path, name, ext, category, size_bytes, mtime_ms, mode FROM sys_files WHERE scan_id = ? AND parent_dir = ? ORDER BY size_bytes DESC LIMIT 30`)
      .all(scan.id, resolved)
      .map((r) => ({
        path: r.path,
        name: r.name,
        ext: r.ext,
        category: r.category,
        sizeBytes: Number(r.size_bytes),
        mtimeMs: Number(r.mtime_ms),
        permissions: formatModeOctal(r.mode),
        protected: isProtectedPath(r.path),
      }));

    return {
      hasScan: true,
      scanRoot: scan.root_path,
      current: current
        ? {
            path: current.path,
            parentDir: current.parent_dir,
            name: current.name,
            ownBytes: Number(current.own_bytes),
            totalBytes: Number(current.total_bytes),
            fileCount: Number(current.file_count),
            dirCount: Number(current.dir_count),
          }
        : null,
      children,
      files,
    };
  }

  async browseDirectory(targetPath, { showHidden = false } = {}) {
    const resolved = path.resolve(targetPath || os.homedir());
    if (!isSafeReadablePath(resolved)) {
      throw new Error('Cannot browse virtual kernel filesystem path (/proc, /sys, /dev).');
    }
    const entries = await fsp.readdir(resolved, { withFileTypes: true });
    const latestScan = this.getLatestCompletedScan();
    const dirSizesMap = new Map();
    if (latestScan) {
      const scannedChildren = db
        .prepare(`SELECT path, total_bytes, file_count FROM sys_dirs WHERE scan_id = ? AND parent_dir = ?`)
        .all(latestScan.id, resolved);
      for (const sc of scannedChildren) {
        dirSizesMap.set(sc.path, { totalBytes: Number(sc.total_bytes), fileCount: Number(sc.file_count) });
      }
    }

    const dirs = [];
    const files = [];

    for (const ent of entries) {
      if (!showHidden && ent.name.startsWith('.')) continue;
      const fullPath = resolved === '/' ? `/${ent.name}` : `${resolved}/${ent.name}`;
      let st = null;
      try {
        st = await fsp.lstat(fullPath);
      } catch {
        continue;
      }
      const isSym = ent.isSymbolicLink();
      if (ent.isDirectory()) {
        const scanned = dirSizesMap.get(fullPath);
        dirs.push({
          name: ent.name,
          path: fullPath,
          isDir: true,
          isSymlink: isSym,
          sizeBytes: scanned ? scanned.totalBytes : null,
          fileCount: scanned ? scanned.fileCount : null,
          mtimeMs: Math.round(st.mtimeMs || 0),
          permissions: formatModeOctal(st.mode),
          protected: isProtectedPath(fullPath),
        });
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        files.push({
          name: ent.name,
          path: fullPath,
          isDir: false,
          isSymlink: isSym,
          ext,
          category: classifySystemCategory(ent.name, ext),
          mimeType: guessMimeType(ent.name),
          sizeBytes: Number(st.size) || 0,
          mtimeMs: Math.round(st.mtimeMs || 0),
          permissions: formatModeOctal(st.mode),
          protected: isProtectedPath(fullPath),
        });
      }
    }

    dirs.sort((a, b) => (b.sizeBytes ?? -1) - (a.sizeBytes ?? -1) || a.name.localeCompare(b.name));
    files.sort((a, b) => b.sizeBytes - a.sizeBytes);

    return {
      path: resolved,
      parent: resolved === '/' ? null : path.dirname(resolved),
      home: os.homedir(),
      dirs,
      files,
      hasScanSizes: dirSizesMap.size > 0,
    };
  }

  async findDuplicates({ minBytes = 1048576, maxGroups = 25 } = {}) {
    const scan = this.getLatestCompletedScan();
    if (!scan) return { hasScan: false, groups: [], totalReclaimableBytes: 0 };

    const candidateSizes = db
      .prepare(
        `SELECT size_bytes, COUNT(*) as c
         FROM sys_files WHERE scan_id = ? AND size_bytes >= ?
         GROUP BY size_bytes HAVING COUNT(*) > 1
         ORDER BY (COUNT(*) - 1) * size_bytes DESC
         LIMIT ?`
      )
      .all(scan.id, Math.max(65536, Number(minBytes) || 1048576), Math.min(50, Number(maxGroups) || 25));

    const hashSample = async (filePath, size) => {
      // Fast partial hash for huge files (>64MB): first 1MB + last 1MB + size
      const fh = await fsp.open(filePath, 'r');
      try {
        const h = crypto.createHash('sha256');
        h.update(String(size));
        if (size <= 64 * 1024 * 1024) {
          const buf = Buffer.alloc(1024 * 1024);
          let pos = 0;
          while (pos < size) {
            const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, size - pos), pos);
            if (!bytesRead) break;
            h.update(buf.subarray(0, bytesRead));
            pos += bytesRead;
          }
        } else {
          const chunk = 1024 * 1024;
          const b1 = Buffer.alloc(chunk);
          await fh.read(b1, 0, chunk, 0);
          h.update(b1);
          const b2 = Buffer.alloc(chunk);
          await fh.read(b2, 0, chunk, Math.max(0, size - chunk));
          h.update(b2);
        }
        return h.digest('hex');
      } finally {
        await fh.close();
      }
    };

    const groups = [];
    let totalReclaimableBytes = 0;

    for (const row of candidateSizes) {
      const files = db
        .prepare(`SELECT path, name, category, size_bytes, mtime_ms FROM sys_files WHERE scan_id = ? AND size_bytes = ? LIMIT 15`)
        .all(scan.id, row.size_bytes);

      const byHash = new Map();
      for (const f of files) {
        if (!isSafeReadablePath(f.path)) continue;
        try {
          const st = await fsp.lstat(f.path);
          if (!st.isFile() || st.size !== row.size_bytes) continue;
          const hash = await hashSample(f.path, st.size);
          if (!byHash.has(hash)) byHash.set(hash, []);
          byHash.get(hash).push({
            path: f.path,
            name: f.name,
            category: f.category,
            sizeBytes: Number(f.size_bytes),
            mtimeMs: Number(f.mtime_ms),
            protected: isProtectedPath(f.path),
          });
        } catch {
          // skip unreadable
        }
      }

      for (const [hash, list] of byHash.entries()) {
        if (list.length > 1) {
          const reclaim = (list.length - 1) * Number(row.size_bytes);
          totalReclaimableBytes += reclaim;
          groups.push({
            hash: hash.slice(0, 16),
            sizeBytes: Number(row.size_bytes),
            reclaimableBytes: reclaim,
            files: list,
          });
        }
      }
    }

    groups.sort((a, b) => b.reclaimableBytes - a.reclaimableBytes);
    return { hasScan: true, groups, totalReclaimableBytes };
  }
}

export const scanner = new SystemScanner();
