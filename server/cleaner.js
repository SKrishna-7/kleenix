import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { DATA_DIR } from './config.js';
import { isProtectedPath } from './scanner.js';

const HOME = os.homedir();
const UID = typeof process.getuid === 'function' ? process.getuid() : null;

const CATEGORY_DEFS = {
  trash: {
    id: 'trash',
    name: 'Trash Bin',
    description: 'Files you already deleted waiting in ~/.local/share/Trash.',
    safety: 'safe',
    color: '#ef4444',
  },
  thumbnails: {
    id: 'thumbnails',
    name: 'Thumbnail Cache',
    description: 'Cached image/video preview thumbnails (auto-regenerated when needed).',
    safety: 'safe',
    color: '#10b981',
  },
  browsers: {
    id: 'browsers',
    name: 'Browser Caches',
    description: 'Temporary web cache from Chrome, Chromium, Brave, and Firefox (does NOT delete passwords or bookmarks).',
    safety: 'safe',
    color: '#0ea5e9',
  },
  pkg_caches: {
    id: 'pkg_caches',
    name: 'Package Manager Caches',
    description: 'Downloaded caches from pip, npm, yarn, pnpm, Go build, Cargo, and uv.',
    safety: 'safe',
    color: '#4f46e5',
  },
  temp_files: {
    id: 'temp_files',
    name: 'Temporary & Shader Files',
    description: 'User-owned files in /tmp (>24h old), shader caches, and stale crash dumps.',
    safety: 'safe',
    color: '#06b6d4',
  },
  dev_caches: {
    id: 'dev_caches',
    name: 'Python & Test Caches',
    description: 'Safe-to-rebuild __pycache__, .pytest_cache, .mypy_cache, and .ruff_cache directories.',
    safety: 'safe',
    color: '#14b8a6',
  },
  logs_old: {
    id: 'logs_old',
    name: 'Old Log & Temp Files',
    description: 'Session error logs, .tmp, .bak, .swp, and .old leftover files inside your home directory.',
    safety: 'moderate',
    color: '#f59e0b',
  },
  node_modules: {
    id: 'node_modules',
    name: 'Node Modules Folders',
    description: 'Project node_modules directories (can always be reinstalled with npm install).',
    safety: 'moderate',
    color: '#8b5cf6',
  },
  installers: {
    id: 'installers',
    name: 'Downloaded Installers & Archives',
    description: '.deb, .AppImage, .iso, and large archives inside ~/Downloads.',
    safety: 'caution',
    color: '#f97316',
  },
  ai_caches: {
    id: 'ai_caches',
    name: 'AI / ML Model Caches',
    description: 'Cached HuggingFace / PyTorch / Ollama weights (review carefully before deleting!).',
    safety: 'caution',
    color: '#ec4899',
  },
};

function isVaultOSInternal(targetPath) {
  const r = path.resolve(targetPath);
  const d = path.resolve(DATA_DIR);
  return r === d || r.startsWith(d + path.sep);
}

function isAllowedCleanPath(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  const resolved = path.resolve(targetPath);
  if (isProtectedPath(resolved)) return false;
  if (isVaultOSInternal(resolved)) return false;
  // Allow only inside user's home directory, /tmp, or /var/crash
  if (
    resolved.startsWith(HOME + path.sep) ||
    resolved.startsWith('/tmp/') ||
    resolved.startsWith('/var/crash/')
  ) {
    return true;
  }
  return false;
}

async function dirSizeFast(dirPath, maxEntries = 30000) {
  let totalBytes = 0;
  let fileCount = 0;
  const stack = [dirPath];
  let visited = 0;

  while (stack.length > 0 && visited < maxEntries) {
    const cur = stack.pop();
    let dir;
    try {
      dir = await fsp.opendir(cur);
    } catch {
      continue;
    }
    try {
      for await (const ent of dir) {
        if (visited >= maxEntries) break;
        visited += 1;
        const full = path.join(cur, ent.name);
        if (ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) {
          stack.push(full);
        } else if (ent.isFile()) {
          try {
            const st = await fsp.lstat(full);
            totalBytes += Number(st.size) || 0;
            fileCount += 1;
          } catch {
            // skip
          }
        }
      }
    } catch {
      // skip
    }
  }
  return { totalBytes, fileCount, truncated: visited >= maxEntries };
}

class JunkCleaner {
  constructor() {
    this.lastScan = null;
    this.itemIndex = new Map(); // id -> item metadata (prevents arbitrary path injection on /clean)
  }

  makeItem({ categoryId, targetPath, label, sizeBytes, fileCount = 1, isDir = false, detail = '' }) {
    const id = crypto.createHash('sha1').update(`${categoryId}:${targetPath}`).digest('hex').slice(0, 14);
    const cat = CATEGORY_DEFS[categoryId];
    const item = {
      id,
      categoryId,
      safety: cat.safety,
      path: targetPath,
      label: label || path.basename(targetPath),
      sizeBytes: Number(sizeBytes) || 0,
      fileCount: Number(fileCount) || 1,
      isDir: Boolean(isDir),
      detail,
      defaultSelected: cat.safety === 'safe',
    };
    this.itemIndex.set(id, item);
    return item;
  }

  async addPathIfExists(items, categoryId, targetPath, label, detail = '') {
    if (!fs.existsSync(targetPath)) return;
    if (!isAllowedCleanPath(targetPath)) return;
    try {
      const st = await fsp.lstat(targetPath);
      if (st.isDirectory()) {
        const { totalBytes, fileCount } = await dirSizeFast(targetPath);
        if (totalBytes > 0 || fileCount > 0) {
          items.push(this.makeItem({ categoryId, targetPath, label, sizeBytes: totalBytes, fileCount, isDir: true, detail }));
        }
      } else if (st.isFile() && st.size > 0) {
        items.push(this.makeItem({ categoryId, targetPath, label, sizeBytes: st.size, fileCount: 1, isDir: false, detail }));
      }
    } catch {
      // skip unreadable
    }
  }

  async scan() {
    const started = Date.now();
    this.itemIndex.clear();
    const allItems = [];

    // 1. Trash Bin
    await this.addPathIfExists(allItems, 'trash', path.join(HOME, '.local/share/Trash/files'), 'Trash Files', 'Deleted files waiting to be emptied');
    await this.addPathIfExists(allItems, 'trash', path.join(HOME, '.local/share/Trash/info'), 'Trash Metadata', 'Trash restore info records');

    // 2. Thumbnails
    await this.addPathIfExists(allItems, 'thumbnails', path.join(HOME, '.cache/thumbnails'), 'Desktop Thumbnails', 'GNOME / file manager preview cache');

    // 3. Browser Caches
    const browserCandidates = [
      ['.cache/google-chrome', 'Google Chrome Cache'],
      ['.cache/chromium', 'Chromium Cache'],
      ['.cache/BraveSoftware/Brave-Browser', 'Brave Browser Cache'],
      ['.cache/microsoft-edge', 'Microsoft Edge Cache'],
      ['.cache/mozilla/firefox', 'Firefox Web Cache'],
    ];
    for (const [rel, label] of browserCandidates) {
      await this.addPathIfExists(allItems, 'browsers', path.join(HOME, rel), label, 'Safe web cache — logins & bookmarks stay intact');
    }

    // 4. Package Manager Caches
    const pkgCandidates = [
      ['.cache/pip', 'Python pip Cache'],
      ['.cache/uv', 'Python uv Cache'],
      ['.npm/_cacache', 'npm Download Cache'],
      ['.npm/_logs', 'npm Debug Logs'],
      ['.cache/yarn', 'Yarn Cache'],
      ['.cache/pnpm', 'pnpm Cache'],
      ['.cache/go-build', 'Go Build Cache'],
      ['.cargo/registry/cache', 'Rust Cargo Cache'],
      ['.cache/JetBrains', 'JetBrains IDE Cache'],
      ['.config/Code/CachedData', 'VS Code CachedData'],
      ['.config/Code/Cache', 'VS Code Cache'],
    ];
    for (const [rel, label] of pkgCandidates) {
      await this.addPathIfExists(allItems, 'pkg_caches', path.join(HOME, rel), label, 'Re-downloaded automatically when needed');
    }

    // 5. Temp & Shader Files
    await this.addPathIfExists(allItems, 'temp_files', path.join(HOME, '.cache/mesa_shader_cache'), 'Mesa GPU Shader Cache', 'Safe OpenGL/Vulkan shader cache');
    await this.addPathIfExists(allItems, 'temp_files', path.join(HOME, '.cache/nvidia'), 'NVIDIA Shader Cache', 'Safe GPU compiled shader cache');

    // User-owned /tmp files older than 24h
    try {
      const tmpEntries = await fsp.readdir('/tmp', { withFileTypes: true });
      const cutoff = Date.now() - 24 * 60 * 60 * 1000;
      for (const ent of tmpEntries) {
        if (ent.name.startsWith('.X') || ent.name.startsWith('systemd-') || ent.name.startsWith('snap')) continue;
        const full = path.join('/tmp', ent.name);
        try {
          const st = await fsp.lstat(full);
          if (UID !== null && st.uid !== UID) continue;
          if (st.mtimeMs > cutoff) continue;
          if (st.isFile() && st.size > 0) {
            allItems.push(this.makeItem({ categoryId: 'temp_files', targetPath: full, label: ent.name, sizeBytes: st.size, fileCount: 1, isDir: false, detail: 'Old temporary file (>24h)' }));
          } else if (st.isDirectory()) {
            const { totalBytes, fileCount } = await dirSizeFast(full, 5000);
            if (totalBytes > 0) {
              allItems.push(this.makeItem({ categoryId: 'temp_files', targetPath: full, label: ent.name, sizeBytes: totalBytes, fileCount, isDir: true, detail: 'Old temp directory (>24h)' }));
            }
          }
        } catch {
          // skip
        }
      }
    } catch {
      // skip
    }

    // 6. AI / ML Model Caches (CAUTION — never pre-selected)
    const aiCandidates = [
      ['.cache/huggingface', 'HuggingFace Hub Cache'],
      ['.cache/torch', 'PyTorch Model Cache'],
      ['.ollama/models', 'Ollama LLM Models'],
    ];
    for (const [rel, label] of aiCandidates) {
      await this.addPathIfExists(allItems, 'ai_caches', path.join(HOME, rel), label, 'Downloaded ML weights — will re-download if needed');
    }

    // 7. Old session logs in HOME
    try {
      const homeEnts = await fsp.readdir(HOME, { withFileTypes: true });
      for (const ent of homeEnts) {
        if (!ent.isFile()) continue;
        if (/^(\.xsession-errors.*|.*\.log|.*\.tmp|.*\.bak|.*\.swp|core\.\d+)$/.test(ent.name)) {
          await this.addPathIfExists(allItems, 'logs_old', path.join(HOME, ent.name), ent.name, 'Log / leftover file in home directory');
        }
      }
    } catch {
      // skip
    }

    // 8. Downloaded Installers & Archives inside ~/Downloads
    const dlDir = path.join(HOME, 'Downloads');
    try {
      if (fs.existsSync(dlDir)) {
        const dlEnts = await fsp.readdir(dlDir, { withFileTypes: true });
        for (const ent of dlEnts) {
          if (!ent.isFile()) continue;
          const lower = ent.name.toLowerCase();
          if (['.deb', '.rpm', '.appimage', '.iso', '.dmg', '.zip', '.tar.gz', '.tgz', '.xz', '.rar', '.7z'].some((ext) => lower.endsWith(ext))) {
            await this.addPathIfExists(allItems, 'installers', path.join(dlDir, ent.name), ent.name, 'Installer / archive in ~/Downloads');
          }
        }
      }
    } catch {
      // skip
    }

    // 9. Shallow walk of HOME (depth <= 4) for __pycache__, .pytest_cache, .mypy_cache, node_modules, *.tmp/*.swp
    const devCacheNames = new Set(['__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.parcel-cache']);
    const stack = [{ dir: HOME, depth: 0 }];
    let walked = 0;
    const MAX_WALK = 2500;
    let foundPyCache = 0;
    let foundNodeModules = 0;

    while (stack.length > 0 && walked < MAX_WALK) {
      const { dir, depth } = stack.pop();
      if (depth > 4) continue;
      walked += 1;

      let d;
      try {
        d = await fsp.opendir(dir);
      } catch {
        continue;
      }

      try {
        for await (const ent of d) {
          const full = path.join(dir, ent.name);
          if (isVaultOSInternal(full)) continue;
          if (ent.isSymbolicLink()) continue;

          if (ent.isDirectory()) {
            if (ent.name === 'node_modules') {
              if (foundNodeModules < 25) {
                foundNodeModules += 1;
                const { totalBytes, fileCount } = await dirSizeFast(full, 12000);
                if (totalBytes >= 1024 * 1024) {
                  allItems.push(this.makeItem({
                    categoryId: 'node_modules',
                    targetPath: full,
                    label: path.relative(HOME, full),
                    sizeBytes: totalBytes,
                    fileCount,
                    isDir: true,
                    detail: 'Rebuildable with npm install',
                  }));
                }
              }
              continue;
            }
            if (devCacheNames.has(ent.name)) {
              if (foundPyCache < 30) {
                foundPyCache += 1;
                const { totalBytes, fileCount } = await dirSizeFast(full, 3000);
                if (totalBytes > 0) {
                  allItems.push(this.makeItem({
                    categoryId: 'dev_caches',
                    targetPath: full,
                    label: path.relative(HOME, full),
                    sizeBytes: totalBytes,
                    fileCount,
                    isDir: true,
                    detail: 'Auto-recreated Python/tool cache',
                  }));
                }
              }
              continue;
            }
            // Skip hidden top-level dirs (handled explicitly above) and huge system dirs
            if (depth === 0 && (ent.name.startsWith('.') || ent.name === 'snap')) continue;
            if (['.git', '.venv', 'venv', 'dist', 'build', 'target'].includes(ent.name)) continue;
            stack.push({ dir: full, depth: depth + 1 });
          } else if (ent.isFile() && depth >= 1 && depth <= 3) {
            if (/\.(tmp|bak|swp|swo|old)$/.test(ent.name) || ent.name.endsWith('~')) {
              try {
                const st = await fsp.lstat(full);
                if (st.size > 0) {
                  allItems.push(this.makeItem({
                    categoryId: 'logs_old',
                    targetPath: full,
                    label: path.relative(HOME, full),
                    sizeBytes: st.size,
                    fileCount: 1,
                    isDir: false,
                    detail: 'Leftover temporary/backup file',
                  }));
                }
              } catch {
                // skip
              }
            }
          }
        }
      } catch {
        // skip
      }
    }

    // Aggregate into structured categories sorted by size descending
    const categories = Object.values(CATEGORY_DEFS).map((def) => {
      const items = allItems
        .filter((it) => it.categoryId === def.id)
        .sort((a, b) => b.sizeBytes - a.sizeBytes);
      const totalBytes = items.reduce((a, b) => a + b.sizeBytes, 0);
      const fileCount = items.reduce((a, b) => a + b.fileCount, 0);
      return {
        ...def,
        items,
        totalBytes,
        fileCount,
        itemCount: items.length,
      };
    }).filter((c) => c.items.length > 0)
      .sort((a, b) => b.totalBytes - a.totalBytes);

    const totalReclaimableBytes = categories.reduce((a, c) => a + c.totalBytes, 0);
    const safeBytes = categories.filter((c) => c.safety === 'safe').reduce((a, c) => a + c.totalBytes, 0);
    const moderateBytes = categories.filter((c) => c.safety === 'moderate').reduce((a, c) => a + c.totalBytes, 0);
    const cautionBytes = categories.filter((c) => c.safety === 'caution').reduce((a, c) => a + c.totalBytes, 0);

    const result = {
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      totalReclaimableBytes,
      safeBytes,
      moderateBytes,
      cautionBytes,
      totalItems: allItems.length,
      categories,
    };
    this.lastScan = result;
    return result;
  }

  getLastScan() {
    return this.lastScan;
  }

  async cleanItems(itemIds = []) {
    if (!Array.isArray(itemIds) || itemIds.length === 0) {
      throw new Error('Select at least one junk item to clean.');
    }
    const started = Date.now();
    let freedBytes = 0;
    let itemsCleaned = 0;
    const errors = [];
    const cleanedPaths = [];

    for (const id of itemIds) {
      const item = this.itemIndex.get(id);
      if (!item) continue;
      if (!isAllowedCleanPath(item.path)) {
        errors.push({ path: item.path, error: 'Blocked by safety guard' });
        continue;
      }
      try {
        if (!fs.existsSync(item.path)) {
          this.itemIndex.delete(id);
          continue;
        }
        if (item.isDir) {
          // For trash/cache root dirs, remove contents and keep dir cleanly intact
          const ents = await fsp.readdir(item.path, { withFileTypes: true });
          if (['trash', 'thumbnails', 'browsers', 'pkg_caches', 'temp_files', 'ai_caches'].includes(item.categoryId)) {
            for (const ent of ents) {
              await fsp.rm(path.join(item.path, ent.name), { recursive: true, force: true });
            }
          } else {
            await fsp.rm(item.path, { recursive: true, force: true });
          }
        } else {
          await fsp.unlink(item.path);
        }
        freedBytes += item.sizeBytes;
        itemsCleaned += 1;
        cleanedPaths.push(item.path);
        this.itemIndex.delete(id);
      } catch (err) {
        errors.push({ path: item.path, error: err.message });
      }
    }

    // Update cached scan state
    if (this.lastScan) {
      const cleanedSet = new Set(itemIds);
      this.lastScan.categories = this.lastScan.categories
        .map((c) => {
          const remaining = c.items.filter((it) => !cleanedSet.has(it.id) || errors.some((e) => e.path === it.path));
          return {
            ...c,
            items: remaining,
            totalBytes: remaining.reduce((a, b) => a + b.sizeBytes, 0),
            fileCount: remaining.reduce((a, b) => a + b.fileCount, 0),
            itemCount: remaining.length,
          };
        })
        .filter((c) => c.items.length > 0);
      this.lastScan.totalReclaimableBytes = this.lastScan.categories.reduce((a, c) => a + c.totalBytes, 0);
      this.lastScan.safeBytes = this.lastScan.categories.filter((c) => c.safety === 'safe').reduce((a, c) => a + c.totalBytes, 0);
      this.lastScan.moderateBytes = this.lastScan.categories.filter((c) => c.safety === 'moderate').reduce((a, c) => a + c.totalBytes, 0);
      this.lastScan.cautionBytes = this.lastScan.categories.filter((c) => c.safety === 'caution').reduce((a, c) => a + c.totalBytes, 0);
      this.lastScan.totalItems = this.lastScan.categories.reduce((a, c) => a + c.itemCount, 0);
    }

    return {
      freedBytes,
      itemsCleaned,
      errors,
      cleanedPaths,
      durationMs: Date.now() - started,
      updatedScan: this.lastScan,
    };
  }
}

export const cleaner = new JunkCleaner();
