import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { db } from './db.js';
import { DATA_DIR } from './config.js';
import { telemetry } from './telemetry.js';
import { cleaner } from './cleaner.js';
import { scanner, isProtectedPath } from './scanner.js';

const HOME = os.homedir();

const MODEL_EXTS = new Set(['.safetensors', '.gguf', '.ckpt', '.pt', '.pth', '.onnx', '.weights']);
const REBUILDABLE_DIRS = new Set([
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.next',
  '.nuxt',
  '.turbo',
  '.parcel-cache',
  'target',
  'dist',
  'build',
]);
const PROJECT_MARKERS = new Set([
  'package.json',
  'pyproject.toml',
  'requirements.txt',
  'Cargo.toml',
  'go.mod',
  'pom.xml',
  'composer.json',
  'Gemfile',
  '.git',
]);

export function initInnovationTables() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS disk_snapshots (
      id TEXT PRIMARY KEY,
      root_path TEXT NOT NULL,
      total_bytes INTEGER NOT NULL,
      file_count INTEGER NOT NULL,
      dir_count INTEGER NOT NULL,
      top_dirs_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_disk_snapshots_created ON disk_snapshots(created_at DESC);
  `);
}

function isVaultOSInternal(targetPath) {
  const r = path.resolve(targetPath);
  const d = path.resolve(DATA_DIR);
  return r === d || r.startsWith(d + path.sep);
}

// ======================= 1. STORAGE TIME MACHINE =======================
export function recordDiskSnapshotFromLatestScan() {
  const scan = scanner.getLatestCompletedScan();
  if (!scan) throw new Error('Run a system scan first to save a Time Machine snapshot.');

  const dirs = db
    .prepare(
      `SELECT path, name, total_bytes, file_count
       FROM sys_dirs WHERE scan_id = ? AND total_bytes >= 1048576
       ORDER BY total_bytes DESC LIMIT 200`
    )
    .all(scan.id)
    .map((d) => ({ path: d.path, name: d.name, bytes: Number(d.total_bytes), fileCount: Number(d.file_count) }));

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO disk_snapshots (id, root_path, total_bytes, file_count, dir_count, top_dirs_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, scan.root_path, Number(scan.total_bytes), Number(scan.files_scanned), Number(scan.dirs_scanned), JSON.stringify(dirs), now);

  // Keep up to 30 snapshots
  const old = db.prepare(`SELECT id FROM disk_snapshots ORDER BY created_at DESC LIMIT 100 OFFSET 30`).all();
  for (const r of old) {
    db.prepare(`DELETE FROM disk_snapshots WHERE id = ?`).run(r.id);
  }
  return { id, rootPath: scan.root_path, totalBytes: Number(scan.total_bytes), createdAt: now };
}

export function getTimeMachineReport() {
  let snapshots = db.prepare(`SELECT * FROM disk_snapshots ORDER BY created_at DESC LIMIT 30`).all();
  const latestScan = scanner.getLatestCompletedScan();

  // Auto-seed a baseline snapshot from the existing completed scan if none saved yet
  if (snapshots.length === 0 && latestScan) {
    try {
      recordDiskSnapshotFromLatestScan();
      snapshots = db.prepare(`SELECT * FROM disk_snapshots ORDER BY created_at DESC LIMIT 30`).all();
    } catch {
      // ignore
    }
  }

  const rootMount = telemetry.latest?.storage?.root || null;
  if (snapshots.length === 0) {
    return { hasSnapshots: false, snapshots: [], deltas: [], totalDeltaBytes: 0, daysUntilFull: null };
  }

  const current = snapshots[0];
  const previous = snapshots[1] || null;
  const curDirs = JSON.parse(current.top_dirs_json || '[]');
  const prevDirs = previous ? JSON.parse(previous.top_dirs_json || '[]') : [];

  const prevMap = new Map(prevDirs.map((d) => [d.path, d.bytes]));
  const curMap = new Map(curDirs.map((d) => [d.path, d]));

  const deltas = [];
  if (previous) {
    const allPaths = new Set([...curMap.keys(), ...prevMap.keys()]);
    for (const p of allPaths) {
      if (p === current.root_path) continue;
      const curB = curMap.get(p)?.bytes ?? 0;
      const prevB = prevMap.get(p) ?? 0;
      const diff = curB - prevB;
      if (Math.abs(diff) >= 5 * 1024 * 1024) {
        deltas.push({
          path: p,
          name: path.basename(p) || p,
          currentBytes: curB,
          previousBytes: prevB,
          deltaBytes: diff,
        });
      }
    }
    deltas.sort((a, b) => Math.abs(b.deltaBytes) - Math.abs(a.deltaBytes));
  }

  const totalDeltaBytes = previous ? Number(current.total_bytes) - Number(previous.total_bytes) : 0;
  let daysUntilFull = null;
  if (previous && totalDeltaBytes > 0 && rootMount?.availBytes > 0) {
    const elapsedDays = Math.max(
      1 / 24,
      (new Date(current.created_at).getTime() - new Date(previous.created_at).getTime()) / 86400e3
    );
    const bytesPerDay = totalDeltaBytes / elapsedDays;
    if (bytesPerDay > 10 * 1024 * 1024) {
      daysUntilFull = Math.min(999, Math.max(1, Math.round(rootMount.availBytes / bytesPerDay)));
    }
  }

  return {
    hasSnapshots: true,
    current: {
      id: current.id,
      rootPath: current.root_path,
      totalBytes: Number(current.total_bytes),
      fileCount: Number(current.file_count),
      createdAt: current.created_at,
    },
    previous: previous
      ? {
          id: previous.id,
          rootPath: previous.root_path,
          totalBytes: Number(previous.total_bytes),
          fileCount: Number(previous.file_count),
          createdAt: previous.created_at,
        }
      : null,
    totalDeltaBytes,
    daysUntilFull,
    topGrowers: deltas.filter((d) => d.deltaBytes > 0).slice(0, 12),
    topShrinkers: deltas.filter((d) => d.deltaBytes < 0).slice(0, 8),
    topCurrentDirs: curDirs.filter((d) => d.path !== current.root_path).slice(0, 10),
    snapshots: snapshots.map((s) => ({
      id: s.id,
      rootPath: s.root_path,
      totalBytes: Number(s.total_bytes),
      fileCount: Number(s.file_count),
      dirCount: Number(s.dir_count),
      createdAt: s.created_at,
    })),
  };
}

// ======================= 2. AI MODEL HUB + VRAM FIT CHECKER =======================
function detectModelFormat(name, ext) {
  const lower = String(name || '').toLowerCase();
  if (ext === '.gguf') return 'GGUF (Quantized LLM)';
  if (ext === '.safetensors') {
    if (lower.includes('lora')) return 'SafeTensors LoRA';
    if (lower.includes('vae')) return 'SafeTensors VAE';
    if (lower.includes('diffusion') || lower.includes('xl') || lower.includes('flux')) return 'Diffusion Weights';
    return 'SafeTensors';
  }
  if (ext === '.onnx') return 'ONNX Runtime';
  if (ext === '.ckpt') return 'Checkpoint';
  if (ext === '.pt' || ext === '.pth') return 'PyTorch Weights';
  return 'Model / Tensor';
}

function computeVramFit(sizeBytes, gpuVramBytes, ramTotalBytes) {
  // Practical inference footprint ~1.18x weight size (activations + KV cache / buffers)
  const estNeedBytes = sizeBytes * 1.18;
  if (!gpuVramBytes || gpuVramBytes <= 0) {
    return { status: 'cpu_only', label: 'No GPU Detected', estVramBytes: estNeedBytes, tone: 'neutral' };
  }
  if (estNeedBytes <= gpuVramBytes * 0.92) {
    return { status: 'fits', label: 'Fits in VRAM', estVramBytes: estNeedBytes, tone: 'success' };
  }
  if (estNeedBytes <= gpuVramBytes * 1.85 && estNeedBytes <= (gpuVramBytes + ramTotalBytes * 0.5)) {
    return { status: 'offload', label: 'Partial RAM Offload', estVramBytes: estNeedBytes, tone: 'warning' };
  }
  return { status: 'too_large', label: 'Exceeds VRAM', estVramBytes: estNeedBytes, tone: 'danger' };
}

export function getAiModelsReport() {
  const scan = scanner.getLatestCompletedScan();
  const gpu = telemetry.latest?.gpu?.gpus?.[0] || null;
  const ramTotalBytes = telemetry.latest?.ram?.totalBytes || os.totalmem();
  const gpuVramBytes = gpu ? gpu.memoryTotalMB * 1024 * 1024 : 0;

  let rows = [];
  if (scan) {
    rows = db
      .prepare(
        `SELECT path, parent_dir, name, ext, size_bytes, mtime_ms
         FROM sys_files
         WHERE scan_id = ? AND (category = 'model' OR ext IN ('.safetensors','.gguf','.ckpt','.pt','.pth','.onnx','.weights'))
           AND size_bytes >= 20971520
         ORDER BY size_bytes DESC`
      )
      .all(scan.id);
  }

  // Track duplicates by exact size >= 50 MB or matching basename
  const sizeCount = new Map();
  const nameCount = new Map();
  for (const r of rows) {
    sizeCount.set(r.size_bytes, (sizeCount.get(r.size_bytes) || 0) + 1);
    const key = r.name.toLowerCase();
    nameCount.set(key, (nameCount.get(key) || 0) + 1);
  }

  const models = rows
    .filter((r) => MODEL_EXTS.has(String(r.ext || '').toLowerCase()) || r.size_bytes >= 100 * 1024 * 1024)
    .map((r) => {
      const sizeBytes = Number(r.size_bytes);
      const fit = computeVramFit(sizeBytes, gpuVramBytes, ramTotalBytes);
      const isDuplicate =
        (sizeBytes >= 50 * 1024 * 1024 && (sizeCount.get(sizeBytes) || 0) > 1) ||
        (sizeBytes >= 50 * 1024 * 1024 && (nameCount.get(r.name.toLowerCase()) || 0) > 1 && r.name.length > 10);
      return {
        path: r.path,
        parentDir: r.parent_dir,
        name: r.name,
        ext: r.ext,
        format: detectModelFormat(r.name, r.ext),
        sizeBytes,
        mtimeMs: Number(r.mtime_ms),
        fit,
        isDuplicate,
        protected: isProtectedPath(r.path),
      };
    });

  const totalBytes = models.reduce((a, m) => a + m.sizeBytes, 0);
  const fitsCount = models.filter((m) => m.fit.status === 'fits').length;
  const offloadCount = models.filter((m) => m.fit.status === 'offload').length;
  const tooLargeCount = models.filter((m) => m.fit.status === 'too_large').length;
  const duplicateCount = models.filter((m) => m.isDuplicate).length;

  return {
    hasScan: Boolean(scan),
    gpu: gpu
      ? {
          name: gpu.name,
          memoryTotalMB: gpu.memoryTotalMB,
          memoryUsedMB: gpu.memoryUsedMB,
          memoryTotalBytes: gpuVramBytes,
          utilizationPercent: gpu.utilizationPercent,
          temperatureC: gpu.temperatureC,
        }
      : null,
    summary: {
      count: models.length,
      totalBytes,
      fitsCount,
      offloadCount,
      tooLargeCount,
      duplicateCount,
    },
    models,
  };
}

// ======================= 3. PROJECT GRAVEYARD CLEANER =======================
const graveyardIndex = new Map(); // id -> { path, projectPath, sizeBytes, name }
let lastGraveyardScan = null;

async function dirSizeQuick(dirPath, maxEntries = 20000) {
  let bytes = 0;
  let files = 0;
  const stack = [dirPath];
  let seen = 0;
  while (stack.length > 0 && seen < maxEntries) {
    const cur = stack.pop();
    let d;
    try {
      d = await fsp.opendir(cur);
    } catch {
      continue;
    }
    try {
      for await (const ent of d) {
        if (seen >= maxEntries) break;
        seen += 1;
        if (ent.isSymbolicLink()) continue;
        const full = path.join(cur, ent.name);
        if (ent.isDirectory()) stack.push(full);
        else if (ent.isFile()) {
          try {
            const st = await fsp.lstat(full);
            bytes += Number(st.size) || 0;
            files += 1;
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // ignore
    }
  }
  return { bytes, files };
}

async function getProjectLastEditMs(projDir) {
  let latest = 0;
  const stack = [{ dir: projDir, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < 120) {
    const { dir, depth } = stack.pop();
    visited += 1;
    let ents;
    try {
      ents = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of ents) {
      if (REBUILDABLE_DIRS.has(ent.name) || ent.name === '.git') continue;
      const full = path.join(dir, ent.name);
      try {
        const st = await fsp.lstat(full);
        if (st.mtimeMs > latest) latest = st.mtimeMs;
        if (ent.isDirectory() && depth < 2 && !ent.name.startsWith('.')) {
          stack.push({ dir: full, depth: depth + 1 });
        }
      } catch {
        // ignore
      }
    }
  }
  return latest || Date.now();
}

export async function scanProjectGraveyard() {
  const started = Date.now();
  graveyardIndex.clear();
  const projects = [];
  const stack = [{ dir: HOME, depth: 0 }];
  let walked = 0;

  while (stack.length > 0 && walked < 2200) {
    const { dir, depth } = stack.pop();
    if (depth > 4) continue;
    if (isVaultOSInternal(dir)) continue;
    walked += 1;

    let ents;
    try {
      ents = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    const names = new Set(ents.map((e) => e.name));
    const isProject =
      depth >= 1 &&
      Array.from(PROJECT_MARKERS).some((m) => names.has(m)) &&
      !dir.includes('/node_modules/') &&
      !dir.includes('/.venv/');

    if (isProject) {
      const artifacts = [];
      for (const ent of ents) {
        if (!ent.isDirectory() || !REBUILDABLE_DIRS.has(ent.name)) continue;
        const artPath = path.join(dir, ent.name);
        if (isVaultOSInternal(artPath)) continue;
        const { bytes, files } = await dirSizeQuick(artPath, 15000);
        if (bytes >= 512 * 1024) {
          const id = crypto.createHash('sha1').update(artPath).digest('hex').slice(0, 14);
          const item = {
            id,
            name: ent.name,
            path: artPath,
            projectPath: dir,
            sizeBytes: bytes,
            fileCount: files,
          };
          graveyardIndex.set(id, item);
          artifacts.push(item);
        }
      }

      if (artifacts.length > 0) {
        const lastEditMs = await getProjectLastEditMs(dir);
        const idleDays = Math.max(0, Math.floor((Date.now() - lastEditMs) / 86400e3));
        const stackTags = [];
        if (names.has('package.json')) stackTags.push('Node.js');
        if (names.has('pyproject.toml') || names.has('requirements.txt')) stackTags.push('Python');
        if (names.has('Cargo.toml')) stackTags.push('Rust');
        if (names.has('go.mod')) stackTags.push('Go');

        projects.push({
          path: dir,
          name: path.basename(dir),
          relativePath: path.relative(HOME, dir),
          stack: stackTags.length ? stackTags : ['Code'],
          lastEditMs: Math.round(lastEditMs),
          idleDays,
          reclaimableBytes: artifacts.reduce((a, b) => a + b.sizeBytes, 0),
          artifacts: artifacts.sort((a, b) => b.sizeBytes - a.sizeBytes),
        });
      }
      // Continue only into non-artifact subdirs of shallow monorepos if depth <= 2
      if (depth <= 2) {
        for (const ent of ents) {
          if (ent.isDirectory() && !ent.name.startsWith('.') && !REBUILDABLE_DIRS.has(ent.name)) {
            stack.push({ dir: path.join(dir, ent.name), depth: depth + 1 });
          }
        }
      }
      continue;
    }

    for (const ent of ents) {
      if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
      if (depth === 0 && (ent.name.startsWith('.') || ent.name === 'snap')) continue;
      if (REBUILDABLE_DIRS.has(ent.name) || ent.name === '.git') continue;
      stack.push({ dir: path.join(dir, ent.name), depth: depth + 1 });
    }
  }

  projects.sort((a, b) => b.reclaimableBytes - a.reclaimableBytes);
  const totalReclaimableBytes = projects.reduce((a, p) => a + p.reclaimableBytes, 0);
  const result = {
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    projectCount: projects.length,
    totalReclaimableBytes,
    projects,
  };
  lastGraveyardScan = result;
  return result;
}

export function getLastGraveyardScan() {
  return lastGraveyardScan;
}

export async function cleanProjectArtifacts(artifactIds = []) {
  if (!Array.isArray(artifactIds) || artifactIds.length === 0) {
    throw new Error('Select at least one rebuildable folder to clean.');
  }
  let freedBytes = 0;
  let cleanedCount = 0;
  const errors = [];

  for (const id of artifactIds) {
    const item = graveyardIndex.get(id);
    if (!item) continue;
    const base = path.basename(item.path);
    if (!REBUILDABLE_DIRS.has(base) || isProtectedPath(item.path) || isVaultOSInternal(item.path)) {
      errors.push({ path: item.path, error: 'Blocked by safety guard' });
      continue;
    }
    try {
      await fsp.rm(item.path, { recursive: true, force: true });
      freedBytes += item.sizeBytes;
      cleanedCount += 1;
      graveyardIndex.delete(id);
    } catch (err) {
      errors.push({ path: item.path, error: err.message });
    }
  }

  if (lastGraveyardScan) {
    const removed = new Set(artifactIds);
    lastGraveyardScan.projects = lastGraveyardScan.projects
      .map((p) => {
        const remaining = p.artifacts.filter((a) => !removed.has(a.id) || errors.some((e) => e.path === a.path));
        return {
          ...p,
          artifacts: remaining,
          reclaimableBytes: remaining.reduce((a, b) => a + b.sizeBytes, 0),
        };
      })
      .filter((p) => p.artifacts.length > 0);
    lastGraveyardScan.projectCount = lastGraveyardScan.projects.length;
    lastGraveyardScan.totalReclaimableBytes = lastGraveyardScan.projects.reduce((a, p) => a + p.reclaimableBytes, 0);
  }

  return { freedBytes, cleanedCount, errors, updatedScan: lastGraveyardScan };
}

// ======================= 4. ONE-CLICK RAM / VRAM BOOST MODE =======================
const BOOST_HINTS = {
  ai: ['chrome', 'chromium', 'brave', 'firefox', 'discord', 'slack', 'spotify', 'steam', 'vlc', 'code', 'cursor'],
  gaming: ['chrome', 'chromium', 'brave', 'firefox', 'discord', 'slack', 'code', 'cursor', 'python', 'python3', 'jupyter', 'ollama', 'node'],
  battery: ['chrome', 'chromium', 'brave', 'firefox', 'steam', 'spotify', 'discord', 'slack', 'ollama'],
};

export function getBoostCandidates(mode = 'ai') {
  const safeMode = BOOST_HINTS[mode] ? mode : 'ai';
  const hints = BOOST_HINTS[safeMode];
  const procs = telemetry.latest?.processes || [];
  const gpuProcs = telemetry.latest?.gpu?.processes || [];

  const gpuPidSet = new Map(gpuProcs.map((g) => [g.pid, g.memoryMB]));
  const candidates = procs
    .filter((p) => !p.protected && p.rssBytes >= 40 * 1024 * 1024)
    .map((p) => {
      const lower = String(p.command || '').toLowerCase();
      const recommended = hints.some((h) => lower.includes(h)) || gpuPidSet.has(p.pid);
      return {
        pid: p.pid,
        command: p.command,
        user: p.user,
        rssBytes: p.rssBytes,
        memPercent: p.memPercent,
        cpuPercent: p.cpuPercent,
        vramMB: gpuPidSet.get(p.pid) || 0,
        recommended,
      };
    })
    .sort((a, b) => Number(b.recommended) - Number(a.recommended) || b.rssBytes - a.rssBytes);

  const recommendedRamBytes = candidates.filter((c) => c.recommended).reduce((a, c) => a + c.rssBytes, 0);
  const recommendedVramMB = candidates.filter((c) => c.recommended).reduce((a, c) => a + c.vramMB, 0);

  return {
    mode: safeMode,
    candidates: candidates.slice(0, 20),
    recommendedRamBytes,
    recommendedVramMB,
  };
}

// ======================= 5. PC HEALTH SCORE (0–100) =======================
function readNvmeTempC() {
  try {
    const base = '/sys/class/hwmon';
    if (!fs.existsSync(base)) return null;
    for (const h of fs.readdirSync(base)) {
      const namePath = path.join(base, h, 'name');
      if (!fs.existsSync(namePath)) continue;
      const name = fs.readFileSync(namePath, 'utf8').trim();
      if (name === 'nvme') {
        const tPath = path.join(base, h, 'temp1_input');
        if (fs.existsSync(tPath)) {
          const milli = Number(fs.readFileSync(tPath, 'utf8').trim());
          if (Number.isFinite(milli) && milli > 0) return Math.round(milli / 1000);
        }
      }
    }
  } catch {
    // ignore
  }
  return null;
}

export function getHealthScore() {
  const tel = telemetry.latest;
  const ramPct = tel?.ram?.percent ?? 0;
  const diskPct = tel?.storage?.root?.percent ?? 0;
  const gpu = tel?.gpu?.gpus?.[0] || null;
  const gpuTemp = gpu?.temperatureC ?? null;
  const nvmeTemp = readNvmeTempC();
  const lastJunk = cleaner.getLastScan();
  const safeJunkGB = lastJunk ? lastJunk.safeBytes / 1024 ** 3 : 0;

  let score = 100;
  const factors = [];

  if (diskPct >= 92) {
    score -= 28;
    factors.push({ area: 'Storage', delta: -28, status: 'critical', tip: `Root disk is ${diskPct}% full — run Junk Cleaner or AI Model Hub.` });
  } else if (diskPct >= 82) {
    score -= 14;
    factors.push({ area: 'Storage', delta: -14, status: 'warning', tip: `Root disk is ${diskPct}% full — consider freeing space soon.` });
  } else {
    factors.push({ area: 'Storage', delta: 0, status: 'good', tip: `Root disk headroom is healthy (${diskPct}% used).` });
  }

  if (ramPct >= 90) {
    score -= 24;
    factors.push({ area: 'RAM', delta: -24, status: 'critical', tip: `High RAM pressure (${ramPct}%) — use Boost Mode.` });
  } else if (ramPct >= 75) {
    score -= 10;
    factors.push({ area: 'RAM', delta: -10, status: 'warning', tip: `Moderate RAM usage (${ramPct}%).` });
  } else {
    factors.push({ area: 'RAM', delta: 0, status: 'good', tip: `Memory pressure is low (${ramPct}% used).` });
  }

  if (gpuTemp != null) {
    if (gpuTemp >= 85) {
      score -= 22;
      factors.push({ area: 'GPU Thermals', delta: -22, status: 'critical', tip: `GPU is running hot (${gpuTemp}°C).` });
    } else if (gpuTemp >= 74) {
      score -= 8;
      factors.push({ area: 'GPU Thermals', delta: -8, status: 'warning', tip: `GPU is warm (${gpuTemp}°C).` });
    } else {
      factors.push({ area: 'GPU Thermals', delta: 0, status: 'good', tip: `GPU cooling looks great (${gpuTemp}°C).` });
    }
  }

  if (nvmeTemp != null) {
    if (nvmeTemp >= 70) {
      score -= 14;
      factors.push({ area: 'SSD Temp', delta: -14, status: 'warning', tip: `NVMe SSD temperature is elevated (${nvmeTemp}°C).` });
    } else {
      factors.push({ area: 'SSD Temp', delta: 0, status: 'good', tip: `NVMe SSD temperature is normal (${nvmeTemp}°C).` });
    }
  }

  if (safeJunkGB >= 5) {
    score -= 12;
    factors.push({ area: 'Junk Buildup', delta: -12, status: 'warning', tip: `${safeJunkGB.toFixed(1)} GB of safe caches can be cleaned.` });
  } else if (safeJunkGB >= 1.5) {
    score -= 5;
    factors.push({ area: 'Junk Buildup', delta: -5, status: 'warning', tip: `${safeJunkGB.toFixed(1)} GB of safe caches found.` });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'Excellent' : score >= 75 ? 'Healthy' : score >= 55 ? 'Needs Attention' : 'Critical';
  return { score, grade, nvmeTempC: nvmeTemp, factors };
}

// ======================= 6. GLOBAL COMMAND PALETTE SEARCH (Ctrl+K) =======================
export function quickSearch(query = '') {
  const q = String(query || '').trim();
  const scan = scanner.getLatestCompletedScan();
  const files = [];
  if (scan && q.length >= 2) {
    const rows = db
      .prepare(
        `SELECT path, name, category, size_bytes FROM sys_files
         WHERE scan_id = ? AND name LIKE ? ORDER BY size_bytes DESC LIMIT 8`
      )
      .all(scan.id, `%${q}%`);
    for (const r of rows) {
      files.push({ path: r.path, name: r.name, category: r.category, sizeBytes: Number(r.size_bytes) });
    }
  }

  const vaultFiles = q.length >= 2
    ? db
        .prepare(`SELECT id, name, category, size_bytes FROM files WHERE is_deleted = 0 AND name LIKE ? LIMIT 5`)
        .all(`%${q}%`)
        .map((r) => ({ id: r.id, name: r.name, category: r.category, sizeBytes: Number(r.size_bytes) }))
    : [];

  const processes = q.length >= 2
    ? (telemetry.latest?.processes || [])
        .filter((p) => String(p.command).toLowerCase().includes(q.toLowerCase()) || String(p.pid).includes(q))
        .slice(0, 5)
    : [];

  return { files, vaultFiles, processes };
}
