import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DB_PATH, STORAGE_DIR, MASTER_KEY } from './config.js';
import { generateLicenseKey } from './license.js';

export const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const hash = crypto.scryptSync(String(password), salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (hash.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(hash, storedBuf);
}

export function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'editor', -- admin | editor | viewer
      status TEXT NOT NULL DEFAULT 'active', -- active | suspended
      quota_bytes INTEGER NOT NULL DEFAULT 53687091200, -- 50 GB
      avatar_color TEXT NOT NULL DEFAULT '#4F46E5',
      last_login_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS folders (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      parent_id TEXT,
      owner_id TEXT NOT NULL,
      color TEXT DEFAULT '#6366F1',
      is_deleted INTEGER NOT NULL DEFAULT 0,
      deleted_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (parent_id) REFERENCES folders(id) ON DELETE CASCADE,
      FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      folder_id TEXT,
      owner_id TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'other',
      size_bytes INTEGER NOT NULL,
      storage_key TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      encrypted INTEGER NOT NULL DEFAULT 0,
      encryption_iv TEXT,
      encryption_tag TEXT,
      starred INTEGER NOT NULL DEFAULT 0,
      tags_json TEXT NOT NULL DEFAULT '[]',
      description TEXT DEFAULT '',
      version INTEGER NOT NULL DEFAULT 1,
      download_count INTEGER NOT NULL DEFAULT 0,
      is_deleted INTEGER NOT NULL DEFAULT 0,
      deleted_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (folder_id) REFERENCES folders(id) ON DELETE SET NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS file_versions (
      id TEXT PRIMARY KEY,
      file_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      size_bytes INTEGER NOT NULL,
      storage_key TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      encrypted INTEGER NOT NULL DEFAULT 0,
      encryption_iv TEXT,
      encryption_tag TEXT,
      uploaded_by TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY,
      token TEXT UNIQUE NOT NULL,
      file_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      password_hash TEXT,
      allow_download INTEGER NOT NULL DEFAULT 1,
      max_downloads INTEGER,
      download_count INTEGER NOT NULL DEFAULT 0,
      view_count INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
      FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      prefix TEXT NOT NULL,
      key_hash TEXT UNIQUE NOT NULL,
      user_id TEXT NOT NULL,
      scopes_json TEXT NOT NULL DEFAULT '["read","write"]',
      last_used_at TEXT,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_id TEXT,
      actor_email TEXT,
      action TEXT NOT NULL,
      resource_type TEXT,
      resource_id TEXT,
      resource_name TEXT,
      details_json TEXT DEFAULT '{}',
      ip TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS metrics_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts INTEGER NOT NULL,
      ram_percent REAL,
      ram_used_bytes INTEGER,
      cpu_percent REAL,
      gpu_percent REAL,
      gpu_vram_percent REAL,
      gpu_temp REAL,
      disk_percent REAL,
      disk_read_bps REAL,
      disk_write_bps REAL,
      net_rx_bps REAL,
      net_tx_bps REAL
    );

    CREATE TABLE IF NOT EXISTS alert_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      metric TEXT NOT NULL, -- ram_percent | gpu_temp | gpu_percent | gpu_vram_percent | disk_percent | cpu_percent
      operator TEXT NOT NULL DEFAULT '>',
      threshold REAL NOT NULL,
      severity TEXT NOT NULL DEFAULT 'warning', -- info | warning | critical
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      rule_id TEXT,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      metric TEXT,
      value REAL,
      threshold REAL,
      status TEXT NOT NULL DEFAULT 'active', -- active | acknowledged | resolved
      triggered_at TEXT NOT NULL,
      resolved_at TEXT,
      FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS webhooks (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      secret TEXT NOT NULL,
      events_json TEXT NOT NULL DEFAULT '["alert.triggered","file.upload","file.share"]',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_triggered_at TEXT,
      last_status INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhook_deliveries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      webhook_id TEXT NOT NULL,
      event TEXT NOT NULL,
      status_code INTEGER,
      success INTEGER NOT NULL,
      duration_ms INTEGER,
      response_snippet TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS backups (
      id TEXT PRIMARY KEY,
      filename TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      file_count INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      note TEXT DEFAULT '',
      created_by TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS invoices (
      id TEXT PRIMARY KEY,
      plan TEXT NOT NULL,
      amount_usd REAL NOT NULL,
      interval TEXT NOT NULL,
      status TEXT NOT NULL,
      description TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id, is_deleted);
    CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id, is_deleted);
    CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_history(ts DESC);
  `);

  seedIfNeeded();
}

export function getSetting(key, fallback = null) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  if (!row) return fallback;
  try {
    return JSON.parse(row.value);
  } catch {
    return row.value;
  }
}

export function setSetting(key, value) {
  db.prepare(
    `INSERT INTO settings (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`
  ).run(key, JSON.stringify(value));
}

export function logAudit({ actorId = null, actorEmail = 'system', action, resourceType = null, resourceId = null, resourceName = null, details = {}, ip = '' }) {
  db.prepare(
    `INSERT INTO audit_logs (actor_id, actor_email, action, resource_type, resource_id, resource_name, details_json, ip, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    actorId,
    actorEmail,
    action,
    resourceType,
    resourceId,
    resourceName,
    JSON.stringify(details || {}),
    ip || '',
    new Date().toISOString()
  );
}

function seedPhysicalBlob(contentBuf, encrypt = false) {
  const storageKey = `${crypto.randomBytes(1).toString('hex')}/${crypto.randomBytes(1).toString('hex')}/${crypto.randomUUID()}.blob`;
  const fullPath = path.join(STORAGE_DIR, storageKey);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  const sha256 = crypto.createHash('sha256').update(contentBuf).digest('hex');

  if (encrypt) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
    const enc = Buffer.concat([cipher.update(contentBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.writeFileSync(fullPath, enc);
    return {
      storageKey,
      sha256,
      encrypted: 1,
      iv: iv.toString('hex'),
      tag: tag.toString('hex'),
      size: contentBuf.length,
    };
  }

  fs.writeFileSync(fullPath, contentBuf);
  return { storageKey, sha256, encrypted: 0, iv: null, tag: null, size: contentBuf.length };
}

function seedIfNeeded() {
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  if (userCount > 0) return;

  const now = new Date().toISOString();
  const adminId = crypto.randomUUID();
  const memberId = crypto.randomUUID();
  const viewerId = crypto.randomUUID();

  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, status, quota_bytes, avatar_color, created_at)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
  ).run(adminId, 'admin@vaultos.local', 'Suresh Admin', hashPassword('Admin@12345'), 'admin', 500 * 1024 ** 3, '#4F46E5', now);

  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, status, quota_bytes, avatar_color, created_at)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
  ).run(memberId, 'alex@vaultos.local', 'Alex Rivera', hashPassword('Member@12345'), 'editor', 100 * 1024 ** 3, '#0EA5E9', now);

  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, role, status, quota_bytes, avatar_color, created_at)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
  ).run(viewerId, 'viewer@vaultos.local', 'Maya Lin', hashPassword('Viewer@12345'), 'viewer', 20 * 1024 ** 3, '#10B981', now);

  // Settings & default Pro trial license
  const trialLicense = generateLicenseKey({
    customer: 'Kleenix Evaluation Node',
    email: 'admin@vaultos.local',
    plan: 'pro',
    maxSeats: 25,
    days: 30,
  });

  setSetting('workspace_name', 'Kleenix Linux Node');
  setSetting('encryption_default', true);
  setSetting('trash_retention_days', 30);
  setSetting('max_upload_mb', 1024);
  setSetting('telemetry_interval_ms', 2000);
  setSetting('plan', 'pro');
  setSetting('billing_interval', 'monthly');
  setSetting('license_key', trialLicense.key);
  setSetting('license_info', trialLicense.payload);

  // Invoices
  const insertInv = db.prepare(
    `INSERT INTO invoices (id, plan, amount_usd, interval, status, description, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  insertInv.run('INV-2026-0012', 'pro', 29, 'monthly', 'paid', 'Kleenix Pro License — Monthly Subscription', new Date(Date.now() - 10 * 86400e3).toISOString());
  insertInv.run('INV-2026-0008', 'pro', 29, 'monthly', 'paid', 'Kleenix Pro License — Monthly Subscription', new Date(Date.now() - 40 * 86400e3).toISOString());

  // Default Alert Rules
  const insertRule = db.prepare(
    `INSERT INTO alert_rules (id, name, metric, operator, threshold, severity, enabled, created_at)
     VALUES (?, ?, ?, '>', ?, ?, 1, ?)`
  );
  insertRule.run(crypto.randomUUID(), 'High RAM Pressure', 'ram_percent', 88, 'warning', now);
  insertRule.run(crypto.randomUUID(), 'Critical RAM Exhaustion', 'ram_percent', 95, 'critical', now);
  insertRule.run(crypto.randomUUID(), 'GPU Thermal Warning', 'gpu_temp', 82, 'warning', now);
  insertRule.run(crypto.randomUUID(), 'High GPU VRAM Usage', 'gpu_vram_percent', 92, 'warning', now);
  insertRule.run(crypto.randomUUID(), 'Root Disk Almost Full', 'disk_percent', 92, 'critical', now);
  insertRule.run(crypto.randomUUID(), 'Sustained CPU Load', 'cpu_percent', 90, 'warning', now);

  // Starter Folders
  const fDocs = crypto.randomUUID();
  const fModels = crypto.randomUUID();
  const fInfra = crypto.randomUUID();
  const fBrand = crypto.randomUUID();

  const insertFolder = db.prepare(
    `INSERT INTO folders (id, name, parent_id, owner_id, color, created_at, updated_at)
     VALUES (?, ?, NULL, ?, ?, ?, ?)`
  );
  insertFolder.run(fDocs, 'Documents', adminId, '#4F46E5', now, now);
  insertFolder.run(fModels, 'AI & GPU Datasets', adminId, '#8B5CF6', now, now);
  insertFolder.run(fInfra, 'Linux Configs & Scripts', adminId, '#0EA5E9', now, now);
  insertFolder.run(fBrand, 'Brand & Media', memberId, '#10B981', now, now);

  // Starter Real Files
  const insertFile = db.prepare(
    `INSERT INTO files (id, name, folder_id, owner_id, mime_type, category, size_bytes, storage_key, sha256, encrypted, encryption_iv, encryption_tag, starred, tags_json, description, version, download_count, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
  );

  const samples = [
    {
      name: 'Kleenix_Architecture_Spec.md',
      folder: fDocs,
      owner: adminId,
      mime: 'text/markdown',
      category: 'document',
      starred: 1,
      encrypt: true,
      tags: ['spec', 'enterprise', 'v1'],
      desc: 'Commercial deployment blueprint and security architecture for Kleenix clusters.',
      downloads: 14,
      content: `# Kleenix Enterprise Storage Architecture\n\n## Core Capabilities\n- Zero-trust AES-256-GCM encryption at rest with per-object IV and authentication tags\n- Real-time Linux kernel telemetry (\`/proc/meminfo\`, \`/proc/stat\`, \`/proc/diskstats\`, \`/proc/net/dev\`)\n- Live NVIDIA / AMD GPU VRAM, utilization, power draw, and thermal monitoring\n- ACID SQLite metadata store with WAL concurrency and SHA-256 integrity verification\n- RBAC (Admin, Editor, Viewer), quotas, version history, and immutable audit trail\n- Commercial offline license key generator & verifier (HMAC-SHA256)\n`,
    },
    {
      name: 'SLA_Agreement_2026.txt',
      folder: fDocs,
      owner: adminId,
      mime: 'text/plain',
      category: 'document',
      starred: 0,
      encrypt: true,
      tags: ['legal', 'sla'],
      desc: 'Standard 99.95% uptime SLA template for self-hosted and MSP customers.',
      downloads: 6,
      content: `VAULTOS COMMERCIAL SERVICE LEVEL AGREEMENT (2026)\n=================================================\nUptime Target: 99.95% monthly availability\nEncryption Standard: AES-256-GCM at rest, TLS 1.3 in transit\nBackup Policy: Daily encrypted snapshot manifests with SHA-256 checksums\nSupport Response: Critical (1h), High (4h), Standard (24h)\n`,
    },
    {
      name: 'gpu_benchmark_results.json',
      folder: fModels,
      owner: adminId,
      mime: 'application/json',
      category: 'code',
      starred: 1,
      encrypt: false,
      tags: ['gpu', 'benchmark', 'cuda'],
      desc: 'Recent inference latency and VRAM utilization benchmark on Linux node.',
      downloads: 9,
      content: JSON.stringify(
        {
          node: 'linux-gpu-01',
          device: 'NVIDIA GeForce RTX 4050 Laptop GPU',
          vram_total_mb: 6141,
          runs: [
            { model: 'llama-3.2-3b-q4', tokens_per_sec: 74.2, vram_mb: 2480, temp_c: 64 },
            { model: 'qwen-2.5-7b-q4', tokens_per_sec: 38.6, vram_mb: 5120, temp_c: 71 },
            { model: 'whisper-large-v3-turbo', rtf: 0.08, vram_mb: 3190, temp_c: 62 },
          ],
          generated_at: now,
        },
        null,
        2
      ),
    },
    {
      name: 'nginx_reverse_proxy.conf',
      folder: fInfra,
      owner: adminId,
      mime: 'text/plain',
      category: 'code',
      starred: 0,
      encrypt: false,
      tags: ['nginx', 'linux', 'tls'],
      desc: 'Production TLS termination and SSE proxy config for Kleenix.',
      downloads: 21,
      content: `server {\n    listen 443 ssl http2;\n    server_name storage.yourcompany.com;\n\n    client_max_body_size 10G;\n\n    location /api/telemetry/stream {\n        proxy_pass http://127.0.0.1:4000;\n        proxy_http_version 1.1;\n        proxy_set_header Connection "";\n        proxy_buffering off;\n        proxy_cache off;\n    }\n\n    location / {\n        proxy_pass http://127.0.0.1:4000;\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header X-Real-IP $remote_addr;\n    }\n}\n`,
    },
    {
      name: 'healthcheck_cron.sh',
      folder: fInfra,
      owner: memberId,
      mime: 'text/x-shellscript',
      category: 'code',
      starred: 0,
      encrypt: false,
      tags: ['bash', 'monitoring'],
      desc: 'Quick curl healthcheck script for uptime monitors and systemd timers.',
      downloads: 5,
      content: `#!/usr/bin/env bash\nset -euo pipefail\nURL="\${1:-http://localhost:4000/api/health}"\ncurl -fsSL "$URL" | grep -q '"status":"ok"' && echo "Kleenix OK" || exit 1\n`,
    },
    {
      name: 'cluster_topology.svg',
      folder: fBrand,
      owner: memberId,
      mime: 'image/svg+xml',
      category: 'image',
      starred: 1,
      encrypt: false,
      tags: ['diagram', 'svg'],
      desc: 'Clean visual diagram of Kleenix storage, encryption, and telemetry layers.',
      downloads: 12,
      content: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 420" font-family="Inter, sans-serif">
  <rect width="800" height="420" rx="20" fill="#F8FAFC"/>
  <text x="40" y="54" fill="#0F172A" font-size="22" font-weight="700">Kleenix Storage &amp; Telemetry Architecture</text>
  <text x="40" y="78" fill="#64748B" font-size="13">Linux Kernel → Telemetry Engine → Encrypted Object Vault → Commercial UI</text>
  <rect x="40" y="120" width="160" height="190" rx="14" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="2"/>
  <rect x="56" y="140" width="128" height="32" rx="8" fill="#EEF2FF"/>
  <text x="120" y="161" text-anchor="middle" fill="#4F46E5" font-size="12" font-weight="600">Linux Hardware</text>
  <text x="120" y="200" text-anchor="middle" fill="#334155" font-size="12">/proc/meminfo</text>
  <text x="120" y="226" text-anchor="middle" fill="#334155" font-size="12">nvidia-smi GPU</text>
  <text x="120" y="252" text-anchor="middle" fill="#334155" font-size="12">lsblk &amp; diskstats</text>
  <text x="120" y="278" text-anchor="middle" fill="#334155" font-size="12">/proc/stat CPU</text>
  <line x1="200" y1="215" x2="255" y2="215" stroke="#4F46E5" stroke-width="3" stroke-dasharray="6 4"/>
  <rect x="260" y="120" width="230" height="190" rx="14" fill="#4F46E5"/>
  <text x="375" y="162" text-anchor="middle" fill="#FFFFFF" font-size="15" font-weight="700">Kleenix Core API</text>
  <text x="375" y="196" text-anchor="middle" fill="#E0E7FF" font-size="12">AES-256-GCM Encryption</text>
  <text x="375" y="222" text-anchor="middle" fill="#E0E7FF" font-size="12">SQLite WAL + Versioning</text>
  <text x="375" y="248" text-anchor="middle" fill="#E0E7FF" font-size="12">SSE Live Telemetry Stream</text>
  <text x="375" y="274" text-anchor="middle" fill="#E0E7FF" font-size="12">RBAC • API Keys • Webhooks</text>
  <line x1="490" y1="215" x2="545" y2="215" stroke="#10B981" stroke-width="3" stroke-dasharray="6 4"/>
  <rect x="550" y="120" width="210" height="190" rx="14" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="2"/>
  <rect x="566" y="140" width="178" height="32" rx="8" fill="#ECFDF5"/>
  <text x="655" y="161" text-anchor="middle" fill="#059669" font-size="12" font-weight="600">Commercial Clients</text>
  <text x="655" y="200" text-anchor="middle" fill="#334155" font-size="12">Clean Web Dashboard</text>
  <text x="655" y="226" text-anchor="middle" fill="#334155" font-size="12">External Share Links</text>
  <text x="655" y="252" text-anchor="middle" fill="#334155" font-size="12">REST API Consumers</text>
  <text x="655" y="278" text-anchor="middle" fill="#334155" font-size="12">Signed License Billing</text>
  <rect x="40" y="340" width="720" height="44" rx="10" fill="#0F172A"/>
  <text x="400" y="367" text-anchor="middle" fill="#F8FAFC" font-size="12" font-weight="500">Zero-Dependency Deployment  •  Single Port  •  Docker &amp; Systemd Ready  •  Commercial License Built-In</text>
</svg>`,
    },
    {
      name: 'pricing_sheet_2026.csv',
      folder: null,
      owner: adminId,
      mime: 'text/csv',
      category: 'document',
      starred: 0,
      encrypt: true,
      tags: ['sales', 'pricing'],
      desc: 'Commercial packaging matrix for Kleenix self-hosted & SaaS tiers.',
      downloads: 4,
      content: `Tier,Monthly_USD,Annual_USD_Per_Mo,Max_Users,Storage_GB,GPU_Telemetry,AES256,Webhooks,Backups\nStarter,0,0,3,50,Yes,Yes,No,No\nPro,29,24,25,2000,Yes,Yes,Yes,Yes\nEnterprise,99,79,1000,100000,Yes,Yes,Yes,Yes\n`,
    },
  ];

  for (const s of samples) {
    const buf = Buffer.from(s.content, 'utf8');
    const blob = seedPhysicalBlob(buf, s.encrypt);
    const id = crypto.randomUUID();
    insertFile.run(
      id,
      s.name,
      s.folder,
      s.owner,
      s.mime,
      s.category,
      blob.size,
      blob.storageKey,
      blob.sha256,
      blob.encrypted,
      blob.iv,
      blob.tag,
      s.starred,
      JSON.stringify(s.tags),
      s.desc,
      s.downloads,
      now,
      now
    );

    if (s.name === 'Kleenix_Architecture_Spec.md') {
      db.prepare(
        `INSERT INTO shares (id, token, file_id, created_by, allow_download, max_downloads, download_count, view_count, created_at)
         VALUES (?, ?, ?, ?, 1, 50, 3, 12, ?)`
      ).run(crypto.randomUUID(), 'demo-arch-spec', id, adminId, now);
    }
  }

  logAudit({
    actorId: adminId,
    actorEmail: 'admin@vaultos.local',
    action: 'system.initialized',
    resourceType: 'workspace',
    resourceName: 'Kleenix Linux Node',
    details: { version: '1.0.0', plan: 'pro' },
  });
}
