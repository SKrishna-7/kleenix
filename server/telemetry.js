import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { db } from './db.js';
import { dispatchWebhookEvent } from './webhooks.js';

const execFileAsync = promisify(execFile);

class TelemetryService {
  constructor() {
    this.history = []; // last 120 samples (~4 min at 2s)
    this.maxHistory = 120;
    this.latest = null;
    this.clients = new Set(); // SSE responses
    this.prevCpu = null;
    this.prevDisk = null;
    this.prevNet = null;
    this.lastPersistTs = 0;
    this.lastSlowPollTs = 0;
    this.lastGpuProcPollTs = 0;
    this.cachedDisks = [];
    this.cachedBlockDevices = [];
    this.cachedProcesses = [];
    this.cachedGpuProcs = [];
    this.timer = null;
    this.polling = false;
  }

  start(intervalMs = 3000) {
    this.stop();
    // Hydrate recent persisted history if available
    try {
      const rows = db
        .prepare('SELECT * FROM metrics_history ORDER BY ts DESC LIMIT 60')
        .all()
        .reverse();
      this.history = rows.map((r) => ({
        ts: r.ts,
        label: new Date(r.ts).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' }),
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
      }));
    } catch {
      // ignore
    }

    // Take one lightweight boot snapshot; ongoing heavy polls wait until an SSE client connects
    this.poll({ force: true });
    this.timer = setInterval(() => this.poll(), Math.max(2000, Number(intervalMs) || 3000));
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  addClient(res) {
    this.clients.add(res);
    if (this.latest) {
      res.write(`data: ${JSON.stringify(this.latest)}\n\n`);
    }
    if (!this.latest || Date.now() - this.latest.ts > 2500) {
      this.poll({ force: true }).catch(() => {});
    }
    res.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(payload) {
    const msg = `data: ${JSON.stringify(payload)}\n\n`;
    for (const res of this.clients) {
      try {
        res.write(msg);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  readMemInfo() {
    const fallbackTotal = os.totalmem();
    const fallbackFree = os.freemem();
    try {
      const text = fs.readFileSync('/proc/meminfo', 'utf8');
      const map = {};
      for (const line of text.split('\n')) {
        const m = line.match(/^([A-Za-z_()]+):\s+(\d+)/);
        if (m) map[m[1]] = Number(m[2]) * 1024; // kB -> bytes
      }
      const total = map.MemTotal || fallbackTotal;
      const available = map.MemAvailable ?? map.MemFree ?? fallbackFree;
      const free = map.MemFree ?? fallbackFree;
      const buffers = map.Buffers || 0;
      const cached = map.Cached || 0;
      const slab = map.SReclaimable || 0;
      const used = Math.max(0, total - available);
      const swapTotal = map.SwapTotal || 0;
      const swapFree = map.SwapFree || 0;
      const swapUsed = Math.max(0, swapTotal - swapFree);
      return {
        totalBytes: total,
        usedBytes: used,
        availableBytes: available,
        freeBytes: free,
        buffersBytes: buffers,
        cachedBytes: cached + slab,
        percent: total > 0 ? Number(((used / total) * 100).toFixed(1)) : 0,
        swapTotalBytes: swapTotal,
        swapUsedBytes: swapUsed,
        swapPercent: swapTotal > 0 ? Number(((swapUsed / swapTotal) * 100).toFixed(1)) : 0,
      };
    } catch {
      const used = Math.max(0, fallbackTotal - fallbackFree);
      return {
        totalBytes: fallbackTotal,
        usedBytes: used,
        availableBytes: fallbackFree,
        freeBytes: fallbackFree,
        buffersBytes: 0,
        cachedBytes: 0,
        percent: fallbackTotal > 0 ? Number(((used / fallbackTotal) * 100).toFixed(1)) : 0,
        swapTotalBytes: 0,
        swapUsedBytes: 0,
        swapPercent: 0,
      };
    }
  }

  readCpuStats() {
    try {
      const text = fs.readFileSync('/proc/stat', 'utf8');
      const lines = text.split('\n').filter((l) => /^cpu\d*\s/.test(l));
      const parse = (line) => {
        const parts = line.trim().split(/\s+/);
        const name = parts[0];
        const nums = parts.slice(1).map(Number);
        const idle = (nums[3] || 0) + (nums[4] || 0);
        const total = nums.reduce((a, b) => a + b, 0);
        return { name, idle, total };
      };
      const cur = lines.map(parse);
      let overall = 0;
      const cores = [];
      if (this.prevCpu && this.prevCpu.length === cur.length) {
        for (let i = 0; i < cur.length; i++) {
          const dt = cur[i].total - this.prevCpu[i].total;
          const di = cur[i].idle - this.prevCpu[i].idle;
          const pct = dt > 0 ? Number(Math.max(0, Math.min(100, ((dt - di) / dt) * 100)).toFixed(1)) : 0;
          if (cur[i].name === 'cpu') overall = pct;
          else cores.push({ core: cur[i].name, percent: pct });
        }
      } else {
        for (const c of cur) {
          if (c.name !== 'cpu') cores.push({ core: c.name, percent: 0 });
        }
      }
      this.prevCpu = cur;
      const cpuInfo = os.cpus();
      return {
        percent: overall,
        model: cpuInfo[0]?.model?.trim() || 'Linux CPU',
        coreCount: cpuInfo.length,
        cores,
        loadAvg: os.loadavg().map((n) => Number(n.toFixed(2))),
      };
    } catch {
      const cpuInfo = os.cpus();
      return {
        percent: 0,
        model: cpuInfo[0]?.model?.trim() || 'Linux CPU',
        coreCount: cpuInfo.length,
        cores: [],
        loadAvg: os.loadavg().map((n) => Number(n.toFixed(2))),
      };
    }
  }

  readDiskIO() {
    const now = Date.now();
    try {
      const text = fs.readFileSync('/proc/diskstats', 'utf8');
      let readSectors = 0;
      let writeSectors = 0;
      let reads = 0;
      let writes = 0;
      for (const line of text.split('\n')) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 14) continue;
        const dev = parts[2];
        // Only physical whole disks to avoid double-counting partitions or loops
        if (/^(loop|ram|dm-|sr)/.test(dev)) continue;
        if (/^(nvme\d+n\d+|sd[a-z]+|vd[a-z]+|hd[a-z]+)$/.test(dev)) {
          reads += Number(parts[3]) || 0;
          readSectors += Number(parts[5]) || 0;
          writes += Number(parts[7]) || 0;
          writeSectors += Number(parts[9]) || 0;
        }
      }
      let readBps = 0;
      let writeBps = 0;
      let readIops = 0;
      let writeIops = 0;
      if (this.prevDisk) {
        const dt = Math.max(0.2, (now - this.prevDisk.ts) / 1000);
        readBps = Math.max(0, ((readSectors - this.prevDisk.readSectors) * 512) / dt);
        writeBps = Math.max(0, ((writeSectors - this.prevDisk.writeSectors) * 512) / dt);
        readIops = Math.max(0, (reads - this.prevDisk.reads) / dt);
        writeIops = Math.max(0, (writes - this.prevDisk.writes) / dt);
      }
      this.prevDisk = { ts: now, readSectors, writeSectors, reads, writes };
      return {
        readBps: Math.round(readBps),
        writeBps: Math.round(writeBps),
        readIops: Math.round(readIops),
        writeIops: Math.round(writeIops),
      };
    } catch {
      return { readBps: 0, writeBps: 0, readIops: 0, writeIops: 0 };
    }
  }

  readNetworkIO() {
    const now = Date.now();
    try {
      const text = fs.readFileSync('/proc/net/dev', 'utf8');
      let rx = 0;
      let tx = 0;
      const interfaces = [];
      for (const line of text.split('\n').slice(2)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const [ifaceRaw, rest] = trimmed.split(':');
        if (!rest) continue;
        const iface = ifaceRaw.trim();
        if (iface === 'lo' || /^(docker|br-|veth)/.test(iface)) continue;
        const cols = rest.trim().split(/\s+/).map(Number);
        rx += cols[0] || 0;
        tx += cols[8] || 0;
        interfaces.push({ name: iface, rxTotalBytes: cols[0] || 0, txTotalBytes: cols[8] || 0 });
      }
      let rxBps = 0;
      let txBps = 0;
      if (this.prevNet) {
        const dt = Math.max(0.2, (now - this.prevNet.ts) / 1000);
        rxBps = Math.max(0, (rx - this.prevNet.rx) / dt);
        txBps = Math.max(0, (tx - this.prevNet.tx) / dt);
      }
      this.prevNet = { ts: now, rx, tx };
      return { rxBps: Math.round(rxBps), txBps: Math.round(txBps), interfaces };
    } catch {
      return { rxBps: 0, txBps: 0, interfaces: [] };
    }
  }

  async readGpuMetrics() {
    // Primary: NVIDIA via nvidia-smi
    try {
      const { stdout } = await execFileAsync(
        'nvidia-smi',
        [
          '--query-gpu=index,name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw,power.limit,clocks.current.graphics,fan.speed,driver_version',
          '--format=csv,noheader,nounits',
        ],
        { timeout: 2500 }
      );
      const parseNum = (v) => {
        const n = parseFloat(String(v || '').trim());
        return Number.isFinite(n) ? n : null;
      };
      const gpus = stdout
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((line) => {
          const cols = line.split(',').map((s) => s.trim());
          const memUsedMB = parseNum(cols[4]) ?? 0;
          const memTotalMB = parseNum(cols[5]) ?? 1;
          return {
            index: Number(cols[0]) || 0,
            name: cols[1] || 'NVIDIA GPU',
            vendor: 'NVIDIA',
            utilizationPercent: parseNum(cols[2]) ?? 0,
            memoryUtilPercent: parseNum(cols[3]) ?? Number(((memUsedMB / memTotalMB) * 100).toFixed(1)),
            memoryUsedMB: Math.round(memUsedMB),
            memoryTotalMB: Math.round(memTotalMB),
            memoryPercent: Number(((memUsedMB / memTotalMB) * 100).toFixed(1)),
            temperatureC: parseNum(cols[6]),
            powerDrawW: parseNum(cols[7]),
            powerLimitW: parseNum(cols[8]),
            clockMHz: parseNum(cols[9]),
            fanPercent: parseNum(cols[10]),
            driverVersion: cols[11] || 'N/A',
          };
        });

      // Active compute processes (polled every 10s to avoid spawning extra nvidia-smi calls every tick)
      const nowTs = Date.now();
      let processes = this.cachedGpuProcs || [];
      if (nowTs - this.lastGpuProcPollTs > 10000) {
        this.lastGpuProcPollTs = nowTs;
        try {
          const procOut = await execFileAsync(
            'nvidia-smi',
            ['--query-compute-apps=pid,process_name,used_memory', '--format=csv,noheader,nounits'],
            { timeout: 2000 }
          );
          processes = procOut.stdout
            .trim()
            .split('\n')
            .filter(Boolean)
            .map((line) => {
              const [pid, name, mem] = line.split(',').map((s) => s.trim());
              return {
                pid: Number(pid) || 0,
                name: name || 'process',
                memoryMB: parseNum(mem) ?? 0,
              };
            });
          this.cachedGpuProcs = processes;
        } catch {
          // ignore if unsupported
        }
      }

      if (gpus.length > 0) {
        return { available: true, source: 'nvidia-smi', gpus, processes };
      }
    } catch {
      // fall through to AMD/Intel check
    }

    // Secondary: check Linux DRM/sysfs for AMD/Intel GPUs
    try {
      const drmDir = '/sys/class/drm';
      if (fs.existsSync(drmDir)) {
        const cards = fs.readdirSync(drmDir).filter((d) => /^card\d+$/.test(d));
        const gpus = [];
        for (let i = 0; i < cards.length; i++) {
          const base = `${drmDir}/${cards[i]}/device`;
          const vendorPath = `${base}/vendor`;
          if (!fs.existsSync(vendorPath)) continue;
          const vendorHex = fs.readFileSync(vendorPath, 'utf8').trim();
          const vendor = vendorHex === '0x1002' ? 'AMD' : vendorHex === '0x8086' ? 'Intel' : vendorHex === '0x10de' ? 'NVIDIA' : 'GPU';
          let util = 0;
          let memUsedMB = 0;
          let memTotalMB = 0;
          if (fs.existsSync(`${base}/gpu_busy_percent`)) {
            util = Number(fs.readFileSync(`${base}/gpu_busy_percent`, 'utf8').trim()) || 0;
          }
          if (fs.existsSync(`${base}/mem_info_vram_used`) && fs.existsSync(`${base}/mem_info_vram_total`)) {
            memUsedMB = Math.round(Number(fs.readFileSync(`${base}/mem_info_vram_used`, 'utf8').trim()) / 1024 ** 2);
            memTotalMB = Math.round(Number(fs.readFileSync(`${base}/mem_info_vram_total`, 'utf8').trim()) / 1024 ** 2);
          }
          gpus.push({
            index: i,
            name: `${vendor} Graphics (${cards[i]})`,
            vendor,
            utilizationPercent: util,
            memoryUtilPercent: memTotalMB > 0 ? Number(((memUsedMB / memTotalMB) * 100).toFixed(1)) : 0,
            memoryUsedMB,
            memoryTotalMB,
            memoryPercent: memTotalMB > 0 ? Number(((memUsedMB / memTotalMB) * 100).toFixed(1)) : 0,
            temperatureC: null,
            powerDrawW: null,
            powerLimitW: null,
            clockMHz: null,
            fanPercent: null,
            driverVersion: 'sysfs',
          });
        }
        if (gpus.length > 0) {
          return { available: true, source: 'sysfs', gpus, processes: [] };
        }
      }
    } catch {
      // ignore
    }

    return { available: false, source: 'none', gpus: [], processes: [] };
  }

  async readDisksSlow() {
    const disks = [];
    try {
      const { stdout } = await execFileAsync('df', ['-B1', '-PT'], { timeout: 2500 });
      const lines = stdout.trim().split('\n').slice(1);
      const seenMounts = new Set();
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 7) continue;
        const [fsName, fsType, sizeStr, usedStr, availStr, pctStr, mount] = parts;
        if (['tmpfs', 'devtmpfs', 'squashfs', 'overlay', 'efivarfs', 'proc', 'sysfs'].includes(fsType)) continue;
        if (mount.startsWith('/snap') || mount.startsWith('/sys') || mount.startsWith('/proc')) continue;
        if (seenMounts.has(mount)) continue;
        seenMounts.add(mount);
        const totalBytes = Number(sizeStr) || 0;
        const usedBytes = Number(usedStr) || 0;
        const availBytes = Number(availStr) || 0;
        if (totalBytes <= 0) continue;
        disks.push({
          device: fsName,
          fsType,
          mount,
          totalBytes,
          usedBytes,
          availBytes,
          percent: parseFloat(pctStr) || Number(((usedBytes / totalBytes) * 100).toFixed(1)),
        });
      }
    } catch {
      // ignore
    }

    let blockDevices = [];
    try {
      const { stdout } = await execFileAsync('lsblk', ['-J', '-b', '-o', 'NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE,MODEL,ROTA'], { timeout: 2500 });
      const parsed = JSON.parse(stdout);
      blockDevices = (parsed.blockdevices || [])
        .filter((d) => d.type === 'disk' || d.type === 'part')
        .filter((d) => !String(d.name || '').startsWith('loop'))
        .map((d) => ({
          name: d.name,
          sizeBytes: Number(d.size) || 0,
          type: d.type,
          mountpoint: d.mountpoint || null,
          fstype: d.fstype || null,
          model: d.model ? String(d.model).trim() : null,
          media: d.rota ? 'HDD' : 'SSD / NVMe',
        }));
    } catch {
      // ignore
    }

    this.cachedDisks = disks;
    this.cachedBlockDevices = blockDevices;
  }

  async readProcessesSlow() {
    const protectedNames = new Set([
      'systemd', 'init', 'kthreadd', 'dbus-daemon', 'Xorg', 'Xwayland',
      'gdm', 'gdm-x-session', 'gdm-wayland-session', 'NetworkManager', 'sshd',
    ]);
    try {
      const { stdout } = await execFileAsync(
        'ps',
        ['-eo', 'pid,user,%cpu,%mem,rss,comm', '--sort=-%mem', '--no-headers'],
        { timeout: 2500 }
      );
      this.cachedProcesses = stdout
        .trim()
        .split('\n')
        .slice(0, 35)
        .filter(Boolean)
        .map((line) => {
          const parts = line.trim().split(/\s+/);
          const pid = Number(parts[0]) || 0;
          const command = parts.slice(5).join(' ');
          const isSelf = pid === process.pid || pid === process.ppid;
          return {
            pid,
            user: parts[1] || '',
            cpuPercent: parseFloat(parts[2]) || 0,
            memPercent: parseFloat(parts[3]) || 0,
            rssBytes: (Number(parts[4]) || 0) * 1024,
            command,
            protected: pid <= 1 || isSelf || protectedNames.has(command),
          };
        });
    } catch {
      this.cachedProcesses = [];
    }
  }

  evaluateAlertRules(snapshot) {
    try {
      const rules = db.prepare('SELECT * FROM alert_rules WHERE enabled = 1').all();
      const rootDisk = snapshot.storage.mounts.find((m) => m.mount === '/') || snapshot.storage.mounts[0];
      const primaryGpu = snapshot.gpu.gpus[0];

      const metricValues = {
        ram_percent: snapshot.ram.percent,
        cpu_percent: snapshot.cpu.percent,
        disk_percent: rootDisk ? rootDisk.percent : 0,
        gpu_percent: primaryGpu ? primaryGpu.utilizationPercent : 0,
        gpu_vram_percent: primaryGpu ? primaryGpu.memoryPercent : 0,
        gpu_temp: primaryGpu && primaryGpu.temperatureC != null ? primaryGpu.temperatureC : 0,
      };

      const now = new Date().toISOString();
      for (const rule of rules) {
        const val = metricValues[rule.metric];
        if (val == null) continue;
        const breached = rule.operator === '<' ? val < rule.threshold : val > rule.threshold;
        const active = db
          .prepare(`SELECT * FROM alerts WHERE rule_id = ? AND status IN ('active', 'acknowledged') LIMIT 1`)
          .get(rule.id);

        if (breached && !active) {
          const alertId = crypto.randomUUID();
          const title = rule.name;
          const message = `${rule.metric.replace(/_/g, ' ')} is ${val} (threshold ${rule.operator} ${rule.threshold})`;
          db.prepare(
            `INSERT INTO alerts (id, rule_id, severity, title, message, metric, value, threshold, status, triggered_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)`
          ).run(alertId, rule.id, rule.severity, title, message, rule.metric, val, rule.threshold, now);

          dispatchWebhookEvent('alert.triggered', {
            id: alertId,
            severity: rule.severity,
            title,
            message,
            metric: rule.metric,
            value: val,
            threshold: rule.threshold,
          }).catch(() => {});
        } else if (!breached && active) {
          db.prepare(`UPDATE alerts SET status = 'resolved', resolved_at = ? WHERE id = ?`).run(now, active.id);
        }
      }
    } catch {
      // ignore alert eval errors
    }
  }

  async poll({ force = false } = {}) {
    if (this.polling) return;
    // Skip expensive subprocess spawning (nvidia-smi, df, lsblk, ps) when no dashboard client is connected
    if (!force && this.latest && this.clients.size === 0) return;
    this.polling = true;
    try {
      const now = Date.now();
      const ram = this.readMemInfo();
      const cpu = this.readCpuStats();
      const diskIO = this.readDiskIO();
      const net = this.readNetworkIO();
      const gpu = await this.readGpuMetrics();

      // Poll df, lsblk, and ps every 12 seconds to keep CPU overhead near zero
      if (now - this.lastSlowPollTs > 12000 || this.cachedDisks.length === 0) {
        await Promise.all([this.readDisksSlow(), this.readProcessesSlow()]);
        this.lastSlowPollTs = now;
      }

      const rootMount = this.cachedDisks.find((m) => m.mount === '/') || this.cachedDisks[0] || {
        totalBytes: 0, usedBytes: 0, availBytes: 0, percent: 0, mount: '/',
      };
      const primaryGpu = gpu.gpus[0] || null;

      const snapshot = {
        ts: now,
        system: {
          hostname: os.hostname(),
          platform: os.platform(),
          arch: os.arch(),
          kernel: os.release(),
          uptimeSec: Math.round(os.uptime()),
          nodeVersion: process.version,
        },
        ram,
        cpu,
        gpu,
        storage: {
          root: rootMount,
          mounts: this.cachedDisks,
          blockDevices: this.cachedBlockDevices,
          io: diskIO,
          vault: null,
        },
        network: net,
        processes: this.cachedProcesses,
      };

      this.latest = snapshot;

      const point = {
        ts: now,
        label: new Date(now).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' }),
        ramPercent: ram.percent,
        ramUsedGB: Number((ram.usedBytes / 1024 ** 3).toFixed(2)),
        cpuPercent: cpu.percent,
        gpuPercent: primaryGpu ? primaryGpu.utilizationPercent : 0,
        gpuVramPercent: primaryGpu ? primaryGpu.memoryPercent : 0,
        gpuTemp: primaryGpu && primaryGpu.temperatureC != null ? primaryGpu.temperatureC : 0,
        diskPercent: rootMount.percent,
        diskReadMBs: Number((diskIO.readBps / 1024 ** 2).toFixed(2)),
        diskWriteMBs: Number((diskIO.writeBps / 1024 ** 2).toFixed(2)),
        netRxKBs: Number((net.rxBps / 1024).toFixed(1)),
        netTxKBs: Number((net.txBps / 1024).toFixed(1)),
      };
      this.history.push(point);
      if (this.history.length > this.maxHistory) this.history.shift();

      // Persist every 15s & prune older than 24h
      if (now - this.lastPersistTs >= 15000) {
        this.lastPersistTs = now;
        try {
          db.prepare(
            `INSERT INTO metrics_history (ts, ram_percent, ram_used_bytes, cpu_percent, gpu_percent, gpu_vram_percent, gpu_temp, disk_percent, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            now,
            ram.percent,
            ram.usedBytes,
            cpu.percent,
            primaryGpu ? primaryGpu.utilizationPercent : 0,
            primaryGpu ? primaryGpu.memoryPercent : 0,
            primaryGpu ? primaryGpu.temperatureC : null,
            rootMount.percent,
            diskIO.readBps,
            diskIO.writeBps,
            net.rxBps,
            net.txBps
          );
          db.prepare('DELETE FROM metrics_history WHERE ts < ?').run(now - 24 * 60 * 60 * 1000);
        } catch {
          // ignore
        }
      }

      this.evaluateAlertRules(snapshot);
      this.broadcast({ ...snapshot, point });
    } finally {
      this.polling = false;
    }
  }
}

export const telemetry = new TelemetryService();
