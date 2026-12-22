import React, { useState } from 'react';
import {
  MemoryStick, Cpu, HardDrive, Thermometer, Zap, Gauge, Network, Server, Activity,
  Square, Shield, Search, AlertTriangle, Power, RefreshCw,
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid,
} from 'recharts';
import { Card, SectionHeader, Badge, ProgressBar, Button, Modal } from '../components/UI.jsx';
import BoostPanel from '../components/BoostPanel.jsx';
import { apiFetch, formatBytes, formatRate, formatUptime } from '../lib/api.js';

export default function TelemetryPage({
  telemetry,
  history,
  connected,
  toast,
  onWakeGpu,
  wakingGpu = false,
}) {
  const [procSort, setProcSort] = useState('mem');
  const [procFilter, setProcFilter] = useState('');
  const [targetProc, setTargetProc] = useState(null); // { pid, command, user, memPercent, cpuPercent, rssBytes, memoryMB, source }
  const [killing, setKilling] = useState(false);

  const ram = telemetry?.ram || {};
  const cpu = telemetry?.cpu || {};
  const gpuState = telemetry?.gpu || { available: false, gpus: [], processes: [] };
  const hasSuspendedGpu = gpuState.gpus.some((g) => g.suspended);
  const storage = telemetry?.storage || { mounts: [], blockDevices: [], io: {} };
  const net = telemetry?.network || { rxBps: 0, txBps: 0, interfaces: [] };

  const procs = [...(telemetry?.processes || [])]
    .filter((p) => {
      if (!procFilter.trim()) return true;
      const q = procFilter.trim().toLowerCase();
      return String(p.command).toLowerCase().includes(q) || String(p.pid).includes(q) || String(p.user).toLowerCase().includes(q);
    })
    .sort((a, b) => (procSort === 'cpu' ? b.cpuPercent - a.cpuPercent : b.memPercent - a.memPercent));

  const ramUsedPct = ram.totalBytes ? (ram.usedBytes / ram.totalBytes) * 100 : 0;
  const ramCachePct = ram.totalBytes ? ((ram.cachedBytes || 0) / ram.totalBytes) * 100 : 0;
  const ramBufPct = ram.totalBytes ? ((ram.buffersBytes || 0) / ram.totalBytes) * 100 : 0;

  async function handleEndTask(signal) {
    if (!targetProc) return;
    setKilling(true);
    try {
      const res = await apiFetch('/api/telemetry/process/kill', {
        method: 'POST',
        body: { pid: targetProc.pid, startTime: targetProc.startTime ?? null, signal },
      });
      toast?.(
        signal === 'KILL'
          ? `Force killed ${res.command} (PID ${res.pid})`
          : `Sent stop signal to ${res.command} (PID ${res.pid})`
      );
      setTargetProc(null);
    } catch (err) {
      toast?.(err.message, 'error');
    } finally {
      setKilling(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="RAM, GPU & Storage Telemetry"
        subtitle="Direct Linux kernel metrics (/proc, /sys/class/drm, nvidia-smi, df, lsblk)"
        actions={
          <div className="flex items-center gap-2">
            <Badge tone={connected ? 'success' : 'warning'}>
              <span className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              {connected ? 'Live Stream Active' : 'Reconnecting...'}
            </Badge>
            {telemetry?.system && (
              <Badge tone="neutral" className="font-mono-num">
                Up {formatUptime(telemetry.system.uptimeSec)}
              </Badge>
            )}
          </div>
        }
      />

      {/* One-Click RAM & VRAM Boost Mode */}
      <BoostPanel toast={toast} />

      {/* Host Summary Strip */}
      {telemetry?.system && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="card-surface rounded-xl px-4 py-3 flex items-center gap-3">
            <Server className="w-4 h-4 text-[var(--primary)] shrink-0" />
            <div className="min-w-0">
              <div className="text-[10px] uppercase text-[var(--text-muted)]">Hostname</div>
              <div className="text-xs font-semibold font-mono-num text-[var(--text)] truncate">{telemetry.system.hostname}</div>
            </div>
          </div>
          <div className="card-surface rounded-xl px-4 py-3 flex items-center gap-3">
            <Activity className="w-4 h-4 text-emerald-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-[10px] uppercase text-[var(--text-muted)]">Kernel</div>
              <div className="text-xs font-semibold font-mono-num text-[var(--text)] truncate">{telemetry.system.kernel}</div>
            </div>
          </div>
          <div className="card-surface rounded-xl px-4 py-3 flex items-center gap-3">
            <Gauge className="w-4 h-4 text-amber-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-[10px] uppercase text-[var(--text-muted)]">Load Avg (1/5/15m)</div>
              <div className="text-xs font-semibold font-mono-num text-[var(--text)]">{(cpu.loadAvg || [0, 0, 0]).join(' / ')}</div>
            </div>
          </div>
          <div className="card-surface rounded-xl px-4 py-3 flex items-center gap-3">
            <Network className="w-4 h-4 text-sky-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-[10px] uppercase text-[var(--text-muted)]">Network Rx / Tx</div>
              <div className="text-xs font-semibold font-mono-num text-[var(--text)]">
                {formatRate(net.rxBps)} / {formatRate(net.txBps)}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* GPU Detailed Section */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h2 className="text-sm font-semibold text-[var(--text)] flex items-center gap-2">
              <Cpu className="w-4 h-4 text-violet-500" />
              GPU Acceleration &amp; VRAM
            </h2>
            <Badge tone={gpuState.available ? 'violet' : 'neutral'}>
              {gpuState.available ? `Source: ${gpuState.source}` : 'No GPU detected'}
            </Badge>
          </div>
          {onWakeGpu && (
            <Button
              size="sm"
              variant={hasSuspendedGpu ? 'primary' : 'secondary'}
              icon={hasSuspendedGpu ? Power : RefreshCw}
              loading={wakingGpu}
              onClick={onWakeGpu}
            >
              Wake &amp; Check GPU
            </Button>
          )}
        </div>

        {gpuState.gpus.length > 0 ? (
          <div className="grid grid-cols-1 gap-4">
            {gpuState.gpus.map((g) => {
              const cardProcs = (gpuState.processes || []).filter(
                (p) => !g.pciAddress || !p.pciAddress || p.pciAddress === g.pciAddress
              );
              const vramKnown = g.memoryUsedMB != null && g.memoryTotalMB != null && g.memoryTotalMB > 0;
              return (
                <Card key={`${g.index}-${g.pciAddress || g.cardName || g.name}`}>
                  <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[var(--border)]">
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge tone={g.suspended ? 'neutral' : 'violet'}>
                          {g.cardName ? g.cardName : `GPU ${g.index}`}
                        </Badge>
                        <h3 className="text-base font-semibold text-[var(--text)]">{g.name}</h3>
                        {g.suspended && <Badge tone="warning">Sleeping (not polled)</Badge>}
                      </div>
                      <p className="text-xs text-[var(--text-muted)] mt-1">
                        Vendor: {g.vendor || 'Not available'}
                        {' • '}Driver: {g.driverVersion || 'Not available'}
                        {g.pciAddress ? ` • PCI: ${g.pciAddress}` : ''}
                        {' • '}Source: {g.source || 'Not available'}
                        {' • '}Clock:{' '}
                        {g.clockMHz != null
                          ? `${g.clockMHz} MHz${g.maxClockMHz != null ? ` / ${g.maxClockMHz} MHz` : ''}`
                          : 'Not available'}
                        {' • '}Fan:{' '}
                        {g.fanPercent != null
                          ? `${g.fanPercent}%${g.fanRpm != null ? ` (${g.fanRpm} RPM)` : ''}`
                          : g.fanRpm != null
                            ? `${g.fanRpm} RPM`
                            : 'Not available'}
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <div className="px-3 py-1.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] flex items-center gap-1.5">
                        <Thermometer
                          className={`w-3.5 h-3.5 ${
                            g.temperatureC == null
                              ? 'text-[var(--text-muted)]'
                              : g.temperatureC >= 80
                                ? 'text-red-500'
                                : g.temperatureC >= 65
                                  ? 'text-amber-500'
                                  : 'text-emerald-500'
                          }`}
                        />
                        <span className="text-xs font-semibold font-mono-num">
                          {g.temperatureC != null ? `${g.temperatureC}°C` : 'Not available'}
                        </span>
                      </div>
                      <div className="px-3 py-1.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] flex items-center gap-1.5">
                        <Zap className="w-3.5 h-3.5 text-amber-500" />
                        <span className="text-xs font-semibold font-mono-num">
                          {g.powerDrawW != null
                            ? `${g.powerDrawW.toFixed(1)} W${g.powerLimitW != null ? ` / ${g.powerLimitW} W` : ''}`
                            : 'Not available'}
                        </span>
                      </div>
                    </div>
                  </div>

                  {g.suspended && (
                    <div className="mt-4 px-3 py-2.5 rounded-lg bg-[var(--primary-soft)] border border-indigo-200/70 dark:border-indigo-500/30 text-xs text-[var(--primary-text)]">
                      <span className="font-semibold">Sleeping to save battery.</span> Background polling will not wake this GPU — use <span className="font-semibold">Wake &amp; Check GPU</span> above to probe live metrics.
                      {g.cachedMemoryTotalMB ? ` Cached VRAM total: ${g.cachedMemoryTotalMB} MiB.` : ''}
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4">
                    <div className="space-y-4">
                      <div>
                        <div className="flex justify-between text-xs mb-1.5">
                          <span className="font-medium text-[var(--text-secondary)]">GPU Core Utilization</span>
                          <span className="font-semibold font-mono-num text-[var(--text)]">
                            {g.utilizationPercent != null ? `${g.utilizationPercent}%` : 'Not available'}
                          </span>
                        </div>
                        {g.utilizationPercent != null ? (
                          <ProgressBar value={g.utilizationPercent} color="#8b5cf6" height="h-2.5" />
                        ) : (
                          <div className="h-2.5 rounded-full bg-[var(--surface-muted)]" />
                        )}
                      </div>
                      <div>
                        <div className="flex justify-between text-xs mb-1.5">
                          <span className="font-medium text-[var(--text-secondary)]">VRAM Memory Used</span>
                          <span className="font-semibold font-mono-num text-[var(--text)]">
                            {vramKnown
                              ? `${g.memoryUsedMB} MiB / ${g.memoryTotalMB} MiB (${g.memoryPercent ?? 'Not available'}%)`
                              : g.cachedMemoryTotalMB
                                ? `Not available (cached total: ${g.cachedMemoryTotalMB} MiB)`
                                : 'Not available'}
                          </span>
                        </div>
                        {vramKnown && g.memoryPercent != null ? (
                          <ProgressBar value={g.memoryPercent} color="#0ea5e9" height="h-2.5" />
                        ) : (
                          <div className="h-2.5 rounded-full bg-[var(--surface-muted)]" />
                        )}
                      </div>
                      {cardProcs.length > 0 && (
                        <div className="pt-1">
                          <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-2">
                            Active GPU Compute Processes
                          </div>
                          <div className="space-y-1.5">
                            {cardProcs.map((p) => (
                              <div key={`${p.pciAddress || g.index}-${p.pid}`} className="flex items-center justify-between gap-2 text-xs px-2.5 py-1.5 rounded-lg bg-[var(--surface-muted)]">
                                <span className="font-mono-num truncate text-[var(--text)] flex-1">
                                  [{p.pid}] {p.name}
                                </span>
                                <span className="font-mono-num text-violet-600 dark:text-violet-300 font-semibold shrink-0">
                                  {p.memoryMB != null ? `${p.memoryMB} MiB` : 'Not available'}
                                </span>
                                <button
                                  disabled={p.startTime == null}
                                  onClick={() =>
                                    setTargetProc({
                                      pid: p.pid,
                                      startTime: p.startTime,
                                      command: p.name,
                                      memoryMB: p.memoryMB,
                                      source: 'GPU Compute',
                                    })
                                  }
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--danger-soft)] text-[var(--danger)] hover:bg-red-500 hover:text-white transition-colors cursor-pointer shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
                                  title={
                                    p.startTime == null
                                      ? 'Cannot safely end process without verified start time'
                                      : `End GPU task (PID ${p.pid})`
                                  }
                                >
                                  <Square className="w-2.5 h-2.5 fill-current" /> End
                                </button>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="h-44">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={history} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                          <defs>
                            <linearGradient id={`telGpu-${g.index}`} x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.3} />
                              <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                          <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} minTickGap={24} />
                          <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} unit="%" />
                          <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10, fontSize: 12 }} />
                          <Area type="monotone" dataKey="gpuPercent" name="GPU %" stroke="#8b5cf6" strokeWidth={2} fill={`url(#telGpu-${g.index})`} isAnimationActive={false} connectNulls={false} />
                          <Area type="monotone" dataKey="gpuTemp" name="Temp °C" stroke="#f59e0b" strokeWidth={1.8} fill="none" isAnimationActive={false} connectNulls={false} />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>
        ) : (
          <Card>
            <div className="text-sm text-[var(--text-muted)] py-6 text-center">
              No GPU detected via /sys/class/drm or nvidia-smi. Metrics: Not available.
            </div>
          </Card>
        )}
      </div>

      {/* RAM & CPU Detailed Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-[var(--text)] flex items-center gap-2">
              <MemoryStick className="w-4 h-4 text-indigo-500" />
              RAM &amp; Swap Memory
            </h2>
            <span className="text-sm font-semibold font-mono-num text-[var(--primary)]">{ram.percent ?? 0}% used</span>
          </div>

          <div className="w-full h-3.5 rounded-full bg-[var(--surface-muted)] overflow-hidden flex mb-3">
            <div className="h-full bg-indigo-600 transition-all duration-500" style={{ width: `${ramUsedPct}%` }} title="Active Used" />
            <div className="h-full bg-sky-400 transition-all duration-500" style={{ width: `${ramCachePct}%` }} title="Page Cache" />
            <div className="h-full bg-amber-400 transition-all duration-500" style={{ width: `${ramBufPct}%` }} title="Buffers" />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mb-4 text-xs">
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)] flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-indigo-600" /> Used</div>
              <div className="font-semibold font-mono-num mt-0.5">{formatBytes(ram.usedBytes)}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)] flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-sky-400" /> Cached</div>
              <div className="font-semibold font-mono-num mt-0.5">{formatBytes(ram.cachedBytes)}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)]">Available</div>
              <div className="font-semibold font-mono-num mt-0.5">{formatBytes(ram.availableBytes)}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)]">Swap</div>
              <div className="font-semibold font-mono-num mt-0.5">{formatBytes(ram.swapUsedBytes)} / {formatBytes(ram.swapTotalBytes)}</div>
            </div>
          </div>

          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="telRam" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#4f46e5" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#4f46e5" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} unit="%" />
                <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10, fontSize: 12 }} />
                <Area type="monotone" dataKey="ramPercent" name="RAM %" stroke="#4f46e5" strokeWidth={2} fill="url(#telRam)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-[var(--text)]">Disk I/O Throughput (MB/s)</h2>
            <div className="flex items-center gap-3 text-xs font-mono-num">
              <span className="text-emerald-600 dark:text-emerald-400">R: {formatRate(storage.io?.readBps)}</span>
              <span className="text-amber-600 dark:text-amber-400">W: {formatRate(storage.io?.writeBps)}</span>
            </div>
          </div>

          <div className="h-44 mb-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10, fontSize: 12 }} />
                <Area type="monotone" dataKey="diskReadMBs" name="Read MB/s" stroke="#10b981" strokeWidth={2} fill="#10b98122" isAnimationActive={false} />
                <Area type="monotone" dataKey="diskWriteMBs" name="Write MB/s" stroke="#f59e0b" strokeWidth={2} fill="#f59e0b22" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-2">
            CPU Cores ({cpu.coreCount || 0}) — Overall {cpu.percent ?? 0}%
          </div>
          <div className="grid grid-cols-4 sm:grid-cols-6 gap-2 max-h-24 overflow-y-auto pr-1">
            {(cpu.cores || []).map((c) => (
              <div key={c.core} className="p-1.5 rounded-lg bg-[var(--surface-muted)] text-center">
                <div className="text-[10px] text-[var(--text-muted)] font-mono-num">{c.core.toUpperCase()}</div>
                <div className="text-[11px] font-semibold font-mono-num text-[var(--text)]">{c.percent}%</div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Running Applications Task Manager (Full Width with End Task) */}
      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text)]">Running Applications &amp; Processes</h2>
            <p className="text-[11px] text-[var(--text-muted)]">Stop unresponsive or memory-heavy apps safely with End Task (SIGTERM / SIGKILL).</p>
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={procFilter}
                onChange={(e) => setProcFilter(e.target.value)}
                placeholder="Filter app or PID..."
                className="input-surface pl-8 pr-2.5 py-1 rounded-lg text-xs w-44"
              />
            </div>
            <div className="flex items-center gap-1 bg-[var(--surface-muted)] p-0.5 rounded-lg">
              {['mem', 'cpu'].map((mode) => (
                <button
                  key={mode}
                  onClick={() => setProcSort(mode)}
                  className={`px-2 py-0.5 rounded-md text-[11px] font-medium cursor-pointer ${
                    procSort === mode ? 'bg-[var(--surface)] text-[var(--text)] shadow-sm' : 'text-[var(--text-muted)]'
                  }`}
                >
                  {mode === 'mem' ? 'By RAM' : 'By CPU'}
                </button>
              ))}
            </div>
          </div>
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-xs">
            <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left sticky top-0 border-b border-[var(--border)]">
              <tr>
                <th className="px-4 py-2.5 font-medium">PID</th>
                <th className="px-4 py-2.5 font-medium">Application</th>
                <th className="px-4 py-2.5 font-medium hidden sm:table-cell">User</th>
                <th className="px-4 py-2.5 font-medium">RAM (RSS)</th>
                <th className="px-4 py-2.5 font-medium text-right">%MEM</th>
                <th className="px-4 py-2.5 font-medium text-right">%CPU</th>
                <th className="px-4 py-2.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {procs.map((p) => (
                <tr key={p.pid} className="hover:bg-[var(--surface-hover)]">
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)]">{p.pid}</td>
                  <td className="px-4 py-2.5 font-medium text-[var(--text)] truncate max-w-[220px]">{p.command}</td>
                  <td className="px-4 py-2.5 text-[var(--text-muted)] hidden sm:table-cell">{p.user}</td>
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-secondary)]">{formatBytes(p.rssBytes)}</td>
                  <td className="px-4 py-2.5 font-mono-num text-right text-indigo-600 dark:text-indigo-400 font-semibold">{p.memPercent}%</td>
                  <td className="px-4 py-2.5 font-mono-num text-right text-[var(--text-secondary)]">{p.cpuPercent}%</td>
                  <td className="px-4 py-2.5 text-right">
                      {p.protected ? (
                        <Badge tone="neutral"><Shield className="w-3 h-3" /> Protected</Badge>
                      ) : (
                        <button
                          onClick={() => setTargetProc({ ...p, source: 'RAM / CPU' })}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-[var(--danger-soft)] text-[var(--danger)] hover:bg-red-600 hover:text-white transition-colors cursor-pointer"
                        >
                          <Square className="w-2.5 h-2.5 fill-current" /> End Task
                        </button>
                      )}
                    </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Mounted Filesystems */}
      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center gap-2">
          <HardDrive className="w-4 h-4 text-sky-500" />
          <h2 className="text-sm font-semibold text-[var(--text)]">Mounted Linux Filesystems (df)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left">
              <tr>
                <th className="px-4 py-2.5 font-medium">Mount</th>
                <th className="px-4 py-2.5 font-medium">Device</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">Used / Total</th>
                <th className="px-4 py-2.5 font-medium w-32">Usage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {storage.mounts.map((m) => (
                <tr key={m.mount} className="hover:bg-[var(--surface-hover)]">
                  <td className="px-4 py-2.5 font-mono-num font-semibold text-[var(--text)]">{m.mount}</td>
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)]">{m.device}</td>
                  <td className="px-4 py-2.5"><Badge tone="neutral">{m.fsType}</Badge></td>
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-secondary)]">
                    {formatBytes(m.usedBytes)} / {formatBytes(m.totalBytes)}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <ProgressBar
                        value={m.percent}
                        height="h-1.5"
                        color={m.percent >= 90 ? '#ef4444' : m.percent >= 80 ? '#f59e0b' : '#0ea5e9'}
                      />
                      <span className="font-mono-num font-medium w-9 text-right">{m.percent}%</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* End Task Confirmation Modal */}
      <Modal
        open={Boolean(targetProc)}
        onClose={() => setTargetProc(null)}
        title={`End Task: ${targetProc?.command || ''}`}
        subtitle={`${targetProc?.source || 'Process'} • PID ${targetProc?.pid ?? ''}`}
      >
        {targetProc && (
          <div className="space-y-4">
            <div className="p-3.5 rounded-xl bg-[var(--surface-muted)] border border-[var(--border)] text-xs space-y-1.5 font-mono-num">
              <div className="flex justify-between"><span className="text-[var(--text-muted)]">PID</span><span>{targetProc.pid}</span></div>
              {targetProc.user && <div className="flex justify-between"><span className="text-[var(--text-muted)]">User</span><span>{targetProc.user}</span></div>}
              {targetProc.rssBytes != null && (
                <div className="flex justify-between"><span className="text-[var(--text-muted)]">RAM</span><span>{formatBytes(targetProc.rssBytes)} ({targetProc.memPercent}%)</span></div>
              )}
              {targetProc.memoryMB != null && (
                <div className="flex justify-between"><span className="text-[var(--text-muted)]">VRAM</span><span>{targetProc.memoryMB} MiB</span></div>
              )}
            </div>

            <div className="p-3 rounded-lg bg-[var(--warning-soft)] text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Unsaved work in this application may be lost. Try <strong>End Task</strong> first before using <strong>Force Kill</strong>.</span>
            </div>

            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="secondary" onClick={() => setTargetProc(null)} disabled={killing}>Cancel</Button>
              <Button
                variant="secondary"
                disabled={killing}
                onClick={() => handleEndTask('TERM')}
                className="border-amber-300 text-amber-700 dark:text-amber-300"
              >
                End Task (SIGTERM)
              </Button>
              <Button
                variant="danger"
                icon={Square}
                disabled={killing}
                onClick={() => handleEndTask('KILL')}
                className="bg-red-600 hover:bg-red-700 text-white border-transparent"
              >
                Force Kill (SIGKILL)
              </Button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
