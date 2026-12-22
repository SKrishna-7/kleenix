import React from 'react';
import {
  MemoryStick, Cpu, HardDrive, FolderOpen, Lock, AlertTriangle, ArrowUpRight,
  Activity, FileText, Image as ImageIcon, Code2, Archive, Film, Music, File, Sparkles,
  RefreshCw,
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid,
} from 'recharts';
import { Card, StatCard, SectionHeader, Badge, Button, ProgressBar } from '../components/UI.jsx';
import { formatBytes, formatRate, formatRelativeTime, formatUptime } from '../lib/api.js';

const CATEGORY_META = {
  document: { label: 'Documents', color: '#4f46e5', icon: FileText },
  image: { label: 'Images', color: '#10b981', icon: ImageIcon },
  code: { label: 'Code & Config', color: '#0ea5e9', icon: Code2 },
  archive: { label: 'Archives', color: '#f59e0b', icon: Archive },
  video: { label: 'Video', color: '#8b5cf6', icon: Film },
  audio: { label: 'Audio', color: '#ec4899', icon: Music },
  other: { label: 'Other', color: '#64748b', icon: File },
};

export default function OverviewPage({ dashboard, telemetry, history, onNavigate, onWakeGpu, wakingGpu = false }) {
  const ram = telemetry?.ram;
  const gpuList = telemetry?.gpu?.gpus || [];
  const sleepingDiscrete = gpuList.find((g) => g.suspended && g.vendor !== 'Intel');
  const activeWithMetrics =
    gpuList.find((g) => !g.suspended && g.memoryTotalMB > 0) ||
    gpuList.find((g) => !g.suspended && (g.utilizationPercent != null || g.temperatureC != null));
  const gpu =
    activeWithMetrics ||
    sleepingDiscrete ||
    gpuList.find((g) => !g.suspended) ||
    gpuList[0];
  const cpu = telemetry?.cpu;
  const rootDisk = telemetry?.storage?.root;
  const storageSummary = dashboard?.storage;
  const alerts = dashboard?.activeAlerts || [];
  const recentFiles = dashboard?.recentFiles || [];
  const recentLogs = dashboard?.recentLogs || [];

  const totalCatBytes = Math.max(1, (storageSummary?.byCategory || []).reduce((a, c) => a + c.bytes, 0));

  return (
    <div className="space-y-6">
      <SectionHeader
        title="System & Storage Overview"
        subtitle={
          telemetry?.system
            ? `${telemetry.system.hostname} • Linux ${telemetry.system.kernel} • Up ${formatUptime(telemetry.system.uptimeSec)}`
            : 'Connecting to live Linux telemetry...'
        }
        actions={
          <>
            <Button variant="secondary" icon={Sparkles} onClick={() => onNavigate('cleaner')}>
              Clean Junk
            </Button>
            <Button variant="primary" icon={HardDrive} onClick={() => onNavigate('system')}>
              Scan All Files
            </Button>
          </>
        }
      />

      {/* Active Alerts Banner */}
      {alerts.length > 0 && (
        <div className="p-3.5 rounded-xl bg-[var(--warning-soft)] border border-amber-200 dark:border-amber-500/30 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
            <div className="text-xs text-amber-900 dark:text-amber-200 truncate">
              <span className="font-semibold">{alerts.length} active alert{alerts.length > 1 ? 's' : ''}:</span>{' '}
              {alerts[0].title} — {alerts[0].message}
            </div>
          </div>
          <Button size="sm" variant="secondary" onClick={() => onNavigate('alerts')}>
            Inspect
          </Button>
        </div>
      )}

      {/* Top 4 KPI Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="RAM Usage"
          value={ram ? `${ram.percent}%` : '—'}
          subtitle={ram ? `${formatBytes(ram.usedBytes)} / ${formatBytes(ram.totalBytes)}` : 'Reading /proc/meminfo'}
          icon={MemoryStick}
          iconBg="var(--primary-soft)"
          iconColor="var(--primary)"
          percent={ram?.percent}
          onClick={() => onNavigate('telemetry')}
        />
        <StatCard
          title="GPU Load"
          value={
            !gpu
              ? 'Not available'
              : gpu.suspended
                ? 'Sleeping'
                : gpu.utilizationPercent != null
                  ? `${gpu.utilizationPercent}%`
                  : 'Not available'
          }
          subtitle={
            !gpu
              ? 'No GPU detected'
              : gpu.suspended
                ? `${gpu.name.replace('Laptop GPU', '').trim()} • Sleeping to save battery${
                    gpu.cachedMemoryTotalMB ? ` • ${gpu.cachedMemoryTotalMB} MiB` : ''
                  }`
                : `${gpu.name.replace('Laptop GPU', '').trim()} • VRAM: ${
                    gpu.memoryUsedMB != null && gpu.memoryTotalMB != null
                      ? `${gpu.memoryUsedMB}/${gpu.memoryTotalMB} MiB`
                      : 'Not available'
                  }${gpu.temperatureC != null ? ` • ${gpu.temperatureC}°C` : ''}`
          }
          icon={Cpu}
          iconBg="rgb(139 92 246 / 0.14)"
          iconColor="#8b5cf6"
          percent={gpu && !gpu.suspended && gpu.utilizationPercent != null ? gpu.utilizationPercent : undefined}
          barColor="#8b5cf6"
          badge={
            gpu ? (
              gpu.suspended ? (
                <Badge tone="warning">Sleeping</Badge>
              ) : (
                <Badge tone="violet">Live</Badge>
              )
            ) : null
          }
          footer={
            onWakeGpu ? (
              <Button
                size="sm"
                variant={gpu?.suspended ? 'primary' : 'secondary'}
                icon={RefreshCw}
                loading={wakingGpu}
                className="w-full"
                onClick={(e) => {
                  e.stopPropagation();
                  onWakeGpu();
                }}
              >
                Wake &amp; Check GPU
              </Button>
            ) : null
          }
          onClick={() => onNavigate('telemetry')}
        />
        <StatCard
          title="Linux Storage"
          value={rootDisk ? `${rootDisk.percent}%` : '—'}
          subtitle={
            rootDisk
              ? `${formatBytes(rootDisk.usedBytes)} used • ${formatBytes(rootDisk.availBytes)} free`
              : 'Reading df'
          }
          icon={HardDrive}
          iconBg="rgb(14 165 233 / 0.14)"
          iconColor="#0ea5e9"
          percent={rootDisk?.percent}
          barColor={rootDisk?.percent >= 90 ? '#ef4444' : rootDisk?.percent >= 80 ? '#f59e0b' : '#0ea5e9'}
          onClick={() => onNavigate('system')}
        />
        <StatCard
          title="CPU & Load"
          value={cpu ? `${cpu.percent}%` : '—'}
          subtitle={
            cpu
              ? `${cpu.coreCount} cores • Load ${(cpu.loadAvg || [0, 0, 0]).join(' / ')}`
              : 'Reading /proc/stat'
          }
          icon={Activity}
          iconBg="var(--success-soft)"
          iconColor="#10b981"
          percent={cpu?.percent}
          barColor="#10b981"
          onClick={() => onNavigate('telemetry')}
        />
      </div>

      {/* PC Health Score Widget (0-100) */}
      {dashboard?.healthScore && (
        <Card padding="p-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-center gap-4">
              <div
                className="w-16 h-16 rounded-2xl flex flex-col items-center justify-center shrink-0 font-mono-num text-white shadow-sm"
                style={{
                  background:
                    dashboard.healthScore.score >= 85
                      ? 'linear-gradient(135deg, #10b981, #059669)'
                      : dashboard.healthScore.score >= 65
                      ? 'linear-gradient(135deg, #f59e0b, #d97706)'
                      : 'linear-gradient(135deg, #ef4444, #dc2626)',
                }}
              >
                <span className="text-2xl font-bold leading-none">{dashboard.healthScore.score}</span>
                <span className="text-[9px] uppercase tracking-wider opacity-90 mt-0.5">/ 100</span>
              </div>
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-sm font-semibold text-[var(--text)]">Linux PC Health Score</h2>
                  <Badge
                    tone={
                      dashboard.healthScore.score >= 85
                        ? 'success'
                        : dashboard.healthScore.score >= 65
                        ? 'warning'
                        : 'danger'
                    }
                  >
                    {dashboard.healthScore.grade}
                  </Badge>
                  {dashboard.healthScore.nvmeTempC != null && (
                    <Badge tone="neutral">NVMe {dashboard.healthScore.nvmeTempC}°C</Badge>
                  )}
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-1 mt-1.5 text-xs text-[var(--text-secondary)]">
                  {dashboard.healthScore.factors.map((f) => (
                    <span key={f.area} className="inline-flex items-center gap-1">
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          f.status === 'good' ? 'bg-emerald-500' : f.status === 'warning' ? 'bg-amber-500' : 'bg-red-500'
                        }`}
                      />
                      <span>{f.tip}</span>
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 shrink-0">
              <Button size="sm" variant="secondary" onClick={() => onNavigate('models')}>AI Model Hub</Button>
              <Button size="sm" variant="secondary" onClick={() => onNavigate('graveyard')}>Project Graveyard</Button>
              <Button size="sm" variant="primary" onClick={() => onNavigate('cleaner')}>Clean Junk</Button>
            </div>
          </div>
        </Card>
      )}

      {/* Real-time Telemetry Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text)]">RAM &amp; CPU Utilization</h2>
              <p className="text-xs text-[var(--text-muted)]">Real-time streaming from Linux /proc</p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono-num">
              <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
                <span className="w-2 h-2 rounded-full bg-indigo-500" /> RAM {ram?.percent ?? 0}%
              </span>
              <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
                <span className="w-2 h-2 rounded-full bg-emerald-500" /> CPU {cpu?.percent ?? 0}%
              </span>
            </div>
          </div>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="ovRam" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#4f46e5" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#4f46e5" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ovCpu" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} unit="%" />
                <Tooltip
                  contentStyle={{
                    background: 'var(--surface)',
                    border: '1px solid var(--border)',
                    borderRadius: 10,
                    fontSize: 12,
                    color: 'var(--text)',
                  }}
                />
                <Area type="monotone" dataKey="ramPercent" name="RAM %" stroke="#4f46e5" strokeWidth={2} fill="url(#ovRam)" isAnimationActive={false} />
                <Area type="monotone" dataKey="cpuPercent" name="CPU %" stroke="#10b981" strokeWidth={2} fill="url(#ovCpu)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text)]">GPU Utilization &amp; VRAM</h2>
              <p className="text-xs text-[var(--text-muted)]">
                {gpu
                  ? `${gpu.name} • Driver: ${gpu.driverVersion || 'Not available'}${gpu.suspended ? ' • Suspended' : ''}`
                  : 'GPU telemetry: Not available'}
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono-num">
              <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
                <span className="w-2 h-2 rounded-full bg-violet-500" /> Load{' '}
                {gpu?.utilizationPercent != null ? `${gpu.utilizationPercent}%` : 'Not available'}
              </span>
              <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
                <span className="w-2 h-2 rounded-full bg-sky-500" /> VRAM{' '}
                {gpu?.memoryPercent != null ? `${gpu.memoryPercent}%` : 'Not available'}
              </span>
            </div>
          </div>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="ovGpu" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ovVram" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} unit="%" />
                <Tooltip
                  contentStyle={{
                    background: 'var(--surface)',
                    border: '1px solid var(--border)',
                    borderRadius: 10,
                    fontSize: 12,
                    color: 'var(--text)',
                  }}
                />
                <Area type="monotone" dataKey="gpuPercent" name="GPU %" stroke="#8b5cf6" strokeWidth={2} fill="url(#ovGpu)" isAnimationActive={false} connectNulls={false} />
                <Area type="monotone" dataKey="gpuVramPercent" name="VRAM %" stroke="#0ea5e9" strokeWidth={2} fill="url(#ovVram)" isAnimationActive={false} connectNulls={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Bottom 3-Column Section: Mounted Drives, Top Apps, Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Mounted Linux Drives */}
        <Card>
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-[var(--text)]">Mounted Linux Drives</h2>
            <button
              onClick={() => onNavigate('system')}
              className="text-xs font-medium text-[var(--primary)] hover:underline inline-flex items-center gap-0.5 cursor-pointer"
            >
              Scan <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-3">
            {(telemetry?.storage?.mounts || []).map((m) => (
              <div key={m.mount}>
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono-num font-semibold text-[var(--text)] truncate">{m.mount}</span>
                  <span className="font-mono-num text-[var(--text-secondary)]">
                    {formatBytes(m.usedBytes)} / {formatBytes(m.totalBytes)}
                  </span>
                </div>
                <ProgressBar
                  value={m.percent}
                  color={m.percent >= 90 ? '#ef4444' : m.percent >= 80 ? '#f59e0b' : '#0ea5e9'}
                  height="h-1.5"
                />
              </div>
            ))}
          </div>
          <div className="mt-4 pt-3 border-t border-[var(--border)] grid grid-cols-2 gap-2 text-xs">
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)] uppercase">Disk Read</div>
              <div className="font-semibold font-mono-num text-[var(--text)] mt-0.5">
                {formatRate(telemetry?.storage?.io?.readBps)}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
              <div className="text-[10px] text-[var(--text-muted)] uppercase">Disk Write</div>
              <div className="font-semibold font-mono-num text-[var(--text)] mt-0.5">
                {formatRate(telemetry?.storage?.io?.writeBps)}
              </div>
            </div>
          </div>
        </Card>

        {/* Top Running Apps */}
        <Card>
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-[var(--text)]">Top RAM Apps</h2>
            <button
              onClick={() => onNavigate('telemetry')}
              className="text-xs font-medium text-[var(--primary)] hover:underline inline-flex items-center gap-0.5 cursor-pointer"
            >
              Manage <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2">
            {(telemetry?.processes || []).slice(0, 6).map((p) => (
              <div
                key={p.pid}
                className="flex items-center justify-between gap-2.5 p-2 rounded-lg bg-[var(--surface-muted)]/60 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-medium text-[var(--text)] truncate">{p.command}</div>
                  <div className="text-[10px] font-mono-num text-[var(--text-muted)]">
                    PID {p.pid} • CPU {p.cpuPercent}%
                  </div>
                </div>
                <span className="font-mono-num font-semibold text-indigo-600 dark:text-indigo-400 shrink-0">
                  {formatBytes(p.rssBytes)}
                </span>
              </div>
            ))}
          </div>
        </Card>

        {/* Recent Audit Activity */}
        <Card>
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-[var(--text)]">Live Activity</h2>
            <button
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-[var(--primary)] hover:underline inline-flex items-center gap-0.5 cursor-pointer"
            >
              Audit <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2.5">
            {recentLogs.map((l) => (
              <div key={l.id} className="flex items-start justify-between gap-2 text-xs pb-2.5 border-b border-[var(--border)] last:border-0 last:pb-0">
                <div className="min-w-0">
                  <div className="font-medium text-[var(--text)] truncate">
                    {l.action.replace('.', ' • ')}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate">
                    {l.path || l.mode || l.result}
                  </div>
                </div>
                <span className="text-[10px] text-[var(--text-muted)] shrink-0 font-mono-num">
                  {formatRelativeTime(l.created_at || l.createdAt)}
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
