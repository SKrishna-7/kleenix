import React, { useEffect, useState, useCallback } from 'react';
import {
  Brain, Cpu, Copy, Trash2, CheckCircle2, AlertTriangle, XCircle, Layers,
  RefreshCw, Shield, Search, HardDrive,
} from 'lucide-react';
import { Card, SectionHeader, Button, Badge, ProgressBar, EmptyState } from '../components/UI.jsx';
import { apiFetch, formatBytes, formatDateTime, copyToClipboard } from '../lib/api.js';

export default function ModelsPage({ onNavigate, toast }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('all'); // all | fits | offload | too_large | dup
  const [search, setSearch] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/innovations/models');
      setData(res);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  async function deleteModel(model) {
    if (model.protected || !model.id) return;
    try {
      const preview = await apiFetch('/api/innovations/model/trash', {
        method: 'POST',
        body: { id: model.id, dryRun: true },
      });
      const promptMsg =
        preview.mode === 'ollama_rm'
          ? `PERMANENT REMOVAL (skips Trash!)\n\n${preview.warning || `Run "ollama rm" on ${model.name}?`}\n\nSize: ${formatBytes(preview.sizeBytes)}\n\nContinue?`
          : `Move AI model to Trash?\n\n${preview.path}\n(${formatBytes(preview.sizeBytes)})\n\nYou can restore it from your Trash.`;
      if (!window.confirm(promptMsg)) return;
      const res = await apiFetch('/api/innovations/model/trash', {
        method: 'POST',
        body: { id: model.id, dryRun: false, previewId: preview.previewId },
      });
      toast(
        res.mode === 'ollama_rm'
          ? `Removed ${model.name} via ollama rm (${formatBytes(res.bytesFreed)})`
          : `Moved ${model.name} to Trash — reclaimed ${formatBytes(res.bytesFreed)}`
      );
      load();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  const gpu = data?.gpu;
  const gpuVramKnown = gpu?.memoryTotalMB != null && gpu.memoryTotalMB > 0;
  const models = (data?.models || []).filter((m) => {
    if (filter === 'fits' && m.fit.status !== 'fits') return false;
    if (filter === 'offload' && m.fit.status !== 'offload') return false;
    if (filter === 'too_large' && m.fit.status !== 'too_large') return false;
    if (filter === 'unknown' && m.fit.status !== 'unknown') return false;
    if (filter === 'dup' && !m.isDuplicate) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      return m.name.toLowerCase().includes(q) || m.path.toLowerCase().includes(q) || m.format.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div className="space-y-5">
      <SectionHeader
        title="AI Model Hub & VRAM Fit Checker"
        subtitle="Auto-discovers local LLMs, diffusion weights & PyTorch checkpoints and checks whether they fit on your live GPU."
        actions={
          <>
            <Button variant="secondary" icon={HardDrive} onClick={() => onNavigate('system')}>
              Rescan Disk
            </Button>
            <Button variant="primary" icon={RefreshCw} onClick={load}>
              Refresh
            </Button>
          </>
        }
      />

      {/* Live GPU VRAM Reference Card */}
      <Card className="border-violet-200/80 dark:border-violet-500/30 bg-gradient-to-r from-violet-50/60 to-indigo-50/40 dark:from-violet-950/25 dark:to-indigo-950/20">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-11 h-11 rounded-xl bg-violet-600 text-white flex items-center justify-center shrink-0">
              <Cpu className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-sm font-bold text-[var(--text)]">
                  {gpu ? gpu.name : 'No GPU Detected'}
                </span>
                {gpu && !gpu.suspended && gpuVramKnown && <Badge tone="violet">Live VRAM Budget</Badge>}
                {gpu?.suspended && gpu.vramCached && (
                  <Badge tone="neutral">Cached VRAM (GPU sleeping)</Badge>
                )}
                {gpu?.suspended && !gpu.vramCached && (
                  <Badge tone="neutral">Suspended (not polled)</Badge>
                )}
                {gpu && !gpu.suspended && !gpuVramKnown && (
                  <Badge tone="neutral">VRAM Not available</Badge>
                )}
                {gpu?.suspended && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={async () => {
                      try {
                        await apiFetch('/api/telemetry/gpu/refresh', { method: 'POST' });
                        toast('Checked GPU status and cached VRAM size');
                        load();
                      } catch (err) {
                        toast(err.message, 'error');
                      }
                    }}
                  >
                    Wake &amp; Check
                  </Button>
                )}
              </div>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                {!gpu
                  ? 'VRAM fit is unknown because no GPU was detected.'
                  : gpu.suspended && gpu.vramCached
                    ? `Cached ${gpu.memoryTotalMB} MiB total VRAM (${formatBytes(gpu.memoryTotalBytes)}) • Live usage: Not available while GPU sleeps.`
                    : gpu.suspended
                      ? 'GPU is runtime-suspended and was not woken; VRAM fit is unknown until checked.'
                      : gpuVramKnown
                        ? `${gpu.memoryTotalMB} MiB total VRAM (${formatBytes(gpu.memoryTotalBytes)}) • Used: ${
                            gpu.memoryUsedMB != null ? `${gpu.memoryUsedMB} MiB` : 'Not available'
                          }${gpu.temperatureC != null ? ` • ${gpu.temperatureC}°C` : ''}`
                        : 'VRAM size: Not available on this GPU/driver — VRAM fit is unknown.'}
              </p>
            </div>
          </div>

          {data?.summary && (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-center shrink-0">
              <div className="px-3 py-2 rounded-xl bg-[var(--surface)] border border-[var(--border)]">
                <div className="text-lg font-bold font-mono-num text-[var(--text)]">{data.summary.count}</div>
                <div className="text-[10px] text-[var(--text-muted)] uppercase">Models</div>
              </div>
              <div className="px-3 py-2 rounded-xl bg-[var(--surface)] border border-[var(--border)]">
                <div className="text-lg font-bold font-mono-num text-emerald-600 dark:text-emerald-400">{data.summary.fitsCount}</div>
                <div className="text-[10px] text-[var(--text-muted)] uppercase">Fit VRAM</div>
              </div>
              <div className="px-3 py-2 rounded-xl bg-[var(--surface)] border border-[var(--border)]">
                <div className="text-lg font-bold font-mono-num text-amber-600 dark:text-amber-400">{data.summary.offloadCount}</div>
                <div className="text-[10px] text-[var(--text-muted)] uppercase">Offload</div>
              </div>
              <div className="px-3 py-2 rounded-xl bg-[var(--surface)] border border-[var(--border)]">
                <div className="text-lg font-bold font-mono-num text-violet-600 dark:text-violet-400">{formatBytes(data.summary.totalBytes)}</div>
                <div className="text-[10px] text-[var(--text-muted)] uppercase">Total Size</div>
              </div>
            </div>
          )}
        </div>
      </Card>

      {/* Filter Toolbar */}
      <Card padding="p-3" className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div className="flex items-center gap-1.5 flex-wrap">
          {[
            { id: 'all', label: `All (${data?.summary?.count || 0})` },
            { id: 'fits', label: `Fits VRAM (${data?.summary?.fitsCount || 0})` },
            { id: 'offload', label: `RAM Offload (${data?.summary?.offloadCount || 0})` },
            { id: 'too_large', label: `Exceeds VRAM (${data?.summary?.tooLargeCount || 0})` },
            ...(data?.summary?.unknownCount
              ? [{ id: 'unknown', label: `Unknown (${data.summary.unknownCount})` }]
              : []),
            { id: 'dup', label: `Duplicates (${data?.summary?.duplicateCount || 0})` },
          ].map((f) => (
            <button
              key={f.id}
              onClick={() => setFilter(f.id)}
              className={`px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                filter === f.id ? 'bg-[var(--primary)] text-white' : 'bg-[var(--surface-muted)] text-[var(--text-secondary)] hover:text-[var(--text)]'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="relative sm:w-64">
          <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter model name or format..."
            className="input-surface w-full pl-8 pr-3 py-1.5 rounded-lg text-xs"
          />
        </div>
      </Card>

      {/* Models List */}
      {loading ? (
        <Card className="py-12 text-center text-sm text-[var(--text-muted)]">Analyzing local AI models against GPU VRAM...</Card>
      ) : !data?.hasScan ? (
        <Card>
          <EmptyState
            icon={Brain}
            title="Run a disk scan first"
            description="Open All System Files and scan your Home or Root folder to auto-discover every local AI model weight."
            action={<Button variant="primary" onClick={() => onNavigate('system')}>Go to All System Files</Button>}
          />
        </Card>
      ) : models.length === 0 ? (
        <Card>
          <EmptyState icon={Brain} title="No matching models found" description="Try clearing your filter or scanning a directory containing .safetensors, .gguf, .pth, or .onnx files." />
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {models.map((m) => {
            const FitIcon =
              m.fit.status === 'fits'
                ? CheckCircle2
                : m.fit.status === 'offload'
                  ? AlertTriangle
                  : m.fit.status === 'too_large'
                    ? XCircle
                    : Cpu;
            const vramRatio =
              gpuVramKnown && gpu?.memoryTotalBytes
                ? Math.min(100, Math.round((m.fit.estVramBytes / gpu.memoryTotalBytes) * 100))
                : 0;
            return (
              <Card key={m.path} padding="p-4">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <Brain className="w-4 h-4 text-violet-500 shrink-0" />
                      <span className="text-sm font-semibold text-[var(--text)] break-all">{m.name}</span>
                      <Badge tone="neutral">{m.format}</Badge>
                      <Badge tone={m.fit.tone}>
                        <FitIcon className="w-3 h-3" /> {m.fit.label}
                      </Badge>
                      {m.isDuplicate && (
                        <Badge tone="warning"><Layers className="w-3 h-3" /> Duplicate?</Badge>
                      )}
                      {m.protected && (
                        <Badge tone="neutral"><Shield className="w-3 h-3" /> Protected</Badge>
                      )}
                    </div>
                    <div className="text-[11px] font-mono-num text-[var(--text-muted)] truncate">{m.path}</div>
                    {gpuVramKnown && gpu?.memoryTotalBytes ? (
                      <div className="max-w-md pt-1 flex items-center gap-2.5">
                        <ProgressBar
                          value={vramRatio}
                          height="h-1.5"
                          color={m.fit.status === 'fits' ? '#10b981' : m.fit.status === 'offload' ? '#f59e0b' : '#ef4444'}
                        />
                        <span className="text-[10px] font-mono-num text-[var(--text-muted)] shrink-0">
                          Est. {formatBytes(m.fit.estVramBytes)} VRAM ({Math.round((m.fit.estVramBytes / gpu.memoryTotalBytes) * 100)}%)
                        </span>
                      </div>
                    ) : (
                      <div className="text-[10px] font-mono-num text-[var(--text-muted)] pt-0.5">
                        Est. {formatBytes(m.fit.estVramBytes)} VRAM required • GPU VRAM: Not available
                      </div>
                    )}
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <div className="text-right">
                      <div className="text-base font-bold font-mono-num text-[var(--text)]">{formatBytes(m.sizeBytes)}</div>
                      <div className="text-[10px] text-[var(--text-muted)]">{formatDateTime(m.mtimeMs)}</div>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      icon={Copy}
                      onClick={() => {
                        copyToClipboard(m.path);
                        toast('Model path copied');
                      }}
                    >
                      Copy
                    </Button>
                    {!m.protected && (
                      <Button size="sm" variant="danger" icon={Trash2} onClick={() => deleteModel(m)} />
                    )}
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
