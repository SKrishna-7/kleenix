import React, { useEffect, useState } from 'react';
import {
  Sparkles, Trash2, ShieldCheck, AlertTriangle, AlertCircle, ChevronDown,
  ChevronRight, CheckCircle2, RefreshCw, Copy, FolderOpen,
} from 'lucide-react';
import { Card, SectionHeader, Button, Badge, ProgressBar, EmptyState, Modal } from '../components/UI.jsx';
import { apiFetch, formatBytes, copyToClipboard } from '../lib/api.js';

const SAFETY_META = {
  safe: { label: 'Safe to Clean', tone: 'success', icon: ShieldCheck, color: '#10b981' },
  moderate: { label: 'Review First', tone: 'warning', icon: AlertTriangle, color: '#f59e0b' },
  caution: { label: 'Caution', tone: 'danger', icon: AlertCircle, color: '#ef4444' },
};

export default function CleanerPage({ telemetry, toast }) {
  const [scan, setScan] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [selected, setSelected] = useState(new Set());
  const [expanded, setExpanded] = useState(new Set());
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [previewing, setPreviewing] = useState(false);
  const [progress, setProgress] = useState(null);
  const [lastResult, setLastResult] = useState(null);


  useEffect(() => {
    apiFetch('/api/cleaner/last')
      .then((d) => {
        if (d?.categories) {
          applyScan(d);
        } else if (d?.scan) {
          applyScan(d.scan);
        }
      })
      .catch(() => {});
  }, []);

  function applyScan(data) {
    setScan(data);
    // Pre-select ONLY safe non-Trash items by default (never preselect empty Trash!)
    const safeIds = new Set();
    const openCats = new Set();
    for (const c of data.categories || []) {
      if (c.safety === 'safe' && c.id !== 'trash') openCats.add(c.id);
      if (c.id === 'trash' || c.allowDefaultSelect === false) continue;
      for (const it of c.items) {
        if (it.defaultSelected && c.id !== 'trash') safeIds.add(it.id);
      }
    }
    setSelected(safeIds);
    setExpanded(openCats);
  }

  async function runScan() {
    setScanning(true);
    setLastResult(null);
    setPreviewData(null);
    const poll = setInterval(() => {
      apiFetch('/api/cleaner/status').then(setProgress).catch(() => {});
    }, 350);
    try {
      const data = await apiFetch('/api/cleaner/scan', { method: 'POST' });
      applyScan(data);
      toast(`Found ${formatBytes(data.totalReclaimableBytes)} of cleanable junk & caches`);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      clearInterval(poll);
      setProgress(null);
      setScanning(false);
    }
  }

  function toggleItem(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleCategory(cat) {
    const ids = cat.items.map((it) => it.id);
    const allSelected = ids.every((id) => selected.has(id));
    setSelected((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (allSelected) next.delete(id);
        else next.add(id);
      }
      return next;
    });
  }

  function selectSafeOnly() {
    if (!scan) return;
    const next = new Set();
    for (const c of scan.categories) {
      if (c.safety === 'safe' && c.id !== 'trash' && c.allowDefaultSelect !== false) {
        for (const it of c.items) next.add(it.id);
      }
    }
    setSelected(next);
  }

  function toggleExpand(catId) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(catId)) next.delete(catId);
      else next.add(catId);
      return next;
    });
  }

  const allItems = scan ? scan.categories.flatMap((c) => c.items) : [];
  const selectedItems = allItems.filter((it) => selected.has(it.id));
  const selectedBytes = selectedItems.reduce((a, b) => a + b.sizeBytes, 0);

  async function openPreview() {
    if (selected.size === 0) return;
    setPreviewing(true);
    try {
      const dry = await apiFetch('/api/cleaner/clean', {
        method: 'POST',
        body: { itemIds: Array.from(selected), dryRun: true },
      });
      if ((dry.preview || []).length === 0) {
        toast('No eligible items passed safety checks.', 'warning');
        return;
      }
      setPreviewData(dry);
      setConfirmOpen(true);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setPreviewing(false);
    }
  }

  async function cancelCleaner() {
    try {
      await apiFetch('/api/cleaner/cancel', { method: 'POST' });
      toast('Cancelling — will stop before the next item...', 'warning');
    } catch {
      // ignore
    }
  }

  async function executeClean() {
    if (!previewData?.previewId) return;
    setConfirmOpen(false);
    setCleaning(true);
    const poll = setInterval(() => {
      apiFetch('/api/cleaner/status').then(setProgress).catch(() => {});
    }, 350);
    try {
      const res = await apiFetch('/api/cleaner/clean', {
        method: 'POST',
        body: {
          itemIds: previewData.preview.map((p) => p.id),
          dryRun: false,
          previewId: previewData.previewId,
        },
      });
      setLastResult(res);
      setPreviewData(null);
      if (res.updatedScan) {
        setScan(res.updatedScan);
      }
      setSelected(new Set());
      if (res.cancelled) {
        toast(`Cancelled after removing ${res.itemsCleaned} item(s) (${res.skippedCount || 0} not touched)`, 'warning');
      } else if ((res.errors || []).length > 0) {
        toast(`Cleaned ${res.itemsCleaned} items (${res.errors.length} skipped/changed)`, 'warning');
      } else {
        toast(`Cleaned ${res.itemsCleaned} items — freed ${formatBytes(res.freedBytes)}!`);
      }
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      clearInterval(poll);
      setProgress(null);
      setCleaning(false);
    }
  }

  const rootDisk = telemetry?.storage?.root;

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Junk Finder & Disk Cleaner"
        subtitle="Safely discover and clean Linux caches, Trash, browser temp files, Python caches, Hugging Face/PyTorch caches, and stale installers."
        actions={
          scanning || cleaning ? (
            <Button variant="danger" onClick={cancelCleaner}>
              Cancel
            </Button>
          ) : (
            <Button
              variant={scan ? 'secondary' : 'primary'}
              icon={RefreshCw}
              disabled={scanning || cleaning}
              onClick={runScan}
              className={scanning ? '[&>svg]:animate-spin' : ''}
            >
              {scan ? 'Rescan Junk' : 'Scan for Junk'}
            </Button>
          )
        }
      />

      {/* Live Cleaner Progress */}
      {(scanning || cleaning) && progress && (
        <div className="p-3.5 rounded-xl bg-[var(--primary-soft)] border border-indigo-200/70 dark:border-indigo-500/30 space-y-2">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-[var(--primary-text)]">
              {progress.phase === 'cleaning'
                ? `Cleaning ${progress.itemsProcessed || 0} / ${progress.itemsTotal || 0}${progress.currentLabel ? ` — ${progress.currentLabel}` : '...'}`
                : `Scanning ${progress.currentLabel || 'caches'}...`}
            </span>
            <span className="font-mono-num text-[var(--text)]">
              {progress.phase === 'cleaning'
                ? `${progress.itemsCleaned || 0} removed • ${formatBytes(progress.freedBytes || 0)}`
                : `${progress.itemsFound || 0} items found`}
            </span>
          </div>
          <ProgressBar
            value={
              progress.phase === 'cleaning' && progress.itemsTotal
                ? Math.min(99, Math.round(((progress.itemsProcessed || 0) / progress.itemsTotal) * 100))
                : 35
            }
            height="h-1.5"
          />
        </div>
      )}

      {/* Post-Clean Celebration / Cancel Banner */}
      {lastResult && (
        <div className={`p-4 rounded-xl border flex items-start justify-between gap-3 ${
          lastResult.cancelled
            ? 'bg-[var(--warning-soft)] border-amber-200 dark:border-amber-500/30'
            : 'bg-[var(--success-soft)] border-emerald-200 dark:border-emerald-500/30'
        }`}>
          <div className="flex items-start gap-3">
            <CheckCircle2 className={`w-5 h-5 shrink-0 mt-0.5 ${
              lastResult.cancelled
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-emerald-600 dark:text-emerald-400'
            }`} />
            <div>
              <div className={`text-sm font-semibold ${
                lastResult.cancelled
                  ? 'text-amber-900 dark:text-amber-100'
                  : 'text-emerald-900 dark:text-emerald-100'
              }`}>
                {lastResult.cancelled
                  ? `Cancelled — removed ${lastResult.itemsCleaned} item${lastResult.itemsCleaned !== 1 ? 's' : ''} (${formatBytes(lastResult.freedBytes)}), stopped before ${lastResult.skippedCount || 0} remaining item(s).`
                  : `Cleaned ${lastResult.itemsCleaned} item${lastResult.itemsCleaned !== 1 ? 's' : ''} — freed ${formatBytes(lastResult.freedBytes)}!`}
              </div>
              <div className="text-xs text-[var(--text-secondary)] mt-0.5">
                Elapsed {(lastResult.durationMs / 1000).toFixed(2)}s
                {lastResult.errors?.length > 0 ? ` • ${lastResult.errors.length} locked/changed items skipped safely` : ''}.
              </div>
            </div>
          </div>
          <Button size="sm" variant="ghost" onClick={() => setLastResult(null)}>Dismiss</Button>
        </div>
      )}

      {/* Hero Summary Card */}
      {scan && (
        <Card className="border-[var(--border-strong)]">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div className="space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Total Cleanable Space Found
              </div>
              <div className="flex items-baseline gap-3 flex-wrap">
                <span className="text-4xl font-bold tracking-tight font-mono-num text-[var(--text)]">
                  {formatBytes(scan.totalReclaimableBytes)}
                </span>
                <span className="text-xs text-[var(--text-muted)]">
                  across {scan.totalItems} items • scanned in {(scan.durationMs / 1000).toFixed(1)}s
                </span>
                {scan.truncated && <Badge tone="warning">Partial scan (entry limit reached)</Badge>}
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Badge tone="success"><ShieldCheck className="w-3 h-3" /> Safe: {formatBytes(scan.safeBytes)}</Badge>
                <Badge tone="warning"><AlertTriangle className="w-3 h-3" /> Review: {formatBytes(scan.moderateBytes)}</Badge>
                <Badge tone="danger"><AlertCircle className="w-3 h-3" /> Caution: {formatBytes(scan.cautionBytes)}</Badge>
                {rootDisk && (
                  <Badge tone="neutral">Disk Free: {formatBytes(rootDisk.availBytes)}</Badge>
                )}
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 shrink-0">
                <div className="flex gap-2">
                  <Button size="sm" variant="secondary" onClick={selectSafeOnly}>
                    Select Safe
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
                    Clear
                  </Button>
                </div>
                <Button
                  variant="danger"
                  size="lg"
                  icon={Trash2}
                  disabled={selectedItems.length === 0 || cleaning || previewing}
                  onClick={openPreview}
                  className="bg-red-600 hover:bg-red-700 text-white border-transparent"
                >
                  {previewing ? 'Previewing...' : cleaning ? 'Cleaning...' : `Preview & Clean (${formatBytes(selectedBytes)})`}
                </Button>
              </div>
            
          </div>
        </Card>
      )}

      {/* Main Content */}
      {!scan && !scanning ? (
        <Card>
          <EmptyState
            icon={Sparkles}
            title="Find junk & reclaim gigabytes safely"
            description="Kleenix scans Trash (never preselected), thumbnails, browser caches, pip/npm/Go/Cargo/uv caches, shader caches, __pycache__, and stale installers — protecting all OS files, backups, and credentials."
            action={<Button variant="primary" size="lg" icon={Sparkles} onClick={runScan}>
                  Scan My System for Junk
                </Button>}
          />
        </Card>
      ) : scanning ? (
        <Card className="py-16 text-center space-y-3">
          <div className="w-8 h-8 rounded-full border-3 border-[var(--primary)] border-t-transparent animate-spin mx-auto" />
          <div className="text-sm font-semibold text-[var(--text)]">Scanning caches, temp files, trash &amp; build artifacts...</div>
          <div className="text-xs text-[var(--text-muted)]">Critical Linux OS files and system directories are always protected.</div>
        </Card>
      ) : scan.categories.length === 0 ? (
        <Card>
          <EmptyState
            icon={CheckCircle2}
            title="Your Linux system is sparkling clean!"
            description="No significant junk, caches, or leftover temp files were detected."
          />
        </Card>
      ) : (
        <div className="space-y-3">
          {scan.categories.map((cat) => {
            const meta = SAFETY_META[cat.safety] || SAFETY_META.safe;
            const SafetyIcon = meta.icon;
            const isOpen = expanded.has(cat.id);
            const catIds = cat.items.map((it) => it.id);
            const selectedCount = catIds.filter((id) => selected.has(id)).length;
            const allChecked = selectedCount === catIds.length && catIds.length > 0;
            const sharePct = scan.totalReclaimableBytes
              ? Math.round((cat.totalBytes / scan.totalReclaimableBytes) * 100)
              : 0;

            return (
              <Card key={cat.id} padding="p-0" className="overflow-hidden">
                <div className="px-4 py-3.5 flex items-center gap-3 hover:bg-[var(--surface-hover)] transition-colors">
                  <input
                      type="checkbox"
                      checked={allChecked}
                      onChange={() => toggleCategory(cat)}
                      className="w-4 h-4 accent-[var(--primary)] cursor-pointer shrink-0"
                    />
                  <button
                    onClick={() => toggleExpand(cat.id)}
                    className="flex-1 flex items-center justify-between gap-4 text-left cursor-pointer min-w-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: cat.color }} />
                        <span className="text-sm font-semibold text-[var(--text)]">{cat.name}</span>
                        <Badge tone={meta.tone}>
                          <SafetyIcon className="w-3 h-3" /> {meta.label}
                        </Badge>
                        {selectedCount > 0 && (
                          <Badge tone="primary">{selectedCount}/{catIds.length} selected</Badge>
                        )}
                      </div>
                      <p className="text-xs text-[var(--text-muted)] mt-0.5">{cat.description}</p>
                      <div className="mt-2 max-w-md flex items-center gap-2">
                        <ProgressBar value={Math.max(3, sharePct)} color={cat.color} height="h-1.5" />
                        <span className="text-[10px] font-mono-num text-[var(--text-muted)] shrink-0">{sharePct}%</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0">
                      <div className="text-right">
                        <div className="text-sm font-bold font-mono-num text-[var(--text)]">{formatBytes(cat.totalBytes)}</div>
                        <div className="text-[10px] text-[var(--text-muted)] font-mono-num">
                          {cat.itemCount} item{cat.itemCount !== 1 ? 's' : ''}
                          {cat.fileCount > cat.itemCount ? ` (${cat.fileCount.toLocaleString()} files)` : ''}
                        </div>
                      </div>
                      {isOpen ? (
                        <ChevronDown className="w-4 h-4 text-[var(--text-muted)]" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
                      )}
                    </div>
                  </button>
                </div>

                {isOpen && (
                  <div className="border-t border-[var(--border)] divide-y divide-[var(--border)] bg-[var(--surface-muted)]/35">
                    {cat.items.map((it) => (
                      <div key={it.id} className="px-4 py-2.5 pl-10 flex items-center justify-between gap-3 text-xs hover:bg-[var(--surface-hover)]">
                        <label className="flex items-center gap-3 min-w-0 flex-1 cursor-pointer">
                          <input
                              type="checkbox"
                              checked={selected.has(it.id)}
                              onChange={() => toggleItem(it.id)}
                              className="w-3.5 h-3.5 accent-[var(--primary)] shrink-0"
                            />
                          <FolderOpen className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                          <div className="min-w-0">
                            <div className="font-medium text-[var(--text)] truncate">{it.label}</div>
                            <div className="text-[10px] font-mono-num text-[var(--text-muted)] truncate">{it.path}</div>
                          </div>
                        </label>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-mono-num font-semibold text-[var(--text-secondary)]">{formatBytes(it.sizeBytes)}</span>
                          <button
                            onClick={() => {
                              copyToClipboard(it.path);
                              toast('Path copied');
                            }}
                            className="p-1 text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer"
                            title="Copy path"
                          >
                            <Copy className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}

      {/* Server-Verified Preview & Confirmation Modal */}
      <Modal
        open={confirmOpen}
        onClose={() => {
          setConfirmOpen(false);
          setPreviewData(null);
        }}
        title="Confirm Verified Disk Cleanup"
        subtitle={`Review exact paths below: ${(previewData?.preview || []).length} eligible item(s), ${formatBytes((previewData?.preview || []).reduce((a, p) => a + (p.sizeBytes || 0), 0))}. Any item changed since preview will be refused.`}
      >
        <div className="space-y-4">
          <div className="max-h-60 overflow-y-auto rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-xs">
            {(previewData?.preview || []).map((p) => (
              <div key={p.id} className="px-3 py-2 flex items-start justify-between gap-2">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-mono-num text-[var(--text)] break-all">{p.path}</span>
                    <Badge tone={p.mode === 'trash' ? 'primary' : 'danger'}>
                      {p.mode === 'trash' ? 'Trash' : 'Permanent'}
                    </Badge>
                  </div>
                  {p.warning && (
                    <div className="text-[11px] text-amber-600 dark:text-amber-300">{p.warning}</div>
                  )}
                </div>
                <span className="font-mono-num font-semibold shrink-0">{formatBytes(p.sizeBytes)}</span>
              </div>
            ))}
          </div>
          {(previewData?.errors || []).length > 0 && (
            <div className="p-3 rounded-lg bg-[var(--danger-soft)] text-xs text-red-700 dark:text-red-300 space-y-1">
              <div className="font-semibold">{previewData.errors.length} item(s) skipped by safety checks:</div>
              {previewData.errors.slice(0, 5).map((e, i) => (
                <div key={i} className="font-mono-num truncate">{e.path || e.id}: {e.error}</div>
              ))}
            </div>
          )}
          <div className="p-3 rounded-lg bg-[var(--warning-soft)] text-xs text-amber-800 dark:text-amber-200">
            Items marked <strong>Trash</strong> can be restored from your Trash bin; items marked <strong>Permanent</strong> are deleted immediately.
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => { setConfirmOpen(false); setPreviewData(null); }}>Cancel</Button>
            <Button
              variant="danger"
              icon={Trash2}
              onClick={executeClean}
              className="bg-red-600 hover:bg-red-700 text-white border-transparent"
            >
              Confirm Clean ({formatBytes((previewData?.preview || []).reduce((a, p) => a + (p.sizeBytes || 0), 0))})
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
