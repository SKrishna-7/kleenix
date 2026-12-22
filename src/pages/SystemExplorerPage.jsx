import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  HardDrive, Folder, FolderOpen, File, Search, Radar, Square, ChevronRight,
  Trash2, Shield, ArrowUpRight, Copy, Eye, X, Home,
  FileText, Image as ImageIcon, Code2, Archive, Film, Music, Database, Brain,
  ScrollText, ChevronLeft, Layers, Sparkles, Lock, Clock,
} from 'lucide-react';
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell, CartesianGrid,
} from 'recharts';
import { Card, SectionHeader, Button, Badge, ProgressBar, EmptyState, Toggle } from '../components/UI.jsx';
import TimeMachineTab from '../components/TimeMachineTab.jsx';
import { apiFetch, formatBytes, formatDateTime, copyToClipboard } from '../lib/api.js';

const CAT_META = {
  video: { label: 'Video', color: '#8b5cf6', icon: Film },
  model: { label: 'AI Models', color: '#ec4899', icon: Brain },
  archive: { label: 'Archives', color: '#f59e0b', icon: Archive },
  image: { label: 'Images', color: '#10b981', icon: ImageIcon },
  code: { label: 'Code', color: '#0ea5e9', icon: Code2 },
  document: { label: 'Documents', color: '#4f46e5', icon: FileText },
  audio: { label: 'Audio', color: '#f97316', icon: Music },
  database: { label: 'Databases', color: '#14b8a6', icon: Database },
  log: { label: 'Logs', color: '#64748b', icon: ScrollText },
  other: { label: 'Other', color: '#94a3b8', icon: File },
};

function getCatMeta(cat) {
  return CAT_META[cat] || CAT_META.other;
}

export default function SystemExplorerPage({ telemetry, toast }) {
  const [subTab, setSubTab] = useState('analyzer'); // analyzer | browse | files | duplicates
  const [scanStatus, setScanStatus] = useState(null);
  const [overview, setOverview] = useState(null);
  const [homeDir, setHomeDir] = useState('/');
  const [customPath, setCustomPath] = useState('/');
  const [includeHidden, setIncludeHidden] = useState(false);

  // Drill-down directory analyzer state
  const [dirPath, setDirPath] = useState('');
  const [dirData, setDirData] = useState(null);

  // Live filesystem browser state
  const [browsePath, setBrowsePath] = useState('');
  const [browseHidden, setBrowseHidden] = useState(false);
  const [browseData, setBrowseData] = useState(null);
  const [browseFilter, setBrowseFilter] = useState('');
  const [browseLoading, setBrowseLoading] = useState(false);

  // Indexed files search state
  const [fileQuery, setFileQuery] = useState({ search: '', category: 'all', minSize: 0, sort: 'size', page: 1 });
  const [filesResult, setFilesResult] = useState(null);

  // Duplicates state
  const [dupResult, setDupResult] = useState(null);
  const [dupLoading, setDupLoading] = useState(false);

  // Preview drawer
  const [preview, setPreview] = useState(null); // { file, textContent }
  const pollRef = useRef(null);

  const loadOverview = useCallback(async () => {
    try {
      const ov = await apiFetch('/api/system/overview');
      setOverview(ov);
      if (ov.homeDir) {
        setHomeDir(ov.homeDir);
        setBrowsePath((p) => p || ov.homeDir);
        setCustomPath((p) => (p === '/' && ov.homeDir ? ov.homeDir : p));
      }
      if (ov.hasScan && ov.scan?.root_path) {
        setDirPath((p) => (p && p.startsWith(ov.scan.root_path) ? p : ov.scan.root_path));
      }
    } catch {
      // ignore
    }
  }, []);

  const pollStatus = useCallback(async () => {
    try {
      const st = await apiFetch('/api/system/scan/status');
      setScanStatus(st);
      if (st.homeDir) setHomeDir(st.homeDir);
      if (st.status === 'running') {
        if (!pollRef.current) {
          pollRef.current = setInterval(pollStatus, 700);
        }
      } else if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
        if (st.status === 'error') {
          toast(st.note || 'System scan failed.', 'error');
        } else if (st.status === 'cancelled') {
          toast('Scan cancelled.', 'warning');
        } else if (st.status === 'completed') {
          toast(`Scan finished: ${Number(st.filesScanned || 0).toLocaleString()} files indexed`);
        }
        loadOverview();
      }
    } catch {
      // ignore
    }
  }, [loadOverview, toast]);

  useEffect(() => {
    pollStatus();
    loadOverview();
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [pollStatus, loadOverview]);

  const loadDirSizes = useCallback(async (target) => {
    if (!target) return;
    try {
      const data = await apiFetch(`/api/system/dir-sizes?path=${encodeURIComponent(target)}`);
      setDirData(data);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (overview?.hasScan && dirPath) {
      loadDirSizes(dirPath);
    }
  }, [overview?.hasScan, dirPath, loadDirSizes]);

  const loadBrowse = useCallback(async (target, hidden = browseHidden) => {
    if (!target) return;
    setBrowseLoading(true);
    try {
      const data = await apiFetch(`/api/system/browse?path=${encodeURIComponent(target)}&hidden=${hidden}`);
      setBrowseData(data);
      setBrowsePath(data.path);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setBrowseLoading(false);
    }
  }, [browseHidden, toast]);

  useEffect(() => {
    if (subTab === 'browse' && browsePath && !browseData) {
      loadBrowse(browsePath, browseHidden);
    }
  }, [subTab, browsePath, browseData, browseHidden, loadBrowse]);

  const loadIndexedFiles = useCallback(async () => {
    try {
      const qs = new URLSearchParams({
        search: fileQuery.search,
        category: fileQuery.category,
        minSize: String(fileQuery.minSize),
        sort: fileQuery.sort,
        order: fileQuery.sort === 'name' ? 'asc' : 'desc',
        page: String(fileQuery.page),
        limit: '50',
      });
      const res = await apiFetch(`/api/system/files?${qs.toString()}`);
      setFilesResult(res);
    } catch (err) {
      toast(err.message, 'error');
    }
  }, [fileQuery, toast]);

  useEffect(() => {
    if (subTab === 'files' && overview?.hasScan) {
      loadIndexedFiles();
    }
  }, [subTab, overview?.hasScan, loadIndexedFiles]);

  async function startScan(targetPath) {
    try {
      const res = await apiFetch('/api/system/scan', {
        method: 'POST',
        body: { rootPath: targetPath, includeHidden },
      });
      setScanStatus(res);
      setCustomPath(targetPath);
      toast(`Started scanning ${targetPath}`, 'info');
      if (!pollRef.current) {
        pollRef.current = setInterval(pollStatus, 700);
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function cancelScan() {
    await apiFetch('/api/system/scan/cancel', { method: 'POST' });
    toast('Cancelling scan...', 'warning');
  }

  function openPreview(file) {
    setPreview({ file });
  }

  async function deleteSystemFile(file) {
    if (file.protected) {
      toast('Protected path cannot be deleted.', 'error');
      return;
    }
    if (!file.id) {
      toast('Run a system scan first so this file has a verified ID before moving to Trash.', 'warning');
      return;
    }
    try {
      const dry = await apiFetch('/api/system/file/trash', {
        method: 'POST',
        body: { id: file.id, dryRun: true },
      });
      if (!window.confirm(`Move this file to Trash?\n\n${dry.path}\n(${formatBytes(dry.sizeBytes)})\n\nYou can restore it from Trash later.`)) return;
      const res = await apiFetch('/api/system/file/trash', {
        method: 'POST',
        body: { id: file.id, dryRun: false, previewId: dry.previewId },
      });
      toast(`Moved ${file.name} to Trash (reclaimed ${formatBytes(res.bytesFreed)})`);
      if (preview?.file?.path === file.path) setPreview(null);
      if (subTab === 'browse') loadBrowse(browsePath, browseHidden);
      if (subTab === 'files') loadIndexedFiles();
      if (subTab === 'analyzer') {
        loadDirSizes(dirPath);
        loadOverview();
      }
      if (subTab === 'duplicates') runDuplicateScan();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function runDuplicateScan() {
    setDupLoading(true);
    try {
      const res = await apiFetch('/api/system/duplicates/scan', {
        method: 'POST',
        body: { minBytes: 1048576, maxGroups: 25 },
      });
      setDupResult(res);
      toast(`Found ${res.groups.length} duplicate groups (${formatBytes(res.totalReclaimableBytes)} reclaimable)`);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setDupLoading(false);
    }
  }

  const isRunning = scanStatus?.status === 'running';
  const rootMount = telemetry?.storage?.root;
  const maxDirBytes = Math.max(1, ...(dirData?.children || []).map((d) => d.totalBytes));
  const walkPct =
    isRunning && rootMount?.usedBytes
      ? Math.min(1, (scanStatus.totalBytes || 0) / rootMount.usedBytes)
      : 0;
  const scanPhase = scanStatus?.phase || 'walking';
  const scanElapsedSec = scanStatus?.elapsedMs != null ? (scanStatus.elapsedMs / 1000).toFixed(1) : '0.0';
  const scanProgressPct = !isRunning
    ? 0
    : scanPhase === 'walking'
      ? Math.max(4, Math.round(walkPct * 42))
      : scanPhase === 'aggregating'
        ? 46
        : scanPhase === 'saving'
          ? scanStatus.saveKind === 'dirs'
            ? 74 + Math.round(((scanStatus.dirsSaved || 0) / Math.max(1, scanStatus.dirsTotal || 1)) * 10)
            : 48 + Math.round(((scanStatus.savedRows || 0) / Math.max(1, scanStatus.filesScanned || 1)) * 26)
          : scanPhase === 'indexing'
            ? 84 + Math.round(((scanStatus.indexesDone || 0) / Math.max(1, scanStatus.indexesTotal || 6)) * 13)
            : 98;

  const browseSegments = (browsePath || '/').split('/').filter(Boolean);

  return (
    <div className="space-y-5">
      <SectionHeader
        title="System Storage & All Files"
        subtitle="Scan your entire Linux machine to visualize folder sizes, search every file, inspect metadata, and find duplicates."
        actions={
          !isRunning ? (
            <>
              <Button variant="secondary" icon={Home} onClick={() => startScan(homeDir)}>
                Scan Home (~)
              </Button>
              <Button variant="primary" icon={Radar} onClick={() => startScan('/')}>
                Scan Entire System (/)
              </Button>
            </>
          ) : isRunning ? (
            <Button variant="danger" icon={Square} onClick={cancelScan}>
              Stop Scan
            </Button>
          ) : null
        }
      />

      {/* Custom Path & Scan Options Bar */}
      <Card padding="p-3.5" className="space-y-3">
        <div className="flex flex-col md:flex-row md:items-center gap-3">
          <div className="flex-1 flex items-center gap-2">
            <span className="text-xs font-medium text-[var(--text-muted)] shrink-0">Scan Path:</span>
            <input
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              placeholder="/ or /home/user"
              className="input-surface flex-1 px-3 py-1.5 rounded-lg text-xs font-mono-num"
            />
            <Button size="sm" variant="secondary" disabled={isRunning} onClick={() => startScan(customPath)}>
                Scan
              </Button>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={includeHidden}
                onChange={(e) => setIncludeHidden(e.target.checked)}
              />
              Include hidden dotfiles
            </label>
          </div>
        </div>

        {/* Live Scan Progress */}
        {isRunning && (
          <div className="p-3 rounded-xl bg-[var(--primary-soft)] border border-indigo-200/70 dark:border-indigo-500/30 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-[var(--primary-text)] flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[var(--primary)] animate-ping" />
                {scanPhase === 'saving'
                  ? scanStatus.saveKind === 'dirs'
                    ? `Saving folders (${Number(scanStatus.dirsSaved || 0).toLocaleString()} / ${Number(scanStatus.dirsTotal || 0).toLocaleString()})...`
                    : `Saving files (${Number(scanStatus.savedRows || 0).toLocaleString()} / ${Number(scanStatus.filesScanned || 0).toLocaleString()})...`
                  : scanPhase === 'aggregating'
                    ? `Calculating folder sizes for ${scanStatus.rootPath}...`
                    : scanPhase === 'indexing'
                      ? `Building search indexes (${scanStatus.indexesDone || 0} / ${scanStatus.indexesTotal || 6})...`
                      : scanPhase === 'cleanup'
                        ? 'Finalizing scan index...'
                        : `Scanning ${scanStatus.rootPath}...`}
              </span>
              <span className="font-mono-num text-[var(--text)]">
                {scanElapsedSec}s • {scanStatus.filesScanned?.toLocaleString()} files • {scanStatus.dirsScanned?.toLocaleString()} dirs •{' '}
                <strong>{formatBytes(scanStatus.totalBytes)}</strong>
              </span>
            </div>
            <ProgressBar value={scanProgressPct} height="h-1.5" />
            <div className="text-[11px] font-mono-num text-[var(--text-muted)] truncate">
              {scanPhase === 'saving'
                ? 'Staging index without blocking previous results — UI remains responsive'
                : scanPhase === 'indexing'
                  ? 'Creating sorted SQLite B-tree indexes in bulk'
                  : scanPhase === 'cleanup'
                    ? 'Swapping new scan index into place atomically'
                    : scanPhase === 'aggregating'
                      ? 'Rolling up allocated directory sizes bottom-up'
                      : scanStatus.currentPath}
            </div>
          </div>
        )}

        {/* Last Scan Summary Strip */}
        {!isRunning && overview?.hasScan && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs pt-2 border-t border-[var(--border)]">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="success">Indexed: {overview.scan.root_path}</Badge>
              <span className="font-mono-num text-[var(--text-secondary)]">
                <strong>{Number(overview.scan.files_scanned).toLocaleString()}</strong> files •{' '}
                <strong>{Number(overview.scan.dirs_scanned).toLocaleString()}</strong> folders •{' '}
                <strong>{formatBytes(overview.scan.total_bytes)}</strong> tallied in {(overview.scan.elapsed_ms / 1000).toFixed(1)}s
              </span>
              {overview.scan.truncated && <Badge tone="warning">Partial scan (cap reached)</Badge>}
              {overview.scan.note && <Badge tone="warning">{overview.scan.note}</Badge>}
            </div>
            {rootMount && (
              <span className="text-[11px] text-[var(--text-muted)] font-mono-num">
                OS Root Disk: {formatBytes(rootMount.usedBytes)} / {formatBytes(rootMount.totalBytes)} ({rootMount.percent}%)
              </span>
            )}
          </div>
        )}
      </Card>

      {/* Sub-Tabs */}
      <div className="flex items-center gap-1.5 border-b border-[var(--border)] overflow-x-auto">
        {[
          { id: 'analyzer', label: 'Storage Analyzer', icon: HardDrive },
          { id: 'browse', label: 'Browse All Files', icon: FolderOpen },
          { id: 'files', label: 'Search & Largest Files', icon: Search },
          { id: 'duplicates', label: 'Duplicate Finder', icon: Layers },
          { id: 'timemachine', label: 'Time Machine', icon: Clock },
        ].map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id)}
              className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
                active
                  ? 'border-[var(--primary)] text-[var(--primary-text)]'
                  : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {t.label}
              {t.id === 'duplicates' && overview?.duplicatePotential?.candidateGroups > 0 && (
                <Badge tone="warning">{formatBytes(overview.duplicatePotential.reclaimableBytes)}</Badge>
              )}
            </button>
          );
        })}
      </div>

      {/* ================= TAB 1: STORAGE ANALYZER ================= */}
      {subTab === 'analyzer' && (
        <>
          {!overview?.hasScan ? (
            <Card>
              <EmptyState
                icon={Radar}
                title="Run your first full Linux disk scan"
                description='Click "Scan Entire System (/)" or "Scan Home (~)" above to index every folder & file, inspect what uses your disk space, and find large or duplicate files.'
                action={
                  <div className="flex gap-2">
                    <Button variant="secondary" icon={FolderOpen} onClick={() => setSubTab('browse')}>
                      Browse Live Files Now
                    </Button>
                    <Button variant="primary" icon={Radar} onClick={() => startScan('/')}>
                        Scan Entire System (/)
                      </Button>
                  </div>
                }
              />
            </Card>
          ) : (
            <div className="space-y-4">
              {/* Charts Row */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Card>
                  <h3 className="text-sm font-semibold text-[var(--text)] mb-1">Storage Used by File Type</h3>
                  <p className="text-xs text-[var(--text-muted)] mb-4">Total indexed: {formatBytes(overview.scan.total_bytes)}</p>
                  <div className="h-56">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={overview.byCategory.slice(0, 8).map((c) => ({
                          name: getCatMeta(c.category).label,
                          gb: Number((c.bytes / 1024 ** 3).toFixed(2)),
                          bytes: c.bytes,
                          color: getCatMeta(c.category).color,
                        }))}
                        margin={{ top: 4, right: 12, left: -12, bottom: 0 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                        <XAxis dataKey="name" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} />
                        <YAxis tick={{ fontSize: 10, fill: 'var(--text-muted)' }} axisLine={false} tickLine={false} unit=" GB" />
                        <Tooltip
                          formatter={(val, _n, item) => [formatBytes(item.payload.bytes), 'Size']}
                          contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10, fontSize: 12 }}
                        />
                        <Bar dataKey="gb" radius={[6, 6, 0, 0]}>
                          {overview.byCategory.slice(0, 8).map((c, idx) => (
                            <Cell key={idx} fill={getCatMeta(c.category).color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </Card>

                <Card>
                  <h3 className="text-sm font-semibold text-[var(--text)] mb-1">File Size Distribution</h3>
                  <p className="text-xs text-[var(--text-muted)] mb-4">Spot large files consuming the majority of storage</p>
                  <div className="space-y-3.5 pt-2">
                    {overview.sizeBuckets.map((b) => {
                      const pct = overview.scan.total_bytes
                        ? Math.round((b.bytes / overview.scan.total_bytes) * 100)
                        : 0;
                      return (
                        <div key={b.label}>
                          <div className="flex justify-between text-xs mb-1">
                            <span className="font-medium text-[var(--text)]">
                              {b.label} <span className="text-[var(--text-muted)]">({b.count.toLocaleString()} files)</span>
                            </span>
                            <span className="font-mono-num text-[var(--text-secondary)]">
                              {formatBytes(b.bytes)} ({pct}%)
                            </span>
                          </div>
                          <ProgressBar value={pct} color={b.color} height="h-2.5" />
                        </div>
                      );
                    })}
                  </div>
                </Card>
              </div>

              {/* Drill-down Folder Space Map */}
              <Card padding="p-0" className="overflow-hidden">
                <div className="px-5 py-3.5 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Folder className="w-4 h-4 text-[var(--primary)] shrink-0" />
                    <span className="text-sm font-semibold text-[var(--text)]">Folder Space Breakdown</span>
                    <span className="text-xs font-mono-num text-[var(--text-muted)] truncate">{dirPath}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    {dirData?.current && dirPath !== overview.scan.root_path && (
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={ChevronLeft}
                        onClick={() => setDirPath(dirData.current.parentDir || overview.scan.root_path)}
                      >
                        Up
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={ArrowUpRight}
                      onClick={() => {
                        setBrowsePath(dirPath);
                        setSubTab('browse');
                        loadBrowse(dirPath, browseHidden);
                      }}
                    >
                      Open in Browser
                    </Button>
                  </div>
                </div>
                <div className="divide-y divide-[var(--border)]">
                  {(dirData?.children || []).map((d) => {
                    const pct = dirData?.current?.totalBytes
                      ? Math.round((d.totalBytes / dirData.current.totalBytes) * 100)
                      : Math.round((d.totalBytes / maxDirBytes) * 100);
                    return (
                      <button
                        key={d.path}
                        onClick={() => setDirPath(d.path)}
                        className="w-full px-5 py-3 hover:bg-[var(--surface-hover)] flex items-center gap-4 text-left cursor-pointer transition-colors"
                      >
                        <Folder className="w-4 h-4 text-indigo-500 shrink-0" />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className="text-xs font-semibold text-[var(--text)] truncate">{d.name}</span>
                            <span className="text-xs font-mono-num text-[var(--text-secondary)] shrink-0">
                              {formatBytes(d.totalBytes)} <span className="text-[var(--text-muted)]">({pct}%)</span>
                            </span>
                          </div>
                          <div className="flex items-center gap-3">
                            <ProgressBar value={Math.max(2, (d.totalBytes / maxDirBytes) * 100)} height="h-1.5" />
                            <span className="text-[10px] text-[var(--text-muted)] font-mono-num shrink-0 w-24 text-right">
                              {d.fileCount.toLocaleString()} files
                            </span>
                          </div>
                        </div>
                        <ChevronRight className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                      </button>
                    );
                  })}
                  {(dirData?.files || []).slice(0, 8).map((f) => {
                    const meta = getCatMeta(f.category);
                    const Icon = meta.icon;
                    return (
                      <div
                        key={f.path}
                        onClick={() => openPreview(f)}
                        className="px-5 py-2.5 hover:bg-[var(--surface-hover)] flex items-center justify-between gap-3 cursor-pointer"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <Icon className="w-4 h-4 shrink-0" style={{ color: meta.color }} />
                          <span className="text-xs text-[var(--text)] truncate">{f.name}</span>
                        </div>
                        <span className="text-xs font-mono-num text-[var(--text-muted)] shrink-0">
                          {formatBytes(f.sizeBytes)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </Card>
            </div>
          )}
        </>
      )}

      {/* ================= TAB 2: LIVE BROWSE ALL FILES ================= */}
      {subTab === 'browse' && (
        <div className="space-y-3">
          <Card padding="p-3" className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { label: 'Home (~)', path: homeDir },
                { label: 'Root (/)', path: '/' },
                { label: '/var', path: '/var' },
                { label: '/opt', path: '/opt' },
                { label: '/usr', path: '/usr' },
                { label: '/tmp', path: '/tmp' },
              ].map((q) => (
                <button
                  key={q.path}
                  onClick={() => loadBrowse(q.path, browseHidden)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                    browsePath === q.path
                      ? 'bg-[var(--primary)] text-white'
                      : 'bg-[var(--surface-muted)] text-[var(--text-secondary)] hover:text-[var(--text)]'
                  }`}
                >
                  {q.label}
                </button>
              ))}
              <div className="flex-1" />
              <label className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={browseHidden}
                  onChange={(e) => {
                    setBrowseHidden(e.target.checked);
                    loadBrowse(browsePath, e.target.checked);
                  }}
                />
                Show hidden
              </label>
            </div>

            {/* Breadcrumb Path */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1 text-xs font-mono-num flex-wrap">
                <button
                  onClick={() => loadBrowse('/', browseHidden)}
                  className="px-1.5 py-0.5 rounded hover:bg-[var(--surface-muted)] font-semibold text-[var(--primary)] cursor-pointer"
                >
                  /
                </button>
                {browseSegments.map((seg, i) => {
                  const full = '/' + browseSegments.slice(0, i + 1).join('/');
                  return (
                    <React.Fragment key={full}>
                      <ChevronRight className="w-3 h-3 text-[var(--text-muted)]" />
                      <button
                        onClick={() => loadBrowse(full, browseHidden)}
                        className="px-1.5 py-0.5 rounded hover:bg-[var(--surface-muted)] text-[var(--text)] cursor-pointer"
                      >
                        {seg}
                      </button>
                    </React.Fragment>
                  );
                })}
              </div>
              <input
                value={browseFilter}
                onChange={(e) => setBrowseFilter(e.target.value)}
                placeholder="Filter current folder..."
                className="input-surface px-2.5 py-1 rounded-lg text-xs w-48"
              />
            </div>
          </Card>

          <Card padding="p-0" className="overflow-hidden">
            {browseLoading ? (
              <div className="py-14 text-center text-sm text-[var(--text-muted)]">Reading Linux directory...</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left border-b border-[var(--border)]">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Name</th>
                      <th className="px-4 py-2.5 font-medium">Size</th>
                      <th className="px-4 py-2.5 font-medium hidden md:table-cell">Perms</th>
                      <th className="px-4 py-2.5 font-medium hidden sm:table-cell">Modified</th>
                      <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {browseData?.parent && (
                      <tr
                        onClick={() => loadBrowse(browseData.parent, browseHidden)}
                        className="hover:bg-[var(--surface-hover)] cursor-pointer text-[var(--text-muted)]"
                      >
                        <td colSpan={5} className="px-4 py-2 font-mono-num flex items-center gap-2">
                          <ChevronLeft className="w-3.5 h-3.5" /> .. (Parent Directory)
                        </td>
                      </tr>
                    )}
                    {(browseData?.dirs || [])
                      .filter((d) => !browseFilter || d.name.toLowerCase().includes(browseFilter.toLowerCase()))
                      .map((d) => (
                        <tr
                          key={d.path}
                          onClick={() => loadBrowse(d.path, browseHidden)}
                          className="hover:bg-[var(--surface-hover)] cursor-pointer"
                        >
                          <td className="px-4 py-2.5 font-medium text-[var(--text)] flex items-center gap-2.5">
                            <Folder className="w-4 h-4 text-indigo-500 shrink-0" />
                            <span className="truncate max-w-[320px]">{d.name}</span>
                            {d.protected && <Shield className="w-3 h-3 text-slate-400" title="Protected OS directory" />}
                          </td>
                          <td className="px-4 py-2.5 font-mono-num text-[var(--text-secondary)]">
                            {d.sizeBytes != null ? formatBytes(d.sizeBytes) : '—'}
                            {d.fileCount != null && <span className="text-[10px] text-[var(--text-muted)] ml-1">({d.fileCount.toLocaleString()})</span>}
                          </td>
                          <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)] hidden md:table-cell">{d.permissions}</td>
                          <td className="px-4 py-2.5 text-[var(--text-muted)] hidden sm:table-cell">{formatDateTime(d.mtimeMs)}</td>
                          <td className="px-4 py-2.5 text-right text-[var(--text-muted)]">Open →</td>
                        </tr>
                      ))}
                    {(browseData?.files || [])
                      .filter((f) => !browseFilter || f.name.toLowerCase().includes(browseFilter.toLowerCase()))
                      .map((f) => {
                        const meta = getCatMeta(f.category);
                        const Icon = meta.icon;
                        return (
                          <tr key={f.path} onClick={() => openPreview(f)} className="hover:bg-[var(--surface-hover)] cursor-pointer">
                            <td className="px-4 py-2.5">
                              <div className="flex items-center gap-2.5">
                                <Icon className="w-4 h-4 shrink-0" style={{ color: meta.color }} />
                                <span className="text-[var(--text)] truncate max-w-[320px]">{f.name}</span>
                              </div>
                            </td>
                            <td className="px-4 py-2.5 font-mono-num text-[var(--text-secondary)]">{formatBytes(f.sizeBytes)}</td>
                            <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)] hidden md:table-cell">{f.permissions}</td>
                            <td className="px-4 py-2.5 text-[var(--text-muted)] hidden sm:table-cell">{formatDateTime(f.mtimeMs)}</td>
                            <td className="px-4 py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                              <div className="inline-flex items-center gap-1">
                                <button onClick={() => openPreview(f)} className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--primary)] hover:bg-[var(--surface-muted)] cursor-pointer" title="Details">
                                  <Eye className="w-3.5 h-3.5" />
                                </button>
                                {!f.protected && f.id && (
                                  <button onClick={() => deleteSystemFile(f)} className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-red-500 hover:bg-[var(--danger-soft)] cursor-pointer" title="Move to Trash">
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* ================= TAB 3: SEARCH & LARGEST FILES ================= */}
      {subTab === 'files' && (
        <div className="space-y-3">
          {!overview?.hasScan ? (
            <Card>
              <EmptyState
                icon={Search}
                title="Scan required for global file search"
                description="Run a system scan above to index all files so you can search across the entire Linux disk instantly."
                action={<Button variant="primary" icon={Radar} onClick={() => startScan('/')}>Scan Entire System (/)</Button>}
              />
            </Card>
          ) : (
            <>
              <Card padding="p-3" className="space-y-2.5">
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <div className="relative flex-1">
                    <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      value={fileQuery.search}
                      onChange={(e) => setFileQuery({ ...fileQuery, search: e.target.value, page: 1 })}
                      placeholder="Search any file name or full path across the system..."
                      className="input-surface w-full pl-9 pr-3 py-1.5 rounded-lg text-sm"
                    />
                  </div>
                  <select
                    value={fileQuery.minSize}
                    onChange={(e) => setFileQuery({ ...fileQuery, minSize: Number(e.target.value), page: 1 })}
                    className="input-surface px-3 py-1.5 rounded-lg text-xs"
                  >
                    <option value={0}>Any size</option>
                    <option value={10 * 1024 ** 2}>&gt; 10 MB</option>
                    <option value={100 * 1024 ** 2}>&gt; 100 MB</option>
                    <option value={500 * 1024 ** 2}>&gt; 500 MB</option>
                    <option value={1024 ** 3}>&gt; 1 GB</option>
                  </select>
                  <select
                    value={fileQuery.sort}
                    onChange={(e) => setFileQuery({ ...fileQuery, sort: e.target.value, page: 1 })}
                    className="input-surface px-3 py-1.5 rounded-lg text-xs"
                  >
                    <option value="size">Largest First</option>
                    <option value="mtime">Recently Modified</option>
                    <option value="name">Name (A–Z)</option>
                  </select>
                </div>

                <div className="flex items-center gap-1.5 flex-wrap">
                  <button
                    onClick={() => setFileQuery({ ...fileQuery, category: 'all', page: 1 })}
                    className={`px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer ${
                      fileQuery.category === 'all' ? 'bg-[var(--primary)] text-white' : 'bg-[var(--surface-muted)] text-[var(--text-secondary)]'
                    }`}
                  >
                    All ({Number(overview.scan.files_scanned).toLocaleString()})
                  </button>
                  {overview.byCategory.map((c) => {
                    const meta = getCatMeta(c.category);
                    return (
                      <button
                        key={c.category}
                        onClick={() => setFileQuery({ ...fileQuery, category: c.category, page: 1 })}
                        className={`px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer ${
                          fileQuery.category === c.category ? 'bg-[var(--primary)] text-white' : 'bg-[var(--surface-muted)] text-[var(--text-secondary)]'
                        }`}
                      >
                        {meta.label} ({c.count.toLocaleString()})
                      </button>
                    );
                  })}
                </div>
              </Card>

              <Card padding="p-0" className="overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left border-b border-[var(--border)]">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">File &amp; Path</th>
                        <th className="px-4 py-2.5 font-medium">Type</th>
                        <th className="px-4 py-2.5 font-medium">Size</th>
                        <th className="px-4 py-2.5 font-medium hidden sm:table-cell">Modified</th>
                        <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border)]">
                      {(filesResult?.files || []).map((f) => {
                        const meta = getCatMeta(f.category);
                        const Icon = meta.icon;
                        return (
                          <tr key={f.path} onClick={() => openPreview(f)} className="hover:bg-[var(--surface-hover)] cursor-pointer">
                            <td className="px-4 py-2.5">
                              <div className="flex items-center gap-2.5 min-w-0">
                                <Icon className="w-4 h-4 shrink-0" style={{ color: meta.color }} />
                                <div className="min-w-0">
                                  <div className="font-medium text-[var(--text)] truncate max-w-[360px] flex items-center gap-1.5">
                                    {f.name}
                                    {f.protected && <Shield className="w-3 h-3 text-slate-400" title="Protected OS path" />}
                                  </div>
                                  <div className="text-[10px] font-mono-num text-[var(--text-muted)] truncate max-w-[380px]">{f.parentDir}</div>
                                </div>
                              </div>
                            </td>
                            <td className="px-4 py-2.5"><Badge tone="neutral">{meta.label}</Badge></td>
                            <td className="px-4 py-2.5 font-mono-num font-semibold text-[var(--text)]">{formatBytes(f.sizeBytes)}</td>
                            <td className="px-4 py-2.5 text-[var(--text-muted)] hidden sm:table-cell">{formatDateTime(f.mtimeMs)}</td>
                            <td className="px-4 py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                              <div className="inline-flex items-center gap-1">
                                {!f.protected && f.id && (
                                  <button onClick={() => deleteSystemFile(f)} className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-red-500 cursor-pointer" title="Move to Trash">
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {filesResult && filesResult.total > filesResult.limit && (
                  <div className="px-4 py-3 border-t border-[var(--border)] flex items-center justify-between text-xs">
                    <span className="text-[var(--text-muted)] font-mono-num">
                      Showing {(filesResult.page - 1) * filesResult.limit + 1}–{Math.min(filesResult.page * filesResult.limit, filesResult.total)} of {filesResult.total.toLocaleString()}
                    </span>
                    <div className="flex gap-2">
                      <Button size="sm" variant="secondary" disabled={filesResult.page <= 1} onClick={() => setFileQuery({ ...fileQuery, page: fileQuery.page - 1 })}>
                        Previous
                      </Button>
                      <Button size="sm" variant="secondary" disabled={filesResult.page * filesResult.limit >= filesResult.total} onClick={() => setFileQuery({ ...fileQuery, page: fileQuery.page + 1 })}>
                        Next
                      </Button>
                    </div>
                  </div>
                )}
              </Card>
            </>
          )}
        </div>
      )}

      {/* ================= TAB 4: DUPLICATE FINDER ================= */}
      {subTab === 'duplicates' && (
        <div className="space-y-4">
          <Card>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[var(--text)] flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-amber-500" />
                  SHA-256 Duplicate File Scanner
                </h3>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">
                  Finds byte-identical files (≥ 1 MB) across your scanned Linux disk so you can safely reclaim wasted space.
                </p>
              </div>
              <Button variant="primary" icon={Layers} disabled={!overview?.hasScan || dupLoading} onClick={runDuplicateScan}>
                  {dupLoading ? 'Hashing candidates...' : 'Verify Duplicates (SHA-256)'}
                </Button>
            </div>
          </Card>

          {dupResult && (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-xs">
                <Badge tone="warning">{dupResult.groups.length} duplicate groups</Badge>
                <span className="font-mono-num text-[var(--text-secondary)]">
                  Total reclaimable space: <strong>{formatBytes(dupResult.totalReclaimableBytes)}</strong>
                </span>
              </div>
              {dupResult.groups.length === 0 ? (
                <Card><EmptyState icon={Layers} title="No large duplicates found" description="Your indexed files look clean with zero redundant copies ≥ 1 MB." /></Card>
              ) : (
                dupResult.groups.map((g) => (
                  <Card key={g.hash} padding="p-0" className="overflow-hidden">
                    <div className="px-4 py-2.5 bg-[var(--surface-muted)] border-b border-[var(--border)] flex items-center justify-between text-xs">
                      <span className="font-mono-num font-semibold text-[var(--text)]">
                        {formatBytes(g.sizeBytes)} × {g.files.length} copies
                      </span>
                      <Badge tone="warning">Reclaim {formatBytes(g.reclaimableBytes)}</Badge>
                    </div>
                    <div className="divide-y divide-[var(--border)]">
                      {g.files.map((f) => (
                        <div key={f.path} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs">
                          <div className="min-w-0">
                            <div className="font-mono-num text-[var(--text)] truncate">{f.path}</div>
                            <div className="text-[10px] text-[var(--text-muted)]">{formatDateTime(f.mtimeMs)}</div>
                          </div>
                          {!f.protected ? (
                            <Button size="sm" variant="danger" icon={Trash2} onClick={() => deleteSystemFile(f)}>
                              Delete Copy
                            </Button>
                          ) : (
                            <Badge tone="neutral"><Lock className="w-3 h-3" /> Protected</Badge>
                          )}
                        </div>
                      ))}
                    </div>
                  </Card>
                ))
              )}
            </div>
          )}
        </div>
      )}

      {/* ================= TAB 5: STORAGE TIME MACHINE ================= */}
      {subTab === 'timemachine' && (
        <TimeMachineTab toast={toast} />
      )}

      {/* File Preview Slide-over Drawer */}
      {preview?.file && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 backdrop-blur-[1px]" onClick={() => setPreview(null)}>
          <div className="w-full max-w-md h-full bg-[var(--surface)] border-l border-[var(--border)] shadow-2xl flex flex-col" onClick={(e) => e.stopPropagation()}>
            <div className="px-5 py-4 border-b border-[var(--border)] flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-[var(--text)] truncate">{preview.file.name}</h3>
                <div className="text-[11px] font-mono-num text-[var(--text-muted)] break-all mt-0.5">{preview.file.path}</div>
                <div className="flex items-center gap-1.5 mt-2">
                  <Badge tone="neutral">{formatBytes(preview.file.sizeBytes)}</Badge>
                  <Badge tone="primary">{getCatMeta(preview.file.category).label}</Badge>
                  {preview.file.protected && <Badge tone="warning"><Shield className="w-3 h-3" /> OS Protected</Badge>}
                </div>
              </div>
              <button onClick={() => setPreview(null)} className="p-1.5 rounded-lg text-[var(--text-muted)] hover:bg-[var(--surface-muted)] cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-5 space-y-4">
              <Button
                size="sm"
                variant="secondary"
                icon={Copy}
                className="w-full"
                onClick={() => {
                  copyToClipboard(preview.file.path);
                  toast('Full Linux path copied');
                }}
              >
                Copy Full Path
              </Button>

              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-4 space-y-2.5 text-xs">
                <div className="flex justify-between gap-2">
                  <span className="text-[var(--text-muted)]">Allocated Size</span>
                  <span className="font-mono-num font-semibold text-[var(--text)]">{formatBytes(preview.file.sizeBytes)}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[var(--text-muted)]">Permissions</span>
                  <span className="font-mono-num text-[var(--text)]">{preview.file.permissions || '—'}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-[var(--text-muted)]">Modified</span>
                  <span className="font-mono-num text-[var(--text)]">{formatDateTime(preview.file.mtimeMs)}</span>
                </div>
                <p className="pt-2 border-t border-[var(--border)] text-[11px] text-[var(--text-muted)]">
                  For security, Kleenix never reads or displays file contents inside the app.
                </p>
              </div>

              {!preview.file.protected && preview.file.id && (
                <Button variant="danger" size="sm" icon={Trash2} className="w-full" onClick={() => deleteSystemFile(preview.file)}>
                  Move File to Trash
                </Button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
