import React, { useEffect, useState } from 'react';
import {
  FolderGit2, Trash2, RefreshCw, ShieldCheck, CheckCircle2, Clock, Code2,
} from 'lucide-react';
import { Card, SectionHeader, Button, Badge, EmptyState, Modal } from '../components/UI.jsx';
import { apiFetch, formatBytes } from '../lib/api.js';

export default function GraveyardPage({ user, toast }) {
  const [scan, setScan] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [minIdleDays, setMinIdleDays] = useState(0);
  const [selected, setSelected] = useState(new Set());
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [previewing, setPreviewing] = useState(false);
  const [lastResult, setLastResult] = useState(null);

  const isAdmin = user?.role === 'admin';

  useEffect(() => {
    apiFetch('/api/innovations/graveyard/last')
      .then((d) => {
        if (d?.projects) setScan(d);
        else if (d?.scan) setScan(d.scan);
      })
      .catch(() => {});
  }, []);

  async function runScan() {
    setScanning(true);
    setLastResult(null);
    setPreviewData(null);
    try {
      const res = await apiFetch('/api/innovations/graveyard/scan', { method: 'POST' });
      setScan(res);
      // Auto-select artifacts from projects idle > 30 days
      const auto = new Set();
      for (const p of res.projects || []) {
        if (p.idleDays >= 30) {
          for (const a of p.artifacts) auto.add(a.id);
        }
      }
      setSelected(auto);
      toast(`Found ${res.projectCount} dev projects with ${formatBytes(res.totalReclaimableBytes)} rebuildable bloat`);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setScanning(false);
    }
  }

  function toggleArtifact(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleProject(proj) {
    const ids = proj.artifacts.map((a) => a.id);
    const all = ids.every((id) => selected.has(id));
    setSelected((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (all) next.delete(id);
        else next.add(id);
      }
      return next;
    });
  }

  const projects = (scan?.projects || []).filter((p) => p.idleDays >= minIdleDays);
  const allArtifacts = (scan?.projects || []).flatMap((p) => p.artifacts);
  const selectedArtifacts = allArtifacts.filter((a) => selected.has(a.id));
  const selectedBytes = selectedArtifacts.reduce((acc, a) => acc + a.sizeBytes, 0);

  async function openPreview() {
    if (selected.size === 0) return;
    setPreviewing(true);
    try {
      const dry = await apiFetch('/api/innovations/graveyard/clean', {
        method: 'POST',
        body: { artifactIds: Array.from(selected), dryRun: true },
      });
      if ((dry.preview || []).length === 0) {
        toast('No eligible build folders passed safety checks.', 'warning');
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

  async function executeClean() {
    if (!previewData?.previewId) return;
    setConfirmOpen(false);
    setCleaning(true);
    try {
      const res = await apiFetch('/api/innovations/graveyard/clean', {
        method: 'POST',
        body: {
          artifactIds: previewData.preview.map((p) => p.id),
          dryRun: false,
          previewId: previewData.previewId,
        },
      });
      setLastResult(res);
      setPreviewData(null);
      if (res.updatedScan) setScan(res.updatedScan);
      setSelected(new Set());
      if ((res.errors || []).length > 0) {
        toast(`Reclaimed ${formatBytes(res.freedBytes)} (${res.errors.length} skipped/changed)`, 'warning');
      } else {
        toast(`Reclaimed ${formatBytes(res.freedBytes)} from ${res.cleanedCount} build folder(s)!`);
      }
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setCleaning(false);
    }
  }

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Project Graveyard Cleaner"
        subtitle="Finds dormant coding projects with bloated node_modules, .venv, target, dist, and __pycache__ — source code & .git are never touched."
        actions={
          isAdmin && (
            <Button
              variant={scan ? 'secondary' : 'primary'}
              icon={RefreshCw}
              disabled={scanning || cleaning}
              onClick={runScan}
              className={scanning ? '[&>svg]:animate-spin' : ''}
            >
              {scanning ? 'Scanning Projects...' : scan ? 'Rescan Projects' : 'Scan Dev Projects'}
            </Button>
          )
        }
      />

      {lastResult && (
        <div className="p-4 rounded-xl bg-[var(--success-soft)] border border-emerald-200 dark:border-emerald-500/30 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-sm font-semibold text-emerald-800 dark:text-emerald-200">
            <CheckCircle2 className="w-5 h-5" />
            Cleaned {lastResult.cleanedCount} rebuildable folder(s) — freed {formatBytes(lastResult.freedBytes)}! Zero source files touched.
          </div>
          <Button size="sm" variant="ghost" onClick={() => setLastResult(null)}>Dismiss</Button>
        </div>
      )}

      {scan && (
        <Card>
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Rebuildable Dev Bloat Found
              </div>
              <div className="flex items-baseline gap-3">
                <span className="text-3xl font-bold font-mono-num text-[var(--text)]">
                  {formatBytes(scan.totalReclaimableBytes)}
                </span>
                <span className="text-xs text-[var(--text-muted)]">
                  across {scan.projectCount} projects • scanned in {(scan.durationMs / 1000).toFixed(1)}s
                </span>
              </div>
              <div className="flex items-center gap-1.5 pt-1 flex-wrap">
                {[
                  { days: 0, label: 'All Projects' },
                  { days: 7, label: 'Idle > 7d' },
                  { days: 30, label: 'Idle > 30d' },
                  { days: 90, label: 'Idle > 90d' },
                ].map((f) => (
                  <button
                    key={f.days}
                    onClick={() => setMinIdleDays(f.days)}
                    className={`px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer ${
                      minIdleDays === f.days ? 'bg-[var(--primary)] text-white' : 'bg-[var(--surface-muted)] text-[var(--text-secondary)]'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            {isAdmin && (
              <div className="flex items-center gap-2 shrink-0">
                <Badge tone="success"><ShieldCheck className="w-3 h-3" /> Source &amp; .git Safe</Badge>
                <Button
                  variant="danger"
                  icon={Trash2}
                  disabled={selectedArtifacts.length === 0 || cleaning || previewing}
                  onClick={openPreview}
                  className="bg-red-600 hover:bg-red-700 text-white border-transparent"
                >
                  {previewing ? 'Previewing...' : `Preview & Clean (${formatBytes(selectedBytes)})`}
                </Button>
              </div>
            )}
          </div>
        </Card>
      )}

      {!scan && !scanning ? (
        <Card>
          <EmptyState
            icon={FolderGit2}
            title="Reclaim gigabytes from old coding projects"
            description="Kleenix detects inactive projects and strips only rebuildable dependencies (node_modules, .venv, target, build, dist, __pycache__) so you keep 100% of your code."
            action={isAdmin && <Button variant="primary" size="lg" icon={Code2} onClick={runScan}>Scan Dev Projects</Button>}
          />
        </Card>
      ) : scanning ? (
        <Card className="py-14 text-center space-y-2">
          <div className="w-8 h-8 rounded-full border-3 border-[var(--primary)] border-t-transparent animate-spin mx-auto" />
          <div className="text-sm font-semibold text-[var(--text)]">Inspecting project folders &amp; last code edit timestamps...</div>
        </Card>
      ) : projects.length === 0 ? (
        <Card><EmptyState icon={CheckCircle2} title="No matching dormant projects" description="Try lowering the idle-days filter or run a rescan." /></Card>
      ) : (
        <div className="space-y-3">
          {projects.map((p) => {
            const allChecked = p.artifacts.every((a) => selected.has(a.id));
            return (
              <Card key={p.path} padding="p-0" className="overflow-hidden">
                <div className="px-4 py-3 flex items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--surface-muted)]/35">
                  <div className="flex items-center gap-3 min-w-0">
                    {isAdmin && (
                      <input
                        type="checkbox"
                        checked={allChecked}
                        onChange={() => toggleProject(p)}
                        className="w-4 h-4 accent-[var(--primary)] cursor-pointer shrink-0"
                      />
                    )}
                    <FolderGit2 className="w-4 h-4 text-[var(--primary)] shrink-0" />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold text-[var(--text)]">{p.name}</span>
                        {p.stack.map((st) => <Badge key={st} tone="primary">{st}</Badge>)}
                        <Badge tone={p.idleDays >= 90 ? 'danger' : p.idleDays >= 30 ? 'warning' : 'neutral'}>
                          <Clock className="w-3 h-3" /> {p.idleDays === 0 ? 'Active today' : `Idle ${p.idleDays}d`}
                        </Badge>
                      </div>
                      <div className="text-[11px] font-mono-num text-[var(--text-muted)] truncate">{p.relativePath}</div>
                    </div>
                  </div>
                  <div className="text-sm font-bold font-mono-num text-[var(--text)] shrink-0">
                    {formatBytes(p.reclaimableBytes)}
                  </div>
                </div>
                <div className="divide-y divide-[var(--border)]">
                  {p.artifacts.map((a) => (
                    <label key={a.id} className="px-4 py-2 pl-11 flex items-center justify-between gap-3 text-xs cursor-pointer hover:bg-[var(--surface-hover)]">
                      <span className="flex items-center gap-2.5 min-w-0">
                        {isAdmin && (
                          <input
                            type="checkbox"
                            checked={selected.has(a.id)}
                            onChange={() => toggleArtifact(a.id)}
                            className="w-3.5 h-3.5 accent-[var(--primary)]"
                          />
                        )}
                        <code className="font-mono-num font-semibold text-[var(--text)]">{a.name}/</code>
                        <span className="text-[10px] text-[var(--text-muted)] font-mono-num">
                          ({a.fileCount.toLocaleString()} files)
                        </span>
                      </span>
                      <span className="font-mono-num font-semibold text-[var(--text-secondary)]">{formatBytes(a.sizeBytes)}</span>
                    </label>
                  ))}
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={confirmOpen}
        onClose={() => {
          setConfirmOpen(false);
          setPreviewData(null);
        }}
        title="Confirm Rebuildable Project Cleanup"
        subtitle={`Review exact paths below: ${(previewData?.preview || []).length} eligible folder(s), ${formatBytes((previewData?.preview || []).reduce((a, p) => a + (p.sizeBytes || 0), 0))}. Folders with git-tracked files or missing project markers are refused.`}
      >
        <div className="space-y-4">
          <div className="max-h-60 overflow-y-auto rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-xs">
            {(previewData?.preview || []).map((p) => (
              <div key={p.id} className="px-3 py-2 flex items-center justify-between gap-2">
                <div className="min-w-0 flex items-center gap-1.5 flex-wrap">
                  <span className="font-mono-num break-all text-[var(--text)]">{p.path}</span>
                  <Badge tone={p.mode === 'trash' ? 'primary' : 'danger'}>
                    {p.mode === 'trash' ? 'Trash' : 'Permanent'}
                  </Badge>
                </div>
                <span className="font-mono-num font-semibold shrink-0">{formatBytes(p.sizeBytes)}</span>
              </div>
            ))}
          </div>
          {(previewData?.errors || []).length > 0 && (
            <div className="p-3 rounded-lg bg-[var(--danger-soft)] text-xs text-red-700 dark:text-red-300 space-y-1">
              <div className="font-semibold">{previewData.errors.length} folder(s) refused by safety checks:</div>
              {previewData.errors.slice(0, 5).map((e, i) => (
                <div key={i} className="font-mono-num truncate">{e.path || e.id}: {e.error}</div>
              ))}
            </div>
          )}
          <div className="p-3 rounded-lg bg-[var(--warning-soft)] text-xs text-amber-800 dark:text-amber-200">
            <code>dist</code>, <code>build</code>, and <code>venv</code>/<code>.venv</code> move to Trash. Other rebuildable folders are removed permanently. Any item changed since preview will be refused.
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => { setConfirmOpen(false); setPreviewData(null); }}>Cancel</Button>
            <Button variant="danger" icon={Trash2} onClick={executeClean} className="bg-red-600 hover:bg-red-700 text-white border-transparent">
              Confirm Clean ({formatBytes((previewData?.preview || []).reduce((a, p) => a + (p.sizeBytes || 0), 0))})
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
