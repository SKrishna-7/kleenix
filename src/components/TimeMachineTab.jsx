import React, { useEffect, useState, useCallback } from 'react';
import { Clock, TrendingUp, TrendingDown, Camera, HardDrive } from 'lucide-react';
import { Card, Button, Badge, EmptyState, ProgressBar } from './UI.jsx';
import { apiFetch, formatBytes, formatDateTime } from '../lib/api.js';

export default function TimeMachineTab({ isAdmin, toast }) {
  const [data, setData] = useState(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await apiFetch('/api/innovations/time-machine');
      setData(res);
    } catch (err) {
      toast(err.message, 'error');
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  async function saveSnapshot() {
    setSaving(true);
    try {
      const res = await apiFetch('/api/innovations/time-machine/snapshot', { method: 'POST' });
      setData(res);
      toast('Saved new Time Machine storage snapshot');
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setSaving(false);
    }
  }

  if (!data) {
    return <Card className="py-12 text-center text-sm text-[var(--text-muted)]">Loading Time Machine history...</Card>;
  }

  if (!data.hasSnapshots) {
    return (
      <Card>
        <EmptyState
          icon={Clock}
          title="No storage snapshots yet"
          description="Run a disk scan first, then Kleenix tracks folder growth over time to reveal exactly what ate your disk."
        />
      </Card>
    );
  }

  const maxDelta = Math.max(
    1,
    ...(data.topGrowers || []).map((d) => Math.abs(d.deltaBytes)),
    ...(data.topShrinkers || []).map((d) => Math.abs(d.deltaBytes))
  );

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <Clock className="w-4 h-4 text-[var(--primary)]" />
              <h3 className="text-sm font-semibold text-[var(--text)]">Storage Time Machine ("What Ate My Disk?")</h3>
              <Badge tone="primary">{data.snapshots.length} snapshot{data.snapshots.length !== 1 ? 's' : ''}</Badge>
            </div>
            <p className="text-xs text-[var(--text-muted)]">
              Latest baseline: <span className="font-mono-num">{formatBytes(data.current.totalBytes)}</span> ({formatDateTime(data.current.createdAt)})
              {data.previous && ` • Compared vs ${formatDateTime(data.previous.createdAt)}`}
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            {data.previous && (
              <div className="text-right">
                <div className="text-[10px] uppercase text-[var(--text-muted)]">Total Change</div>
                <div className={`text-base font-bold font-mono-num ${data.totalDeltaBytes > 0 ? 'text-red-500' : 'text-emerald-500'}`}>
                  {data.totalDeltaBytes > 0 ? '+' : ''}{formatBytes(data.totalDeltaBytes)}
                </div>
              </div>
            )}
            {data.daysUntilFull != null && (
              <Badge tone={data.daysUntilFull < 14 ? 'danger' : 'warning'}>
                ~{data.daysUntilFull}d until disk full
              </Badge>
            )}
            {isAdmin && (
              <Button variant="primary" size="sm" icon={Camera} disabled={saving} onClick={saveSnapshot}>
                {saving ? 'Saving...' : 'Save Snapshot'}
              </Button>
            )}
          </div>
        </div>
      </Card>

      {!data.previous ? (
        <Card>
          <div className="py-6 text-center space-y-2">
            <HardDrive className="w-8 h-8 text-[var(--primary)] mx-auto opacity-80" />
            <div className="text-sm font-semibold text-[var(--text)]">Baseline snapshot recorded!</div>
            <p className="text-xs text-[var(--text-muted)] max-w-md mx-auto">
              After you install apps, download files, or run Junk Cleaner, run another scan and click <strong>Save Snapshot</strong> to see exact per-folder growth &amp; shrinkage deltas.
            </p>
          </div>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card padding="p-0" className="overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex items-center gap-2 text-xs font-semibold text-[var(--text)]">
              <TrendingUp className="w-4 h-4 text-red-500" /> Top Growing Folders
            </div>
            {data.topGrowers.length === 0 ? (
              <div className="py-8 text-center text-xs text-[var(--text-muted)]">No folders grew significantly since last snapshot.</div>
            ) : (
              <div className="divide-y divide-[var(--border)]">
                {data.topGrowers.map((d) => (
                  <div key={d.path} className="px-4 py-2.5 space-y-1 text-xs">
                    <div className="flex justify-between gap-2">
                      <span className="font-mono-num truncate text-[var(--text)]">{d.path}</span>
                      <span className="font-mono-num font-bold text-red-500 shrink-0">+{formatBytes(d.deltaBytes)}</span>
                    </div>
                    <ProgressBar value={Math.max(4, (d.deltaBytes / maxDelta) * 100)} color="#ef4444" height="h-1.5" />
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card padding="p-0" className="overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex items-center gap-2 text-xs font-semibold text-[var(--text)]">
              <TrendingDown className="w-4 h-4 text-emerald-500" /> Top Reclaimed Folders
            </div>
            {data.topShrinkers.length === 0 ? (
              <div className="py-8 text-center text-xs text-[var(--text-muted)]">No folders shrank significantly since last snapshot.</div>
            ) : (
              <div className="divide-y divide-[var(--border)]">
                {data.topShrinkers.map((d) => (
                  <div key={d.path} className="px-4 py-2.5 space-y-1 text-xs">
                    <div className="flex justify-between gap-2">
                      <span className="font-mono-num truncate text-[var(--text)]">{d.path}</span>
                      <span className="font-mono-num font-bold text-emerald-500 shrink-0">-{formatBytes(Math.abs(d.deltaBytes))}</span>
                    </div>
                    <ProgressBar value={Math.max(4, (Math.abs(d.deltaBytes) / maxDelta) * 100)} color="#10b981" height="h-1.5" />
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* Snapshot Timeline */}
      <Card padding="p-0" className="overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border)] text-xs font-semibold text-[var(--text)]">
          Snapshot History
        </div>
        <div className="divide-y divide-[var(--border)] text-xs">
          {data.snapshots.map((s, idx) => (
            <div key={s.id} className="px-4 py-2.5 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <Badge tone={idx === 0 ? 'primary' : 'neutral'}>{idx === 0 ? 'Latest' : `#${data.snapshots.length - idx}`}</Badge>
                <span className="font-mono-num text-[var(--text)] truncate">{s.rootPath}</span>
                <span className="text-[var(--text-muted)] hidden sm:inline">• {formatDateTime(s.createdAt)}</span>
              </div>
              <div className="font-mono-num font-semibold text-[var(--text-secondary)] shrink-0">
                {formatBytes(s.totalBytes)} ({s.fileCount.toLocaleString()} files)
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
