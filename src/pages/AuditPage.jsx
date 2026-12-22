import React, { useEffect, useState } from 'react';
import { Search, RefreshCw, ScrollText } from 'lucide-react';
import { Card, SectionHeader, Badge, Button, EmptyState } from '../components/UI.jsx';
import { apiFetch, formatBytes, formatDateTime } from '../lib/api.js';

export default function AuditPage({ toast }) {
  const [logs, setLogs] = useState([]);
  const [search, setSearch] = useState('');

  async function load() {
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('search', search.trim());
      const d = await apiFetch(`/api/audit?${qs.toString()}`);
      setLogs(d.logs || []);
    } catch (e) {
      toast(e.message, 'error');
    }
  }

  useEffect(() => {
    load();
  }, [search]);

  function resultTone(result) {
    if (result === 'ok') return 'success';
    if (result === 'dry_run') return 'primary';
    if (result === 'error') return 'danger';
    return 'neutral';
  }

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Deletion & Action Log"
        subtitle="Local-only log of every dry run, Trash move, cleanup, and process signal on this PC."
        actions={
          <Button variant="secondary" icon={RefreshCw} onClick={load}>
            Refresh
          </Button>
        }
      />

      <Card padding="p-3">
        <div className="relative">
          <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by path, action, or result..."
            className="input-surface w-full pl-9 pr-3 py-1.5 rounded-lg text-sm"
          />
        </div>
      </Card>

      <Card padding="p-0" className="overflow-hidden">
        {logs.length === 0 ? (
          <EmptyState
            icon={ScrollText}
            title="No actions logged yet"
            description="Every dry run, cleanup, Trash move, and process stop is recorded locally here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left border-b border-[var(--border)]">
                <tr>
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                  <th className="px-4 py-3 font-medium">Action</th>
                  <th className="px-4 py-3 font-medium">Path / Target</th>
                  <th className="px-4 py-3 font-medium">Mode</th>
                  <th className="px-4 py-3 font-medium text-right">Freed</th>
                  <th className="px-4 py-3 font-medium">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {logs.map((l) => (
                  <tr key={l.id} className="hover:bg-[var(--surface-hover)]">
                    <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)] whitespace-nowrap">
                      {formatDateTime(l.created_at)}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-[var(--text)] whitespace-nowrap">{l.action}</td>
                    <td className="px-4 py-2.5 text-[var(--text-secondary)] truncate max-w-[320px]" title={l.path}>
                      {l.path}
                      {l.reason && <div className="text-[11px] text-red-500 truncate">{l.reason}</div>}
                    </td>
                    <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)]">{l.mode}</td>
                    <td className="px-4 py-2.5 text-right font-mono-num text-[var(--text)] whitespace-nowrap">
                      {l.bytes_freed > 0 ? formatBytes(l.bytes_freed) : l.bytes_expected > 0 ? `(${formatBytes(l.bytes_expected)})` : '—'}
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={resultTone(l.result)}>{l.result}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
