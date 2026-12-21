import React, { useEffect, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { Card, SectionHeader, Badge } from '../components/UI.jsx';
import { apiFetch, formatDateTime } from '../lib/api.js';

export default function AuditPage({ toast }) {
  const [logs, setLogs] = useState([]);
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('all');

  useEffect(() => {
    const qs = new URLSearchParams();
    if (search.trim()) qs.set('search', search.trim());
    if (actionFilter !== 'all') qs.set('action', actionFilter);
    apiFetch(`/api/audit?${qs.toString()}`)
      .then((d) => setLogs(d.logs || []))
      .catch((e) => toast(e.message, 'error'));
  }, [search, actionFilter]);

  function actionTone(action) {
    if (action.includes('delete') || action.includes('purge') || action.includes('revoke')) return 'danger';
    if (action.includes('upload') || action.includes('create') || action.includes('activated')) return 'success';
    if (action.includes('login') || action.includes('share')) return 'primary';
    return 'neutral';
  }

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Compliance Audit Logs"
        subtitle="Immutable record of authentication, file mutations, shares, API keys, and billing events."
        actions={
          <a
            href="/api/audit/export"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium bg-[var(--surface)] border border-[var(--border)] hover:bg-[var(--surface-muted)]"
          >
            <Download className="w-4 h-4" /> Export CSV
          </a>
        }
      />

      <Card padding="p-3">
        <div className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by actor email, resource, or action..."
              className="input-surface w-full pl-9 pr-3 py-1.5 rounded-lg text-sm"
            />
          </div>
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="input-surface px-3 py-1.5 rounded-lg text-xs"
          >
            <option value="all">All Events</option>
            <option value="auth">Authentication</option>
            <option value="file">File Events</option>
            <option value="folder">Folders</option>
            <option value="user">Users &amp; RBAC</option>
            <option value="apikey">API Keys</option>
            <option value="billing">Billing &amp; License</option>
            <option value="backup">Backups</option>
          </select>
        </div>
      </Card>

      <Card padding="p-0" className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[var(--surface-muted)] text-[var(--text-muted)] text-left border-b border-[var(--border)]">
              <tr>
                <th className="px-4 py-3 font-medium">Timestamp</th>
                <th className="px-4 py-3 font-medium">Actor</th>
                <th className="px-4 py-3 font-medium">Action</th>
                <th className="px-4 py-3 font-medium">Resource</th>
                <th className="px-4 py-3 font-medium">IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-[var(--surface-hover)]">
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)] whitespace-nowrap">{formatDateTime(l.created_at)}</td>
                  <td className="px-4 py-2.5 font-medium text-[var(--text)]">{l.actor_email || 'system'}</td>
                  <td className="px-4 py-2.5"><Badge tone={actionTone(l.action)}>{l.action}</Badge></td>
                  <td className="px-4 py-2.5 text-[var(--text-secondary)] truncate max-w-[260px]">{l.resource_name || l.resource_type || '—'}</td>
                  <td className="px-4 py-2.5 font-mono-num text-[var(--text-muted)]">{l.ip || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
