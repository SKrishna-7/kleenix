import React, { useEffect, useState } from 'react';
import { Bell, Plus, Check, Trash2, AlertTriangle } from 'lucide-react';
import { Card, SectionHeader, Button, Badge, Modal, EmptyState, Toggle } from '../components/UI.jsx';
import { apiFetch, formatRelativeTime } from '../lib/api.js';

export default function AlertsPage({ toast }) {
  const [alerts, setAlerts] = useState([]);
  const [rules, setRules] = useState([]);
  const [ruleModal, setRuleModal] = useState(false);
  const [ruleForm, setRuleForm] = useState({ name: '', metric: 'ram_percent', threshold: 85, severity: 'warning' });

  async function load() {
    try {
      const a = await apiFetch('/api/alerts');
      setAlerts(a.alerts || []);
      setRules(a.rules || []);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  useEffect(() => { load(); }, []);

  async function ackAlert(id) {
    await apiFetch(`/api/alerts/${id}/ack`, { method: 'POST' });
    toast('Alert acknowledged');
    load();
  }

  async function resolveAlert(id) {
    await apiFetch(`/api/alerts/${id}/resolve`, { method: 'POST' });
    toast('Alert resolved');
    load();
  }

  async function createRule(e) {
    e.preventDefault();
    try {
      await apiFetch('/api/alert-rules', { method: 'POST', body: ruleForm });
      setRuleModal(false);
      setRuleForm({ name: '', metric: 'ram_percent', threshold: 85, severity: 'warning' });
      toast('Alert rule created');
      load();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function toggleRule(rule) {
    await apiFetch(`/api/alert-rules/${rule.id}`, { method: 'PATCH', body: { enabled: !rule.enabled } });
    load();
  }

  async function deleteRule(id) {
    await apiFetch(`/api/alert-rules/${id}`, { method: 'DELETE' });
    load();
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Local Hardware Alerts"
        subtitle="Threshold monitoring for RAM, GPU temperature, CPU, and disk space — evaluated 100% locally."
        actions={
          <Button variant="primary" icon={Plus} onClick={() => setRuleModal(true)}>New Alert Rule</Button>
        }
      />

      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center gap-2">
          <Bell className="w-4 h-4 text-amber-500" />
          <h2 className="text-sm font-semibold text-[var(--text)]">Alert History</h2>
        </div>
        {alerts.length === 0 ? (
          <EmptyState icon={AlertTriangle} title="No alerts triggered" description="All system metrics are currently within your configured thresholds." />
        ) : (
          <div className="divide-y divide-[var(--border)]">
            {alerts.map((a) => (
              <div key={a.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-semibold text-[var(--text)]">{a.title}</span>
                    <Badge tone={a.severity === 'critical' ? 'danger' : 'warning'}>{a.severity}</Badge>
                    <Badge tone={a.status === 'resolved' ? 'success' : a.status === 'acknowledged' ? 'primary' : 'neutral'}>{a.status}</Badge>
                  </div>
                  <p className="text-xs text-[var(--text-muted)] mt-0.5">{a.message} • {formatRelativeTime(a.triggered_at)}</p>
                </div>
                {a.status !== 'resolved' && (
                  <div className="flex items-center gap-2 shrink-0">
                    {a.status === 'active' && (
                      <Button size="sm" variant="secondary" onClick={() => ackAlert(a.id)}>Acknowledge</Button>
                    )}
                    <Button size="sm" variant="success" icon={Check} onClick={() => resolveAlert(a.id)}>Resolve</Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)]">
          <h2 className="text-sm font-semibold text-[var(--text)]">Alert Rules</h2>
        </div>
        <div className="divide-y divide-[var(--border)]">
          {rules.map((r) => (
            <div key={r.id} className="px-5 py-3 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-sm font-medium text-[var(--text)]">{r.name}</div>
                <div className="text-xs text-[var(--text-muted)] font-mono-num">
                  {r.metric} {r.operator} {r.threshold} • {r.severity}
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Toggle checked={r.enabled} onChange={() => toggleRule(r)} />
                <button
                  onClick={() => deleteRule(r.id)}
                  className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-red-500 hover:bg-[var(--danger-soft)] cursor-pointer"
                  title="Delete rule"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Modal open={ruleModal} onClose={() => setRuleModal(false)} title="New Local Alert Rule">
        <form onSubmit={createRule} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Rule Name</label>
            <input
              required
              value={ruleForm.name}
              onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })}
              placeholder="e.g. High VRAM Usage"
              className="input-surface w-full px-3 py-2 rounded-lg text-sm"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Metric</label>
              <select
                value={ruleForm.metric}
                onChange={(e) => setRuleForm({ ...ruleForm, metric: e.target.value })}
                className="input-surface w-full px-3 py-2 rounded-lg text-sm"
              >
                <option value="ram_percent">RAM %</option>
                <option value="cpu_percent">CPU %</option>
                <option value="disk_percent">Disk %</option>
                <option value="gpu_temp">GPU Temp (°C)</option>
                <option value="gpu_percent">GPU %</option>
                <option value="gpu_vram_percent">GPU VRAM %</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Threshold</label>
              <input
                type="number"
                required
                value={ruleForm.threshold}
                onChange={(e) => setRuleForm({ ...ruleForm, threshold: Number(e.target.value) })}
                className="input-surface w-full px-3 py-2 rounded-lg text-sm"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setRuleModal(false)}>Cancel</Button>
            <Button type="submit" variant="primary">Create Rule</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
