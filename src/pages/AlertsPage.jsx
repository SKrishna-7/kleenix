import React, { useEffect, useState } from 'react';
import { Bell, Plus, Check, Trash2, Webhook, Send, AlertTriangle } from 'lucide-react';
import { Card, SectionHeader, Button, Badge, Modal, EmptyState, Toggle } from '../components/UI.jsx';
import { apiFetch, formatRelativeTime } from '../lib/api.js';

export default function AlertsPage({ user, toast }) {
  const [alerts, setAlerts] = useState([]);
  const [rules, setRules] = useState([]);
  const [webhooks, setWebhooks] = useState([]);
  const [deliveries, setDeliveries] = useState([]);
  const [ruleModal, setRuleModal] = useState(false);
  const [hookModal, setHookModal] = useState(false);

  const [ruleForm, setRuleForm] = useState({ name: '', metric: 'ram_percent', threshold: 85, severity: 'warning' });
  const [hookForm, setHookForm] = useState({ name: '', url: '', events: ['alert.triggered', 'file.upload', 'file.share'] });

  const isAdmin = user?.role === 'admin';

  async function load() {
    try {
      const a = await apiFetch('/api/alerts');
      setAlerts(a.alerts || []);
      setRules(a.rules || []);
      if (isAdmin) {
        const w = await apiFetch('/api/webhooks');
        setWebhooks(w.webhooks || []);
        setDeliveries(w.deliveries || []);
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  useEffect(() => { load(); }, [isAdmin]);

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

  async function createHook(e) {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/webhooks', { method: 'POST', body: hookForm });
      setHookModal(false);
      setHookForm({ name: '', url: '', events: ['alert.triggered', 'file.upload', 'file.share'] });
      toast(`Webhook added (signing secret: ${res.secret.slice(0, 14)}…)`);
      load();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function testHook(id) {
    try {
      const res = await apiFetch(`/api/webhooks/${id}/test`, { method: 'POST' });
      toast(res.success ? `Test delivered (HTTP ${res.statusCode} in ${res.durationMs}ms)` : `Test failed: ${res.responseText}`, res.success ? 'success' : 'warning');
      load();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function deleteHook(id) {
    await apiFetch(`/api/webhooks/${id}`, { method: 'DELETE' });
    load();
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Alerts & Outbound Webhooks"
        subtitle="Automated threshold monitoring for RAM, GPU, CPU & Disk with HMAC-signed webhook delivery."
        actions={
          isAdmin && (
            <>
              <Button variant="secondary" icon={Webhook} onClick={() => setHookModal(true)}>Add Webhook</Button>
              <Button variant="primary" icon={Plus} onClick={() => setRuleModal(true)}>New Alert Rule</Button>
            </>
          )
        }
      />

      {/* Active & Recent Alerts */}
      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center gap-2">
          <Bell className="w-4 h-4 text-amber-500" />
          <h2 className="text-sm font-semibold text-[var(--text)]">Alert History</h2>
        </div>
        {alerts.length === 0 ? (
          <EmptyState
            icon={Check}
            title="All systems healthy"
            description="No RAM, GPU, CPU, or storage threshold breaches detected."
          />
        ) : (
          <div className="divide-y divide-[var(--border)]">
            {alerts.map((a) => (
              <div key={a.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-start gap-3">
                  <AlertTriangle className={`w-4 h-4 mt-0.5 shrink-0 ${a.severity === 'critical' ? 'text-red-500' : 'text-amber-500'}`} />
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-[var(--text)]">{a.title}</span>
                      <Badge tone={a.severity === 'critical' ? 'danger' : 'warning'}>{a.severity}</Badge>
                      <Badge tone={a.status === 'resolved' ? 'success' : a.status === 'acknowledged' ? 'primary' : 'danger'}>
                        {a.status}
                      </Badge>
                    </div>
                    <div className="text-xs text-[var(--text-muted)] mt-0.5">
                      {a.message} • {formatRelativeTime(a.triggered_at)}
                    </div>
                  </div>
                </div>
                {a.status !== 'resolved' && (
                  <div className="flex items-center gap-2">
                    {a.status === 'active' && (
                      <Button size="sm" variant="secondary" onClick={() => ackAlert(a.id)}>Acknowledge</Button>
                    )}
                    <Button size="sm" variant="success" onClick={() => resolveAlert(a.id)}>Resolve</Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Alert Rules */}
      <Card padding="p-0" className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border)]">
          <h2 className="text-sm font-semibold text-[var(--text)]">Threshold Rules ({rules.length})</h2>
        </div>
        <div className="divide-y divide-[var(--border)]">
          {rules.map((r) => (
            <div key={r.id} className="px-5 py-3 flex items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium text-[var(--text)] flex items-center gap-2">
                  {r.name}
                  <Badge tone={r.severity === 'critical' ? 'danger' : 'warning'}>{r.severity}</Badge>
                </div>
                <div className="text-xs text-[var(--text-muted)] font-mono-num mt-0.5">
                  Trigger when {r.metric.replace(/_/g, ' ')} {r.operator} {r.threshold}
                </div>
              </div>
              {isAdmin && (
                <div className="flex items-center gap-3">
                  <Toggle checked={Boolean(r.enabled)} onChange={() => toggleRule(r)} />
                  <button onClick={() => deleteRule(r.id)} className="p-1.5 text-[var(--text-muted)] hover:text-red-500 cursor-pointer">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* Outbound Webhooks */}
      {isAdmin && (
        <Card padding="p-0" className="overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text)]">Outbound Webhooks (HMAC-SHA256)</h2>
            <span className="text-xs text-[var(--text-muted)]">{deliveries.length} recent deliveries</span>
          </div>
          {webhooks.length === 0 ? (
            <EmptyState
              icon={Webhook}
              title="No webhooks configured"
              description="Push real-time Kleenix alerts and file events to Slack, Discord, PagerDuty, or your backend."
              action={<Button variant="primary" size="sm" icon={Plus} onClick={() => setHookModal(true)}>Add Webhook</Button>}
            />
          ) : (
            <div className="divide-y divide-[var(--border)]">
              {webhooks.map((w) => (
                <div key={w.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-[var(--text)] flex items-center gap-2">
                      {w.name}
                      {w.lastStatus ? (
                        <Badge tone={w.lastStatus >= 200 && w.lastStatus < 300 ? 'success' : 'danger'}>HTTP {w.lastStatus}</Badge>
                      ) : null}
                    </div>
                    <div className="text-xs font-mono-num text-[var(--text-muted)] truncate mt-0.5">{w.url}</div>
                    <div className="flex gap-1 mt-1.5 flex-wrap">
                      {w.events.map((ev) => <Badge key={ev} tone="neutral">{ev}</Badge>)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Button size="sm" variant="secondary" icon={Send} onClick={() => testHook(w.id)}>Test</Button>
                    <Button size="sm" variant="danger" icon={Trash2} onClick={() => deleteHook(w.id)} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      <Modal open={ruleModal} onClose={() => setRuleModal(false)} title="Create Alert Threshold Rule">
        <form onSubmit={createRule} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Rule Name</label>
            <input required value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} placeholder="e.g. High GPU Load" className="input-surface w-full px-3 py-2 rounded-lg text-sm" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Metric</label>
              <select value={ruleForm.metric} onChange={(e) => setRuleForm({ ...ruleForm, metric: e.target.value })} className="input-surface w-full px-3 py-2 rounded-lg text-sm">
                <option value="ram_percent">RAM Usage %</option>
                <option value="cpu_percent">CPU Load %</option>
                <option value="disk_percent">Root Disk %</option>
                <option value="gpu_percent">GPU Load %</option>
                <option value="gpu_vram_percent">GPU VRAM %</option>
                <option value="gpu_temp">GPU Temp °C</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Threshold (&gt;)</label>
              <input type="number" required value={ruleForm.threshold} onChange={(e) => setRuleForm({ ...ruleForm, threshold: Number(e.target.value) })} className="input-surface w-full px-3 py-2 rounded-lg text-sm" />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Severity</label>
            <select value={ruleForm.severity} onChange={(e) => setRuleForm({ ...ruleForm, severity: e.target.value })} className="input-surface w-full px-3 py-2 rounded-lg text-sm">
              <option value="warning">Warning</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" type="button" onClick={() => setRuleModal(false)}>Cancel</Button>
            <Button variant="primary" type="submit">Create Rule</Button>
          </div>
        </form>
      </Modal>

      <Modal open={hookModal} onClose={() => setHookModal(false)} title="Add Outbound Webhook">
        <form onSubmit={createHook} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Name</label>
            <input required value={hookForm.name} onChange={(e) => setHookForm({ ...hookForm, name: e.target.value })} placeholder="Ops Slack Relay" className="input-surface w-full px-3 py-2 rounded-lg text-sm" />
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Endpoint URL</label>
            <input required type="url" value={hookForm.url} onChange={(e) => setHookForm({ ...hookForm, url: e.target.value })} placeholder="https://example.com/webhooks/vaultos" className="input-surface w-full px-3 py-2 rounded-lg text-sm" />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" type="button" onClick={() => setHookModal(false)}>Cancel</Button>
            <Button variant="primary" type="submit">Save Webhook</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
