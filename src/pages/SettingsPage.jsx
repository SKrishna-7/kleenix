import React, { useEffect, useState } from 'react';
import { Save, HardDrive, RefreshCw, Download, CheckCircle2, ArrowUpCircle } from 'lucide-react';
import { Card, SectionHeader, Button, Toggle, Badge } from '../components/UI.jsx';
import { apiFetch } from '../lib/api.js';

export default function SettingsPage({ theme, onToggleTheme, onSaved, updateInfo, onUpdateInfo, toast }) {
  const [form, setForm] = useState({
    workspaceName: 'My Linux PC',
    telemetryIntervalMs: 3000,
    storagePath: '',
    version: '2.0.0',
  });
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [pingStatus, setPingStatus] = useState(null);
  const [savingPing, setSavingPing] = useState(false);

  useEffect(() => {
    apiFetch('/api/settings')
      .then((d) => setForm(d))
      .catch((e) => toast(e.message, 'error'));
    apiFetch('/api/app/ping')
      .then((p) => setPingStatus(p))
      .catch(() => {});
  }, []);

  async function toggleUsagePing(nextEnabled) {
    setSavingPing(true);
    try {
      const updated = await apiFetch('/api/app/ping', {
        method: 'POST',
        body: { enabled: nextEnabled },
      });
      setPingStatus(updated);
      toast(
        nextEnabled
          ? 'Anonymous usage ping enabled (at most once per 24h).'
          : 'Anonymous usage ping disabled and random ID deleted.'
      );
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setSavingPing(false);
    }
  }

  async function saveSettings(e) {
    e.preventDefault();
    try {
      await apiFetch('/api/settings', { method: 'PATCH', body: form });
      toast('Workspace settings saved');
      onSaved?.(form);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function handleCheckUpdates() {
    setCheckingUpdate(true);
    try {
      const info = await apiFetch('/api/app/update?force=true');
      onUpdateInfo?.(info);
      if (info?.error) {
        toast(info.error, 'error');
      } else if (info?.updateAvailable) {
        toast(`Kleenix v${info.latestVersion} is available!`);
      } else {
        toast(`You're on the latest version (v${info?.currentVersion || form.version}).`);
      }
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setCheckingUpdate(false);
    }
  }

  const safeDownloadUrl =
    updateInfo?.downloadUrl && /^https:\/\//i.test(updateInfo.downloadUrl)
      ? updateInfo.downloadUrl
      : null;

  return (
    <div className="space-y-6 max-w-3xl">
      <SectionHeader
        title="Settings"
        subtitle="Configure workspace name, telemetry polling, updates, privacy, and theme."
      />

      <Card>
        <h2 className="text-sm font-semibold text-[var(--text)] mb-4">Appearance</h2>
        <Toggle
          checked={theme === 'dark'}
          onChange={onToggleTheme}
          label="Dark Mode"
          description="Switch between clean light theme and high-contrast dark console."
        />
      </Card>

      <Card>
        <div className="space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-sm font-semibold text-[var(--text)]">Anonymous Usage Ping (Opt-In)</h2>
                <Badge tone={pingStatus?.enabled ? 'primary' : 'neutral'}>
                  {pingStatus?.enabled ? 'Enabled' : 'Off by default'}
                </Badge>
              </div>
              <p className="text-xs text-[var(--text-muted)]">
                Optional, at most once every 24 hours. No names, emails, hostnames, file paths, or scan data are ever sent. Turning this off deletes the random ID immediately.
              </p>
            </div>
          </div>

          <Toggle
            checked={Boolean(pingStatus?.enabled)}
            onChange={(val) => {
              if (!savingPing) toggleUsagePing(val);
            }}
            label="Send anonymous daily usage ping"
            description={
              pingStatus?.endpointConfigured
                ? 'Sends the exact 4 fields below over HTTPS (no redirects).'
                : 'No ping endpoint is configured in this build — nothing is sent even when enabled.'
            }
          />

          {pingStatus?.payloadPreview && (
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Exact payload sent
              </div>
              <pre className="text-xs font-mono-num text-[var(--text)] overflow-x-auto leading-relaxed">
{JSON.stringify(pingStatus.payloadPreview, null, 2)}
              </pre>
              <div className="text-[11px] text-[var(--text-muted)]">
                {pingStatus.enabled && pingStatus.installId
                  ? 'Random UUID generated on opt-in; disabling deletes it.'
                  : 'No install_id exists until you opt in.'}
                {pingStatus.lastPingAt
                  ? ` • Last attempt: ${new Date(pingStatus.lastPingAt * 1000).toLocaleString()}`
                  : ''}
              </div>
            </div>
          )}
        </div>
      </Card>

      <Card>
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-sm font-semibold text-[var(--text)]">Software Updates</h2>
              {updateInfo?.updateAvailable ? (
                <Badge tone="primary">
                  <ArrowUpCircle className="w-3 h-3" /> v{updateInfo.latestVersion} available
                </Badge>
              ) : updateInfo && !updateInfo.error ? (
                <Badge tone="success">
                  <CheckCircle2 className="w-3 h-3" /> Up to date
                </Badge>
              ) : null}
            </div>
            <p className="text-xs text-[var(--text-muted)] font-mono-num">
              Installed version: Kleenix v{updateInfo?.currentVersion || form.version}
              {updateInfo?.checkedAt
                ? ` • Last checked ${new Date(updateInfo.checkedAt).toLocaleTimeString()}`
                : ''}
            </p>
            {updateInfo?.updateAvailable && updateInfo?.notes && (
              <p className="text-xs text-[var(--text-secondary)] pt-1">{updateInfo.notes}</p>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {updateInfo?.updateAvailable && safeDownloadUrl && (
              <a
                href={safeDownloadUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-white shadow-sm transition-colors whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Download v{updateInfo.latestVersion}
              </a>
            )}
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={RefreshCw}
              disabled={checkingUpdate}
              onClick={handleCheckUpdates}
            >
              {checkingUpdate ? 'Checking...' : 'Check for Updates'}
            </Button>
          </div>
        </div>
      </Card>

      <Card>
        <form onSubmit={saveSettings} className="space-y-4">
          <h2 className="text-sm font-semibold text-[var(--text)]">System &amp; Telemetry Configuration</h2>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Workspace / PC Name</label>
            <input
              value={form.workspaceName}
              onChange={(e) => setForm({ ...form, workspaceName: e.target.value })}
              className="input-surface w-full px-3 py-2 rounded-lg text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Telemetry Poll Interval</label>
            <select
              value={form.telemetryIntervalMs}
              onChange={(e) => setForm({ ...form, telemetryIntervalMs: Number(e.target.value) })}
              className="input-surface w-full px-3 py-2 rounded-lg text-sm"
            >
              <option value={2000}>2000ms (Responsive)</option>
              <option value={3000}>3000ms (Balanced)</option>
              <option value={5000}>5000ms (Low overhead)</option>
              <option value={10000}>10000ms (Battery saver)</option>
            </select>
          </div>
          <div className="text-xs text-[var(--text-muted)] flex items-center gap-2 font-mono-num">
            <HardDrive className="w-3.5 h-3.5" /> Kleenix v{form.version}
          </div>
          <Button type="submit" variant="primary" icon={Save}>Save Settings</Button>
        </form>
      </Card>
    </div>
  );
}
