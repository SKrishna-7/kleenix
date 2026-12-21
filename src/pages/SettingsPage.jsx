import React, { useEffect, useState } from 'react';
import { Save, HardDrive, RefreshCw, Download, CheckCircle2, ArrowUpCircle } from 'lucide-react';
import { Card, SectionHeader, Button, Toggle, Badge } from '../components/UI.jsx';
import { apiFetch } from '../lib/api.js';

export default function SettingsPage({ user, theme, onToggleTheme, onSaved, updateInfo, onUpdateInfo, toast }) {
  const [form, setForm] = useState({
    workspaceName: 'Kleenix Linux Node',
    encryptionDefault: true,
    trashRetentionDays: 30,
    telemetryIntervalMs: 3000,
    storagePath: '',
    version: '1.0.0',
  });
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const isAdmin = user?.role === 'admin';

  useEffect(() => {
    apiFetch('/api/settings')
      .then((d) => setForm(d))
      .catch((e) => toast(e.message, 'error'));
  }, []);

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
    updateInfo?.downloadUrl && /^https?:\/\//i.test(updateInfo.downloadUrl)
      ? updateInfo.downloadUrl
      : null;

  return (
    <div className="space-y-6 max-w-3xl">
      <SectionHeader
        title="Settings"
        subtitle="Configure workspace identity, encryption defaults, telemetry polling, updates, and theme."
      />

      <Card>
        <h2 className="text-sm font-semibold text-[var(--text)] mb-4">Appearance</h2>
        <Toggle
          checked={theme === 'dark'}
          onChange={onToggleTheme}
          label="Dark Mode"
          description="Switch between clean light SaaS theme and high-contrast dark console."
        />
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

      {isAdmin && (
        <Card>
          <form onSubmit={saveSettings} className="space-y-4">
            <h2 className="text-sm font-semibold text-[var(--text)]">Node &amp; Storage Configuration</h2>
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">Workspace / Node Name</label>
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
                <option value={1000}>1000ms (Ultra live)</option>
                <option value={2000}>2000ms (Responsive)</option>
                <option value={3000}>3000ms (Balanced)</option>
                <option value={5000}>5000ms (Low overhead)</option>
              </select>
            </div>
            <div className="text-xs text-[var(--text-muted)] flex items-center gap-2 font-mono-num">
              <HardDrive className="w-3.5 h-3.5" /> Kleenix v{form.version}
            </div>
            <Button type="submit" variant="primary" icon={Save}>Save Settings</Button>
          </form>
        </Card>
      )}
    </div>
  );
}
