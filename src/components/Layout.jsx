import React, { useState } from 'react';
import {
  LayoutDashboard, Activity, Bell,
  ScrollText, Settings, Brain, FolderGit2, Search,
  Sun, Moon, Menu, X, Cpu, HardDrive, MemoryStick, Sparkles, LogOut,
  ArrowUpCircle, Download,
} from 'lucide-react';
import { Badge, Button } from './UI.jsx';

const NAV_GROUPS = [
  {
    label: 'Workspace',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'system', label: 'All System Files', icon: HardDrive },
      { id: 'cleaner', label: 'Junk Cleaner', icon: Sparkles },
      { id: 'models', label: 'AI Model Hub', icon: Brain },
      { id: 'graveyard', label: 'Project Graveyard', icon: FolderGit2 },
      { id: 'telemetry', label: 'RAM / GPU Monitor', icon: Activity },
    ],
  },
  {
    label: 'Operations',
    items: [
      { id: 'alerts', label: 'Alerts & Webhooks', icon: Bell, adminOrBadge: 'alerts' },
      { id: 'audit', label: 'Audit Logs', icon: ScrollText, adminOnly: true },
    ],
  },
  {
    label: 'System',
    items: [
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

export default function Layout({
  activeTab,
  onSelectTab,
  user,
  verifiedEmail,
  onSignOut,
  plan,
  workspaceName,
  telemetry,
  connected,
  activeAlertCount = 0,
  theme,
  onToggleTheme,
  onOpenPalette,
  updateInfo,
  dismissedUpdate,
  onDismissUpdate,
  children,
}) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const showUpdateBanner =
    Boolean(updateInfo?.updateAvailable) && (updateInfo?.required || !dismissedUpdate);
  const safeDownloadUrl =
    updateInfo?.downloadUrl && /^https?:\/\//i.test(updateInfo.downloadUrl)
      ? updateInfo.downloadUrl
      : null;

  const ramPct = telemetry?.ram?.percent ?? 0;
  const gpuObj = telemetry?.gpu?.gpus?.[0];
  const gpuPct = gpuObj?.utilizationPercent ?? null;
  const diskPct = telemetry?.storage?.root?.percent ?? 0;
  const usedPct = user?.quotaBytes ? Math.min(100, (user.usedBytes / user.quotaBytes) * 100) : 0;

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[var(--surface)] border-r border-[var(--border)]">
      {/* Brand */}
      <div className="h-16 px-4 flex items-center justify-between border-b border-[var(--border)] shrink-0">
        <button
          onClick={() => onSelectTab('overview')}
          className="flex items-center gap-2.5 cursor-pointer text-left"
        >
          <div className="w-8 h-8 rounded-lg bg-[var(--primary)] text-white flex items-center justify-center shadow-sm">
            <svg viewBox="0 0 24 24" className="w-4.5 h-4.5" fill="none" stroke="currentColor" strokeWidth="2.1">
              <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z" />
              <path d="M4 7.5L12 12l8-4.5M12 12v9" />
            </svg>
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-[var(--text)] leading-none">Kleenix</div>
            <div className="text-[10px] font-medium text-[var(--text-muted)] mt-1 truncate max-w-[130px]">
              {workspaceName || 'Linux Cloud Node'}
            </div>
          </div>
        </button>
        <button
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 rounded-lg text-[var(--text-muted)] hover:bg-[var(--surface-muted)]"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => {
          const items = group.items.filter((it) => !it.adminOnly || user?.role === 'admin');
          if (items.length === 0) return null;
          return (
            <div key={group.label}>
              <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        onSelectTab(item.id);
                        setMobileOpen(false);
                      }}
                      className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-[13px] font-medium transition-all cursor-pointer ${
                        active
                          ? 'bg-[var(--primary-soft)] text-[var(--primary-text)]'
                          : 'text-[var(--text-secondary)] hover:bg-[var(--surface-muted)] hover:text-[var(--text)]'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {item.id === 'alerts' && activeAlertCount > 0 && (
                        <span className="px-1.5 py-0.2 rounded-full text-[10px] font-semibold bg-red-500 text-white">
                          {activeAlertCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      {/* Verified User Footer */}
      <div className="p-3 border-t border-[var(--border)] shrink-0">
        <div className="flex items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-full flex items-center justify-center text-white text-xs font-semibold shrink-0 bg-[var(--primary)]">
              {(verifiedEmail || 'K').slice(0, 1).toUpperCase()}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[var(--text)] truncate" title={verifiedEmail || ''}>
                {verifiedEmail || telemetry?.system?.hostname || 'Verified User'}
              </div>
              <div className="text-[10px] text-[var(--text-muted)]">Verified via Email</div>
            </div>
          </div>
          {onSignOut && (
            <button
              onClick={onSignOut}
              title="Switch email"
              className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-red-500 hover:bg-[var(--danger-soft)] transition-colors cursor-pointer shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen overflow-hidden bg-[var(--bg)]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0">{sidebarContent}</aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-950/40" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] h-full z-10">{sidebarContent}</aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Bar */}
        <header className="h-16 px-4 lg:px-6 bg-[var(--surface)] border-b border-[var(--border)] flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface-muted)]"
            >
              <Menu className="w-5 h-5" />
            </button>

            {/* Live Compact Hardware Telemetry Pills */}
            <div className="hidden md:flex items-center gap-2">
              <button
                onClick={() => onSelectTab('telemetry')}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--surface-muted)] border border-[var(--border)] hover:border-[var(--border-strong)] transition-colors cursor-pointer"
                title="Live RAM usage"
              >
                <span className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-emerald-500' : 'bg-amber-500'}`} />
                <MemoryStick className="w-3.5 h-3.5 text-indigo-500" />
                <span className="text-[11px] font-medium text-[var(--text-muted)]">RAM</span>
                <span className="text-[11px] font-semibold font-mono-num text-[var(--text)]">{ramPct}%</span>
              </button>

              {gpuObj && (
                <button
                  onClick={() => onSelectTab('telemetry')}
                  className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--surface-muted)] border border-[var(--border)] hover:border-[var(--border-strong)] transition-colors cursor-pointer"
                  title={`${gpuObj.name} • ${gpuObj.temperatureC ?? '—'}°C`}
                >
                  <Cpu className="w-3.5 h-3.5 text-violet-500" />
                  <span className="text-[11px] font-medium text-[var(--text-muted)]">GPU</span>
                  <span className="text-[11px] font-semibold font-mono-num text-[var(--text)]">{gpuPct}%</span>
                </button>
              )}

              <button
                onClick={() => onSelectTab('telemetry')}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--surface-muted)] border border-[var(--border)] hover:border-[var(--border-strong)] transition-colors cursor-pointer"
                title="Root disk usage"
              >
                <HardDrive className="w-3.5 h-3.5 text-sky-500" />
                <span className="text-[11px] font-medium text-[var(--text-muted)]">Disk</span>
                <span className="text-[11px] font-semibold font-mono-num text-[var(--text)]">{diskPct}%</span>
              </button>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={onOpenPalette}
              className="hidden sm:flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-[var(--text-muted)] bg-[var(--surface-muted)] hover:text-[var(--text)] border border-[var(--border)] hover:border-[var(--border-strong)] cursor-pointer transition-colors"
              title="Open Quick Search & Command Palette (Ctrl+K)"
            >
              <Search className="w-3.5 h-3.5" />
              <span className="hidden lg:inline">Search...</span>
              <kbd className="px-1 py-0.2 rounded text-[10px] font-mono-num bg-[var(--surface)] border border-[var(--border)]">Ctrl+K</kbd>
            </button>
            {telemetry?.system?.hostname && (
              <Badge tone="neutral" className="hidden xl:inline-flex font-mono-num">
                {telemetry.system.hostname}
              </Badge>
            )}
            <button
              onClick={onToggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              className="p-2 rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface-muted)] border border-[var(--border)] cursor-pointer transition-colors"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </header>

        {/* Scrollable Workspace */}
        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          <div className="max-w-[1440px] mx-auto">
            {showUpdateBanner && (
              <div className="mb-5 rounded-xl border border-indigo-200 dark:border-indigo-500/30 bg-[var(--primary-soft)] px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-start sm:items-center gap-3 min-w-0">
                  <div className="w-8 h-8 rounded-lg bg-[var(--primary)] text-white flex items-center justify-center shrink-0">
                    <ArrowUpCircle className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-[var(--text)]">
                        Kleenix v{updateInfo.latestVersion} is available
                      </span>
                      <Badge tone="primary" className="font-mono-num">
                        v{updateInfo.currentVersion} → v{updateInfo.latestVersion}
                      </Badge>
                      {updateInfo.required && (
                        <Badge tone="warning">Required</Badge>
                      )}
                    </div>
                    {updateInfo.notes && (
                      <p className="text-xs text-[var(--text-secondary)] mt-0.5 truncate">
                        {updateInfo.notes}
                      </p>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {safeDownloadUrl && (
                    <a
                      href={safeDownloadUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-white shadow-sm transition-colors whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download Update
                    </a>
                  )}
                  {!updateInfo.required && onDismissUpdate && (
                    <button
                      onClick={onDismissUpdate}
                      title="Dismiss update banner"
                      className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface)] transition-colors cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>
            )}
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
