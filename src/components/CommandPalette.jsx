import React, { useEffect, useState, useRef } from 'react';
import {
  Search, LayoutDashboard, HardDrive, Sparkles, Brain, FolderGit2,
  Activity, Bell, ScrollText, Settings,
  Moon, File, Square, ArrowRight,
} from 'lucide-react';
import { apiFetch, formatBytes } from '../lib/api.js';
import { Badge } from './UI.jsx';

const COMMANDS = [
  { id: 'overview', label: 'Go to Overview & Health Score', icon: LayoutDashboard, group: 'Navigate' },
  { id: 'models', label: 'Open AI Model Hub (VRAM Fit)', icon: Brain, group: 'Smart Tools' },
  { id: 'graveyard', label: 'Open Project Graveyard Cleaner', icon: FolderGit2, group: 'Smart Tools' },
  { id: 'cleaner', label: 'Open Junk Finder & Cleaner', icon: Sparkles, group: 'Smart Tools' },
  { id: 'system', label: 'Browse All System Files & Time Machine', icon: HardDrive, group: 'Navigate' },
  { id: 'telemetry', label: 'Open RAM / GPU Monitor & Boost Mode', icon: Activity, group: 'Navigate' },
  { id: 'alerts', label: 'Local Hardware Alerts', icon: Bell, group: 'Operations' },
  { id: 'audit', label: 'Deletion Log', icon: ScrollText, group: 'Operations' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'System' },
  { id: '__theme__', label: 'Toggle Dark / Light Mode', icon: Moon, group: 'Actions' },
];

export default function CommandPalette({ open, onClose, onNavigate, onToggleTheme, toast }) {
  const [query, setQuery] = useState('');
  const [remote, setRemote] = useState({ files: [], vaultFiles: [], processes: [] });
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setRemote({ files: [], vaultFiles: [], processes: [] });
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    if (!open || query.trim().length < 2) {
      setRemote({ files: [], vaultFiles: [], processes: [] });
      return;
    }
    const timer = setTimeout(() => {
      apiFetch(`/api/innovations/search?q=${encodeURIComponent(query.trim())}`)
        .then((res) => setRemote(res))
        .catch(() => {});
    }, 180);
    return () => clearTimeout(timer);
  }, [open, query]);

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const matchedCommands = COMMANDS.filter((c) => !q || c.label.toLowerCase().includes(q) || c.group.toLowerCase().includes(q));

  function runCommand(id) {
    onClose();
    if (id === '__theme__') onToggleTheme();
    else onNavigate(id);
  }

  async function killProcess(p) {
    if (!window.confirm(`End task "${p.command}" (PID ${p.pid})?`)) return;
    try {
      await apiFetch('/api/telemetry/process/kill', {
        method: 'POST',
        body: { pid: p.pid, startTime: p.startTime ?? null, signal: 'TERM' },
      });
      toast(`Sent stop signal to ${p.command} (PID ${p.pid})`);
      onClose();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  return (
    <div className="fixed inset-0 z-[70] bg-slate-950/50 backdrop-blur-[2px] flex items-start justify-center pt-[12vh] px-4" onClick={onClose}>
      <div
        className="w-full max-w-xl card-surface rounded-2xl overflow-hidden shadow-2xl border-[var(--border-strong)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-[var(--border)]">
          <Search className="w-4 h-4 text-[var(--primary)] shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'Enter' && matchedCommands.length > 0 && query.trim().length < 2) {
                runCommand(matchedCommands[0].id);
              }
            }}
            placeholder="Search files, apps, AI models, or jump to any tool..."
            className="flex-1 bg-transparent text-sm text-[var(--text)] outline-none placeholder:text-[var(--text-muted)]"
          />
          <kbd className="px-1.5 py-0.5 text-[10px] font-mono-num rounded bg-[var(--surface-muted)] text-[var(--text-muted)] border border-[var(--border)]">
            ESC
          </kbd>
        </div>

        <div className="max-h-[58vh] overflow-y-auto p-2 space-y-3">
          {matchedCommands.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Quick Commands
              </div>
              {matchedCommands.slice(0, 8).map((cmd) => {
                const Icon = cmd.icon;
                return (
                  <button
                    key={cmd.id}
                    onClick={() => runCommand(cmd.id)}
                    className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs hover:bg-[var(--primary-soft)] hover:text-[var(--primary-text)] text-[var(--text)] cursor-pointer transition-colors"
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4 opacity-75" />
                      <span className="font-medium">{cmd.label}</span>
                    </span>
                    <span className="text-[10px] text-[var(--text-muted)] flex items-center gap-1">
                      {cmd.group} <ArrowRight className="w-3 h-3" />
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {remote.processes.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Running Apps (Quick End Task)
              </div>
              {remote.processes.map((p) => (
                <div key={p.pid} className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs hover:bg-[var(--surface-muted)]">
                  <div className="flex items-center gap-2 min-w-0">
                    <Activity className="w-3.5 h-3.5 text-indigo-500 shrink-0" />
                    <span className="font-medium truncate">{p.command}</span>
                    <span className="text-[10px] font-mono-num text-[var(--text-muted)]">PID {p.pid} • {formatBytes(p.rssBytes)}</span>
                  </div>
                  {!p.protected ? (
                    <button
                      onClick={() => killProcess(p)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--danger-soft)] text-[var(--danger)] hover:bg-red-600 hover:text-white cursor-pointer text-[11px] font-medium"
                    >
                      <Square className="w-2.5 h-2.5 fill-current" /> End
                    </button>
                  ) : (
                    <Badge tone="neutral">Protected</Badge>
                  )}
                </div>
              ))}
            </div>
          )}

          {remote.files.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                System Files Found
              </div>
              {remote.files.map((f) => (
                <button
                  key={f.path}
                  onClick={() => {
                    onNavigate('system');
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs hover:bg-[var(--surface-muted)] text-left cursor-pointer"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <File className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                    <div className="min-w-0">
                      <div className="font-medium text-[var(--text)] truncate">{f.name}</div>
                      <div className="text-[10px] font-mono-num text-[var(--text-muted)] truncate">{f.path}</div>
                    </div>
                  </div>
                  <span className="font-mono-num text-[var(--text-secondary)] shrink-0">{formatBytes(f.sizeBytes)}</span>
                </button>
              ))}
            </div>
          )}

          {matchedCommands.length === 0 && remote.files.length === 0 && remote.processes.length === 0 && (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">
              No matches for "{query}". Try typing a tool name, app, or filename.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
