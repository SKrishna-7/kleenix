import React, { useState, useEffect, useCallback } from 'react';
import { Rocket, Cpu, Gamepad2, BatteryCharging, Square, CheckCircle2 } from 'lucide-react';
import { Card, Button, Badge, Modal } from './UI.jsx';
import { apiFetch, formatBytes } from '../lib/api.js';

const MODES = [
  { id: 'ai', label: 'AI / Training', icon: Cpu, desc: 'Closes browsers, chat & media apps to free VRAM + RAM for ML/LLM runs.' },
  { id: 'gaming', label: 'Gaming', icon: Gamepad2, desc: 'Frees memory from editors, dev servers, browsers & idle AI tasks.' },
  { id: 'battery', label: 'Battery Saver', icon: BatteryCharging, desc: 'Targets heavy background apps consuming CPU, GPU & RAM.' },
];

export default function BoostPanel({ isAdmin, toast }) {
  const [mode, setMode] = useState('ai');
  const [data, setData] = useState(null);
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState(new Set());
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);

  const load = useCallback(async (m = mode) => {
    try {
      const res = await apiFetch(`/api/innovations/boost?mode=${m}`);
      setData(res);
      setSelected(new Set(res.candidates.filter((c) => c.recommended).map((c) => c.pid)));
    } catch {
      // ignore
    }
  }, [mode]);

  useEffect(() => { load(mode); }, [mode, load]);

  function togglePid(pid) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  }

  async function runBoost() {
    setRunning(true);
    try {
      const targets = (data?.candidates || [])
        .filter((c) => selected.has(c.pid))
        .map((c) => ({ pid: c.pid, startTime: c.startTime ?? null }));
      const res = await apiFetch('/api/innovations/boost/run', {
        method: 'POST',
        body: { targets },
      });
      setResult(res);
      setOpen(false);
      toast?.(`Boosted! Sent stop signal to ${res.stopped.length} background app(s).`);
      setTimeout(() => load(mode), 700);
    } catch (err) {
      toast?.(err.message, 'error');
    } finally {
      setRunning(false);
    }
  }

  if (!isAdmin) return null;

  const selectedList = (data?.candidates || []).filter((c) => selected.has(c.pid));
  const selRam = selectedList.reduce((a, c) => a + c.rssBytes, 0);
  const selVram = selectedList.reduce((a, c) => a + c.vramMB, 0);

  return (
    <>
      <Card className="border-indigo-200/80 dark:border-indigo-500/30 bg-gradient-to-r from-indigo-50/60 to-sky-50/40 dark:from-indigo-950/30 dark:to-sky-950/20">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center gap-2 flex-wrap">
              <Rocket className="w-4 h-4 text-[var(--primary)]" />
              <h2 className="text-sm font-bold text-[var(--text)]">One-Click RAM &amp; VRAM Boost Mode</h2>
              <Badge tone="primary">Smart Focus</Badge>
              {result && (
                <Badge tone="success"><CheckCircle2 className="w-3 h-3" /> Stopped {result.stopped.length} app(s)</Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {MODES.map((m) => {
                const Icon = m.icon;
                const active = mode === m.id;
                return (
                  <button
                    key={m.id}
                    onClick={() => setMode(m.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                      active ? 'bg-[var(--primary)] text-white' : 'bg-[var(--surface)] text-[var(--text-secondary)] border border-[var(--border)] hover:text-[var(--text)]'
                    }`}
                  >
                    <Icon className="w-3 h-3" /> {m.label}
                  </button>
                );
              })}
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              {MODES.find((m) => m.id === mode)?.desc}
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <div className="text-right">
              <div className="text-[10px] uppercase text-[var(--text-muted)]">Est. Reclaimable</div>
              <div className="text-base font-bold font-mono-num text-[var(--primary-text)]">
                {formatBytes(data?.recommendedRamBytes || 0)} RAM
                {data?.recommendedVramMB > 0 ? ` + ${data.recommendedVramMB} MiB` : ''}
              </div>
            </div>
            <Button variant="primary" icon={Rocket} onClick={() => { load(mode); setOpen(true); }}>
              Review &amp; Boost
            </Button>
          </div>
        </div>
      </Card>

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title={`Focus Boost — ${MODES.find((m) => m.id === mode)?.label}`}
        subtitle={`Selected apps will close gracefully (SIGTERM) to free ${formatBytes(selRam)} RAM${selVram > 0 ? ` and ${selVram} MiB VRAM` : ''}.`}
      >
        <div className="space-y-4">
          {(data?.candidates || []).length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">
              No heavy non-protected background apps found right now.
            </div>
          ) : (
            <div className="max-h-64 overflow-y-auto rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-xs">
              {data.candidates.map((c) => (
                <label key={c.pid} className="px-3 py-2 flex items-center justify-between gap-2 cursor-pointer hover:bg-[var(--surface-hover)]">
                  <span className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={selected.has(c.pid)}
                      onChange={() => togglePid(c.pid)}
                      className="w-3.5 h-3.5 accent-[var(--primary)]"
                    />
                    <span className="font-medium text-[var(--text)] truncate">{c.command}</span>
                    <span className="text-[10px] font-mono-num text-[var(--text-muted)]">PID {c.pid}</span>
                    {c.recommended && <Badge tone="primary">Suggested</Badge>}
                  </span>
                  <span className="font-mono-num font-semibold text-[var(--text-secondary)] shrink-0">
                    {formatBytes(c.rssBytes)}
                    {c.vramMB > 0 ? ` • ${c.vramMB}M VRAM` : ''}
                  </span>
                </label>
              ))}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              icon={Square}
              disabled={selected.size === 0 || running}
              onClick={runBoost}
            >
              {running ? 'Boosting...' : `Close ${selected.size} App(s) & Free ${formatBytes(selRam)}`}
            </Button>
          </div>
        </div>
      </Modal>
    </>
  );
}
