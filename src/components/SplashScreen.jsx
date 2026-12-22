import React from 'react';
import { Check, Loader2, Minus } from 'lucide-react';

export default function SplashScreen({ steps, visible, version = '2.0.0' }) {
  const total = Math.max(1, steps.length);
  const completed = steps.filter((s) => s.status !== 'pending').length;
  const pct = Math.round((completed / total) * 100);
  const activeStep = steps.find((s) => s.status === 'pending');

  return (
    <div
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center bg-[var(--bg)] text-[var(--text)] transition-opacity duration-300 ease-out ${
        visible ? 'opacity-100' : 'opacity-0 pointer-events-none'
      }`}
      aria-busy={visible}
      aria-label="Loading Kleenix"
    >
      {/* Subtle ambient glow */}
      <div
        className="pointer-events-none absolute w-[420px] h-[420px] rounded-full opacity-[0.12] blur-3xl"
        style={{ background: 'radial-gradient(circle, var(--primary) 0%, transparent 70%)' }}
      />

      <div className="relative z-10 w-full max-w-sm px-6 flex flex-col items-center text-center">
        {/* Brand mark */}
        <div className="relative mb-5">
          <div className="w-16 h-16 rounded-2xl bg-[var(--primary)] text-white flex items-center justify-center shadow-lg">
            <svg viewBox="0 0 24 24" className="w-8 h-8" fill="none" stroke="currentColor" strokeWidth="2.1">
              <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z" />
              <path d="M4 7.5L12 12l8-4.5M12 12v9" />
            </svg>
          </div>
          {visible && completed < total && (
            <span className="kleenix-pulse-ring absolute -inset-1.5 rounded-[20px] border border-[var(--primary)]/40" />
          )}
        </div>

        <div className="flex items-center gap-2">
          <h1 className="text-2xl font-bold tracking-tight">Kleenix</h1>
          <span className="text-[11px] font-mono-num font-medium px-2 py-0.5 rounded-full bg-[var(--primary-soft)] text-[var(--primary-text)]">
            v{version}
          </span>
        </div>
        <p className="mt-1.5 text-xs text-[var(--text-muted)]">
          {completed >= total
            ? 'Workspace ready'
            : activeStep?.label || 'Preparing local workspace...'}
        </p>

        {/* Progress bar */}
        <div className="mt-6 w-full h-1.5 rounded-full bg-[var(--surface-muted)] overflow-hidden">
          <div
            className="h-full rounded-full bg-[var(--primary)] transition-all duration-300 ease-out"
            style={{ width: `${Math.max(8, pct)}%` }}
          />
        </div>

        {/* Real startup steps */}
        <div className="mt-5 w-full rounded-xl card-surface p-3.5 space-y-2.5 text-left">
          {steps.map((step) => {
            const isDone = step.status === 'done';
            const isSkipped = step.status === 'skipped';
            return (
              <div key={step.id} className="flex items-center justify-between gap-3 text-xs">
                <span
                  className={
                    isDone
                      ? 'text-[var(--text)] font-medium'
                      : isSkipped
                        ? 'text-[var(--text-muted)]'
                        : 'text-[var(--text-secondary)]'
                  }
                >
                  {step.title}
                </span>
                <span className="shrink-0">
                  {isDone ? (
                    <span className="inline-flex items-center justify-center w-4 h-4 rounded-full bg-[var(--success-soft)] text-[var(--success)]">
                      <Check className="w-3 h-3" strokeWidth={2.5} />
                    </span>
                  ) : isSkipped ? (
                    <span className="inline-flex items-center justify-center w-4 h-4 rounded-full bg-[var(--surface-muted)] text-[var(--text-muted)]">
                      <Minus className="w-3 h-3" strokeWidth={2.5} />
                    </span>
                  ) : (
                    <Loader2 className="w-3.5 h-3.5 text-[var(--primary)] animate-spin" />
                  )}
                </span>
              </div>
            );
          })}
        </div>

        <p className="mt-4 text-[11px] text-[var(--text-muted)] font-mono-num">
          Local-only engine • Zero open ports
        </p>
      </div>
    </div>
  );
}
