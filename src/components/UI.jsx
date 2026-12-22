import React from 'react';
import { X, CheckCircle2, AlertCircle, Info, AlertTriangle, Loader2 } from 'lucide-react';

export function Card({ children, className = '', padding = 'p-5', ...props }) {
  return (
    <div className={`card-surface rounded-xl ${padding} ${className}`} {...props}>
      {children}
    </div>
  );
}

export function Button({
  children,
  variant = 'secondary',
  size = 'md',
  className = '',
  icon: Icon,
  disabled = false,
  loading = false,
  ...props
}) {
  const sizes = {
    sm: 'px-2.5 py-1.5 text-xs gap-1.5 rounded-lg',
    md: 'px-3.5 py-2 text-sm gap-2 rounded-lg',
    lg: 'px-4 py-2.5 text-sm gap-2 rounded-xl',
  };
  const variants = {
    primary:
      'bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-white border border-transparent shadow-sm',
    secondary:
      'bg-[var(--surface)] hover:bg-[var(--surface-muted)] text-[var(--text)] border border-[var(--border)]',
    ghost:
      'bg-transparent hover:bg-[var(--surface-muted)] text-[var(--text-secondary)] border border-transparent',
    danger:
      'bg-[var(--danger-soft)] hover:bg-red-500 hover:text-white text-[var(--danger)] border border-red-200 dark:border-red-900/40',
    success:
      'bg-[var(--success)] hover:opacity-90 text-white border border-transparent',
  };
  const iconCls = size === 'sm' ? 'w-3.5 h-3.5' : 'w-4 h-4';
  return (
    <button
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center font-medium transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap ${sizes[size]} ${variants[variant]} ${className}`}
      {...props}
    >
      {loading ? <Loader2 className={`${iconCls} animate-spin`} /> : Icon ? <Icon className={iconCls} /> : null}
      {children}
    </button>
  );
}

export function Badge({ children, tone = 'neutral', className = '' }) {
  const tones = {
    neutral: 'bg-[var(--surface-muted)] text-[var(--text-secondary)] border-[var(--border)]',
    primary: 'bg-[var(--primary-soft)] text-[var(--primary-text)] border-indigo-200/70 dark:border-indigo-500/30',
    success: 'bg-[var(--success-soft)] text-emerald-700 dark:text-emerald-300 border-emerald-200/70 dark:border-emerald-500/30',
    warning: 'bg-[var(--warning-soft)] text-amber-700 dark:text-amber-300 border-amber-200/70 dark:border-amber-500/30',
    danger: 'bg-[var(--danger-soft)] text-red-700 dark:text-red-300 border-red-200/70 dark:border-red-500/30',
    violet: 'bg-violet-50 dark:bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-200/70 dark:border-violet-500/30',
    sky: 'bg-sky-50 dark:bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-200/70 dark:border-sky-500/30',
  };
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded-full border ${tones[tone]} ${className}`}>
      {children}
    </span>
  );
}

export function ProgressBar({ value = 0, color = 'var(--primary)', height = 'h-2', className = '' }) {
  const clamped = Math.max(0, Math.min(100, Number(value) || 0));
  return (
    <div className={`w-full rounded-full bg-[var(--surface-muted)] overflow-hidden ${height} ${className}`}>
      <div
        className="h-full rounded-full transition-all duration-500"
        style={{ width: `${clamped}%`, backgroundColor: color }}
      />
    </div>
  );
}

export function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  iconBg,
  iconColor,
  percent,
  barColor,
  badge,
  footer,
  onClick,
}) {
  return (
    <Card
      onClick={onClick}
      className={`flex flex-col justify-between transition-all ${onClick ? 'cursor-pointer hover:border-[var(--border-strong)] hover:-translate-y-0.5' : ''}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-medium text-[var(--text-muted)] uppercase tracking-wider">{title}</span>
            {badge}
          </div>
          <div className="mt-2 text-2xl font-semibold tracking-tight text-[var(--text)] font-mono-num">{value}</div>
          {subtitle && <div className="mt-1 text-xs text-[var(--text-secondary)] truncate">{subtitle}</div>}
        </div>
        {Icon && (
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
            style={{ backgroundColor: iconBg || 'var(--primary-soft)', color: iconColor || 'var(--primary)' }}
          >
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>
      {percent !== undefined && (
        <div className="mt-3.5">
          <ProgressBar
            value={percent}
            color={
              barColor ||
              (percent >= 90 ? '#ef4444' : percent >= 75 ? '#f59e0b' : 'var(--primary)')
            }
            height="h-1.5"
          />
        </div>
      )}
      {footer && <div className="mt-3">{footer}</div>}
    </Card>
  );
}

export function SectionHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-[var(--text)]">{title}</h1>
        {subtitle && <p className="text-sm text-[var(--text-muted)] mt-0.5">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 flex-wrap">{actions}</div>}
    </div>
  );
}

export function Modal({ open, onClose, title, subtitle, children, width = 'max-w-lg' }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/45 backdrop-blur-[2px]">
      <div
        className={`card-surface rounded-2xl w-full ${width} max-h-[90vh] flex flex-col overflow-hidden`}
        style={{ boxShadow: 'var(--shadow-lg)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-[var(--border)]">
          <div>
            <h3 className="text-base font-semibold text-[var(--text)]">{title}</h3>
            {subtitle && <p className="text-xs text-[var(--text-muted)] mt-0.5">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-muted)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center py-14 px-6 text-center">
      {Icon && (
        <div className="w-12 h-12 rounded-2xl bg-[var(--surface-muted)] flex items-center justify-center text-[var(--text-muted)] mb-3">
          <Icon className="w-6 h-6" />
        </div>
      )}
      <h3 className="text-sm font-semibold text-[var(--text)]">{title}</h3>
      {description && <p className="text-xs text-[var(--text-muted)] mt-1 max-w-sm">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ToastContainer({ toasts, onDismiss }) {
  return (
    <div className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 max-w-sm w-full pointer-events-none">
      {toasts.map((t) => {
        const Icon = t.type === 'error' ? AlertCircle : t.type === 'warning' ? AlertTriangle : t.type === 'info' ? Info : CheckCircle2;
        const color =
          t.type === 'error' ? 'text-red-500' : t.type === 'warning' ? 'text-amber-500' : t.type === 'info' ? 'text-indigo-500' : 'text-emerald-500';
        return (
          <div
            key={t.id}
            className="pointer-events-auto card-surface rounded-xl px-3.5 py-3 flex items-start gap-2.5 shadow-lg border-[var(--border-strong)]"
          >
            <Icon className={`w-4 h-4 mt-0.5 shrink-0 ${color}`} />
            <div className="text-xs text-[var(--text)] flex-1 leading-relaxed">{t.message}</div>
            <button onClick={() => onDismiss(t.id)} className="text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer">
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}

export function Toggle({ checked, onChange, label, description }) {
  return (
    <label className="flex items-start justify-between gap-4 cursor-pointer">
      <div>
        {label && <div className="text-sm font-medium text-[var(--text)]">{label}</div>}
        {description && <div className="text-xs text-[var(--text-muted)] mt-0.5">{description}</div>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors cursor-pointer ${
          checked ? 'bg-[var(--primary)]' : 'bg-[var(--border-strong)]'
        }`}
      >
        <span
          className={`inline-block h-4 w-4 rounded-full bg-white shadow transform transition-transform mt-0.5 ${
            checked ? 'translate-x-4.5' : 'translate-x-0.5'
          }`}
        />
      </button>
    </label>
  );
}
