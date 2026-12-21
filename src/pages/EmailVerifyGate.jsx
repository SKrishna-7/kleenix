import React, { useState, useRef, useEffect } from 'react';
import {
  Mail, ArrowRight, CheckCircle2, RotateCcw, Sun, Moon,
  HardDrive, Sparkles, Brain, Activity, ShieldCheck, Lock,
} from 'lucide-react';
import { Button } from '../components/UI.jsx';
import { apiFetch } from '../lib/api.js';

const OTP_LEN = 6;

export default function EmailVerifyGate({ onVerified, theme, onToggleTheme, toast }) {
  const [step, setStep] = useState('email'); // email | code
  const [email, setEmail] = useState('');
  const [digits, setDigits] = useState(Array(OTP_LEN).fill(''));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [cooldown, setCooldown] = useState(0);
  const inputRefs = useRef([]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = setTimeout(() => setCooldown((c) => c - 1), 1000);
    return () => clearTimeout(t);
  }, [cooldown]);

  useEffect(() => {
    if (step === 'code') {
      setTimeout(() => inputRefs.current[0]?.focus(), 40);
    }
  }, [step]);

  async function handleSendOtp(e) {
    e?.preventDefault();
    setError('');
    const cleanEmail = email.trim();
    if (!cleanEmail) return;
    setLoading(true);
    try {
      const res = await apiFetch('/api/supabase/send-otp', {
        method: 'POST',
        body: { email: cleanEmail },
      });
      setEmail(res.email);
      setDigits(Array(OTP_LEN).fill(''));
      setStep('code');
      setCooldown(30);
      toast?.(`Verification code sent to ${res.email}`);
    } catch (err) {
      setError(err.message || 'Could not send verification code. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  async function submitCode(rawCode) {
    const token = String(rawCode || digits.join('')).trim();
    if (token.length < OTP_LEN) return;
    setError('');
    setLoading(true);
    try {
      const res = await apiFetch('/api/supabase/verify-otp', {
        method: 'POST',
        body: { email, token },
      });
      toast?.(`Welcome to Kleenix, ${res.email}!`);
      onVerified(res);
    } catch (err) {
      setError(err.message || 'Invalid or expired code. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  function handleDigitChange(idx, val) {
    const cleaned = val.replace(/\D/g, '');
    if (!cleaned) {
      const next = [...digits];
      next[idx] = '';
      setDigits(next);
      return;
    }
    const next = [...digits];
    if (cleaned.length > 1) {
      // Handle paste / autocomplete
      for (let i = 0; i < OTP_LEN; i++) {
        next[i] = cleaned[i] || '';
      }
      setDigits(next);
      const focusIdx = Math.min(OTP_LEN - 1, cleaned.length - 1);
      inputRefs.current[focusIdx]?.focus();
      if (cleaned.length >= OTP_LEN) {
        submitCode(cleaned.slice(0, OTP_LEN));
      }
      return;
    }
    next[idx] = cleaned[0];
    setDigits(next);
    if (idx < OTP_LEN - 1) {
      inputRefs.current[idx + 1]?.focus();
    } else if (next.every((d) => d !== '')) {
      submitCode(next.join(''));
    }
  }

  function handleDigitKeyDown(idx, e) {
    if (e.key === 'Backspace' && !digits[idx] && idx > 0) {
      inputRefs.current[idx - 1]?.focus();
    }
    if (e.key === 'ArrowLeft' && idx > 0) inputRefs.current[idx - 1]?.focus();
    if (e.key === 'ArrowRight' && idx < OTP_LEN - 1) inputRefs.current[idx + 1]?.focus();
  }

  function handlePaste(e) {
    const pasted = (e.clipboardData?.getData('text') || '').replace(/\D/g, '');
    if (pasted.length >= 2) {
      e.preventDefault();
      handleDigitChange(0, pasted);
    }
  }

  const codeComplete = digits.every((d) => d !== '');

  return (
    <div className="min-h-screen grid lg:grid-cols-[1.08fr_1fr] bg-[var(--bg)]">
      {/* Left Enterprise Product Showcase */}
      <div className="hidden lg:flex flex-col justify-between p-10 xl:p-14 bg-[#090d16] text-white relative overflow-hidden border-r border-slate-800/80">
        {/* Ambient gradients & subtle grid */}
        <div
          className="absolute inset-0 pointer-events-none"
          style={{
            background:
              'radial-gradient(600px circle at 15% 18%, rgba(79,70,229,0.28), transparent 60%), radial-gradient(520px circle at 88% 82%, rgba(14,165,233,0.22), transparent 60%)',
          }}
        />
        <div
          className="absolute inset-0 opacity-[0.06] pointer-events-none"
          style={{
            backgroundImage:
              'linear-gradient(to right, #fff 1px, transparent 1px), linear-gradient(to bottom, #fff 1px, transparent 1px)',
            backgroundSize: '42px 42px',
          }}
        />

        {/* Brand Mark */}
        <div className="relative z-10 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-indigo-500 to-sky-500 flex items-center justify-center shadow-lg shadow-indigo-950/50">
              <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" stroke="currentColor" strokeWidth="2.1">
                <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z" />
                <path d="M4 7.5L12 12l8-4.5M12 12v9" />
              </svg>
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight leading-none">Kleenix</div>
              <div className="text-[11px] text-slate-400 mt-1">Linux Desktop Suite • v1.0</div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/25">
            Free &amp; Local-First
          </span>
        </div>

        {/* Hero Copy + Sleek Preview Bento */}
        <div className="relative z-10 space-y-7 max-w-lg">
          <div className="space-y-3.5">
            <h1 className="text-[36px] xl:text-[40px] font-bold tracking-[-0.03em] leading-[1.12] text-white">
              Your Linux system, cleaner and faster in seconds.
            </h1>
            <p className="text-[14px] text-slate-300/90 leading-relaxed">
              Analyze every gigabyte, strip safe junk &amp; stale dev folders, check AI model VRAM fit, and monitor RAM, GPU &amp; NVMe health — all in one fast native desktop app.
            </p>
          </div>

          {/* Product Preview Bento Card */}
          <div className="rounded-2xl bg-slate-900/75 border border-white/10 p-4 space-y-3 shadow-2xl">
            <div className="flex items-center justify-between pb-2.5 border-b border-white/10">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-emerald-400" />
                <span className="text-xs font-medium text-slate-200">System Health Snapshot</span>
              </div>
              <span className="text-[11px] font-mono-num text-emerald-300 font-semibold">92 / 100 • Healthy</span>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              {[
                { icon: HardDrive, color: 'text-sky-400', bg: 'bg-sky-500/15', label: 'Disk Analyzer', val: '250k+ files', sub: 'Time Machine deltas' },
                { icon: Sparkles, color: 'text-emerald-400', bg: 'bg-emerald-500/15', label: 'Junk Cleaner', val: 'Safe 1-Click', sub: 'Caches & dev bloat' },
                { icon: Brain, color: 'text-violet-400', bg: 'bg-violet-500/15', label: 'AI Model Hub', val: 'VRAM Fit', sub: 'Auto-flags duplicates' },
                { icon: Activity, color: 'text-indigo-400', bg: 'bg-indigo-500/15', label: 'RAM & GPU', val: 'Live + Boost', sub: 'End Task & Focus mode' },
              ].map((item) => (
                <div key={item.label} className="rounded-xl bg-white/[0.04] border border-white/[0.07] p-3">
                  <div className="flex items-center gap-2 mb-1.5">
                    <div className={`w-6 h-6 rounded-md ${item.bg} ${item.color} flex items-center justify-center`}>
                      <item.icon className="w-3.5 h-3.5" />
                    </div>
                    <span className="text-[11px] font-medium text-slate-300">{item.label}</span>
                  </div>
                  <div className="text-sm font-semibold text-white font-mono-num">{item.val}</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">{item.sub}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Bottom Trust Strip */}
        <div className="relative z-10 flex flex-wrap items-center gap-5 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            Zero cloud file uploads
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-indigo-400" />
            Passwordless sign-in
          </span>
          <span>Ubuntu / Debian Native</span>
        </div>
      </div>

      {/* Right Clean Verification Panel */}
      <div className="flex flex-col min-h-screen relative">
        {/* Minimal Top Bar */}
        <div className="flex items-center justify-between px-6 py-5">
          <div className="lg:hidden flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-indigo-600 to-sky-500 text-white flex items-center justify-center">
              <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2.1">
                <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z" />
                <path d="M4 7.5L12 12l8-4.5M12 12v9" />
              </svg>
            </div>
            <span className="text-base font-bold tracking-tight text-[var(--text)]">Kleenix</span>
          </div>
          <div className="hidden lg:block" />
          {onToggleTheme && (
            <button
              onClick={onToggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              className="p-2 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text)] hover:bg-[var(--surface-muted)] border border-[var(--border)] transition-colors cursor-pointer"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          )}
        </div>

        {/* Centered Form Card */}
        <div className="flex-1 flex items-center justify-center px-6 pb-12">
          <div className="w-full max-w-[400px] space-y-6">
            {/* Step Indicator */}
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--surface-muted)] border border-[var(--border)] text-[11px] font-medium text-[var(--text-muted)]">
              <span className={step === 'email' ? 'text-[var(--primary-text)] font-semibold' : 'text-emerald-600 dark:text-emerald-400'}>
                {step === 'code' ? '✓ ' : '1. '}Email
              </span>
              <span className="opacity-40">→</span>
              <span className={step === 'code' ? 'text-[var(--primary-text)] font-semibold' : ''}>
                2. Verify
              </span>
            </div>

            {step === 'email' ? (
              <>
                <div className="space-y-1.5">
                  <h2 className="text-[26px] font-bold tracking-[-0.025em] text-[var(--text)]">
                    Get started with Kleenix
                  </h2>
                  <p className="text-sm text-[var(--text-muted)] leading-relaxed">
                    Enter your email to receive a one-time 6-digit code. No password required.
                  </p>
                </div>

                <form onSubmit={handleSendOtp} className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Email address
                    </label>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="email"
                        required
                        autoFocus
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="input-surface w-full pl-10 pr-3.5 py-2.5 rounded-xl text-sm"
                      />
                    </div>
                  </div>

                  {error && (
                    <div className="p-3 rounded-xl bg-[var(--danger-soft)] border border-red-200 dark:border-red-900/40 text-xs text-[var(--danger)]">
                      {error}
                    </div>
                  )}

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="w-full py-2.5 rounded-xl font-semibold"
                    disabled={loading}
                  >
                    {loading ? 'Sending verification code...' : 'Continue with Email'}
                    <ArrowRight className="w-4 h-4" />
                  </Button>
                </form>

                <div className="pt-4 border-t border-[var(--border)] flex items-start gap-2.5 text-xs text-[var(--text-muted)] leading-relaxed">
                  <ShieldCheck className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                  <span>
                    We only verify your email once to remember your device. Your files, scans, and hardware stats stay 100% private on your Linux PC.
                  </span>
                </div>
              </>
            ) : (
              <>
                <div className="space-y-1.5">
                  <h2 className="text-[26px] font-bold tracking-[-0.025em] text-[var(--text)]">
                    Check your inbox
                  </h2>
                  <p className="text-sm text-[var(--text-muted)] leading-relaxed">
                    We sent a 6-digit verification code to{' '}
                    <span className="font-semibold text-[var(--text)]">{email}</span>.
                  </p>
                </div>

                <div className="p-3 rounded-xl bg-[var(--success-soft)] border border-emerald-200/80 dark:border-emerald-500/25 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>Tip: Check your spam or promotions folder if it takes a moment.</span>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    submitCode();
                  }}
                  className="space-y-5"
                >
                  <div className="flex items-center justify-between gap-2" onPaste={handlePaste}>
                    {digits.map((d, i) => (
                      <input
                        key={i}
                        ref={(el) => {
                          inputRefs.current[i] = el;
                        }}
                        type="text"
                        inputMode="numeric"
                        maxLength={OTP_LEN}
                        value={d}
                        onChange={(e) => handleDigitChange(i, e.target.value)}
                        onKeyDown={(e) => handleDigitKeyDown(i, e)}
                        className="input-surface w-12 h-14 text-center text-xl font-bold font-mono-num rounded-xl"
                      />
                    ))}
                  </div>

                  {error && (
                    <div className="p-3 rounded-xl bg-[var(--danger-soft)] border border-red-200 dark:border-red-900/40 text-xs text-[var(--danger)]">
                      {error}
                    </div>
                  )}

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="w-full py-2.5 rounded-xl font-semibold"
                    disabled={loading || !codeComplete}
                  >
                    {loading ? 'Verifying...' : 'Verify & Open Kleenix'}
                    <ArrowRight className="w-4 h-4" />
                  </Button>
                </form>

                <div className="flex items-center justify-between text-xs pt-2 border-t border-[var(--border)]">
                  <button
                    type="button"
                    onClick={() => {
                      setStep('email');
                      setDigits(Array(OTP_LEN).fill(''));
                      setError('');
                    }}
                    className="text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer transition-colors"
                  >
                    ← Use a different email
                  </button>
                  <button
                    type="button"
                    disabled={loading || cooldown > 0}
                    onClick={handleSendOtp}
                    className="inline-flex items-center gap-1 font-medium text-[var(--primary)] hover:underline cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <RotateCcw className="w-3 h-3" />
                    {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend code'}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="px-6 py-4 text-center text-[11px] text-[var(--text-muted)]">
          Kleenix Desktop • Free forever for Linux
        </div>
      </div>
    </div>
  );
}
