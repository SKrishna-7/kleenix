import React, { useEffect, useState, useCallback, useRef } from 'react';
import Layout from './components/Layout.jsx';
import { ToastContainer } from './components/UI.jsx';
import OverviewPage from './pages/OverviewPage.jsx';
import TelemetryPage from './pages/TelemetryPage.jsx';
import AlertsPage from './pages/AlertsPage.jsx';
import AuditPage from './pages/AuditPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';
import SystemExplorerPage from './pages/SystemExplorerPage.jsx';
import CleanerPage from './pages/CleanerPage.jsx';
import ModelsPage from './pages/ModelsPage.jsx';
import GraveyardPage from './pages/GraveyardPage.jsx';
import EmailVerifyGate from './pages/EmailVerifyGate.jsx';
import CommandPalette from './components/CommandPalette.jsx';
import { apiFetch } from './lib/api.js';

export default function App() {
  return <WorkspaceApp />;
}

function WorkspaceApp() {
  const [authChecked, setAuthChecked] = useState(false);
  const [supaStatus, setSupaStatus] = useState(null);
  const [user, setUser] = useState(null);
  const [workspaceName, setWorkspaceName] = useState('Kleenix Linux Node');
  const [plan, setPlan] = useState(null);
  const [encryptionDefault, setEncryptionDefault] = useState(true);

  const [activeTab, setActiveTab] = useState('overview');

  const [telemetry, setTelemetry] = useState(null);
  const [history, setHistory] = useState([]);
  const [connected, setConnected] = useState(false);
  const [dashboard, setDashboard] = useState(null);

  const [theme, setTheme] = useState(() => localStorage.getItem('vaultos_theme') || 'light');
  const [toasts, setToasts] = useState([]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [updateInfo, setUpdateInfo] = useState(null);
  const [dismissedUpdate, setDismissedUpdate] = useState(false);
  const sseRef = useRef(null);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    localStorage.setItem('vaultos_theme', theme);
  }, [theme]);

  const toast = useCallback((message, type = 'success') => {
    const id = `${Date.now()}_${Math.random()}`;
    setToasts((prev) => [...prev.slice(-4), { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);

  const loadSession = useCallback(async () => {
    try {
      const [meData, stData] = await Promise.all([
        apiFetch('/api/auth/me'),
        apiFetch('/api/supabase/status'),
      ]);
      setUser(meData.user);
      setWorkspaceName(meData.workspaceName);
      setPlan(meData.plan);
      setEncryptionDefault(meData.encryptionDefault);
      setSupaStatus(stData);
    } catch {
      setUser(null);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    loadSession();
  }, [loadSession]);

  const loadDashboard = useCallback(async () => {
    try {
      const d = await apiFetch('/api/dashboard');
      setDashboard(d);
      if (d.telemetry) setTelemetry(d.telemetry);
      if (d.history?.length) setHistory(d.history);
    } catch {
      // ignore
    }
  }, []);

  // Connect live SSE telemetry stream when verified
  useEffect(() => {
    if (!supaStatus?.verified) return;
    loadDashboard();
    apiFetch('/api/telemetry/current')
      .then((d) => {
        if (d.latest) setTelemetry(d.latest);
        if (d.history?.length) setHistory(d.history);
      })
      .catch(() => {});

    const es = new EventSource('/api/telemetry/stream', { withCredentials: true });
    sseRef.current = es;
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        setConnected(true);
        setTelemetry(msg);
        if (msg.point) {
          setHistory((prev) => {
            const next = [...prev, msg.point];
            return next.length > 60 ? next.slice(-60) : next;
          });
        }
      } catch {
        // ignore bad chunk
      }
    };

    const dashTimer = setInterval(loadDashboard, 15000);
    apiFetch('/api/app/update')
      .then((info) => {
        setUpdateInfo(info);
        if (info?.updateAvailable) setDismissedUpdate(false);
      })
      .catch(() => {});
    return () => {
      es.close();
      clearInterval(dashTimer);
    };
  }, [supaStatus?.verified, loadDashboard]);

  async function handleSignOut() {
    await apiFetch('/api/supabase/logout', { method: 'POST' }).catch(() => {});
    sseRef.current?.close();
    setSupaStatus((prev) => ({ ...(prev || {}), verified: false, email: null }));
    setActiveTab('overview');
  }

  if (!authChecked) {
    return (
      <div className="h-screen flex items-center justify-center bg-[var(--bg)]">
        <div className="flex items-center gap-3 text-sm text-[var(--text-muted)]">
          <div className="w-5 h-5 rounded-full border-2 border-[var(--primary)] border-t-transparent animate-spin" />
          Loading Kleenix...
        </div>
      </div>
    );
  }

  if (!supaStatus?.verified) {
    return (
      <>
        <EmailVerifyGate
          onVerified={(res) => setSupaStatus((prev) => ({ ...(prev || {}), configured: true, ...res }))}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          toast={toast}
        />
        <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))} />
      </>
    );
  }

  const activeAlertCount = dashboard?.activeAlerts?.length || 0;

  let page = null;
  switch (activeTab) {
    case 'overview':
      page = (
        <OverviewPage
          dashboard={dashboard}
          telemetry={telemetry}
          history={history}
          onNavigate={setActiveTab}
        />
      );
      break;
    case 'system':
      page = <SystemExplorerPage user={user} telemetry={telemetry} toast={toast} />;
      break;
    case 'cleaner':
      page = <CleanerPage user={user} telemetry={telemetry} toast={toast} />;
      break;
    case 'models':
      page = <ModelsPage user={user} onNavigate={setActiveTab} toast={toast} />;
      break;
    case 'graveyard':
      page = <GraveyardPage user={user} toast={toast} />;
      break;
    case 'telemetry':
      page = <TelemetryPage telemetry={telemetry} history={history} connected={connected} user={user} toast={toast} />;
      break;
    case 'alerts':
      page = <AlertsPage user={user} toast={toast} />;
      break;
    case 'audit':
      page = <AuditPage toast={toast} />;
      break;
    case 'settings':
      page = (
        <SettingsPage
          user={user}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          onSaved={(s) => {
            setWorkspaceName(s.workspaceName);
            setEncryptionDefault(s.encryptionDefault);
          }}
          updateInfo={updateInfo}
          onUpdateInfo={(info) => {
            setUpdateInfo(info);
            if (info?.updateAvailable) setDismissedUpdate(false);
          }}
          toast={toast}
        />
      );
      break;
    default:
      page = null;
  }

  return (
    <>
      <Layout
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        user={user}
        verifiedEmail={supaStatus?.email}
        onSignOut={handleSignOut}
        plan={plan}
        workspaceName={workspaceName}
        telemetry={telemetry}
        connected={connected}
        activeAlertCount={activeAlertCount}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        onOpenPalette={() => setPaletteOpen(true)}
        updateInfo={updateInfo}
        dismissedUpdate={dismissedUpdate}
        onDismissUpdate={() => setDismissedUpdate(true)}
      >
        {page}
      </Layout>
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setActiveTab}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        toast={toast}
      />
      <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))} />
    </>
  );
}
