import React, { useEffect, useState, useCallback } from 'react';
import { listen } from '@tauri-apps/api/event';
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
import CommandPalette from './components/CommandPalette.jsx';
import { apiFetch } from './lib/api.js';

const LOCAL_USER = {
  id: 'local-owner',
  name: 'Local User',
  role: 'admin',
};

export default function App() {
  const [workspaceName, setWorkspaceName] = useState('My Linux PC');
  const [activeTab, setActiveTab] = useState('overview');

  const [telemetry, setTelemetry] = useState(null);
  const [history, setHistory] = useState([]);
  const [connected, setConnected] = useState(false);
  const [dashboard, setDashboard] = useState(null);

  const [theme, setTheme] = useState(() => localStorage.getItem('kleenix_theme') || 'light');
  const [toasts, setToasts] = useState([]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [updateInfo, setUpdateInfo] = useState(null);
  const [dismissedUpdate, setDismissedUpdate] = useState(false);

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
    localStorage.setItem('kleenix_theme', theme);
  }, [theme]);

  const toast = useCallback((message, type = 'success') => {
    const id = `${Date.now()}_${Math.random()}`;
    setToasts((prev) => [...prev.slice(-4), { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4000);
  }, []);

  const loadDashboard = useCallback(async () => {
    try {
      const d = await apiFetch('/api/dashboard');
      setDashboard(d);
      if (d.telemetry) setTelemetry(d.telemetry);
      if (d.history?.length) setHistory(d.history);
    } catch {
      // ignore initial poll race
    }
  }, []);

  useEffect(() => {
    apiFetch('/api/settings')
      .then((s) => {
        if (s?.workspaceName) setWorkspaceName(s.workspaceName);
      })
      .catch(() => {});

    loadDashboard();
    apiFetch('/api/telemetry/current')
      .then((d) => {
        if (d.latest) setTelemetry(d.latest);
        if (d.history?.length) setHistory(d.history);
        setConnected(true);
      })
      .catch(() => {});

    // Pure in-process Tauri event stream (zero HTTP / SSE ports)
    let unlisten = null;
    listen('telemetry', (event) => {
      const msg = event.payload;
      if (!msg) return;
      setConnected(true);
      setTelemetry(msg);
      if (msg.point) {
        setHistory((prev) => {
          const next = [...prev, msg.point];
          return next.length > 60 ? next.slice(-60) : next;
        });
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    const dashTimer = setInterval(loadDashboard, 15000);
    return () => {
      if (unlisten) unlisten();
      clearInterval(dashTimer);
    };
  }, [loadDashboard]);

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
      page = <SystemExplorerPage user={LOCAL_USER} telemetry={telemetry} toast={toast} />;
      break;
    case 'cleaner':
      page = <CleanerPage user={LOCAL_USER} telemetry={telemetry} toast={toast} />;
      break;
    case 'models':
      page = <ModelsPage user={LOCAL_USER} onNavigate={setActiveTab} toast={toast} />;
      break;
    case 'graveyard':
      page = <GraveyardPage user={LOCAL_USER} toast={toast} />;
      break;
    case 'telemetry':
      page = <TelemetryPage telemetry={telemetry} history={history} connected={connected} user={LOCAL_USER} toast={toast} />;
      break;
    case 'alerts':
      page = <AlertsPage toast={toast} />;
      break;
    case 'audit':
      page = <AuditPage toast={toast} />;
      break;
    case 'settings':
      page = (
        <SettingsPage
          user={LOCAL_USER}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          onSaved={(s) => {
            if (s.workspaceName) setWorkspaceName(s.workspaceName);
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
        user={LOCAL_USER}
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
