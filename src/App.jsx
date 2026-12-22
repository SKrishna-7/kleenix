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
import SplashScreen from './components/SplashScreen.jsx';
import { apiFetch } from './lib/api.js';

const INITIAL_BOOT_STEPS = [
  { id: 'settings', title: 'Workspace preferences', label: 'Loading preferences...', status: 'pending' },
  { id: 'telemetry', title: 'Hardware sensors', label: 'Reading CPU, RAM, GPU & disk sensors...', status: 'pending' },
  { id: 'dashboard', title: 'Storage summary & alerts', label: 'Loading storage summary & alerts...', status: 'pending' },
  { id: 'stream', title: 'Live telemetry stream', label: 'Connecting live telemetry stream...', status: 'pending' },
];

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

  const [bootSteps, setBootSteps] = useState(INITIAL_BOOT_STEPS);
  const [splashVisible, setSplashVisible] = useState(true);
  const [splashMounted, setSplashMounted] = useState(true);
  const [wakingGpu, setWakingGpu] = useState(false);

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

  const handleWakeGpu = useCallback(async () => {
    setWakingGpu(true);
    try {
      const res = await apiFetch('/api/telemetry/gpu/refresh', { method: 'POST' });
      if (res?.latest) setTelemetry(res.latest);
      if (res?.history?.length) setHistory(res.history);
      toast('Checked GPU status and updated model/VRAM specs');
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      setWakingGpu(false);
    }
  }, [toast]);

  const loadDashboard = useCallback(async () => {
    try {
      const d = await apiFetch('/api/dashboard');
      setDashboard(d);
      if (d.telemetry) setTelemetry(d.telemetry);
      if (d.history?.length) setHistory(d.history);
      return true;
    } catch {
      // ignore initial poll race
      return false;
    }
  }, []);

  useEffect(() => {
    let active = true;
    let fadeTimer = null;
    let safetyTimer = null;
    let unlisten = null;
    let finished = false;

    const markStep = (id, status) => {
      if (!active) return;
      setBootSteps((prev) => prev.map((s) => (s.id === id ? { ...s, status } : s)));
    };

    const finishBoot = () => {
      if (!active || finished) return;
      finished = true;
      if (safetyTimer) clearTimeout(safetyTimer);
      setBootSteps((prev) =>
        prev.map((s) => (s.status === 'pending' ? { ...s, status: 'skipped' } : s))
      );
      // Wait one brief frame so users can see the completed checklist, then fade out.
      fadeTimer = setTimeout(() => {
        if (!active) return;
        setSplashVisible(false);
        fadeTimer = setTimeout(() => {
          if (active) setSplashMounted(false);
        }, 320);
      }, 220);
    };

    // Never trap the user on the load screen if a startup probe stalls or errors.
    safetyTimer = setTimeout(finishBoot, 4500);

    const pSettings = apiFetch('/api/settings')
      .then((s) => {
        if (s?.workspaceName) setWorkspaceName(s.workspaceName);
        markStep('settings', 'done');
      })
      .catch(() => markStep('settings', 'skipped'));

    const pDashboard = loadDashboard().then((ok) => {
      markStep('dashboard', ok ? 'done' : 'skipped');
    });

    const pTelemetry = apiFetch('/api/telemetry/current')
      .then((d) => {
        if (d.latest) setTelemetry(d.latest);
        if (d.history?.length) setHistory(d.history);
        setConnected(true);
        markStep('telemetry', 'done');
      })
      .catch(() => markStep('telemetry', 'skipped'));

    // Pure in-process Tauri event stream (zero HTTP / SSE ports)
    const pStream = listen('telemetry', (event) => {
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
        if (!active) {
          fn();
        } else {
          unlisten = fn;
        }
        markStep('stream', 'done');
      })
      .catch(() => markStep('stream', 'skipped'));

    Promise.allSettled([pSettings, pDashboard, pTelemetry, pStream]).then(finishBoot);

    const dashTimer = setInterval(loadDashboard, 15000);
    return () => {
      active = false;
      if (unlisten) unlisten();
      if (fadeTimer) clearTimeout(fadeTimer);
      if (safetyTimer) clearTimeout(safetyTimer);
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
          onWakeGpu={handleWakeGpu}
          wakingGpu={wakingGpu}
        />
      );
      break;
    case 'system':
      page = <SystemExplorerPage telemetry={telemetry} toast={toast} />;
      break;
    case 'cleaner':
      page = <CleanerPage telemetry={telemetry} toast={toast} />;
      break;
    case 'models':
      page = <ModelsPage onNavigate={setActiveTab} toast={toast} />;
      break;
    case 'graveyard':
      page = <GraveyardPage toast={toast} />;
      break;
    case 'telemetry':
      page = (
        <TelemetryPage
          telemetry={telemetry}
          history={history}
          connected={connected}
          toast={toast}
          onWakeGpu={handleWakeGpu}
          wakingGpu={wakingGpu}
        />
      );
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
      {splashMounted && <SplashScreen steps={bootSteps} visible={splashVisible} />}
    </>
  );
}
