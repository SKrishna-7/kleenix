import { invoke } from '@tauri-apps/api/core';

/**
 * In-process Tauri IPC adapter replacing all HTTP calls.
 * Zero open TCP ports, zero raw path deletions, zero file-content reads.
 */
export async function apiFetch(rawUrl, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const body = options.body && typeof options.body === 'object' ? options.body : {};
  const parsed = new URL(rawUrl, 'tauri://localhost');
  const path = parsed.pathname;
  const q = parsed.searchParams;

  try {
    // Health & app info / settings
    if (path === '/api/health') return await invoke('get_health');
    if (path === '/api/settings' && method === 'GET') return await invoke('get_app_info');
    if (path === '/api/settings' && method === 'PATCH') return await invoke('save_settings', { settings: body });
    if (path === '/api/dashboard') return await invoke('get_dashboard');

    // Telemetry & processes
    if (path === '/api/telemetry/current') return await invoke('get_telemetry_current');
    if (path === '/api/telemetry/process/kill' && method === 'POST') {
      if (body.startTime == null) {
        throw new Error('Missing process start time; refresh process list and retry.');
      }
      return await invoke('kill_user_process', {
        pid: Number(body.pid),
        startTime: Number(body.startTime),
        signal: body.signal || 'TERM',
      });
    }

    // System scanner & explorer (ID-only Trash + preview binding, zero file-content reads)
    if (path === '/api/system/scan' && method === 'POST') {
      return await invoke('system_scan_start', {
        rootPath: body.rootPath || null,
        includeHidden: Boolean(body.includeHidden),
        excludePaths: body.excludePaths || [],
      });
    }
    if (path === '/api/system/scan/status') return await invoke('system_scan_status');
    if (path === '/api/system/scan/cancel' && method === 'POST') return await invoke('system_scan_cancel');
    if (path === '/api/telemetry/gpu/refresh' && method === 'POST') {
      return await invoke('telemetry_refresh_gpu');
    }
    if (path === '/api/system/overview') return await invoke('system_overview');
    if (path === '/api/system/files') {
      return await invoke('system_files', {
        search: q.get('search'),
        category: q.get('category'),
        ext: q.get('ext'),
        minSize: q.get('minSize') ? Number(q.get('minSize')) : null,
        dir: q.get('dir'),
        sort: q.get('sort'),
        order: q.get('order'),
        page: q.get('page') ? Number(q.get('page')) : null,
        limit: q.get('limit') ? Number(q.get('limit')) : null,
      });
    }
    if (path === '/api/system/dir-sizes') return await invoke('system_dir_sizes', { path: q.get('path') });
    if (path === '/api/system/browse') {
      return await invoke('system_browse', {
        path: q.get('path'),
        hidden: q.get('hidden') === 'true',
      });
    }
    if (path === '/api/system/file/trash' && method === 'POST') {
      return await invoke('system_trash_file', {
        id: Number(body.id),
        dryRun: Boolean(body.dryRun),
        previewId: body.previewId || null,
      });
    }
    if (path === '/api/system/duplicates/scan' && method === 'POST') {
      return await invoke('system_duplicates_scan', {
        minBytes: body.minBytes ? Number(body.minBytes) : null,
        maxGroups: body.maxGroups ? Number(body.maxGroups) : null,
      });
    }

    // Junk cleaner (ID-only + preview-bound + cancelable!)
    if (path === '/api/cleaner/last') return await invoke('cleaner_last');
    if (path === '/api/cleaner/status') return await invoke('cleaner_status');
    if (path === '/api/cleaner/cancel' && method === 'POST') return await invoke('cleaner_cancel');
    if (path === '/api/cleaner/scan' && method === 'POST') return await invoke('cleaner_scan');
    if (path === '/api/cleaner/clean' && method === 'POST') {
      return await invoke('cleaner_clean', {
        itemIds: body.itemIds || [],
        dryRun: Boolean(body.dryRun),
        previewId: body.previewId || null,
      });
    }

    // Innovations
    if (path === '/api/innovations/models') return await invoke('models_list');
    if (path === '/api/innovations/model/trash' && method === 'POST') {
      return await invoke('model_trash', {
        id: String(body.id),
        dryRun: Boolean(body.dryRun),
        previewId: body.previewId || null,
      });
    }
    if (path === '/api/innovations/time-machine') return await invoke('time_machine_get');
    if (path === '/api/innovations/time-machine/snapshot' && method === 'POST') {
      return await invoke('time_machine_snapshot');
    }
    if (path === '/api/innovations/graveyard/last') return await invoke('graveyard_last');
    if (path === '/api/innovations/graveyard/scan' && method === 'POST') return await invoke('graveyard_scan');
    if (path === '/api/innovations/graveyard/clean' && method === 'POST') {
      return await invoke('graveyard_clean', {
        artifactIds: body.artifactIds || [],
        dryRun: Boolean(body.dryRun),
        previewId: body.previewId || null,
      });
    }
    if (path === '/api/innovations/boost') {
      return await invoke('boost_candidates', { mode: q.get('mode') || 'ai' });
    }
    if (path === '/api/innovations/boost/run' && method === 'POST') {
      return await invoke('boost_run', { targets: body.targets || [] });
    }
    if (path === '/api/innovations/health') return await invoke('get_health_score');
    if (path === '/api/innovations/search') {
      return await invoke('quick_search', { query: q.get('q') || '' });
    }

    // Local alerts
    if (path === '/api/alerts') return await invoke('alerts_list');
    const ackMatch = path.match(/^\/api\/alerts\/([^/]+)\/ack$/);
    if (ackMatch && method === 'POST') return await invoke('alert_ack', { id: ackMatch[1] });
    const resMatch = path.match(/^\/api\/alerts\/([^/]+)\/resolve$/);
    if (resMatch && method === 'POST') return await invoke('alert_resolve', { id: resMatch[1] });
    if (path === '/api/alert-rules' && method === 'POST') return await invoke('alert_rule_create', { rule: body });
    const ruleMatch = path.match(/^\/api\/alert-rules\/([^/]+)$/);
    if (ruleMatch && method === 'PATCH') {
      return await invoke('alert_rule_toggle', { id: ruleMatch[1], enabled: Boolean(body.enabled) });
    }
    if (ruleMatch && method === 'DELETE') return await invoke('alert_rule_delete', { id: ruleMatch[1] });

    // Local deletion logs
    if (path === '/api/audit') {
      return await invoke('deletion_logs_list', {
        search: q.get('search'),
        limit: q.get('limit') ? Number(q.get('limit')) : null,
      });
    }

    // Optional notify-only update check
    if (path === '/api/app/update') {
      return await invoke('app_check_update', { force: q.get('force') === 'true' });
    }

    // Opt-in anonymous usage ping (off by default)
    if (path === '/api/app/ping' && method === 'GET') {
      return await invoke('usage_ping_status');
    }
    if (path === '/api/app/ping' && method === 'POST') {
      return await invoke('usage_ping_set_enabled', { enabled: Boolean(body.enabled) });
    }

    throw new Error(`Unsupported IPC route: ${method} ${path}`);
  } catch (err) {
    throw new Error(typeof err === 'string' ? err : err?.message || 'Operation failed');
  }
}

export function openExternal(url) {
  return invoke('open_external_url', { url }).catch(() => {});
}

export function formatBytes(bytes, decimals = 1) {
  const num = Number(bytes) || 0;
  if (num === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(num) / Math.log(k)));
  return `${(num / Math.pow(k, i)).toFixed(i === 0 ? 0 : decimals)} ${sizes[i]}`;
}

export function formatRate(bps) {
  const n = Number(bps) || 0;
  if (n < 1024) return `${Math.round(n)} B/s`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB/s`;
  return `${(n / 1024 ** 2).toFixed(2)} MB/s`;
}

export function formatUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const diff = Date.now() - new Date(iso).getTime();
  const s = Math.floor(diff / 1000);
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function formatDateTime(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const el = document.createElement('textarea');
    el.value = text;
    document.body.appendChild(el);
    el.select();
    document.execCommand('copy');
    document.body.removeChild(el);
    return true;
  }
}
