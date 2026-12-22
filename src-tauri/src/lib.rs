use chrono::Utc;
use kleenix_core::config::APP_VERSION;
use kleenix_core::telemetry::kill_process;
use kleenix_core::KleenixEngine;
use rusqlite::params;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;
use uuid::Uuid;

fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
fn get_health() -> Value {
    json!({ "ok": true, "app": "kleenix", "runtime": "rust-ipc", "version": APP_VERSION })
}

#[tauri::command]
fn get_app_info(engine: State<'_, KleenixEngine>) -> Value {
    json!({
        "workspaceName": engine.db.get_setting_string("workspace_name", "My Linux PC"),
        "version": APP_VERSION,
        "telemetryIntervalMs": engine.db.get_setting_i64("telemetry_interval_ms", 3000),
        "storagePath": engine.cfg.data_dir.display().to_string(),
        "logsPath": engine.cfg.logs_dir.display().to_string(),
        "homeDir": engine.cfg.home_dir.display().to_string(),
    })
}

#[tauri::command]
fn save_settings(engine: State<'_, KleenixEngine>, settings: Value) -> Result<Value, String> {
    if let Some(v) = settings.get("workspaceName").and_then(Value::as_str) {
        engine
            .db
            .set_setting("workspace_name", &json!(v.trim()))
            .map_err(err_str)?;
    }
    if let Some(v) = settings.get("telemetryIntervalMs").and_then(Value::as_i64) {
        engine
            .db
            .set_setting("telemetry_interval_ms", &json!(v.clamp(2000, 15000)))
            .map_err(err_str)?;
    }
    Ok(json!({ "ok": true }))
}

#[tauri::command]
async fn get_dashboard(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let eng = engine.inner().clone();
    tokio::task::spawn_blocking(move || {
        let tel = eng.telemetry.latest();
        let history = eng.telemetry.history();
        let active_alerts = query_alerts(&eng, Some("active"), 5);
        let recent_deletions = query_deletion_logs(&eng, "", 8);
        json!({
            "telemetry": tel,
            "history": history,
            "activeAlerts": active_alerts,
            "recentLogs": recent_deletions,
            "recentFiles": [],
            "storage": Value::Null,
            "health": eng.innovations.health_score(),
        })
    })
    .await
    .map_err(err_str)
}

#[tauri::command]
async fn get_telemetry_current(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    if engine.telemetry.latest().is_none() {
        engine.telemetry.poll(true).await;
    }
    Ok(json!({
        "latest": engine.telemetry.latest(),
        "history": engine.telemetry.history(),
    }))
}

#[tauri::command]
async fn telemetry_refresh_gpu(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let latest = engine.telemetry.refresh_gpu_wake().await;
    Ok(json!({
        "latest": latest,
        "history": engine.telemetry.history(),
    }))
}

#[tauri::command]
fn kill_user_process(
    engine: State<'_, KleenixEngine>,
    pid: i32,
    start_time: u64,
    signal: Option<String>,
) -> Result<Value, String> {
    let sig = signal.as_deref().unwrap_or("TERM");
    let res = kill_process(pid, start_time, sig).map_err(err_str)?;
    engine.db.log_deletion(
        "process.signal",
        Some(&pid.to_string()),
        res["command"].as_str().unwrap_or("process"),
        0,
        0,
        res["signal"].as_str().unwrap_or("TERM"),
        "ok",
        None,
    );
    Ok(res)
}

#[tauri::command]
fn boost_candidates(engine: State<'_, KleenixEngine>, mode: Option<String>) -> Value {
    engine
        .innovations
        .boost_candidates(mode.as_deref().unwrap_or("ai"))
}

#[tauri::command]
fn boost_run(engine: State<'_, KleenixEngine>, targets: Vec<Value>) -> Value {
    let mut stopped = Vec::new();
    let mut skipped = Vec::new();
    for t in targets {
        let pid = t.get("pid").and_then(Value::as_i64).unwrap_or(0) as i32;
        let Some(st) = t.get("startTime").and_then(Value::as_u64) else {
            skipped.push(json!({ "pid": pid, "reason": "Missing process start time; refresh list and retry." }));
            continue;
        };
        match kill_process(pid, st, "TERM") {
            Ok(res) => stopped.push(res),
            Err(e) => skipped.push(json!({ "pid": pid, "reason": e.to_string() })),
        }
    }
    engine.db.log_deletion(
        "boost.run",
        None,
        "boost",
        0,
        0,
        "TERM",
        "ok",
        Some(&format!("stopped={}", stopped.len())),
    );
    json!({ "ok": true, "stopped": stopped, "skipped": skipped })
}

#[tauri::command]
fn get_health_score(engine: State<'_, KleenixEngine>) -> Value {
    engine.innovations.health_score()
}

#[tauri::command]
fn quick_search(engine: State<'_, KleenixEngine>, query: String) -> Value {
    engine.innovations.quick_search(&query)
}

// ---------- SYSTEM SCANNER (no file content reading!) ----------
#[tauri::command]
async fn system_scan_start(
    engine: State<'_, KleenixEngine>,
    root_path: Option<String>,
    include_hidden: Option<bool>,
    exclude_paths: Option<Vec<String>>,
) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    let default_root = engine.cfg.home_dir.display().to_string();
    tokio::task::spawn_blocking(move || {
        scanner
            .start_scan(
                root_path.as_deref().unwrap_or(&default_root),
                include_hidden.unwrap_or(false),
                exclude_paths.unwrap_or_default(),
            )
            .map_err(err_str)
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
fn system_scan_status(engine: State<'_, KleenixEngine>) -> Value {
    engine.scanner.status()
}

#[tauri::command]
fn system_scan_cancel(engine: State<'_, KleenixEngine>) -> Value {
    engine.scanner.cancel();
    json!({ "ok": true })
}

#[tauri::command]
async fn system_overview(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    tokio::task::spawn_blocking(move || scanner.overview())
        .await
        .map_err(err_str)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn system_files(
    engine: State<'_, KleenixEngine>,
    search: Option<String>,
    category: Option<String>,
    ext: Option<String>,
    min_size: Option<i64>,
    dir: Option<String>,
    sort: Option<String>,
    order: Option<String>,
    page: Option<i64>,
    limit: Option<i64>,
) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    tokio::task::spawn_blocking(move || {
        scanner.query_files(
            search.as_deref().unwrap_or(""),
            category.as_deref().unwrap_or("all"),
            ext.as_deref().unwrap_or(""),
            min_size.unwrap_or(0),
            dir.as_deref().unwrap_or(""),
            sort.as_deref().unwrap_or("size"),
            order.as_deref().unwrap_or("desc"),
            page.unwrap_or(1),
            limit.unwrap_or(50),
        )
    })
    .await
    .map_err(err_str)
}

#[tauri::command]
async fn system_dir_sizes(
    engine: State<'_, KleenixEngine>,
    path: Option<String>,
) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    tokio::task::spawn_blocking(move || scanner.dir_sizes(path.as_deref()))
        .await
        .map_err(err_str)
}

#[tauri::command]
async fn system_browse(
    engine: State<'_, KleenixEngine>,
    path: Option<String>,
    hidden: Option<bool>,
) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    let home = engine.cfg.home_dir.clone();
    tokio::task::spawn_blocking(move || {
        scanner.browse(path.as_deref(), hidden.unwrap_or(false), &home)
    })
    .await
    .map_err(err_str)?
    .map_err(err_str)
}

#[tauri::command]
fn system_trash_file(
    engine: State<'_, KleenixEngine>,
    id: i64,
    dry_run: Option<bool>,
    preview_id: Option<String>,
) -> Result<Value, String> {
    engine
        .scanner
        .trash_file_by_id(id, dry_run.unwrap_or(false), preview_id.as_deref())
        .map_err(err_str)
}

#[tauri::command]
async fn system_duplicates_scan(
    engine: State<'_, KleenixEngine>,
    min_bytes: Option<i64>,
    max_groups: Option<i64>,
) -> Result<Value, String> {
    let scanner = engine.scanner.clone();
    tokio::task::spawn_blocking(move || {
        scanner.find_duplicates(min_bytes.unwrap_or(1_048_576), max_groups.unwrap_or(25))
    })
    .await
    .map_err(err_str)
}

// ---------- JUNK CLEANER (ID-only + preview-bound!) ----------
#[tauri::command]
fn cleaner_last(engine: State<'_, KleenixEngine>) -> Value {
    engine.cleaner.last_scan().unwrap_or(Value::Null)
}

#[tauri::command]
fn cleaner_status(engine: State<'_, KleenixEngine>) -> Value {
    engine.cleaner.status()
}

#[tauri::command]
fn cleaner_cancel(engine: State<'_, KleenixEngine>) -> Value {
    engine.cleaner.cancel();
    json!({ "ok": true })
}

#[tauri::command]
async fn cleaner_scan(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let cleaner = engine.cleaner.clone();
    let running = engine.telemetry.running_process_names();
    tokio::task::spawn_blocking(move || cleaner.scan(&running))
        .await
        .map_err(err_str)
}

#[tauri::command]
async fn cleaner_clean(
    engine: State<'_, KleenixEngine>,
    item_ids: Vec<String>,
    dry_run: Option<bool>,
    preview_id: Option<String>,
) -> Result<Value, String> {
    let cleaner = engine.cleaner.clone();
    let dry = dry_run.unwrap_or(false);
    tokio::task::spawn_blocking(move || cleaner.clean(&item_ids, dry, preview_id.as_deref()))
        .await
        .map_err(err_str)?
        .map_err(err_str)
}

// ---------- AI MODEL MANAGER ----------
#[tauri::command]
async fn models_list(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let inno = engine.innovations.clone();
    tokio::task::spawn_blocking(move || inno.ai_models_report())
        .await
        .map_err(err_str)
}

#[tauri::command]
fn model_trash(
    engine: State<'_, KleenixEngine>,
    id: String,
    dry_run: Option<bool>,
    preview_id: Option<String>,
) -> Result<Value, String> {
    engine
        .innovations
        .trash_model(&id, dry_run.unwrap_or(false), preview_id.as_deref())
        .map_err(err_str)
}

// ---------- STALE PROJECTS & STORAGE HISTORY ----------
#[tauri::command]
fn time_machine_get(engine: State<'_, KleenixEngine>) -> Value {
    engine.innovations.time_machine_report()
}

#[tauri::command]
fn time_machine_snapshot(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    engine.innovations.record_snapshot().map_err(err_str)
}

#[tauri::command]
fn graveyard_last(engine: State<'_, KleenixEngine>) -> Value {
    engine.innovations.last_graveyard().unwrap_or(Value::Null)
}

#[tauri::command]
async fn graveyard_scan(engine: State<'_, KleenixEngine>) -> Result<Value, String> {
    let inno = engine.innovations.clone();
    tokio::task::spawn_blocking(move || inno.scan_graveyard())
        .await
        .map_err(err_str)
}

#[tauri::command]
async fn graveyard_clean(
    engine: State<'_, KleenixEngine>,
    artifact_ids: Vec<String>,
    dry_run: Option<bool>,
    preview_id: Option<String>,
) -> Result<Value, String> {
    let inno = engine.innovations.clone();
    let dry = dry_run.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        inno.clean_graveyard(&artifact_ids, dry, preview_id.as_deref())
    })
    .await
    .map_err(err_str)?
    .map_err(err_str)
}

// ---------- LOCAL ALERTS (no webhooks) ----------
fn query_alerts(engine: &KleenixEngine, status: Option<&str>, limit: i64) -> Vec<Value> {
    engine
        .db
        .with_conn(|conn| {
            let sql = if status.is_some() {
                "SELECT id, rule_id, severity, title, message, metric, value, threshold, status, triggered_at, resolved_at
                 FROM alerts WHERE status = ? ORDER BY triggered_at DESC LIMIT ?"
            } else {
                "SELECT id, rule_id, severity, title, message, metric, value, threshold, status, triggered_at, resolved_at
                 FROM alerts ORDER BY triggered_at DESC LIMIT ?"
            };
            let mut stmt = conn.prepare(sql)?;
            let map_row = |r: &rusqlite::Row<'_>| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?, "rule_id": r.get::<_, Option<String>>(1)?,
                    "severity": r.get::<_, String>(2)?, "title": r.get::<_, String>(3)?,
                    "message": r.get::<_, String>(4)?, "metric": r.get::<_, Option<String>>(5)?,
                    "value": r.get::<_, Option<f64>>(6)?, "threshold": r.get::<_, Option<f64>>(7)?,
                    "status": r.get::<_, String>(8)?, "triggered_at": r.get::<_, String>(9)?,
                    "resolved_at": r.get::<_, Option<String>>(10)?,
                }))
            };
            let rows = if let Some(st) = status {
                stmt.query_map(params![st, limit], map_row)?.collect::<Result<Vec<_>, _>>()?
            } else {
                stmt.query_map(params![limit], map_row)?.collect::<Result<Vec<_>, _>>()?
            };
            Ok(rows)
        })
        .unwrap_or_default()
}

#[tauri::command]
fn alerts_list(engine: State<'_, KleenixEngine>) -> Value {
    let alerts = query_alerts(&engine, None, 100);
    let rules = engine
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, metric, operator, threshold, severity, enabled, created_at
                 FROM alert_rules ORDER BY created_at DESC",
            )?;
            let r = stmt
                .query_map([], |row| {
                    Ok(json!({
                        "id": row.get::<_, String>(0)?, "name": row.get::<_, String>(1)?,
                        "metric": row.get::<_, String>(2)?, "operator": row.get::<_, String>(3)?,
                        "threshold": row.get::<_, f64>(4)?, "severity": row.get::<_, String>(5)?,
                        "enabled": row.get::<_, i64>(6)? != 0, "created_at": row.get::<_, String>(7)?,
                    }))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(r)
        })
        .unwrap_or_default();
    json!({ "alerts": alerts, "rules": rules })
}

#[tauri::command]
fn alert_ack(engine: State<'_, KleenixEngine>, id: String) -> Result<Value, String> {
    engine
        .db
        .with_conn(|c| {
            c.execute(
                "UPDATE alerts SET status = 'acknowledged' WHERE id = ?",
                params![id],
            )
        })
        .map_err(err_str)?;
    Ok(json!({ "ok": true }))
}

#[tauri::command]
fn alert_resolve(engine: State<'_, KleenixEngine>, id: String) -> Result<Value, String> {
    let now = Utc::now().to_rfc3339();
    engine
        .db
        .with_conn(|c| {
            c.execute(
                "UPDATE alerts SET status = 'resolved', resolved_at = ? WHERE id = ?",
                params![now, id],
            )
        })
        .map_err(err_str)?;
    Ok(json!({ "ok": true }))
}

#[tauri::command]
fn alert_rule_create(engine: State<'_, KleenixEngine>, rule: Value) -> Result<Value, String> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    engine
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO alert_rules (id, name, metric, operator, threshold, severity, enabled, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                params![
                    id,
                    rule["name"].as_str().unwrap_or("Alert Rule"),
                    rule["metric"].as_str().unwrap_or("ram_percent"),
                    rule["operator"].as_str().unwrap_or(">"),
                    rule["threshold"].as_f64().unwrap_or(90.0),
                    rule["severity"].as_str().unwrap_or("warning"),
                    now,
                ],
            )
        })
        .map_err(err_str)?;
    Ok(json!({ "ok": true, "id": id }))
}

#[tauri::command]
fn alert_rule_toggle(
    engine: State<'_, KleenixEngine>,
    id: String,
    enabled: bool,
) -> Result<Value, String> {
    engine
        .db
        .with_conn(|c| {
            c.execute(
                "UPDATE alert_rules SET enabled = ? WHERE id = ?",
                params![i64::from(enabled), id],
            )
        })
        .map_err(err_str)?;
    Ok(json!({ "ok": true }))
}

#[tauri::command]
fn alert_rule_delete(engine: State<'_, KleenixEngine>, id: String) -> Result<Value, String> {
    engine
        .db
        .with_conn(|c| c.execute("DELETE FROM alert_rules WHERE id = ?", params![id]))
        .map_err(err_str)?;
    Ok(json!({ "ok": true }))
}

// ---------- DELETION LOG ----------
fn query_deletion_logs(engine: &KleenixEngine, search: &str, limit: i64) -> Vec<Value> {
    let safe_limit = limit.clamp(1, 500);
    let q = search.trim();
    engine
        .db
        .with_conn(|conn| {
            let map_row = |r: &rusqlite::Row<'_>| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "action": r.get::<_, String>(1)?,
                    "item_id": r.get::<_, Option<String>>(2)?,
                    "path": r.get::<_, String>(3)?,
                    "bytes_expected": r.get::<_, i64>(4)?,
                    "bytes_freed": r.get::<_, i64>(5)?,
                    "mode": r.get::<_, String>(6)?,
                    "result": r.get::<_, String>(7)?,
                    "reason": r.get::<_, Option<String>>(8)?,
                    "created_at": r.get::<_, String>(9)?,
                }))
            };
            if q.is_empty() {
                let mut stmt = conn.prepare(
                    "SELECT id, action, item_id, path, bytes_expected, bytes_freed, mode, result, reason, created_at
                     FROM deletion_logs ORDER BY id DESC LIMIT ?",
                )?;
                let rows = stmt.query_map(params![safe_limit], map_row)?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            } else {
                let like = format!("%{q}%");
                let mut stmt = conn.prepare(
                    "SELECT id, action, item_id, path, bytes_expected, bytes_freed, mode, result, reason, created_at
                     FROM deletion_logs WHERE path LIKE ? OR action LIKE ? OR result LIKE ?
                     ORDER BY id DESC LIMIT ?",
                )?;
                let rows = stmt.query_map(params![like, like, like, safe_limit], map_row)?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            }
        })
        .unwrap_or_default()
}

#[tauri::command]
fn deletion_logs_list(
    engine: State<'_, KleenixEngine>,
    search: Option<String>,
    limit: Option<i64>,
) -> Value {
    json!({ "logs": query_deletion_logs(&engine, search.as_deref().unwrap_or(""), limit.unwrap_or(200)) })
}

// ---------- OPTIONAL READ-ONLY UPDATE CHECK ----------
#[tauri::command]
async fn app_check_update(
    engine: State<'_, KleenixEngine>,
    force: Option<bool>,
) -> Result<Value, String> {
    let info = engine
        .updates
        .check_for_app_update(force.unwrap_or(false))
        .await;
    serde_json::to_value(info).map_err(err_str)
}

#[tauri::command]
fn usage_ping_status(engine: State<'_, KleenixEngine>) -> Value {
    engine.ping.status()
}

#[tauri::command]
fn usage_ping_set_enabled(
    engine: State<'_, KleenixEngine>,
    enabled: bool,
) -> Result<Value, String> {
    let status = engine.ping.set_enabled(enabled).map_err(err_str)?;
    if enabled {
        let ping_svc = engine.ping.clone();
        tauri::async_runtime::spawn(async move {
            let _ = ping_svc.maybe_send().await;
        });
    }
    Ok(status)
}

pub fn is_safe_external_url(url: &str) -> bool {
    if url.is_empty() || url.len() > 2048 {
        return false;
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    true
}

#[tauri::command]
fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
    if !is_safe_external_url(&url) {
        return Err("Only valid https:// links can be opened externally.".to_string());
    }
    app.opener().open_url(&url, None::<&str>).map_err(err_str)
}

fn install_panic_hook() {
    let logs_dir = kleenix_core::config::AppConfig::load().logs_dir;
    let panic_path = logs_dir.join("kleenix-panic.log");
    std::panic::set_hook(Box::new(move |info| {
        let ts = Utc::now().to_rfc3339();
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let bt = std::backtrace::Backtrace::force_capture();
        let entry = format!("[{ts}] PANIC at {loc}: {msg}\n{bt}\n---\n");
        eprintln!("{entry}");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(&panic_path) {
            kleenix_core::config::set_private_file_perms(&panic_path);
            use std::io::Write;
            let _ = f.write_all(entry.as_bytes());
            let _ = f.flush();
        }
    }));
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    install_panic_hook();

    let engine = match KleenixEngine::bootstrap() {
        Ok(e) => e,
        Err(err) => {
            eprintln!("Failed to initialize Kleenix engine: {err}");
            return;
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Failed to start async runtime: {err}");
            return;
        }
    };

    let tel_for_start = engine.telemetry.clone();
    let interval_ms = engine
        .db
        .get_setting_i64("telemetry_interval_ms", 3000)
        .max(2000) as u64;
    let updates_for_check = engine.updates.clone();
    let ping_for_start = engine.ping.clone();
    let engine_state = engine.clone();
    let _rt_handle = rt.handle().clone();

    let builder = tauri::Builder::default()
        .manage(engine_state)
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            get_health,
            get_app_info,
            save_settings,
            get_dashboard,
            get_telemetry_current,
            telemetry_refresh_gpu,
            kill_user_process,
            boost_candidates,
            boost_run,
            get_health_score,
            quick_search,
            system_scan_start,
            system_scan_status,
            system_scan_cancel,
            system_overview,
            system_files,
            system_dir_sizes,
            system_browse,
            system_trash_file,
            system_duplicates_scan,
            cleaner_last,
            cleaner_status,
            cleaner_cancel,
            cleaner_scan,
            cleaner_clean,
            models_list,
            model_trash,
            time_machine_get,
            time_machine_snapshot,
            graveyard_last,
            graveyard_scan,
            graveyard_clean,
            alerts_list,
            alert_ack,
            alert_resolve,
            alert_rule_create,
            alert_rule_toggle,
            alert_rule_delete,
            deletion_logs_list,
            app_check_update,
            usage_ping_status,
            usage_ping_set_enabled,
            open_external_url,
        ])
        .setup(move |app| {
            // Start telemetry polling on the shared Tokio runtime
            let tel_rx_app = app.handle().clone();
            let mut rx = tel_for_start.subscribe();
            rt.spawn(async move {
                tel_for_start.start(interval_ms);
                while let Ok(payload) = rx.recv().await {
                    let _ = tel_rx_app.emit("telemetry", payload);
                }
            });

            // Optional startup check for newer release (notify-only, silent on failure)
            let notify_app = app.handle().clone();
            rt.spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                let info = updates_for_check.check_for_app_update(false).await;
                if info.update_available {
                    let mut body = format!("Version {} is ready to download.", info.latest_version);
                    if let Some(n) = info.notes {
                        let short: String = n.chars().take(120).collect();
                        body.push(' ');
                        body.push_str(&short);
                    }
                    let _ = notify_app
                        .notification()
                        .builder()
                        .title(format!("Kleenix v{} Available", info.latest_version))
                        .body(body)
                        .show();
                }
            });

            // Opt-in anonymous daily usage ping (off by default, no-op if endpoint is empty)
            rt.spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                let _ = ping_for_start.maybe_send().await;
            });

            // Ensure telemetry background loop stops cleanly on window close
            if let Some(win) = app.get_webview_window("main") {
                win.set_title("Kleenix — Linux Storage & Telemetry").ok();
            }

            // Leak runtime safely for the process lifetime so background tasks remain valid
            let _ = Box::leak(Box::new(rt));
            Ok(())
        });

    if let Err(err) = builder.run(tauri::generate_context!()) {
        eprintln!("Kleenix exited with error: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::is_safe_external_url;

    #[test]
    fn validates_https_external_urls() {
        assert!(is_safe_external_url(
            "https://github.com/SKrishna-7/kleenix"
        ));
        assert!(!is_safe_external_url("http://example.com"));
        assert!(!is_safe_external_url("javascript:alert(1)"));
        assert!(!is_safe_external_url("file:///etc/passwd"));
        assert!(!is_safe_external_url("https://user:pass@example.com"));
        assert!(!is_safe_external_url("https://example.com/bad\npath"));
        assert!(!is_safe_external_url(&format!(
            "https://example.com/{}",
            "a".repeat(2050)
        )));
    }
}
