use crate::db::Database;
use crate::error::AppResult;
use crate::process::{
    is_protected_process, read_process_start_time, run_cmd_with_timeout, signal_process_safe,
};
use chrono::{Local, Utc};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::System;
use tokio::sync::broadcast;
use uuid::Uuid;

struct PrevCpu {
    entries: Vec<(String, u64, u64)>,
}

struct PrevDisk {
    ts: f64,
    read_sectors: u64,
    write_sectors: u64,
    reads: u64,
    writes: u64,
}

struct PrevNet {
    ts: f64,
    rx: u64,
    tx: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct CachedGpuSpec {
    name: String,
    memory_total_mb: Option<u64>,
    driver_version: Option<String>,
}

const GPU_SPECS_SETTING_KEY: &str = "gpu_cached_specs";

struct TelemetryState {
    latest: Option<Value>,
    history: Vec<Value>,
    prev_cpu: Option<PrevCpu>,
    prev_disk: Option<PrevDisk>,
    prev_net: Option<PrevNet>,
    last_persist_ms: i64,
    last_slow_poll: Option<Instant>,
    last_gpu_proc_poll: Option<Instant>,
    cached_disks: Vec<Value>,
    cached_block_devices: Vec<Value>,
    cached_processes: Vec<Value>,
    cached_gpu_procs: Vec<Value>,
    cached_gpu_specs: HashMap<String, CachedGpuSpec>,
}

#[derive(Clone)]
pub struct TelemetryService {
    db: Database,
    state: Arc<Mutex<TelemetryState>>,
    tx: broadcast::Sender<Value>,
}

const MAX_HISTORY: usize = 120;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn time_label() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

impl TelemetryService {
    pub fn new(db: Database) -> Self {
        let (tx, _rx) = broadcast::channel(32);
        let mut history = Vec::new();
        if let Ok(rows) = db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT ts, ram_percent, ram_used_bytes, cpu_percent, gpu_percent, gpu_vram_percent,
                        gpu_temp, disk_percent, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps
                 FROM metrics_history ORDER BY ts DESC LIMIT 60",
            )?;
            let mapped = stmt.query_map([], |r| {
                let ts: i64 = r.get(0)?;
                let ram_used: f64 = r.get::<_, Option<f64>>(2)?.unwrap_or(0.0);
                let dr: f64 = r.get::<_, Option<f64>>(8)?.unwrap_or(0.0);
                let dw: f64 = r.get::<_, Option<f64>>(9)?.unwrap_or(0.0);
                let rx: f64 = r.get::<_, Option<f64>>(10)?.unwrap_or(0.0);
                let tx: f64 = r.get::<_, Option<f64>>(11)?.unwrap_or(0.0);
                Ok(json!({
                    "ts": ts,
                    "label": chrono::DateTime::<Utc>::from_timestamp_millis(ts)
                        .map(|d| d.with_timezone(&Local).format("%H:%M:%S").to_string())
                        .unwrap_or_default(),
                    "ramPercent": r.get::<_, Option<f64>>(1)?.unwrap_or(0.0),
                    "ramUsedGB": round2(ram_used / 1_073_741_824.0),
                    "cpuPercent": r.get::<_, Option<f64>>(3)?.unwrap_or(0.0),
                    "gpuPercent": r.get::<_, Option<f64>>(4)?,
                    "gpuVramPercent": r.get::<_, Option<f64>>(5)?,
                    "gpuTemp": r.get::<_, Option<f64>>(6)?,
                    "diskPercent": r.get::<_, Option<f64>>(7)?.unwrap_or(0.0),
                    "diskReadMBs": round2(dr / 1_048_576.0),
                    "diskWriteMBs": round2(dw / 1_048_576.0),
                    "netRxKBs": round1(rx / 1024.0),
                    "netTxKBs": round1(tx / 1024.0),
                }))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()
        }) {
            history = rows;
            history.reverse();
        }

        let cached_gpu_specs: HashMap<String, CachedGpuSpec> = db
            .get_setting(GPU_SPECS_SETTING_KEY)
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        Self {
            db,
            state: Arc::new(Mutex::new(TelemetryState {
                latest: None,
                history,
                prev_cpu: None,
                prev_disk: None,
                prev_net: None,
                last_persist_ms: 0,
                last_slow_poll: None,
                last_gpu_proc_poll: None,
                cached_disks: Vec::new(),
                cached_block_devices: Vec::new(),
                cached_processes: Vec::new(),
                cached_gpu_procs: Vec::new(),
                cached_gpu_specs,
            })),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }

    pub fn latest(&self) -> Option<Value> {
        self.state.lock().ok().and_then(|s| s.latest.clone())
    }

    pub fn history(&self) -> Vec<Value> {
        self.state
            .lock()
            .map(|s| s.history.clone())
            .unwrap_or_default()
    }

    pub fn running_process_names(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        if let Ok(ents) = fs::read_dir("/proc") {
            for ent in ents.flatten() {
                let fname = ent.file_name();
                if fname.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(comm) = fs::read_to_string(ent.path().join("comm")) {
                        let c = comm.trim().to_lowercase();
                        if !c.is_empty() {
                            names.insert(c);
                        }
                    }
                }
            }
        }
        names
    }

    pub fn start(&self, interval_ms: u64) {
        let svc = self.clone();
        tokio::spawn(async move {
            svc.poll(true).await;
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms.max(2000)));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if svc.tx.receiver_count() > 0 {
                    svc.poll(false).await;
                }
            }
        });
    }

    pub async fn poll(&self, force: bool) {
        let svc = self.clone();
        let _ = tokio::task::spawn_blocking(move || {
            svc.poll_sync(force, false);
        })
        .await;
    }

    /// Explicitly wakes/checks suspended GPUs once when triggered by the user.
    /// Background polling remains suspend-safe and never invokes `nvidia-smi` on sleeping GPUs.
    pub async fn refresh_gpu_wake(&self) -> Option<Value> {
        let svc = self.clone();
        let _ = tokio::task::spawn_blocking(move || {
            svc.poll_sync(true, true);
        })
        .await;
        self.latest()
    }

    fn poll_sync(&self, force: bool, allow_wake: bool) {
        let (need_slow, need_gpu_procs, prev_gpu_procs, prev_specs, prev_cpu, prev_disk, prev_net) = {
            let Ok(s) = self.state.lock() else { return };
            if !force && s.latest.is_some() && self.tx.receiver_count() == 0 {
                return;
            }
            let slow = s
                .last_slow_poll
                .is_none_or(|t| t.elapsed() > Duration::from_secs(12))
                || s.cached_disks.is_empty();
            let gproc = allow_wake
                || s.last_gpu_proc_poll
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(10));
            (
                slow,
                gproc,
                s.cached_gpu_procs.clone(),
                s.cached_gpu_specs.clone(),
                s.prev_cpu.as_ref().map(|p| p.entries.clone()),
                s.prev_disk
                    .as_ref()
                    .map(|d| (d.ts, d.read_sectors, d.write_sectors, d.reads, d.writes)),
                s.prev_net.as_ref().map(|n| (n.ts, n.rx, n.tx)),
            )
        };

        let ram = read_mem_info();
        let (cpu, new_prev_cpu) = read_cpu_stats(prev_cpu.as_deref());
        let (disk_io, new_prev_disk) = read_disk_io(prev_disk);
        let (net_io, new_prev_net) = read_net_io(prev_net);
        let (gpu, updated_gpu_procs, updated_specs) =
            read_gpu_metrics(need_gpu_procs, prev_gpu_procs, allow_wake, &prev_specs);
        if updated_specs != prev_specs {
            if let Ok(val) = serde_json::to_value(&updated_specs) {
                if let Err(err) = self.db.set_setting(GPU_SPECS_SETTING_KEY, &val) {
                    tracing::warn!(error = %err, "failed to persist cached GPU specs");
                }
            }
        }
        let slow_data = if need_slow {
            Some((read_disks(), read_block_devices(), read_processes()))
        } else {
            None
        };

        let ts = now_ms();
        let (snapshot, point, should_persist) = {
            let Ok(mut s) = self.state.lock() else { return };
            s.cached_gpu_specs = updated_specs;
            s.prev_cpu = Some(PrevCpu {
                entries: new_prev_cpu,
            });
            s.prev_disk = Some(new_prev_disk);
            s.prev_net = Some(new_prev_net);
            if need_gpu_procs {
                s.cached_gpu_procs = updated_gpu_procs;
                s.last_gpu_proc_poll = Some(Instant::now());
            }
            if let Some((disks, blocks, procs)) = slow_data {
                s.cached_disks = disks;
                s.cached_block_devices = blocks;
                s.cached_processes = procs;
                s.last_slow_poll = Some(Instant::now());
            }

            let root_mount = s
                .cached_disks
                .iter()
                .find(|m| m.get("mount").and_then(Value::as_str) == Some("/"))
                .or_else(|| s.cached_disks.first())
                .cloned()
                .unwrap_or_else(|| {
                    json!({ "totalBytes": 0, "usedBytes": 0, "availBytes": 0, "percent": 0.0, "mount": "/" })
                });

            let primary_gpu = select_primary_gpu(&gpu);

            let snapshot = json!({
                "ts": ts,
                "system": {
                    "hostname": System::host_name().unwrap_or_else(|| "linux".to_string()),
                    "platform": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "kernel": System::kernel_version().unwrap_or_default(),
                    "uptimeSec": System::uptime(),
                },
                "ram": ram,
                "cpu": cpu,
                "gpu": gpu,
                "storage": {
                    "root": root_mount,
                    "mounts": s.cached_disks,
                    "blockDevices": s.cached_block_devices,
                    "io": disk_io,
                },
                "network": net_io,
                "processes": s.cached_processes,
            });

            let ram_pct = snapshot
                .pointer("/ram/percent")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let ram_used = snapshot
                .pointer("/ram/usedBytes")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let cpu_pct = snapshot
                .pointer("/cpu/percent")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let gpu_pct = primary_gpu
                .and_then(|g| g.get("utilizationPercent"))
                .and_then(Value::as_f64);
            let gpu_vram_pct = primary_gpu
                .and_then(|g| g.get("memoryPercent"))
                .and_then(Value::as_f64);
            let gpu_temp = primary_gpu
                .and_then(|g| g.get("temperatureC"))
                .and_then(Value::as_f64);
            let disk_pct = root_mount
                .get("percent")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let dr = snapshot
                .pointer("/storage/io/readBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let dw = snapshot
                .pointer("/storage/io/writeBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let rx = snapshot
                .pointer("/network/rxBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let tx = snapshot
                .pointer("/network/txBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);

            let point = json!({
                "ts": ts,
                "label": time_label(),
                "ramPercent": ram_pct,
                "ramUsedGB": round2(ram_used / 1_073_741_824.0),
                "cpuPercent": cpu_pct,
                "gpuPercent": gpu_pct,
                "gpuVramPercent": gpu_vram_pct,
                "gpuTemp": gpu_temp,
                "diskPercent": disk_pct,
                "diskReadMBs": round2(dr / 1_048_576.0),
                "diskWriteMBs": round2(dw / 1_048_576.0),
                "netRxKBs": round1(rx / 1024.0),
                "netTxKBs": round1(tx / 1024.0),
            });

            s.latest = Some(snapshot.clone());
            s.history.push(point.clone());
            if s.history.len() > MAX_HISTORY {
                let overflow = s.history.len() - MAX_HISTORY;
                s.history.drain(0..overflow);
            }
            let persist = ts - s.last_persist_ms >= 15_000;
            if persist {
                s.last_persist_ms = ts;
            }
            (snapshot, point, persist)
        };

        if should_persist {
            let ram_pct = point["ramPercent"].as_f64().unwrap_or(0.0);
            let ram_used = snapshot
                .pointer("/ram/usedBytes")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let cpu_pct = point["cpuPercent"].as_f64().unwrap_or(0.0);
            let gpu_pct = point["gpuPercent"].as_f64();
            let gpu_vram = point["gpuVramPercent"].as_f64();
            let gpu_temp = point["gpuTemp"].as_f64();
            let disk_pct = point["diskPercent"].as_f64().unwrap_or(0.0);
            let dr = snapshot
                .pointer("/storage/io/readBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let dw = snapshot
                .pointer("/storage/io/writeBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let rx = snapshot
                .pointer("/network/rxBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let tx = snapshot
                .pointer("/network/txBps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);

            if let Err(err) = self.db.with_conn(|conn| {
                conn.execute(
                    "INSERT INTO metrics_history (ts, ram_percent, ram_used_bytes, cpu_percent, gpu_percent, gpu_vram_percent, gpu_temp, disk_percent, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rusqlite::params![ts, ram_pct, ram_used, cpu_pct, gpu_pct, gpu_vram, gpu_temp, disk_pct, dr, dw, rx, tx],
                )?;
                conn.execute("DELETE FROM metrics_history WHERE ts < ?", rusqlite::params![ts - 24 * 60 * 60 * 1000])?;
                Ok(())
            }) {
                tracing::warn!(error = %err, "failed to persist telemetry metrics snapshot");
            }
        }

        self.evaluate_alerts(&snapshot);

        let mut payload = snapshot;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("point".to_string(), point);
        }
        let _ = self.tx.send(payload);
    }

    fn evaluate_alerts(&self, snapshot: &Value) {
        let Ok(rules) = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, metric, operator, threshold, severity FROM alert_rules WHERE enabled = 1",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, f64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        }) else {
            return;
        };

        let mut values = HashMap::from([
            (
                "ram_percent",
                snapshot
                    .pointer("/ram/percent")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
            (
                "cpu_percent",
                snapshot
                    .pointer("/cpu/percent")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
            (
                "disk_percent",
                snapshot
                    .pointer("/storage/root/percent")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
        ]);
        if let Some(primary_gpu) = snapshot.get("gpu").and_then(select_primary_gpu) {
            if let Some(v) = primary_gpu
                .get("utilizationPercent")
                .and_then(Value::as_f64)
            {
                values.insert("gpu_percent", v);
            }
            if let Some(v) = primary_gpu.get("memoryPercent").and_then(Value::as_f64) {
                values.insert("gpu_vram_percent", v);
            }
            if let Some(v) = primary_gpu.get("temperatureC").and_then(Value::as_f64) {
                values.insert("gpu_temp", v);
            }
        }

        let now = Utc::now().to_rfc3339();
        for (rule_id, name, metric, op, threshold, severity) in rules {
            let Some(&val) = values.get(metric.as_str()) else {
                continue;
            };
            let breached = if op == "<" {
                val < threshold
            } else {
                val > threshold
            };
            let active_id: Option<String> = self
                .db
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT id FROM alerts WHERE rule_id = ? AND status IN ('active', 'acknowledged') LIMIT 1",
                    )?;
                    let mut rows = stmt.query([&rule_id])?;
                    if let Some(row) = rows.next()? {
                        Ok(Some(row.get::<_, String>(0)?))
                    } else {
                        Ok(None)
                    }
                })
                .ok()
                .flatten();

            if breached && active_id.is_none() {
                let id = Uuid::new_v4().to_string();
                let msg = format!(
                    "{} is {} (threshold {} {})",
                    metric.replace('_', " "),
                    val,
                    op,
                    threshold
                );
                if let Err(err) = self.db.with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO alerts (id, rule_id, severity, title, message, metric, value, threshold, status, triggered_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)",
                        rusqlite::params![id, rule_id, severity, name, msg, metric, val, threshold, now],
                    )
                }) {
                    tracing::warn!(error = %err, rule_id = %rule_id, "failed to insert local alert");
                }
            } else if !breached {
                if let Some(aid) = active_id {
                    if let Err(err) = self.db.with_conn(|conn| {
                        conn.execute(
                            "UPDATE alerts SET status = 'resolved', resolved_at = ? WHERE id = ?",
                            rusqlite::params![now, aid],
                        )
                    }) {
                        tracing::warn!(error = %err, alert_id = %aid, "failed to resolve local alert");
                    }
                }
            }
        }
    }
}

pub fn kill_process(pid: i32, expected_start_time: u64, sig: &str) -> AppResult<Value> {
    let (comm, label) = signal_process_safe(pid, expected_start_time, sig)?;
    tracing::info!(pid = pid, command = %comm, signal = label, "process signalled");
    Ok(json!({
        "ok": true,
        "pid": pid,
        "command": comm,
        "signal": label,
    }))
}

fn read_mem_info() -> Value {
    let mut map: HashMap<String, u64> = HashMap::new();
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some((k, rest)) = line.split_once(':') {
                if let Some(num) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    map.insert(k.trim().to_string(), num * 1024);
                }
            }
        }
    }
    let total = *map.get("MemTotal").unwrap_or(&0);
    let free = *map.get("MemFree").unwrap_or(&0);
    let avail = *map.get("MemAvailable").unwrap_or(&free);
    let buffers = *map.get("Buffers").unwrap_or(&0);
    let cached = *map.get("Cached").unwrap_or(&0) + *map.get("SReclaimable").unwrap_or(&0);
    let used = total.saturating_sub(avail);
    let swap_total = *map.get("SwapTotal").unwrap_or(&0);
    let swap_free = *map.get("SwapFree").unwrap_or(&0);
    let swap_used = swap_total.saturating_sub(swap_free);
    let pct = if total > 0 {
        round1((used as f64 / total as f64) * 100.0)
    } else {
        0.0
    };
    let swap_pct = if swap_total > 0 {
        round1((swap_used as f64 / swap_total as f64) * 100.0)
    } else {
        0.0
    };
    json!({
        "totalBytes": total, "usedBytes": used, "availableBytes": avail, "freeBytes": free,
        "buffersBytes": buffers, "cachedBytes": cached, "percent": pct,
        "swapTotalBytes": swap_total, "swapUsedBytes": swap_used, "swapPercent": swap_pct,
    })
}

fn read_cpu_stats(prev: Option<&[(String, u64, u64)]>) -> (Value, Vec<(String, u64, u64)>) {
    let mut cur = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/stat") {
        for line in text.lines() {
            if !line.starts_with("cpu") {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else { continue };
            if name != "cpu" && !name[3..].chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
            let idle = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
            let total: u64 = nums.iter().sum();
            cur.push((name.to_string(), idle, total));
        }
    }

    let mut overall = 0.0;
    let mut cores = Vec::new();
    if let Some(p) = prev {
        if p.len() == cur.len() {
            for ((name, idle, total), (_, pidle, ptotal)) in cur.iter().zip(p.iter()) {
                let dt = total.saturating_sub(*ptotal) as f64;
                let di = idle.saturating_sub(*pidle) as f64;
                let pct = if dt > 0.0 {
                    round1((((dt - di) / dt) * 100.0).clamp(0.0, 100.0))
                } else {
                    0.0
                };
                if name == "cpu" {
                    overall = pct;
                } else {
                    cores.push(json!({ "core": name, "percent": pct }));
                }
            }
        }
    } else {
        for (name, _, _) in &cur {
            if name != "cpu" {
                cores.push(json!({ "core": name, "percent": 0.0 }));
            }
        }
    }

    let model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
        })
        .unwrap_or_else(|| "Linux CPU".to_string());
    let load = System::load_average();
    let core_count = cores.len().max(1);
    (
        json!({ "percent": overall, "model": model, "coreCount": core_count, "cores": cores, "loadAvg": [round2(load.one), round2(load.five), round2(load.fifteen)] }),
        cur,
    )
}

fn is_whole_disk_name(dev: &str) -> bool {
    if let Some(rest) = dev.strip_prefix("nvme") {
        if let Some((a, b)) = rest.split_once('n') {
            return !a.is_empty()
                && !b.is_empty()
                && a.chars().all(|c| c.is_ascii_digit())
                && b.chars().all(|c| c.is_ascii_digit());
        }
        return false;
    }
    for prefix in ["sd", "vd", "hd"] {
        if let Some(rest) = dev.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
        }
    }
    false
}

fn read_disk_io(prev: Option<(f64, u64, u64, u64, u64)>) -> (Value, PrevDisk) {
    let now = now_ms() as f64 / 1000.0;
    let (mut rs, mut ws, mut r, mut w) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(text) = fs::read_to_string("/proc/diskstats") {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 14 || !is_whole_disk_name(parts[2]) {
                continue;
            }
            r += parts[3].parse::<u64>().unwrap_or(0);
            rs += parts[5].parse::<u64>().unwrap_or(0);
            w += parts[7].parse::<u64>().unwrap_or(0);
            ws += parts[9].parse::<u64>().unwrap_or(0);
        }
    }
    let (mut rbps, mut wbps, mut riops, mut wiops) = (0.0, 0.0, 0.0, 0.0);
    if let Some((pts, prs, pws, pr, pw)) = prev {
        let dt = (now - pts).max(0.2);
        rbps = (rs.saturating_sub(prs) * 512) as f64 / dt;
        wbps = (ws.saturating_sub(pws) * 512) as f64 / dt;
        riops = r.saturating_sub(pr) as f64 / dt;
        wiops = w.saturating_sub(pw) as f64 / dt;
    }
    (
        json!({ "readBps": rbps.round() as u64, "writeBps": wbps.round() as u64, "readIops": riops.round() as u64, "writeIops": wiops.round() as u64 }),
        PrevDisk {
            ts: now,
            read_sectors: rs,
            write_sectors: ws,
            reads: r,
            writes: w,
        },
    )
}

fn read_net_io(prev: Option<(f64, u64, u64)>) -> (Value, PrevNet) {
    let now = now_ms() as f64 / 1000.0;
    let (mut rx, mut tx) = (0u64, 0u64);
    let mut interfaces = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/dev") {
        for line in text.lines().skip(2) {
            let Some((name_raw, rest)) = line.split_once(':') else {
                continue;
            };
            let name = name_raw.trim();
            if name == "lo"
                || name.starts_with("docker")
                || name.starts_with("br-")
                || name.starts_with("veth")
            {
                continue;
            }
            let cols: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|p| p.parse().ok())
                .collect();
            let irx = cols.first().copied().unwrap_or(0);
            let itx = cols.get(8).copied().unwrap_or(0);
            rx += irx;
            tx += itx;
            interfaces.push(json!({ "name": name, "rxTotalBytes": irx, "txTotalBytes": itx }));
        }
    }
    let (mut rxb, mut txb) = (0.0, 0.0);
    if let Some((pts, prx, ptx)) = prev {
        let dt = (now - pts).max(0.2);
        rxb = rx.saturating_sub(prx) as f64 / dt;
        txb = tx.saturating_sub(ptx) as f64 / dt;
    }
    (
        json!({ "rxBps": rxb.round() as u64, "txBps": txb.round() as u64, "interfaces": interfaces }),
        PrevNet { ts: now, rx, tx },
    )
}

fn parse_opt_f64(s: Option<&&str>) -> Option<f64> {
    s.and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite())
}

#[derive(Clone, Debug, PartialEq)]
struct NvidiaGpuInfo {
    pci_bus_id: String,
    name: Option<String>,
    utilization_percent: Option<f64>,
    memory_util_percent: Option<f64>,
    memory_used_mb: Option<u64>,
    memory_total_mb: Option<u64>,
    memory_percent: Option<f64>,
    temperature_c: Option<f64>,
    power_draw_w: Option<f64>,
    power_limit_w: Option<f64>,
    clock_mhz: Option<f64>,
    fan_percent: Option<f64>,
    driver_version: Option<String>,
}

#[derive(Clone, Debug)]
struct DrmCard {
    index: u32,
    card_name: String,
    card_path: std::path::PathBuf,
    dev_path: std::path::PathBuf,
    vendor: &'static str,
    device_id: Option<String>,
    product_name: Option<String>,
    driver: Option<String>,
    pci_address: Option<String>,
    runtime_status: Option<String>,
    suspended: bool,
}

fn read_trimmed(path: &std::path::Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_uevent_value(dev_path: &std::path::Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(dev_path.join("uevent")).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Normalizes PCI bus IDs so `nvidia-smi` (`00000000:01:00.0`) and sysfs (`0000:01:00.0`)
/// compare equal.
fn normalize_pci_bus_id(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let (domain_part, rest) = lower.split_once(':')?;
    let mut parts = rest.split(':');
    let bus = parts.next()?;
    let dev_fn = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let (dev, func) = dev_fn.split_once('.')?;
    let domain_num = u32::from_str_radix(domain_part, 16).ok()?;
    let bus_num = u8::from_str_radix(bus, 16).ok()?;
    let dev_num = u8::from_str_radix(dev, 16).ok()?;
    let func_num = u8::from_str_radix(func, 16).ok()?;
    Some(format!(
        "{domain_num:04x}:{bus_num:02x}:{dev_num:02x}.{func_num:x}"
    ))
}

fn parse_card_index(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("card")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}

fn vendor_from_hex(hex: Option<&str>) -> &'static str {
    match hex.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("0x10de") => "NVIDIA",
        Some("0x1002") => "AMD",
        Some("0x8086") => "Intel",
        Some("0x15ad") => "VMware",
        Some("0x1af4") => "VirtIO",
        Some("0x1b36") => "QEMU",
        Some("0x1234") => "Bochs/QEMU",
        Some("0x80ee") => "VirtualBox",
        Some("0x1414") => "Hyper-V",
        _ => "Unknown",
    }
}

fn read_driver_name(dev_path: &std::path::Path) -> Option<String> {
    if let Ok(target) = fs::read_link(dev_path.join("driver")) {
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    read_uevent_value(dev_path, "DRIVER")
}

fn read_pci_address(dev_path: &std::path::Path) -> Option<String> {
    if let Some(slot) = read_uevent_value(dev_path, "PCI_SLOT_NAME") {
        if let Some(norm) = normalize_pci_bus_id(&slot) {
            return Some(norm);
        }
    }
    if let Ok(target) = fs::read_link(dev_path) {
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            if let Some(norm) = normalize_pci_bus_id(name) {
                return Some(norm);
            }
        }
    }
    None
}

fn enumerate_drm_cards(drm_root: &std::path::Path) -> Vec<DrmCard> {
    let Ok(entries) = fs::read_dir(drm_root) else {
        return Vec::new();
    };
    let mut cards = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let card_name = fname.to_string_lossy().to_string();
        let Some(index) = parse_card_index(&card_name) else {
            continue;
        };
        let card_path = entry.path();
        let dev_path = card_path.join("device");
        if !dev_path.is_dir() {
            continue;
        }
        // Reading vendor, device, uevent, driver symlink, and power/runtime_status does not
        // wake a runtime-suspended GPU.
        let runtime_status =
            read_trimmed(&dev_path.join("power/runtime_status")).map(|s| s.to_ascii_lowercase());
        let suspended = matches!(
            runtime_status.as_deref(),
            Some("suspended") | Some("suspending")
        );
        let vendor_hex = read_trimmed(&dev_path.join("vendor"));
        let vendor = vendor_from_hex(vendor_hex.as_deref());
        let device_id = read_trimmed(&dev_path.join("device")).map(|s| s.to_ascii_lowercase());
        let product_name = read_trimmed(&dev_path.join("product_name"))
            .or_else(|| read_trimmed(&dev_path.join("model")));
        let driver = read_driver_name(&dev_path);
        let pci_address = read_pci_address(&dev_path);

        cards.push(DrmCard {
            index,
            card_name,
            card_path,
            dev_path,
            vendor,
            device_id,
            product_name,
            driver,
            pci_address,
            runtime_status,
            suspended,
        });
    }
    cards.sort_by_key(|c| c.index);
    cards
}

#[derive(Default)]
struct HwmonMetrics {
    temperature_c: Option<f64>,
    power_draw_w: Option<f64>,
    power_limit_w: Option<f64>,
    clock_mhz: Option<f64>,
    fan_percent: Option<f64>,
    fan_rpm: Option<u64>,
}

fn read_hwmon_metrics(dev_path: &std::path::Path) -> HwmonMetrics {
    let mut out = HwmonMetrics::default();
    let Ok(entries) = fs::read_dir(dev_path.join("hwmon")) else {
        return out;
    };
    let mut dirs: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| s.starts_with("hwmon"))
                && p.is_dir()
        })
        .collect();
    dirs.sort();

    for hdir in dirs {
        if out.temperature_c.is_none() {
            let mut preferred: Option<f64> = None;
            let mut fallback: Option<f64> = None;
            if let Ok(files) = fs::read_dir(&hdir) {
                let mut fnames: Vec<String> = files
                    .flatten()
                    .map(|f| f.file_name().to_string_lossy().to_string())
                    .filter(|n| n.starts_with("temp") && n.ends_with("_input"))
                    .collect();
                fnames.sort();
                for fname in fnames {
                    let prefix = fname.trim_end_matches("_input");
                    let Some(milli) =
                        read_trimmed(&hdir.join(&fname)).and_then(|s| s.parse::<f64>().ok())
                    else {
                        continue;
                    };
                    let temp_c = round1(milli / 1000.0);
                    if !(-40.0..=200.0).contains(&temp_c) {
                        continue;
                    }
                    let label = read_trimmed(&hdir.join(format!("{prefix}_label")))
                        .map(|s| s.to_ascii_lowercase());
                    if matches!(
                        label.as_deref(),
                        Some("edge") | Some("junction") | Some("tctl")
                    ) {
                        preferred = Some(temp_c);
                        break;
                    }
                    if fallback.is_none() {
                        fallback = Some(temp_c);
                    }
                }
            }
            out.temperature_c = preferred.or(fallback);
        }

        if out.power_draw_w.is_none() {
            let microwatts = read_trimmed(&hdir.join("power1_average"))
                .or_else(|| read_trimmed(&hdir.join("power1_input")))
                .and_then(|s| s.parse::<f64>().ok());
            if let Some(uw) = microwatts.filter(|v| *v >= 0.0) {
                out.power_draw_w = Some(round1(uw / 1_000_000.0));
            }
        }

        if out.power_limit_w.is_none() {
            if let Some(uw) = read_trimmed(&hdir.join("power1_cap"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| *v > 0.0)
            {
                out.power_limit_w = Some(round1(uw / 1_000_000.0));
            }
        }

        if out.clock_mhz.is_none() {
            if let Some(hz) = read_trimmed(&hdir.join("freq1_input"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| *v > 0.0)
            {
                out.clock_mhz = Some(round1(hz / 1_000_000.0));
            }
        }

        if out.fan_rpm.is_none() {
            out.fan_rpm =
                read_trimmed(&hdir.join("fan1_input")).and_then(|s| s.parse::<u64>().ok());
        }

        if out.fan_percent.is_none() {
            if let Some(pwm) = read_trimmed(&hdir.join("pwm1"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| (0.0..=255.0).contains(v))
            {
                out.fan_percent = Some(round1((pwm / 255.0) * 100.0));
            } else if let (Some(rpm), Some(max_rpm)) = (
                out.fan_rpm,
                read_trimmed(&hdir.join("fan1_max"))
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|v| *v > 0),
            ) {
                out.fan_percent = Some(round1((rpm as f64 / max_rpm as f64) * 100.0).min(100.0));
            }
        }
    }
    out
}

fn read_amd_dpm_clock_mhz(dev_path: &std::path::Path) -> Option<f64> {
    let text = fs::read_to_string(dev_path.join("pp_dpm_sclk")).ok()?;
    for line in text.lines() {
        if !line.contains('*') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let token = lower.split_whitespace().find(|t| t.ends_with("mhz"))?;
        let num = token.trim_end_matches("mhz").parse::<f64>().ok()?;
        if num > 0.0 {
            return Some(round1(num));
        }
    }
    None
}

fn read_intel_freq_mhz(card: &DrmCard) -> (Option<f64>, Option<f64>) {
    let cur = read_trimmed(&card.card_path.join("gt_cur_freq_mhz"))
        .or_else(|| read_trimmed(&card.card_path.join("gt_act_freq_mhz")))
        .or_else(|| read_trimmed(&card.dev_path.join("gt_cur_freq_mhz")))
        .or_else(|| read_trimmed(&card.dev_path.join("tile0/gt0/freq0/cur_freq")))
        .or_else(|| read_trimmed(&card.dev_path.join("tile0/gt0/freq0/act_freq")))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| *v > 0.0)
        .map(round1);
    let max = read_trimmed(&card.card_path.join("gt_max_freq_mhz"))
        .or_else(|| read_trimmed(&card.dev_path.join("gt_max_freq_mhz")))
        .or_else(|| read_trimmed(&card.dev_path.join("tile0/gt0/freq0/max_freq")))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| *v > 0.0)
        .map(round1);
    (cur, max)
}

fn default_card_name(card: &DrmCard) -> String {
    if let Some(ref p) = card.product_name {
        return p.clone();
    }
    match (&card.device_id, card.vendor) {
        (Some(dev_id), "VMware" | "VirtIO" | "QEMU" | "Bochs/QEMU" | "VirtualBox" | "Hyper-V") => {
            format!("{} Virtual GPU ({dev_id})", card.vendor)
        }
        (Some(dev_id), vendor) => format!("{vendor} Graphics ({dev_id})"),
        (None, vendor) => format!("{vendor} Graphics ({})", card.card_name),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_gpu_json(
    index: usize,
    name: String,
    vendor: &str,
    source: &str,
    card_name: Option<&str>,
    pci_address: Option<&str>,
    runtime_status: Option<&str>,
    suspended: bool,
    utilization_percent: Option<f64>,
    memory_util_percent: Option<f64>,
    memory_used_mb: Option<u64>,
    memory_total_mb: Option<u64>,
    memory_percent: Option<f64>,
    temperature_c: Option<f64>,
    power_draw_w: Option<f64>,
    power_limit_w: Option<f64>,
    clock_mhz: Option<f64>,
    max_clock_mhz: Option<f64>,
    fan_percent: Option<f64>,
    fan_rpm: Option<u64>,
    driver_version: Option<&str>,
) -> Value {
    json!({
        "index": index,
        "name": name,
        "vendor": vendor,
        "source": source,
        "cardName": card_name,
        "pciAddress": pci_address,
        "runtimeStatus": runtime_status,
        "suspended": suspended,
        "utilizationPercent": utilization_percent,
        "memoryUtilPercent": memory_util_percent,
        "memoryUsedMB": memory_used_mb,
        "memoryTotalMB": memory_total_mb,
        "memoryPercent": memory_percent,
        "temperatureC": temperature_c,
        "powerDrawW": power_draw_w,
        "powerLimitW": power_limit_w,
        "clockMHz": clock_mhz,
        "maxClockMHz": max_clock_mhz,
        "fanPercent": fan_percent,
        "fanRpm": fan_rpm,
        "driverVersion": driver_version,
    })
}

#[cfg(test)]
fn collect_gpus_from_sysfs<F>(drm_root: &std::path::Path, query_nvidia: F) -> (Value, Vec<Value>)
where
    F: FnOnce() -> Option<(Vec<NvidiaGpuInfo>, Vec<Value>)>,
{
    let empty = HashMap::new();
    let (res, procs, _) =
        collect_gpus_from_sysfs_with_options(drm_root, false, &empty, query_nvidia);
    (res, procs)
}

fn collect_gpus_from_sysfs_with_options<F>(
    drm_root: &std::path::Path,
    allow_wake: bool,
    cached_specs: &HashMap<String, CachedGpuSpec>,
    query_nvidia: F,
) -> (Value, Vec<Value>, HashMap<String, CachedGpuSpec>)
where
    F: FnOnce() -> Option<(Vec<NvidiaGpuInfo>, Vec<Value>)>,
{
    let cards = enumerate_drm_cards(drm_root);
    let suspended_nvidia_pcis: HashSet<String> = cards
        .iter()
        .filter(|c| c.vendor == "NVIDIA" && c.suspended)
        .filter_map(|c| c.pci_address.clone())
        .collect();
    let any_nvidia_suspended = cards.iter().any(|c| c.vendor == "NVIDIA" && c.suspended);

    // Never invoke nvidia-smi during background polling if any NVIDIA DRM card is
    // runtime-suspended, because nvidia-smi wakes suspended GPUs on hybrid laptops.
    // Only invoke it when the user explicitly clicks "Wake & Check" (`allow_wake = true`).
    let (nv_gpus, nv_procs) = if any_nvidia_suspended && !allow_wake {
        (Vec::new(), Vec::new())
    } else {
        query_nvidia().unwrap_or_default()
    };

    let mut next_specs = cached_specs.clone();
    let mut matched_nv: HashSet<usize> = HashSet::new();
    let mut gpus: Vec<Value> = Vec::new();
    let mut used_nvidia_smi = false;
    let mut used_sysfs = false;

    for card in &cards {
        let idx = gpus.len();
        if card.suspended {
            // If the user explicitly woke the GPU (`allow_wake = true`), match nvidia-smi first.
            let woke_nv_idx = if allow_wake && card.vendor == "NVIDIA" {
                card.pci_address.as_deref().and_then(|pci| {
                    nv_gpus
                        .iter()
                        .enumerate()
                        .find(|(i, nv)| !matched_nv.contains(i) && nv.pci_bus_id == pci)
                        .map(|(i, _)| i)
                })
            } else {
                None
            };
            if let Some(mi) = woke_nv_idx {
                matched_nv.insert(mi);
                used_nvidia_smi = true;
                let nv = &nv_gpus[mi];
                let name = nv.name.clone().unwrap_or_else(|| default_card_name(card));
                next_specs.insert(
                    nv.pci_bus_id.clone(),
                    CachedGpuSpec {
                        name: name.clone(),
                        memory_total_mb: nv.memory_total_mb,
                        driver_version: nv.driver_version.clone(),
                    },
                );
                gpus.push(build_gpu_json(
                    idx,
                    name,
                    "NVIDIA",
                    "nvidia-smi",
                    Some(&card.card_name),
                    Some(&nv.pci_bus_id),
                    Some("active"),
                    false,
                    nv.utilization_percent,
                    nv.memory_util_percent,
                    nv.memory_used_mb,
                    nv.memory_total_mb,
                    nv.memory_percent,
                    nv.temperature_c,
                    nv.power_draw_w,
                    nv.power_limit_w,
                    nv.clock_mhz,
                    None,
                    nv.fan_percent,
                    None,
                    nv.driver_version.as_deref().or(card.driver.as_deref()),
                ));
                continue;
            }

            used_sysfs = true;
            let cached = card.pci_address.as_ref().and_then(|p| next_specs.get(p));
            let name = cached
                .map(|s| s.name.clone())
                .unwrap_or_else(|| default_card_name(card));
            let driver = cached
                .and_then(|s| s.driver_version.as_deref())
                .or(card.driver.as_deref());
            let mut obj = build_gpu_json(
                idx,
                name,
                card.vendor,
                "sysfs",
                Some(&card.card_name),
                card.pci_address.as_deref(),
                card.runtime_status.as_deref(),
                true,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                driver,
            );
            if let Some(cached_mb) = cached.and_then(|s| s.memory_total_mb).filter(|m| *m > 0) {
                obj["cachedMemoryTotalMB"] = json!(cached_mb);
            }
            gpus.push(obj);
            continue;
        }

        if card.vendor == "NVIDIA" {
            let matched_idx = card.pci_address.as_deref().and_then(|pci| {
                nv_gpus
                    .iter()
                    .enumerate()
                    .find(|(i, nv)| !matched_nv.contains(i) && nv.pci_bus_id == pci)
                    .map(|(i, _)| i)
            });

            if let Some(mi) = matched_idx {
                matched_nv.insert(mi);
                used_nvidia_smi = true;
                let nv = &nv_gpus[mi];
                let name = nv.name.clone().unwrap_or_else(|| default_card_name(card));
                next_specs.insert(
                    nv.pci_bus_id.clone(),
                    CachedGpuSpec {
                        name: name.clone(),
                        memory_total_mb: nv.memory_total_mb,
                        driver_version: nv.driver_version.clone(),
                    },
                );
                gpus.push(build_gpu_json(
                    idx,
                    name,
                    "NVIDIA",
                    "nvidia-smi",
                    Some(&card.card_name),
                    Some(&nv.pci_bus_id),
                    card.runtime_status.as_deref(),
                    false,
                    nv.utilization_percent,
                    nv.memory_util_percent,
                    nv.memory_used_mb,
                    nv.memory_total_mb,
                    nv.memory_percent,
                    nv.temperature_c,
                    nv.power_draw_w,
                    nv.power_limit_w,
                    nv.clock_mhz,
                    None,
                    nv.fan_percent,
                    None,
                    nv.driver_version.as_deref().or(card.driver.as_deref()),
                ));
            } else {
                used_sysfs = true;
                gpus.push(build_gpu_json(
                    idx,
                    default_card_name(card),
                    "NVIDIA",
                    "sysfs",
                    Some(&card.card_name),
                    card.pci_address.as_deref(),
                    card.runtime_status.as_deref(),
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    card.driver.as_deref(),
                ));
            }
            continue;
        }

        if card.vendor == "AMD" {
            used_sysfs = true;
            let util = read_trimmed(&card.dev_path.join("gpu_busy_percent"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| (0.0..=100.0).contains(v))
                .map(round1);
            let mem_used = read_trimmed(&card.dev_path.join("mem_info_vram_used"))
                .and_then(|s| s.parse::<u64>().ok())
                .map(|b| b / 1_048_576);
            let mem_total = read_trimmed(&card.dev_path.join("mem_info_vram_total"))
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|b| *b > 0)
                .map(|b| b / 1_048_576)
                .filter(|mb| *mb > 0);
            let mem_pct = match (mem_used, mem_total) {
                (Some(u), Some(t)) if t > 0 => Some(round1((u as f64 / t as f64) * 100.0)),
                _ => None,
            };
            let mem_util = read_trimmed(&card.dev_path.join("mem_busy_percent"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| (0.0..=100.0).contains(v))
                .map(round1)
                .or(mem_pct);
            let hw = read_hwmon_metrics(&card.dev_path);
            let clock_mhz = hw
                .clock_mhz
                .or_else(|| read_amd_dpm_clock_mhz(&card.dev_path));

            gpus.push(build_gpu_json(
                idx,
                default_card_name(card),
                "AMD",
                "sysfs",
                Some(&card.card_name),
                card.pci_address.as_deref(),
                card.runtime_status.as_deref(),
                false,
                util,
                mem_util,
                mem_used,
                mem_total,
                mem_pct,
                hw.temperature_c,
                hw.power_draw_w,
                hw.power_limit_w,
                clock_mhz,
                None,
                hw.fan_percent,
                hw.fan_rpm,
                card.driver.as_deref(),
            ));
            continue;
        }

        if card.vendor == "Intel" {
            used_sysfs = true;
            let (clock_mhz, max_clock_mhz) = read_intel_freq_mhz(card);
            let hw = read_hwmon_metrics(&card.dev_path);
            gpus.push(build_gpu_json(
                idx,
                default_card_name(card),
                "Intel",
                "sysfs",
                Some(&card.card_name),
                card.pci_address.as_deref(),
                card.runtime_status.as_deref(),
                false,
                None,
                None,
                None,
                None,
                None,
                hw.temperature_c,
                hw.power_draw_w,
                hw.power_limit_w,
                clock_mhz.or(hw.clock_mhz),
                max_clock_mhz,
                hw.fan_percent,
                hw.fan_rpm,
                card.driver.as_deref(),
            ));
            continue;
        }

        // Other / VM GPUs (VMware, VirtIO, QEMU, VirtualBox, Hyper-V, unknown)
        used_sysfs = true;
        gpus.push(build_gpu_json(
            idx,
            default_card_name(card),
            card.vendor,
            "sysfs",
            Some(&card.card_name),
            card.pci_address.as_deref(),
            card.runtime_status.as_deref(),
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            card.driver.as_deref(),
        ));
    }

    // Include any active nvidia-smi GPU that has no matching DRM card (e.g. headless compute node).
    for (i, nv) in nv_gpus.iter().enumerate() {
        if matched_nv.contains(&i) || suspended_nvidia_pcis.contains(&nv.pci_bus_id) {
            continue;
        }
        used_nvidia_smi = true;
        let idx = gpus.len();
        gpus.push(build_gpu_json(
            idx,
            nv.name.clone().unwrap_or_else(|| "NVIDIA GPU".to_string()),
            "NVIDIA",
            "nvidia-smi",
            None,
            Some(&nv.pci_bus_id),
            None,
            false,
            nv.utilization_percent,
            nv.memory_util_percent,
            nv.memory_used_mb,
            nv.memory_total_mb,
            nv.memory_percent,
            nv.temperature_c,
            nv.power_draw_w,
            nv.power_limit_w,
            nv.clock_mhz,
            None,
            nv.fan_percent,
            None,
            nv.driver_version.as_deref(),
        ));
    }

    let procs: Vec<Value> = nv_procs
        .into_iter()
        .filter(|p| {
            p.get("pciAddress")
                .and_then(Value::as_str)
                .is_none_or(|pci| !suspended_nvidia_pcis.contains(pci))
        })
        .collect();

    let source = match (used_nvidia_smi, used_sysfs) {
        (true, true) => "mixed",
        (true, false) => "nvidia-smi",
        (false, true) => "sysfs",
        (false, false) => "none",
    };

    (
        json!({
            "available": !gpus.is_empty(),
            "source": source,
            "gpus": gpus,
            "processes": procs,
        }),
        procs,
        next_specs,
    )
}

fn query_nvidia_smi(
    refresh_procs: bool,
    cached_procs: Vec<Value>,
) -> Option<(Vec<NvidiaGpuInfo>, Vec<Value>)> {
    let out = run_cmd_with_timeout(
        "nvidia-smi",
        &[
            "--query-gpu=pci.bus_id,name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw,power.limit,clocks.current.graphics,fan.speed,driver_version",
            "--format=csv,noheader,nounits",
        ],
        Duration::from_secs(3),
    )
    .ok()?;
    if !out.success {
        return None;
    }

    let gpus: Vec<NvidiaGpuInfo> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(',').map(str::trim).collect();
            let pci_bus_id = normalize_pci_bus_id(cols.first()?)?;
            let mem_used = parse_opt_f64(cols.get(4)).map(|v| v.round() as u64);
            let mem_total = parse_opt_f64(cols.get(5))
                .map(|v| v.round() as u64)
                .filter(|v| *v > 0);
            let mem_pct = match (mem_used, mem_total) {
                (Some(u), Some(t)) if t > 0 => Some(round1((u as f64 / t as f64) * 100.0)),
                _ => None,
            };
            let clean_str = |idx: usize| -> Option<String> {
                cols.get(idx)
                    .copied()
                    .filter(|s| {
                        !s.is_empty()
                            && !s.eq_ignore_ascii_case("N/A")
                            && !s.eq_ignore_ascii_case("[N/A]")
                            && !s.eq_ignore_ascii_case("[Not Supported]")
                    })
                    .map(str::to_string)
            };
            Some(NvidiaGpuInfo {
                pci_bus_id,
                name: clean_str(1),
                utilization_percent: parse_opt_f64(cols.get(2)),
                memory_util_percent: parse_opt_f64(cols.get(3)).or(mem_pct),
                memory_used_mb: mem_used,
                memory_total_mb: mem_total,
                memory_percent: mem_pct,
                temperature_c: parse_opt_f64(cols.get(6)),
                power_draw_w: parse_opt_f64(cols.get(7)),
                power_limit_w: parse_opt_f64(cols.get(8)),
                clock_mhz: parse_opt_f64(cols.get(9)),
                fan_percent: parse_opt_f64(cols.get(10)),
                driver_version: clean_str(11),
            })
        })
        .collect();

    let procs = query_nvidia_smi_procs(refresh_procs, cached_procs);
    Some((gpus, procs))
}

fn parse_nvidia_compute_apps(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(',').map(str::trim).collect();
            let pid = cols.get(1).and_then(|v| v.parse::<i32>().ok())?;
            let pci = cols.first().and_then(|v| normalize_pci_bus_id(v));
            let start_time = read_process_start_time(pid);
            Some(json!({
                "pciAddress": pci,
                "pid": pid,
                "startTime": start_time,
                "name": cols.get(2).copied().unwrap_or("process"),
                "memoryMB": parse_opt_f64(cols.get(3)),
            }))
        })
        .collect()
}

fn query_nvidia_smi_procs(refresh_procs: bool, cached_procs: Vec<Value>) -> Vec<Value> {
    if !refresh_procs {
        return cached_procs;
    }
    run_cmd_with_timeout(
        "nvidia-smi",
        &[
            "--query-compute-apps=gpu_bus_id,pid,process_name,used_memory",
            "--format=csv,noheader,nounits",
        ],
        Duration::from_secs(2),
    )
    .ok()
    .filter(|o| o.success)
    .map(|o| parse_nvidia_compute_apps(&o.stdout))
    .unwrap_or(cached_procs)
}

fn read_gpu_metrics(
    refresh_procs: bool,
    cached_procs: Vec<Value>,
    allow_wake: bool,
    cached_specs: &HashMap<String, CachedGpuSpec>,
) -> (Value, Vec<Value>, HashMap<String, CachedGpuSpec>) {
    collect_gpus_from_sysfs_with_options(
        std::path::Path::new("/sys/class/drm"),
        allow_wake,
        cached_specs,
        || query_nvidia_smi(refresh_procs, cached_procs),
    )
}

fn read_disks() -> Vec<Value> {
    let mut disks = Vec::new();
    let skip_fs: HashSet<&str> = [
        "tmpfs", "devtmpfs", "squashfs", "overlay", "efivarfs", "proc", "sysfs",
    ]
    .into_iter()
    .collect();
    let mut seen = HashSet::new();
    if let Ok(out) = run_cmd_with_timeout("df", &["-B1", "-PT"], Duration::from_secs(3)) {
        if out.success {
            for line in out.stdout.lines().skip(1) {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() < 7
                    || skip_fs.contains(p[1])
                    || p[6].starts_with("/snap")
                    || p[6].starts_with("/sys")
                    || p[6].starts_with("/proc")
                    || !seen.insert(p[6].to_string())
                {
                    continue;
                }
                let total = p[2].parse::<u64>().unwrap_or(0);
                let used = p[3].parse::<u64>().unwrap_or(0);
                let avail = p[4].parse::<u64>().unwrap_or(0);
                if total == 0 {
                    continue;
                }
                let pct = p[5]
                    .trim_end_matches('%')
                    .parse::<f64>()
                    .unwrap_or_else(|_| round1((used as f64 / total as f64) * 100.0));
                disks.push(json!({ "device": p[0], "fsType": p[1], "mount": p[6], "totalBytes": total, "usedBytes": used, "availBytes": avail, "percent": pct }));
            }
        }
    }
    disks
}

fn read_block_devices() -> Vec<Value> {
    let Ok(out) = run_cmd_with_timeout(
        "lsblk",
        &[
            "-J",
            "-b",
            "-o",
            "NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE,MODEL,ROTA",
        ],
        Duration::from_secs(3),
    ) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&out.stdout) else {
        return Vec::new();
    };
    parsed
        .get("blockdevices")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|d| {
                    let t = d.get("type").and_then(Value::as_str).unwrap_or("");
                    let n = d.get("name").and_then(Value::as_str).unwrap_or("");
                    (t == "disk" || t == "part") && !n.starts_with("loop")
                })
                .map(|d| {
                    let rota = d.get("rota").and_then(Value::as_bool).unwrap_or(false);
                    json!({
                        "name": d.get("name").cloned().unwrap_or(Value::Null),
                        "sizeBytes": d.get("size").and_then(Value::as_u64).unwrap_or(0),
                        "type": d.get("type").cloned().unwrap_or(Value::Null),
                        "mountpoint": d.get("mountpoint").cloned().unwrap_or(Value::Null),
                        "fstype": d.get("fstype").cloned().unwrap_or(Value::Null),
                        "model": d.get("model").and_then(Value::as_str).map(|s| s.trim().to_string()),
                        "media": if rota { "HDD" } else { "SSD / NVMe" },
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn read_processes() -> Vec<Value> {
    let Ok(out) = run_cmd_with_timeout(
        "ps",
        &[
            "-eo",
            "pid,user,%cpu,%mem,rss,comm",
            "--sort=-%mem",
            "--no-headers",
        ],
        Duration::from_secs(3),
    ) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .take(35)
        .filter_map(|line| {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 6 {
                return None;
            }
            let pid = p[0].parse::<i32>().unwrap_or(0);
            let comm = p[5..].join(" ");
            let start_time = read_process_start_time(pid);
            let protected = is_protected_process(pid, &comm);
            Some(json!({
                "pid": pid,
                "startTime": start_time,
                "user": p[1],
                "cpuPercent": p[2].parse::<f64>().unwrap_or(0.0),
                "memPercent": p[3].parse::<f64>().unwrap_or(0.0),
                "rssBytes": p[4].parse::<u64>().unwrap_or(0) * 1024,
                "command": comm,
                "protected": protected,
            }))
        })
        .collect()
}

/// Selects the best GPU for VRAM-fit, history, and alert summaries:
/// prefers the non-suspended GPU with the largest live VRAM, then any non-suspended
/// GPU with live utilization/temperature, then a suspended GPU with cached VRAM,
/// then the first non-suspended GPU, then the first detected GPU.
pub fn select_primary_gpu(gpu_section: &Value) -> Option<&Value> {
    let gpus = gpu_section.get("gpus")?.as_array()?;
    if gpus.is_empty() {
        return None;
    }
    let best_vram = gpus
        .iter()
        .filter(|g| !g.get("suspended").and_then(Value::as_bool).unwrap_or(false))
        .filter_map(|g| {
            let mb = g.get("memoryTotalMB").and_then(Value::as_u64)?;
            (mb > 0).then_some((mb, g))
        })
        .max_by_key(|(mb, _)| *mb)
        .map(|(_, g)| g);
    if best_vram.is_some() {
        return best_vram;
    }
    gpus.iter()
        .find(|g| {
            !g.get("suspended").and_then(Value::as_bool).unwrap_or(false)
                && (g.get("utilizationPercent").is_some_and(|v| !v.is_null())
                    || g.get("temperatureC").is_some_and(|v| !v.is_null()))
        })
        .or_else(|| {
            gpus.iter()
                .filter_map(|g| {
                    let mb = g.get("cachedMemoryTotalMB").and_then(Value::as_u64)?;
                    (mb > 0).then_some((mb, g))
                })
                .max_by_key(|(mb, _)| *mb)
                .map(|(_, g)| g)
        })
        .or_else(|| {
            gpus.iter()
                .find(|g| !g.get("suspended").and_then(Value::as_bool).unwrap_or(false))
        })
        .or_else(|| gpus.first())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::tempdir;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, content).expect("write fake sysfs file");
    }

    fn make_amd_card(drm_root: &Path, card: &str, pci: &str) {
        let c = drm_root.join(card);
        let d = c.join("device");
        write_file(&d.join("vendor"), "0x1002\n");
        write_file(&d.join("device"), "0x744c\n");
        write_file(&d.join("product_name"), "Radeon RX 7900 XTX\n");
        write_file(
            &d.join("uevent"),
            &format!("DRIVER=amdgpu\nPCI_SLOT_NAME={pci}\n"),
        );
        write_file(&d.join("power/runtime_status"), "active\n");
        write_file(&d.join("gpu_busy_percent"), "42\n");
        write_file(
            &d.join("mem_info_vram_used"),
            &(4_294_967_296u64).to_string(),
        ); // 4096 MiB
        write_file(
            &d.join("mem_info_vram_total"),
            &(25_769_803_776u64).to_string(),
        ); // 24576 MiB
        write_file(
            &d.join("pp_dpm_sclk"),
            "0: 500Mhz\n1: 2150Mhz *\n2: 2500Mhz\n",
        );
        let hw = d.join("hwmon/hwmon0");
        write_file(&hw.join("temp1_label"), "mem\n");
        write_file(&hw.join("temp1_input"), "68000\n");
        write_file(&hw.join("temp2_label"), "edge\n");
        write_file(&hw.join("temp2_input"), "54500\n");
        write_file(&hw.join("power1_average"), "145500000\n");
        write_file(&hw.join("power1_cap"), "355000000\n");
        write_file(&hw.join("pwm1"), "128\n");
        write_file(&hw.join("fan1_input"), "1420\n");
    }

    fn make_intel_card(drm_root: &Path, card: &str, pci: &str, xe_layout: bool) {
        let c = drm_root.join(card);
        let d = c.join("device");
        write_file(&d.join("vendor"), "0x8086\n");
        write_file(&d.join("device"), "0xa7a0\n");
        let drv = if xe_layout { "xe" } else { "i915" };
        write_file(
            &d.join("uevent"),
            &format!("DRIVER={drv}\nPCI_SLOT_NAME={pci}\n"),
        );
        write_file(&d.join("power/runtime_status"), "active\n");
        if xe_layout {
            write_file(&d.join("tile0/gt0/freq0/cur_freq"), "850\n");
            write_file(&d.join("tile0/gt0/freq0/max_freq"), "1450\n");
        } else {
            write_file(&c.join("gt_cur_freq_mhz"), "600\n");
            write_file(&c.join("gt_max_freq_mhz"), "1300\n");
        }
    }

    fn make_nvidia_card(drm_root: &Path, card: &str, pci: &str, runtime_status: &str) {
        let d = drm_root.join(card).join("device");
        write_file(&d.join("vendor"), "0x10de\n");
        write_file(&d.join("device"), "0x2684\n");
        write_file(
            &d.join("uevent"),
            &format!("DRIVER=nvidia\nPCI_SLOT_NAME={pci}\n"),
        );
        write_file(
            &d.join("power/runtime_status"),
            &format!("{runtime_status}\n"),
        );
    }

    #[test]
    fn amd_sysfs_and_hwmon_and_skips_connectors() {
        let dir = tempdir().expect("tempdir");
        let drm = dir.path().join("drm");
        make_amd_card(&drm, "card1", "0000:03:00.0");
        // Connector entries and render nodes must be ignored.
        fs::create_dir_all(drm.join("card1-DP-1")).unwrap();
        fs::create_dir_all(drm.join("card1-HDMI-A-1")).unwrap();
        fs::create_dir_all(drm.join("renderD128/device")).unwrap();
        write_file(&drm.join("version"), "drm 1.1.0\n");

        let (res, _) = collect_gpus_from_sysfs(&drm, || None);
        assert_eq!(res["available"], true);
        assert_eq!(res["source"], "sysfs");
        let gpus = res["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 1);
        let g = &gpus[0];
        assert_eq!(g["vendor"], "AMD");
        assert_eq!(g["name"], "Radeon RX 7900 XTX");
        assert_eq!(g["driverVersion"], "amdgpu");
        assert_eq!(g["pciAddress"], "0000:03:00.0");
        assert_eq!(g["utilizationPercent"], 42.0);
        assert_eq!(g["memoryUsedMB"], 4096);
        assert_eq!(g["memoryTotalMB"], 24576);
        assert_eq!(g["temperatureC"], 54.5); // prefers edge over mem
        assert_eq!(g["powerDrawW"], 145.5);
        assert_eq!(g["powerLimitW"], 355.0);
        assert_eq!(g["clockMHz"], 2150.0); // fallback from pp_dpm_sclk
        assert_eq!(g["fanPercent"], 50.2);
        assert_eq!(g["fanRpm"], 1420);
    }

    #[test]
    fn intel_i915_and_xe_report_freq_and_null_for_missing_metrics() {
        let dir = tempdir().expect("tempdir");
        let drm = dir.path().join("drm");
        make_intel_card(&drm, "card0", "0000:00:02.0", false);
        make_intel_card(&drm, "card2", "0000:04:00.0", true);

        let (res, _) = collect_gpus_from_sysfs(&drm, || None);
        let gpus = res["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 2);

        assert_eq!(gpus[0]["cardName"], "card0");
        assert_eq!(gpus[0]["driverVersion"], "i915");
        assert_eq!(gpus[0]["clockMHz"], 600.0);
        assert_eq!(gpus[0]["maxClockMHz"], 1300.0);
        assert!(gpus[0]["utilizationPercent"].is_null());
        assert!(gpus[0]["memoryTotalMB"].is_null());
        assert!(gpus[0]["memoryUsedMB"].is_null());
        assert!(gpus[0]["temperatureC"].is_null());

        assert_eq!(gpus[1]["cardName"], "card2");
        assert_eq!(gpus[1]["driverVersion"], "xe");
        assert_eq!(gpus[1]["clockMHz"], 850.0);
        assert_eq!(gpus[1]["maxClockMHz"], 1450.0);
    }

    #[test]
    fn suspended_nvidia_never_invokes_nvidia_smi() {
        let dir = tempdir().expect("tempdir");
        let drm = dir.path().join("drm");
        make_intel_card(&drm, "card0", "0000:00:02.0", false);
        make_nvidia_card(&drm, "card1", "0000:01:00.0", "suspended");

        let called = AtomicBool::new(false);
        let (res, _) = collect_gpus_from_sysfs(&drm, || {
            called.store(true, Ordering::SeqCst);
            None
        });
        assert!(
            !called.load(Ordering::SeqCst),
            "must not wake suspended NVIDIA GPU"
        );
        let gpus = res["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[1]["vendor"], "NVIDIA");
        assert_eq!(gpus[1]["suspended"], true);
        assert_eq!(gpus[1]["runtimeStatus"], "suspended");
        assert!(gpus[1]["utilizationPercent"].is_null());
        assert!(gpus[1]["memoryTotalMB"].is_null());
        assert!(gpus[1]["temperatureC"].is_null());
    }

    #[test]
    fn mixed_multi_gpu_matches_nvidia_by_normalized_pci_address() {
        let dir = tempdir().expect("tempdir");
        let drm = dir.path().join("drm");
        make_intel_card(&drm, "card0", "0000:00:02.0", false);
        make_amd_card(&drm, "card1", "0000:03:00.0");
        make_nvidia_card(&drm, "card2", "0000:01:00.0", "active");

        let (res, procs) = collect_gpus_from_sysfs(&drm, || {
            Some((
                vec![NvidiaGpuInfo {
                    pci_bus_id: normalize_pci_bus_id("00000000:01:00.0").unwrap(),
                    name: Some("NVIDIA GeForce RTX 4090".to_string()),
                    utilization_percent: Some(77.0),
                    memory_util_percent: Some(50.0),
                    memory_used_mb: Some(12288),
                    memory_total_mb: Some(24576),
                    memory_percent: Some(50.0),
                    temperature_c: Some(67.0),
                    power_draw_w: Some(310.0),
                    power_limit_w: Some(450.0),
                    clock_mhz: Some(2520.0),
                    fan_percent: Some(61.0),
                    driver_version: Some("560.35.03".to_string()),
                }],
                vec![json!({
                    "pciAddress": "0000:01:00.0",
                    "pid": 4321,
                    "name": "llama-server",
                    "memoryMB": 10000.0,
                })],
            ))
        });

        assert_eq!(res["available"], true);
        assert_eq!(res["source"], "mixed");
        let gpus = res["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 3);
        assert_eq!(gpus[0]["vendor"], "Intel");
        assert_eq!(gpus[1]["vendor"], "AMD");
        assert_eq!(gpus[2]["vendor"], "NVIDIA");
        assert_eq!(gpus[2]["source"], "nvidia-smi");
        assert_eq!(gpus[2]["name"], "NVIDIA GeForce RTX 4090");
        assert_eq!(gpus[2]["cardName"], "card2");
        assert_eq!(gpus[2]["memoryTotalMB"], 24576);
        assert_eq!(gpus[2]["driverVersion"], "560.35.03");
        assert_eq!(procs.len(), 1);

        // Primary GPU should pick a discrete GPU with known VRAM, not card0 Intel iGPU.
        let primary = select_primary_gpu(&res).unwrap();
        assert_eq!(primary["memoryTotalMB"], 24576);
    }

    #[test]
    fn none_vm_and_unreadable_sysfs_never_crash_or_fake_zero() {
        let dir = tempdir().expect("tempdir");

        // Missing DRM directory
        let (none_res, _) = collect_gpus_from_sysfs(&dir.path().join("does-not-exist"), || None);
        assert_eq!(none_res["available"], false);
        assert_eq!(none_res["source"], "none");
        assert_eq!(none_res["gpus"].as_array().unwrap().len(), 0);

        // VM GPU + unreadable/garbage metrics
        let drm = dir.path().join("drm");
        let vm = drm.join("card0/device");
        write_file(&vm.join("vendor"), "0x1af4\n");
        write_file(&vm.join("device"), "0x1050\n");
        write_file(
            &vm.join("uevent"),
            "DRIVER=virtio-pci\nPCI_SLOT_NAME=0000:00:05.0\n",
        );

        let bad_amd = drm.join("card1/device");
        write_file(&bad_amd.join("vendor"), "0x1002\n");
        write_file(&bad_amd.join("gpu_busy_percent"), "not-a-number\n");
        write_file(&bad_amd.join("mem_info_vram_total"), "0\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let secret_metric = bad_amd.join("mem_info_vram_used");
            write_file(&secret_metric, "123456\n");
            let mut perms = fs::metadata(&secret_metric).unwrap().permissions();
            perms.set_mode(0o000);
            let _ = fs::set_permissions(&secret_metric, perms);
        }

        let (res, _) = collect_gpus_from_sysfs(&drm, || None);
        let gpus = res["gpus"].as_array().unwrap();
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0]["vendor"], "VirtIO");
        assert!(gpus[0]["utilizationPercent"].is_null());
        assert!(gpus[0]["memoryTotalMB"].is_null());
        assert_eq!(gpus[1]["vendor"], "AMD");
        assert!(gpus[1]["utilizationPercent"].is_null());
        assert!(gpus[1]["memoryTotalMB"].is_null());
        assert!(gpus[1]["memoryPercent"].is_null());
    }

    #[test]
    fn nvidia_compute_apps_populates_start_time() {
        let me = std::process::id() as i32;
        let sample = format!(
            "00000000:01:00.0, {me}, self-proc, 128\n00000000:01:00.0, 9999999, gone-proc, [N/A]\n"
        );
        let procs = parse_nvidia_compute_apps(&sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0]["pciAddress"], "0000:01:00.0");
        assert!(procs[0]["startTime"].as_u64().is_some());
        assert_eq!(procs[0]["memoryMB"], 128.0);
        assert!(procs[1]["startTime"].is_null());
        assert!(procs[1]["memoryMB"].is_null());
    }

    #[test]
    fn cached_specs_shown_while_suspended_and_wake_updates() {
        let dir = tempdir().expect("tempdir");
        let drm = dir.path().join("drm");
        make_intel_card(&drm, "card1", "0000:00:02.0", false);
        make_nvidia_card(&drm, "card2", "0000:01:00.0", "suspended");

        let mut initial_cache = HashMap::new();
        initial_cache.insert(
            "0000:01:00.0".to_string(),
            CachedGpuSpec {
                name: "NVIDIA GeForce RTX 4050 Laptop GPU".to_string(),
                memory_total_mb: Some(6141),
                driver_version: Some("595.99.02".to_string()),
            },
        );

        // Background poll (`allow_wake = false`) must NOT call nvidia-smi, keeps live metrics null,
        // yet surfaces cached name + cachedMemoryTotalMB and selects it as primary over empty iGPU.
        let called = AtomicBool::new(false);
        let (res, _, _) = collect_gpus_from_sysfs_with_options(&drm, false, &initial_cache, || {
            called.store(true, Ordering::SeqCst);
            None
        });
        assert!(!called.load(Ordering::SeqCst));
        let nv = &res["gpus"][1];
        assert_eq!(nv["name"], "NVIDIA GeForce RTX 4050 Laptop GPU");
        assert_eq!(nv["driverVersion"], "595.99.02");
        assert_eq!(nv["cachedMemoryTotalMB"], 6141);
        assert!(nv["memoryTotalMB"].is_null());
        assert!(nv["utilizationPercent"].is_null());
        assert_eq!(
            select_primary_gpu(&res).unwrap()["cachedMemoryTotalMB"],
            6141
        );

        // Explicit wake (`allow_wake = true`) calls nvidia-smi once and refreshes cached specs.
        let called_wake = AtomicBool::new(false);
        let empty = HashMap::new();
        let (woke, _, next_specs) =
            collect_gpus_from_sysfs_with_options(&drm, true, &empty, || {
                called_wake.store(true, Ordering::SeqCst);
                Some((
                    vec![NvidiaGpuInfo {
                        pci_bus_id: "0000:01:00.0".to_string(),
                        name: Some("NVIDIA GeForce RTX 4050 Laptop GPU".to_string()),
                        utilization_percent: Some(12.0),
                        memory_util_percent: Some(1.0),
                        memory_used_mb: Some(15),
                        memory_total_mb: Some(6141),
                        memory_percent: Some(0.2),
                        temperature_c: Some(46.0),
                        power_draw_w: Some(8.0),
                        power_limit_w: Some(80.0),
                        clock_mhz: Some(210.0),
                        fan_percent: None,
                        driver_version: Some("595.99.02".to_string()),
                    }],
                    Vec::new(),
                ))
            });
        assert!(called_wake.load(Ordering::SeqCst));
        assert_eq!(woke["gpus"][1]["suspended"], false);
        assert_eq!(woke["gpus"][1]["memoryTotalMB"], 6141);
        assert_eq!(
            next_specs.get("0000:01:00.0").unwrap().memory_total_mb,
            Some(6141)
        );
    }
}
