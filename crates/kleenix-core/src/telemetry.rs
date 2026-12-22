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
                    "gpuPercent": r.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
                    "gpuVramPercent": r.get::<_, Option<f64>>(5)?.unwrap_or(0.0),
                    "gpuTemp": r.get::<_, Option<f64>>(6)?.unwrap_or(0.0),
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
            svc.poll_sync(force);
        })
        .await;
    }

    fn poll_sync(&self, force: bool) {
        let (need_slow, need_gpu_procs, prev_gpu_procs, prev_cpu, prev_disk, prev_net) = {
            let Ok(s) = self.state.lock() else { return };
            if !force && s.latest.is_some() && self.tx.receiver_count() == 0 {
                return;
            }
            let slow = s
                .last_slow_poll
                .is_none_or(|t| t.elapsed() > Duration::from_secs(12))
                || s.cached_disks.is_empty();
            let gproc = s
                .last_gpu_proc_poll
                .is_none_or(|t| t.elapsed() > Duration::from_secs(10));
            (
                slow,
                gproc,
                s.cached_gpu_procs.clone(),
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
        let (gpu, updated_gpu_procs) = read_gpu_metrics(need_gpu_procs, prev_gpu_procs);
        let slow_data = if need_slow {
            Some((read_disks(), read_block_devices(), read_processes()))
        } else {
            None
        };

        let ts = now_ms();
        let (snapshot, point, should_persist) = {
            let Ok(mut s) = self.state.lock() else { return };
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

            let primary_gpu = gpu
                .get("gpus")
                .and_then(Value::as_array)
                .and_then(|a| a.first());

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
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let gpu_vram_pct = primary_gpu
                .and_then(|g| g.get("memoryPercent"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let gpu_temp = primary_gpu
                .and_then(|g| g.get("temperatureC"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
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
            let gpu_pct = point["gpuPercent"].as_f64().unwrap_or(0.0);
            let gpu_vram = point["gpuVramPercent"].as_f64().unwrap_or(0.0);
            let gpu_temp = snapshot
                .pointer("/gpu/gpus/0/temperatureC")
                .and_then(Value::as_f64);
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

        let values = HashMap::from([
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
            (
                "gpu_percent",
                snapshot
                    .pointer("/gpu/gpus/0/utilizationPercent")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
            (
                "gpu_vram_percent",
                snapshot
                    .pointer("/gpu/gpus/0/memoryPercent")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
            (
                "gpu_temp",
                snapshot
                    .pointer("/gpu/gpus/0/temperatureC")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            ),
        ]);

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

fn read_gpu_metrics(refresh_procs: bool, cached_procs: Vec<Value>) -> (Value, Vec<Value>) {
    if let Ok(out) = run_cmd_with_timeout(
        "nvidia-smi",
        &[
            "--query-gpu=index,name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw,power.limit,clocks.current.graphics,fan.speed,driver_version",
            "--format=csv,noheader,nounits",
        ],
        Duration::from_secs(3),
    ) {
        if out.success {
            let gpus: Vec<Value> = out
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|line| {
                    let cols: Vec<&str> = line.split(',').map(str::trim).collect();
                    let mem_used = parse_opt_f64(cols.get(4)).unwrap_or(0.0);
                    let mem_total = parse_opt_f64(cols.get(5)).unwrap_or(1.0).max(1.0);
                    let mem_pct = round1((mem_used / mem_total) * 100.0);
                    json!({
                        "index": cols.first().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                        "name": cols.get(1).copied().unwrap_or("NVIDIA GPU"),
                        "vendor": "NVIDIA",
                        "utilizationPercent": parse_opt_f64(cols.get(2)).unwrap_or(0.0),
                        "memoryUtilPercent": parse_opt_f64(cols.get(3)).unwrap_or(mem_pct),
                        "memoryUsedMB": mem_used.round() as u64,
                        "memoryTotalMB": mem_total.round() as u64,
                        "memoryPercent": mem_pct,
                        "temperatureC": parse_opt_f64(cols.get(6)),
                        "powerDrawW": parse_opt_f64(cols.get(7)),
                        "powerLimitW": parse_opt_f64(cols.get(8)),
                        "clockMHz": parse_opt_f64(cols.get(9)),
                        "fanPercent": parse_opt_f64(cols.get(10)),
                        "driverVersion": cols.get(11).copied().unwrap_or("N/A"),
                    })
                })
                .collect();

            let procs = if refresh_procs {
                run_cmd_with_timeout(
                    "nvidia-smi",
                    &["--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader,nounits"],
                    Duration::from_secs(2),
                )
                .ok()
                .filter(|o| o.success)
                .map(|o| {
                    o.stdout
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|line| {
                            let cols: Vec<&str> = line.split(',').map(str::trim).collect();
                            json!({
                                "pid": cols.first().and_then(|v| v.parse::<i32>().ok()).unwrap_or(0),
                                "name": cols.get(1).copied().unwrap_or("process"),
                                "memoryMB": parse_opt_f64(cols.get(2)).unwrap_or(0.0),
                            })
                        })
                        .collect()
                })
                .unwrap_or(cached_procs)
            } else {
                cached_procs
            };

            if !gpus.is_empty() {
                return (json!({ "available": true, "source": "nvidia-smi", "gpus": gpus, "processes": procs }), procs);
            }
        }
    }

    // AMD / Intel DRM sysfs fallback
    let mut gpus = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        let mut idx = 0;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name
                .strip_prefix("card")
                .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
            {
                continue;
            }
            let dev = entry.path().join("device");
            let Ok(vendor_hex) = fs::read_to_string(dev.join("vendor")) else {
                continue;
            };
            let vendor = match vendor_hex.trim() {
                "0x1002" => "AMD",
                "0x8086" => "Intel",
                "0x10de" => "NVIDIA",
                _ => "GPU",
            };
            let util = fs::read_to_string(dev.join("gpu_busy_percent"))
                .ok()
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(0.0);
            let mem_used = fs::read_to_string(dev.join("mem_info_vram_used"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
                / 1_048_576;
            let mem_total = fs::read_to_string(dev.join("mem_info_vram_total"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
                / 1_048_576;
            let mem_pct = if mem_total > 0 {
                round1((mem_used as f64 / mem_total as f64) * 100.0)
            } else {
                0.0
            };
            gpus.push(json!({
                "index": idx, "name": format!("{vendor} Graphics ({name})"), "vendor": vendor,
                "utilizationPercent": util, "memoryUtilPercent": mem_pct,
                "memoryUsedMB": mem_used, "memoryTotalMB": mem_total, "memoryPercent": mem_pct,
                "temperatureC": Value::Null, "powerDrawW": Value::Null, "powerLimitW": Value::Null,
                "clockMHz": Value::Null, "fanPercent": Value::Null, "driverVersion": "sysfs",
            }));
            idx += 1;
        }
    }
    if !gpus.is_empty() {
        return (
            json!({ "available": true, "source": "sysfs", "gpus": gpus, "processes": [] }),
            Vec::new(),
        );
    }
    (
        json!({ "available": false, "source": "none", "gpus": [], "processes": [] }),
        Vec::new(),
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
