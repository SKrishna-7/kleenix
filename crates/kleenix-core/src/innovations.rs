use crate::cleaner::JunkCleaner;
use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::safety::{allocated_bytes, DeleteMode, FileIdentity, SafetyPolicy};
use crate::scanner::SystemScanner;
use crate::telemetry::TelemetryService;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rusqlite::params;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MODEL_EXTS: &[&str] = &[
    ".safetensors",
    ".gguf",
    ".ckpt",
    ".pt",
    ".pth",
    ".onnx",
    ".weights",
];
const REBUILDABLE_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    "target",
    "dist",
    "build",
];
const PROJECT_MARKERS: &[&str] = &[
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "composer.json",
    "Gemfile",
    ".git",
];

#[derive(Clone, Debug)]
struct IndexedTarget {
    id: String,
    path: PathBuf,
    size_bytes: u64,
    identity: FileIdentity,
}

#[derive(Clone)]
pub struct InnovationsService {
    db: Database,
    scanner: SystemScanner,
    telemetry: TelemetryService,
    cleaner: JunkCleaner,
    policy: SafetyPolicy,
    home: PathBuf,
    graveyard_index: Arc<Mutex<HashMap<String, IndexedTarget>>>,
    model_index: Arc<Mutex<HashMap<String, IndexedTarget>>>,
    last_graveyard: Arc<Mutex<Option<Value>>>,
}

impl InnovationsService {
    pub fn new(
        db: Database,
        scanner: SystemScanner,
        telemetry: TelemetryService,
        cleaner: JunkCleaner,
        home: PathBuf,
        data_dir: PathBuf,
    ) -> Self {
        let policy = SafetyPolicy::new(home.clone(), data_dir);
        Self {
            db,
            scanner,
            telemetry,
            cleaner,
            policy,
            home,
            graveyard_index: Arc::new(Mutex::new(HashMap::new())),
            model_index: Arc::new(Mutex::new(HashMap::new())),
            last_graveyard: Arc::new(Mutex::new(None)),
        }
    }

    fn make_id(p: &Path) -> String {
        let mut h = Sha256::new();
        h.update(p.as_os_str().as_encoded_bytes());
        hex::encode(h.finalize())[..16].to_string()
    }

    // ---------- 1. STORAGE TIME MACHINE ("What grew?") ----------
    pub fn record_snapshot(&self) -> AppResult<Value> {
        let Some(scan) = self.scanner.latest_completed_scan() else {
            return Err(AppError::InvalidInput(
                "Run a system scan first to save a storage snapshot.".to_string(),
            ));
        };
        let scan_id = scan["id"].as_str().unwrap_or("");
        let root_path = scan["root_path"].as_str().unwrap_or("/");
        let total_bytes = scan["total_bytes"].as_i64().unwrap_or(0);
        let file_count = scan["files_scanned"].as_i64().unwrap_or(0);
        let dir_count = scan["dirs_scanned"].as_i64().unwrap_or(0);

        let dirs: Vec<Value> = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT path, name, total_bytes, file_count
                     FROM sys_dirs WHERE scan_id = ? AND total_bytes >= 1048576
                     ORDER BY total_bytes DESC LIMIT 200",
                )?;
                let rows = stmt
                    .query_map(params![scan_id], |r| {
                        Ok(json!({
                            "path": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "bytes": r.get::<_, i64>(2)?,
                            "fileCount": r.get::<_, i64>(3)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let dirs_json = serde_json::to_string(&dirs).unwrap_or_else(|_| "[]".to_string());

        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO disk_snapshots (id, root_path, total_bytes, file_count, dir_count, top_dirs_json, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![id, root_path, total_bytes, file_count, dir_count, dirs_json, now],
            )?;
            let old: Vec<String> = {
                let mut stmt = conn.prepare(
                    "SELECT id FROM disk_snapshots ORDER BY created_at DESC LIMIT 100 OFFSET 30",
                )?;
                let r = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                r
            };
            for oid in old {
                conn.execute("DELETE FROM disk_snapshots WHERE id = ?", params![oid])?;
            }
            Ok(())
        })?;

        Ok(json!({ "id": id, "rootPath": root_path, "totalBytes": total_bytes, "createdAt": now }))
    }

    pub fn time_machine_report(&self) -> Value {
        let mut snaps = self.fetch_snapshots();
        if snaps.is_empty() && self.scanner.latest_completed_scan().is_some() {
            let _ = self.record_snapshot();
            snaps = self.fetch_snapshots();
        }
        if snaps.is_empty() {
            return json!({
                "hasSnapshots": false, "snapshots": [], "deltas": [],
                "totalDeltaBytes": 0, "daysUntilFull": Value::Null,
            });
        }

        let current = &snaps[0];
        let previous = snaps.get(1);
        let cur_dirs: Vec<Value> = serde_json::from_str(&current.5).unwrap_or_default();
        let prev_dirs: Vec<Value> = previous
            .map(|p| serde_json::from_str(&p.5).unwrap_or_default())
            .unwrap_or_default();

        let mut deltas = Vec::new();
        let mut total_delta: i64 = 0;
        let mut days_until_full: Option<i64> = None;

        if let Some(prev) = previous {
            total_delta = current.2 - prev.2;
            let prev_map: HashMap<String, i64> = prev_dirs
                .iter()
                .filter_map(|d| {
                    Some((
                        d["path"].as_str()?.to_string(),
                        d["bytes"].as_i64().unwrap_or(0),
                    ))
                })
                .collect();
            let cur_map: HashMap<String, i64> = cur_dirs
                .iter()
                .filter_map(|d| {
                    Some((
                        d["path"].as_str()?.to_string(),
                        d["bytes"].as_i64().unwrap_or(0),
                    ))
                })
                .collect();
            let all_paths: HashSet<String> =
                prev_map.keys().chain(cur_map.keys()).cloned().collect();
            for p in all_paths {
                if p == current.1 {
                    continue;
                }
                let cb = *cur_map.get(&p).unwrap_or(&0);
                let pb = *prev_map.get(&p).unwrap_or(&0);
                let diff = cb - pb;
                if diff.abs() >= 5 * 1024 * 1024 {
                    let name = Path::new(&p)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.clone());
                    deltas.push(json!({ "path": p, "name": name, "currentBytes": cb, "previousBytes": pb, "deltaBytes": diff }));
                }
            }
            deltas.sort_by_key(|d| std::cmp::Reverse(d["deltaBytes"].as_i64().unwrap_or(0).abs()));

            let avail = self
                .telemetry
                .latest()
                .and_then(|t| {
                    t.pointer("/storage/root/availBytes")
                        .and_then(Value::as_i64)
                })
                .unwrap_or(0);
            if total_delta > 0 && avail > 0 {
                let c_ts = DateTime::parse_from_rfc3339(&current.6)
                    .ok()
                    .map(|d| d.timestamp())
                    .unwrap_or(0);
                let p_ts = DateTime::parse_from_rfc3339(&prev.6)
                    .ok()
                    .map(|d| d.timestamp())
                    .unwrap_or(0);
                let elapsed_days = ((c_ts - p_ts) as f64 / 86_400.0).max(1.0 / 24.0);
                let bpd = total_delta as f64 / elapsed_days;
                if bpd > 10.0 * 1_048_576.0 {
                    days_until_full = Some((avail as f64 / bpd).round().clamp(1.0, 999.0) as i64);
                }
            }
        }

        let top_growers: Vec<Value> = deltas
            .iter()
            .filter(|d| d["deltaBytes"].as_i64().unwrap_or(0) > 0)
            .take(12)
            .cloned()
            .collect();
        let top_shrinkers: Vec<Value> = deltas
            .iter()
            .filter(|d| d["deltaBytes"].as_i64().unwrap_or(0) < 0)
            .take(8)
            .cloned()
            .collect();
        let top_current: Vec<Value> = cur_dirs
            .iter()
            .filter(|d| d["path"].as_str() != Some(current.1.as_str()))
            .take(10)
            .cloned()
            .collect();

        json!({
            "hasSnapshots": true,
            "current": { "id": current.0, "rootPath": current.1, "totalBytes": current.2, "fileCount": current.3, "createdAt": current.6 },
            "previous": previous.map(|p| json!({ "id": p.0, "rootPath": p.1, "totalBytes": p.2, "fileCount": p.3, "createdAt": p.6 })),
            "totalDeltaBytes": total_delta,
            "daysUntilFull": days_until_full,
            "topGrowers": top_growers,
            "topShrinkers": top_shrinkers,
            "topCurrentDirs": top_current,
            "snapshots": snaps.iter().map(|s| json!({
                "id": s.0, "rootPath": s.1, "totalBytes": s.2, "fileCount": s.3, "dirCount": s.4, "createdAt": s.6
            })).collect::<Vec<_>>(),
        })
    }

    fn fetch_snapshots(&self) -> Vec<(String, String, i64, i64, i64, String, String)> {
        self.db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, root_path, total_bytes, file_count, dir_count, top_dirs_json, created_at
                     FROM disk_snapshots ORDER BY created_at DESC LIMIT 30",
                )?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default()
    }

    // ---------- 2. AI MODEL MANAGER + LIVE GPU VRAM FIT ----------
    pub fn ai_models_report(&self) -> Value {
        let scan = self.scanner.latest_completed_scan();
        let tel = self.telemetry.latest();
        let gpu = tel.as_ref().and_then(|t| t.pointer("/gpu/gpus/0")).cloned();
        let ram_total = tel
            .as_ref()
            .and_then(|t| t.pointer("/ram/totalBytes").and_then(Value::as_u64))
            .unwrap_or(16 * 1_073_741_824);
        let gpu_vram_mb = gpu
            .as_ref()
            .and_then(|g| g.get("memoryTotalMB").and_then(Value::as_u64))
            .unwrap_or(0);
        let gpu_vram_bytes = gpu_vram_mb * 1_048_576;

        type RawModelEntry = (
            PathBuf,
            String,
            String,
            String,
            u64,
            i64,
            FileIdentity,
            bool,
        );
        let mut raw_models: HashMap<String, RawModelEntry> = HashMap::new();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

        let skip_dirs: HashSet<&str> = [
            "node_modules",
            ".git",
            ".npm",
            ".cargo",
            ".nvm",
            "snap",
            ".mozilla",
            ".config",
            "google-chrome",
            "chromium",
            "BraveSoftware",
            "thumbnails",
            "mesa_shader_cache",
            "ComputeCache",
            "__pycache__",
            "target",
        ]
        .into_iter()
        .collect();
        let data_clone = self.policy.kleenix_data_dir.clone();

        for ent in WalkDir::new(&self.home)
            .max_depth(9)
            .skip_hidden(false)
            .follow_links(false)
            .process_read_dir(move |_depth, _path, _state, children| {
                children.retain(|res| {
                    let Ok(e) = res else { return false };
                    if !e.file_type.is_dir() {
                        return true;
                    }
                    if e.path().starts_with(&data_clone) {
                        return false;
                    }
                    let n = e.file_name.to_string_lossy();
                    !skip_dirs.contains(n.as_ref())
                });
            })
            .into_iter()
            .flatten()
        {
            if ent.file_type.is_symlink() || !ent.file_type.is_file() {
                continue;
            }
            let p = ent.path();
            let ext = p
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            if !MODEL_EXTS.contains(&ext.as_str()) {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            let sz = allocated_bytes(meta.blocks() as i64, meta.size() as i64);
            if sz < 20_971_520 {
                continue;
            }
            let shared_link = !seen_inodes.insert((meta.dev(), meta.ino()));
            let identity = FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
                is_dir: false,
            };
            let ps = p.to_string_lossy().to_string();
            let parent = p
                .parent()
                .map(|pp| pp.to_string_lossy().to_string())
                .unwrap_or_default();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            raw_models.insert(
                ps,
                (p, parent, name, ext, sz, mtime_ms, identity, shared_link),
            );
        }

        let mut rows: Vec<_> = raw_models.into_iter().collect();
        rows.sort_by_key(|(_, r)| std::cmp::Reverse(r.4));

        let mut size_count: HashMap<u64, usize> = HashMap::new();
        let mut name_count: HashMap<String, usize> = HashMap::new();
        for (_, r) in &rows {
            *size_count.entry(r.4).or_insert(0) += 1;
            *name_count.entry(r.2.to_lowercase()).or_insert(0) += 1;
        }

        let mut new_idx = HashMap::new();
        let mut models = Vec::new();
        let (mut fits_count, mut offload_count, mut too_large_count, mut dup_count) = (0, 0, 0, 0);
        let mut total_bytes: u64 = 0;

        for (ps, (pb, parent, name, ext, sz, mtime_ms, identity, shared_link)) in rows {
            let id = Self::make_id(&pb);
            new_idx.insert(
                id.clone(),
                IndexedTarget {
                    id: id.clone(),
                    path: pb.clone(),
                    size_bytes: sz,
                    identity,
                },
            );
            let fit = compute_vram_fit(sz, gpu_vram_bytes, ram_total);
            match fit["status"].as_str() {
                Some("fits") => fits_count += 1,
                Some("offload") => offload_count += 1,
                Some("too_large") => too_large_count += 1,
                _ => {}
            }
            let is_dup = !shared_link
                && ((sz >= 50 * 1_048_576 && *size_count.get(&sz).unwrap_or(&0) > 1)
                    || (sz >= 50 * 1_048_576
                        && name.len() > 10
                        && *name_count.get(&name.to_lowercase()).unwrap_or(&0) > 1));
            if is_dup {
                dup_count += 1;
            }
            if !shared_link {
                total_bytes += sz;
            }
            models.push(json!({
                "id": id,
                "path": ps,
                "parentDir": parent,
                "name": name,
                "ext": ext,
                "format": detect_model_format(&name, &ext),
                "sizeBytes": sz,
                "mtimeMs": mtime_ms,
                "lastUsedApprox": true,
                "sharedFile": shared_link,
                "fit": fit,
                "isDuplicate": is_dup,
                "protected": self.policy.validate_target(&pb).is_err(),
            }));
        }

        if let Ok(mut g) = self.model_index.lock() {
            *g = new_idx;
        }

        json!({
            "hasScan": scan.is_some() || !models.is_empty(),
            "gpu": gpu.map(|g| json!({
                "name": g.get("name").cloned().unwrap_or(Value::Null),
                "memoryTotalMB": gpu_vram_mb,
                "memoryUsedMB": g.get("memoryUsedMB").cloned().unwrap_or(json!(0)),
                "memoryTotalBytes": gpu_vram_bytes,
                "utilizationPercent": g.get("utilizationPercent").cloned().unwrap_or(json!(0)),
                "temperatureC": g.get("temperatureC").cloned().unwrap_or(Value::Null),
            })),
            "summary": {
                "count": models.len(),
                "totalBytes": total_bytes,
                "fitsCount": fits_count,
                "offloadCount": offload_count,
                "tooLargeCount": too_large_count,
                "duplicateCount": dup_count,
            },
            "models": models,
        })
    }

    /// Safely moves an indexed AI model to Trash by ID (never raw path).
    pub fn trash_model(&self, model_id: &str, dry_run: bool) -> AppResult<Value> {
        let item = self
            .model_index
            .lock()
            .map_err(AppError::from_lock)?
            .get(model_id)
            .cloned()
            .ok_or(AppError::UnknownItemId)?;
        let path_str = item.path.display().to_string();
        if dry_run {
            self.policy.validate_target(&item.path)?;
            return Ok(
                json!({ "dryRun": true, "id": model_id, "path": path_str, "sizeBytes": item.size_bytes, "mode": "trash" }),
            );
        }
        match self
            .policy
            .safe_delete(&item.path, Some(item.identity), DeleteMode::Trash, false)
        {
            Ok(outcome) => {
                self.db.log_deletion(
                    "model.trash",
                    Some(model_id),
                    &outcome.path,
                    item.size_bytes,
                    outcome.bytes_freed,
                    "trash",
                    "ok",
                    None,
                );
                if let Ok(mut g) = self.model_index.lock() {
                    g.remove(model_id);
                }
                Ok(
                    json!({ "ok": true, "id": model_id, "path": outcome.path, "bytesFreed": outcome.bytes_freed, "mode": "trash" }),
                )
            }
            Err(e) => {
                let msg = e.to_string();
                self.db.log_deletion(
                    "model.trash",
                    Some(model_id),
                    &path_str,
                    item.size_bytes,
                    0,
                    "trash",
                    "error",
                    Some(&msg),
                );
                Err(e)
            }
        }
    }

    // ---------- 3. STALE PROJECT FINDER (with rebuild commands) ----------
    pub fn last_graveyard(&self) -> Option<Value> {
        self.last_graveyard.lock().ok().and_then(|g| g.clone())
    }

    pub fn scan_graveyard(&self) -> Value {
        let started = Instant::now();
        let mut new_index = HashMap::new();
        let mut projects = Vec::new();
        let markers: HashSet<&str> = PROJECT_MARKERS.iter().copied().collect();
        let rebuild: HashSet<&str> = REBUILDABLE_DIRS.iter().copied().collect();
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.home.clone(), 0)];
        let mut walked = 0usize;

        while let Some((dir, depth)) = stack.pop() {
            if depth > 5 || walked >= 12_000 || dir.starts_with(&self.policy.kleenix_data_dir) {
                continue;
            }
            walked += 1;
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries = Vec::new();
            let mut names = HashSet::new();
            for e in read_dir.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                names.insert(name.clone());
                if let Ok(ft) = e.file_type() {
                    entries.push((name, e.path(), ft.is_dir(), ft.is_symlink()));
                }
            }
            let dir_str = dir.to_string_lossy();
            let is_proj = depth >= 1
                && markers.iter().any(|m| names.contains(*m))
                && !dir_str.contains("/node_modules/")
                && !dir_str.contains("/.venv/");

            if is_proj {
                let mut artifacts = Vec::new();
                for (name, p, is_dir, is_sym) in &entries {
                    if !*is_dir
                        || *is_sym
                        || !rebuild.contains(name.as_str())
                        || self.policy.validate_target(p).is_err()
                    {
                        continue;
                    }
                    let Ok(identity) = FileIdentity::from_path_nofollow(p) else {
                        continue;
                    };
                    let (bytes, files) = dir_size_allocated_quick(p, identity.dev, 25_000);
                    if bytes >= 512 * 1024 {
                        let id = Self::make_id(p);
                        let ps = p.to_string_lossy().to_string();
                        let rebuild_cmd = rebuild_command_for(name);
                        new_index.insert(
                            id.clone(),
                            IndexedTarget {
                                id: id.clone(),
                                path: p.clone(),
                                size_bytes: bytes,
                                identity,
                            },
                        );
                        artifacts.push(json!({
                            "id": id, "name": name, "path": ps, "projectPath": dir_str.to_string(),
                            "sizeBytes": bytes, "fileCount": files, "rebuildCmd": rebuild_cmd,
                        }));
                    }
                }
                if !artifacts.is_empty() {
                    artifacts.sort_by(|a, b| b["sizeBytes"].as_u64().cmp(&a["sizeBytes"].as_u64()));
                    let last_edit_ms = project_last_edit_ms(&dir, &rebuild);
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as i64;
                    let idle_days = ((now_ms - last_edit_ms).max(0) / 86_400_000) as u64;
                    let mut stack_tags = Vec::new();
                    if names.contains("package.json") {
                        stack_tags.push("Node.js");
                    }
                    if names.contains("pyproject.toml") || names.contains("requirements.txt") {
                        stack_tags.push("Python");
                    }
                    if names.contains("Cargo.toml") {
                        stack_tags.push("Rust");
                    }
                    if names.contains("go.mod") {
                        stack_tags.push("Go");
                    }
                    if stack_tags.is_empty() {
                        stack_tags.push("Code");
                    }
                    let rel = dir
                        .strip_prefix(&self.home)
                        .map(|r| r.to_string_lossy().to_string())
                        .unwrap_or_else(|_| dir_str.to_string());
                    let reclaim: u64 = artifacts
                        .iter()
                        .map(|a| a["sizeBytes"].as_u64().unwrap_or(0))
                        .sum();
                    projects.push(json!({
                        "path": dir_str.to_string(),
                        "name": dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                        "relativePath": rel,
                        "stack": stack_tags,
                        "lastEditMs": last_edit_ms,
                        "idleDays": idle_days,
                        "reclaimableBytes": reclaim,
                        "artifacts": artifacts,
                    }));
                }
                if depth <= 2 {
                    for (name, p, is_dir, is_sym) in entries {
                        if is_dir
                            && !is_sym
                            && !name.starts_with('.')
                            && !rebuild.contains(name.as_str())
                        {
                            stack.push((p, depth + 1));
                        }
                    }
                }
                continue;
            }

            for (name, p, is_dir, is_sym) in entries {
                if !is_dir || is_sym {
                    continue;
                }
                if depth == 0 && (name.starts_with('.') || name == "snap") {
                    continue;
                }
                if rebuild.contains(name.as_str()) || name == ".git" {
                    continue;
                }
                stack.push((p, depth + 1));
            }
        }

        projects.sort_by(|a, b| {
            b["reclaimableBytes"]
                .as_u64()
                .cmp(&a["reclaimableBytes"].as_u64())
        });
        let total_reclaim: u64 = projects
            .iter()
            .map(|p| p["reclaimableBytes"].as_u64().unwrap_or(0))
            .sum();
        if let Ok(mut idx) = self.graveyard_index.lock() {
            *idx = new_index;
        }
        let result = json!({
            "scannedAt": Utc::now().to_rfc3339(),
            "durationMs": started.elapsed().as_millis() as u64,
            "projectCount": projects.len(),
            "totalReclaimableBytes": total_reclaim,
            "projects": projects,
        });
        if let Ok(mut g) = self.last_graveyard.lock() {
            *g = Some(result.clone());
        }
        result
    }

    pub fn clean_graveyard(&self, ids: &[String], dry_run: bool) -> AppResult<Value> {
        if ids.is_empty() {
            return Err(AppError::InvalidInput(
                "Select at least one rebuildable folder to clean.".to_string(),
            ));
        }
        let rebuild: HashSet<&str> = REBUILDABLE_DIRS.iter().copied().collect();
        let mut freed_bytes: u64 = 0;
        let mut cleaned_count: u64 = 0;
        let mut errors = Vec::new();
        let mut preview = Vec::new();
        let removed: HashSet<&str> = ids.iter().map(String::as_str).collect();

        for id in ids {
            let item = self
                .graveyard_index
                .lock()
                .map_err(AppError::from_lock)?
                .get(id)
                .cloned();
            let Some(item) = item else {
                errors.push(
                    json!({ "id": id, "path": "", "error": AppError::UnknownItemId.to_string() }),
                );
                continue;
            };
            let base = item
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let ps = item.path.display().to_string();
            if !rebuild.contains(base.as_str()) {
                errors.push(json!({ "id": id, "path": ps, "error": "Not a recognized rebuildable directory" }));
                continue;
            }
            if dry_run {
                match self.policy.validate_target(&item.path) {
                    Ok(_) => preview.push(json!({ "id": item.id, "path": ps, "sizeBytes": item.size_bytes, "mode": "permanent" })),
                    Err(e) => errors.push(json!({ "id": id, "path": ps, "error": e.to_string() })),
                }
                continue;
            }
            match self.policy.safe_delete(
                &item.path,
                Some(item.identity),
                DeleteMode::Permanent,
                false,
            ) {
                Ok(outcome) => {
                    freed_bytes += outcome.bytes_freed;
                    cleaned_count += 1;
                    self.db.log_deletion(
                        "graveyard.clean",
                        Some(id),
                        &outcome.path,
                        item.size_bytes,
                        outcome.bytes_freed,
                        "permanent",
                        "ok",
                        None,
                    );
                    if let Ok(mut g) = self.graveyard_index.lock() {
                        g.remove(id);
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.db.log_deletion(
                        "graveyard.clean",
                        Some(id),
                        &ps,
                        item.size_bytes,
                        0,
                        "permanent",
                        "error",
                        Some(&msg),
                    );
                    errors.push(json!({ "id": id, "path": ps, "error": msg }));
                }
            }
        }

        let updated = if dry_run {
            self.last_graveyard()
        } else if let Ok(mut g) = self.last_graveyard.lock() {
            if let Some(last) = g.as_mut() {
                let err_paths: HashSet<String> = errors
                    .iter()
                    .filter_map(|e| e["path"].as_str().map(str::to_string))
                    .collect();
                let mut new_projects = Vec::new();
                if let Some(arr) = last["projects"].as_array() {
                    for proj in arr {
                        let rem: Vec<Value> = proj["artifacts"]
                            .as_array()
                            .map(|arts| {
                                arts.iter()
                                    .filter(|a| {
                                        !removed.contains(a["id"].as_str().unwrap_or(""))
                                            || err_paths.contains(a["path"].as_str().unwrap_or(""))
                                    })
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !rem.is_empty() {
                            let mut np = proj.clone();
                            let rb: u64 = rem
                                .iter()
                                .map(|a| a["sizeBytes"].as_u64().unwrap_or(0))
                                .sum();
                            np["artifacts"] = json!(rem);
                            np["reclaimableBytes"] = json!(rb);
                            new_projects.push(np);
                        }
                    }
                }
                let total: u64 = new_projects
                    .iter()
                    .map(|p| p["reclaimableBytes"].as_u64().unwrap_or(0))
                    .sum();
                last["projectCount"] = json!(new_projects.len());
                last["totalReclaimableBytes"] = json!(total);
                last["projects"] = json!(new_projects);
            }
            g.clone()
        } else {
            None
        };

        Ok(json!({
            "dryRun": dry_run,
            "preview": preview,
            "freedBytes": freed_bytes,
            "cleanedCount": cleaned_count,
            "errors": errors,
            "updatedScan": updated,
        }))
    }

    // ---------- 4. BOOST MODE ----------
    pub fn boost_candidates(&self, mode: &str) -> Value {
        let (safe_mode, hints): (&str, &[&str]) = match mode {
            "gaming" => (
                "gaming",
                &[
                    "chrome", "chromium", "brave", "firefox", "discord", "slack", "code", "cursor",
                    "python", "python3", "jupyter", "ollama", "node",
                ],
            ),
            "battery" => (
                "battery",
                &[
                    "chrome", "chromium", "brave", "firefox", "steam", "spotify", "discord",
                    "slack", "ollama",
                ],
            ),
            _ => (
                "ai",
                &[
                    "chrome", "chromium", "brave", "firefox", "discord", "slack", "spotify",
                    "steam", "vlc", "code", "cursor",
                ],
            ),
        };
        let tel = self.telemetry.latest();
        let gpu_map: HashMap<i64, f64> = tel
            .as_ref()
            .and_then(|t| t.pointer("/gpu/processes").and_then(Value::as_array))
            .map(|arr| {
                arr.iter()
                    .filter_map(|g| {
                        Some((g["pid"].as_i64()?, g["memoryMB"].as_f64().unwrap_or(0.0)))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut candidates: Vec<Value> = tel
            .as_ref()
            .and_then(|t| t.get("processes").and_then(Value::as_array))
            .map(|arr| {
                arr.iter()
                    .filter(|p| {
                        !p["protected"].as_bool().unwrap_or(false)
                            && p["rssBytes"].as_u64().unwrap_or(0) >= 40 * 1_048_576
                    })
                    .map(|p| {
                        let pid = p["pid"].as_i64().unwrap_or(0);
                        let comm = p["command"].as_str().unwrap_or("");
                        let lower = comm.to_lowercase();
                        let vram = *gpu_map.get(&pid).unwrap_or(&0.0);
                        let rec =
                            hints.iter().any(|h| lower.contains(h)) || gpu_map.contains_key(&pid);
                        json!({
                            "pid": pid,
                            "startTime": p["startTime"],
                            "command": comm,
                            "user": p["user"],
                            "rssBytes": p["rssBytes"],
                            "memPercent": p["memPercent"],
                            "cpuPercent": p["cpuPercent"],
                            "vramMB": vram,
                            "recommended": rec,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        candidates.sort_by(|a, b| {
            b["recommended"]
                .as_bool()
                .unwrap_or(false)
                .cmp(&a["recommended"].as_bool().unwrap_or(false))
                .then_with(|| b["rssBytes"].as_u64().cmp(&a["rssBytes"].as_u64()))
        });
        let rec_ram: u64 = candidates
            .iter()
            .filter(|c| c["recommended"].as_bool().unwrap_or(false))
            .map(|c| c["rssBytes"].as_u64().unwrap_or(0))
            .sum();
        let rec_vram: f64 = candidates
            .iter()
            .filter(|c| c["recommended"].as_bool().unwrap_or(false))
            .map(|c| c["vramMB"].as_f64().unwrap_or(0.0))
            .sum();

        json!({ "mode": safe_mode, "candidates": candidates.into_iter().take(20).collect::<Vec<_>>(), "recommendedRamBytes": rec_ram, "recommendedVramMB": rec_vram })
    }

    // ---------- 5. PC HEALTH SCORE ----------
    pub fn health_score(&self) -> Value {
        let tel = self.telemetry.latest();
        let ram_pct = tel
            .as_ref()
            .and_then(|t| t.pointer("/ram/percent").and_then(Value::as_f64))
            .unwrap_or(0.0);
        let disk_pct = tel
            .as_ref()
            .and_then(|t| t.pointer("/storage/root/percent").and_then(Value::as_f64))
            .unwrap_or(0.0);
        let gpu_temp = tel.as_ref().and_then(|t| {
            t.pointer("/gpu/gpus/0/temperatureC")
                .and_then(Value::as_f64)
        });
        let nvme_temp = read_nvme_temp_c();
        let safe_junk_gb = self
            .cleaner
            .last_scan()
            .and_then(|j| j["safeBytes"].as_f64())
            .unwrap_or(0.0)
            / 1_073_741_824.0;

        let mut score: i32 = 100;
        let mut factors = Vec::new();
        if disk_pct >= 92.0 {
            score -= 28;
            factors.push(json!({ "area": "Storage", "delta": -28, "status": "critical", "tip": format!("Root disk is {disk_pct:.0}% full — run Junk Cleaner or AI Model Hub.") }));
        } else if disk_pct >= 82.0 {
            score -= 14;
            factors.push(json!({ "area": "Storage", "delta": -14, "status": "warning", "tip": format!("Root disk is {disk_pct:.0}% full — consider freeing space soon.") }));
        } else {
            factors.push(json!({ "area": "Storage", "delta": 0, "status": "good", "tip": format!("Root disk headroom is healthy ({disk_pct:.0}% used).") }));
        }
        if ram_pct >= 90.0 {
            score -= 24;
            factors.push(json!({ "area": "RAM", "delta": -24, "status": "critical", "tip": format!("High RAM pressure ({ram_pct:.1}%) — use Boost Mode.") }));
        } else if ram_pct >= 75.0 {
            score -= 10;
            factors.push(json!({ "area": "RAM", "delta": -10, "status": "warning", "tip": format!("Moderate RAM usage ({ram_pct:.1}%).") }));
        } else {
            factors.push(json!({ "area": "RAM", "delta": 0, "status": "good", "tip": format!("Memory pressure is low ({ram_pct:.1}% used).") }));
        }
        if let Some(gt) = gpu_temp {
            if gt >= 85.0 {
                score -= 22;
                factors.push(json!({ "area": "GPU Thermals", "delta": -22, "status": "critical", "tip": format!("GPU is running hot ({gt:.0}°C).") }));
            } else if gt >= 74.0 {
                score -= 8;
                factors.push(json!({ "area": "GPU Thermals", "delta": -8, "status": "warning", "tip": format!("GPU is warm ({gt:.0}°C).") }));
            } else {
                factors.push(json!({ "area": "GPU Thermals", "delta": 0, "status": "good", "tip": format!("GPU cooling looks great ({gt:.0}°C).") }));
            }
        }
        if let Some(nt) = nvme_temp {
            if nt >= 70 {
                score -= 14;
                factors.push(json!({ "area": "SSD Temp", "delta": -14, "status": "warning", "tip": format!("NVMe SSD temperature is elevated ({nt}°C).") }));
            } else {
                factors.push(json!({ "area": "SSD Temp", "delta": 0, "status": "good", "tip": format!("NVMe SSD temperature is normal ({nt}°C).") }));
            }
        }
        if safe_junk_gb >= 5.0 {
            score -= 12;
            factors.push(json!({ "area": "Junk Buildup", "delta": -12, "status": "warning", "tip": format!("{safe_junk_gb:.1} GB of safe caches can be cleaned.") }));
        } else if safe_junk_gb >= 1.5 {
            score -= 5;
            factors.push(json!({ "area": "Junk Buildup", "delta": -5, "status": "warning", "tip": format!("{safe_junk_gb:.1} GB of safe caches found.") }));
        }
        score = score.clamp(0, 100);
        let grade = if score >= 90 {
            "Excellent"
        } else if score >= 75 {
            "Healthy"
        } else if score >= 55 {
            "Needs Attention"
        } else {
            "Critical"
        };
        json!({ "score": score, "grade": grade, "nvmeTempC": nvme_temp, "factors": factors })
    }

    // ---------- 6. CTRL+K QUICK SEARCH ----------
    pub fn quick_search(&self, query: &str) -> Value {
        let q = query.trim();
        if q.len() < 2 {
            return json!({ "files": [], "vaultFiles": [], "processes": [] });
        }
        let like = format!("%{q}%");
        let files: Vec<Value> = self
            .scanner
            .latest_completed_scan()
            .and_then(|sc| {
                let sid = sc["id"].as_str()?.to_string();
                self.db
                    .with_conn(|conn| {
                        let mut stmt = conn.prepare(
                            "SELECT id, path, name, category, allocated_bytes FROM sys_files
                             WHERE scan_id = ? AND name LIKE ? ORDER BY allocated_bytes DESC LIMIT 8",
                        )?;
                        let r = stmt
                            .query_map(params![sid, like], |row| {
                                Ok(json!({
                                    "id": row.get::<_, i64>(0)?,
                                    "path": row.get::<_, String>(1)?,
                                    "name": row.get::<_, String>(2)?,
                                    "category": row.get::<_, String>(3)?,
                                    "sizeBytes": row.get::<_, i64>(4)?,
                                }))
                            })?
                            .collect::<Result<Vec<_>, _>>()?;
                        Ok(r)
                    })
                    .ok()
            })
            .unwrap_or_default();

        let q_lower = q.to_lowercase();
        let processes: Vec<Value> = self
            .telemetry
            .latest()
            .and_then(|t| t.get("processes").and_then(Value::as_array).cloned())
            .map(|arr| {
                arr.into_iter()
                    .filter(|p| {
                        p["command"]
                            .as_str()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&q_lower)
                            || p["pid"].to_string().contains(q)
                    })
                    .take(5)
                    .collect()
            })
            .unwrap_or_default();

        json!({ "files": files, "vaultFiles": [], "processes": processes })
    }
}

fn rebuild_command_for(dir_name: &str) -> &'static str {
    match dir_name {
        "node_modules" => "npm install",
        ".venv" | "venv" => "python3 -m venv .venv && pip install -r requirements.txt",
        "target" => "cargo build",
        "dist" | "build" | ".next" | ".nuxt" => "npm run build",
        _ => "Auto-regenerated on next run",
    }
}

fn detect_model_format(name: &str, ext: &str) -> &'static str {
    let lower = name.to_lowercase();
    if ext == ".gguf" {
        return "GGUF (Quantized LLM)";
    }
    if ext == ".safetensors" {
        if lower.contains("lora") {
            return "SafeTensors LoRA";
        }
        if lower.contains("vae") {
            return "SafeTensors VAE";
        }
        if lower.contains("diffusion") || lower.contains("xl") || lower.contains("flux") {
            return "Diffusion Weights";
        }
        return "SafeTensors";
    }
    if ext == ".onnx" {
        return "ONNX Runtime";
    }
    if ext == ".ckpt" {
        return "Checkpoint";
    }
    if ext == ".pt" || ext == ".pth" {
        return "PyTorch Weights";
    }
    "Model / Tensor"
}

fn compute_vram_fit(size_bytes: u64, gpu_vram_bytes: u64, ram_total_bytes: u64) -> Value {
    let est = (size_bytes as f64) * 1.18;
    if gpu_vram_bytes == 0 {
        return json!({ "status": "cpu_only", "label": "No GPU Detected", "estVramBytes": est, "tone": "neutral" });
    }
    let vram = gpu_vram_bytes as f64;
    let ram = ram_total_bytes as f64;
    if est <= vram * 0.92 {
        json!({ "status": "fits", "label": "Fits in VRAM", "estVramBytes": est, "tone": "success" })
    } else if est <= vram * 1.85 && est <= vram + ram * 0.5 {
        json!({ "status": "offload", "label": "Partial RAM Offload", "estVramBytes": est, "tone": "warning" })
    } else {
        json!({ "status": "too_large", "label": "Exceeds VRAM", "estVramBytes": est, "tone": "danger" })
    }
}

fn dir_size_allocated_quick(dir: &Path, root_dev: u64, max_entries: usize) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut seen_inodes = HashSet::new();
    for (i, ent) in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .enumerate()
    {
        if i >= max_entries {
            break;
        }
        let Ok(e) = ent else { continue };
        if e.file_type.is_symlink() || !e.file_type.is_file() {
            continue;
        }
        let Ok(m) = e.metadata() else { continue };
        if m.dev() != root_dev {
            continue;
        }
        if seen_inodes.insert((m.dev(), m.ino())) {
            bytes += allocated_bytes(m.blocks() as i64, m.size() as i64);
            files += 1;
        }
    }
    (bytes, files)
}

fn project_last_edit_ms(proj_dir: &Path, rebuild: &HashSet<&str>) -> i64 {
    let mut latest: i64 = 0;
    let mut stack = vec![(proj_dir.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if visited >= 120 {
            break;
        }
        visited += 1;
        let Ok(ents) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in ents.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if rebuild.contains(name.as_str()) || name == ".git" {
                continue;
            }
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if let Ok(mod_t) = m.modified() {
                    if let Ok(d) = mod_t.duration_since(UNIX_EPOCH) {
                        latest = latest.max(d.as_millis() as i64);
                    }
                }
                if m.is_dir() && depth < 2 && !name.starts_with('.') {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    if latest > 0 {
        latest
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
    }
}

fn read_nvme_temp_c() -> Option<i64> {
    for ent in fs::read_dir("/sys/class/hwmon").ok()?.flatten() {
        let dir = ent.path();
        let name = fs::read_to_string(dir.join("name")).ok()?;
        if name.trim() == "nvme" {
            let milli = fs::read_to_string(dir.join("temp1_input"))
                .ok()?
                .trim()
                .parse::<i64>()
                .ok()?;
            if milli > 0 {
                return Some((milli as f64 / 1000.0).round() as i64);
            }
        }
    }
    None
}
