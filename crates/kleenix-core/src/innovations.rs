use crate::cleaner::JunkCleaner;
use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::process::run_cmd_with_timeout;
use crate::safety::{
    allocated_bytes, DeleteMode, FileIdentity, SafetyPolicy, GLOBAL_OR_EDITOR_SKIP_DIRS,
};
use crate::scanner::SystemScanner;
use crate::telemetry::TelemetryService;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use regex_lite::Regex;
use rusqlite::params;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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

/// Required project marker files for each rebuildable folder name.
/// `.git` alone is **never** sufficient to treat a folder as safely rebuildable.
fn required_markers_for(dir_name: &str) -> &'static [&'static str] {
    match dir_name {
        "node_modules" | ".next" | ".nuxt" | ".turbo" | ".parcel-cache" => &["package.json"],
        "target" => &["Cargo.toml", "pom.xml"],
        "dist" | "build" => &["package.json", "Cargo.toml", "pyproject.toml", "go.mod"],
        ".venv" | "venv" | "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" => &[
            "pyproject.toml",
            "requirements.txt",
            "setup.py",
            "setup.cfg",
        ],
        _ => &[],
    }
}

/// Folders that must be moved to Trash (reversible) rather than permanently unlinked.
fn graveyard_delete_mode(dir_name: &str) -> DeleteMode {
    match dir_name {
        "dist" | "build" | ".venv" | "venv" => DeleteMode::Trash,
        _ => DeleteMode::Permanent,
    }
}

#[derive(Clone, Debug)]
enum ModelKind {
    HfRepoFolder { allowed_root: PathBuf },
    StandaloneFile { allowed_root: PathBuf },
    OllamaModel { model_ref: String },
}

#[derive(Clone, Debug)]
struct IndexedModel {
    id: String,
    path: PathBuf,
    size_bytes: u64,
    identity: Option<FileIdentity>,
    kind: ModelKind,
}

#[derive(Clone, Debug)]
struct IndexedArtifact {
    id: String,
    name: String,
    path: PathBuf,
    project_dir: PathBuf,
    size_bytes: u64,
    identity: FileIdentity,
    mode: DeleteMode,
}

#[derive(Clone)]
pub struct InnovationsService {
    db: Database,
    scanner: SystemScanner,
    telemetry: TelemetryService,
    cleaner: JunkCleaner,
    policy: SafetyPolicy,
    home: PathBuf,
    graveyard_index: Arc<Mutex<HashMap<String, IndexedArtifact>>>,
    graveyard_previews: Arc<Mutex<HashMap<String, HashMap<String, IndexedArtifact>>>>,
    model_index: Arc<Mutex<HashMap<String, IndexedModel>>>,
    model_previews: Arc<Mutex<HashMap<String, IndexedModel>>>,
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
            graveyard_previews: Arc::new(Mutex::new(HashMap::new())),
            model_index: Arc::new(Mutex::new(HashMap::new())),
            model_previews: Arc::new(Mutex::new(HashMap::new())),
            last_graveyard: Arc::new(Mutex::new(None)),
        }
    }

    fn make_id(s: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(s);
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
        let gpu = tel
            .as_ref()
            .and_then(|t| t.get("gpu"))
            .and_then(crate::telemetry::select_primary_gpu)
            .cloned();
        let ram_total = tel
            .as_ref()
            .and_then(|t| t.pointer("/ram/totalBytes").and_then(Value::as_u64))
            .unwrap_or(16 * 1_073_741_824);
        let live_vram_mb = gpu
            .as_ref()
            .and_then(|g| g.get("memoryTotalMB").and_then(Value::as_u64))
            .filter(|mb| *mb > 0);
        let cached_vram_mb = gpu
            .as_ref()
            .and_then(|g| g.get("cachedMemoryTotalMB").and_then(Value::as_u64))
            .filter(|mb| *mb > 0);
        let gpu_vram_mb = live_vram_mb.or(cached_vram_mb);
        let vram_cached = live_vram_mb.is_none() && cached_vram_mb.is_some();
        let gpu_vram_bytes = gpu_vram_mb.map(|mb| mb * 1_048_576);

        let mut new_idx: HashMap<String, IndexedModel> = HashMap::new();
        let mut models: Vec<Value> = Vec::new();
        let (
            mut fits_count,
            mut offload_count,
            mut too_large_count,
            mut unknown_count,
            mut dup_count,
        ) = (0, 0, 0, 0, 0);
        let mut total_bytes: u64 = 0;

        let mut push_model = |id: String,
                              name: String,
                              parent_dir: String,
                              path: PathBuf,
                              ext: String,
                              format: &str,
                              sz: u64,
                              mtime_ms: i64,
                              shared_link: bool,
                              is_dup: bool,
                              delete_mode: &str,
                              permanent_warning: Option<&str>,
                              source: &str,
                              identity: Option<FileIdentity>,
                              kind: ModelKind,
                              protected: bool| {
            let fit = compute_vram_fit(sz, gpu_vram_bytes, ram_total);
            match fit["status"].as_str() {
                Some("fits") => fits_count += 1,
                Some("offload") => offload_count += 1,
                Some("too_large") => too_large_count += 1,
                Some("unknown") => unknown_count += 1,
                _ => {}
            }
            if is_dup {
                dup_count += 1;
            }
            if !shared_link {
                total_bytes = total_bytes.saturating_add(sz);
            }
            let ps = path.to_string_lossy().to_string();
            new_idx.insert(
                id.clone(),
                IndexedModel {
                    id: id.clone(),
                    path,
                    size_bytes: sz,
                    identity,
                    kind,
                },
            );
            models.push(json!({
                "id": id,
                "path": ps,
                "parentDir": parent_dir,
                "name": name,
                "ext": ext,
                "format": format,
                "source": source,
                "deleteMode": delete_mode,
                "warning": permanent_warning,
                "sizeBytes": sz,
                "mtimeMs": mtime_ms,
                "lastUsedApprox": true,
                "sharedFile": shared_link,
                "fit": fit,
                "isDuplicate": is_dup,
                "protected": protected,
            }));
        };

        // 1. Hugging Face Hub: act ONLY on whole `models--*` directories under ~/.cache/huggingface/hub
        //    (never individual files, never ~/.cache/huggingface/token or stored_tokens).
        let hf_hub = self.policy.hf_hub_root();
        if let Ok(ents) = fs::read_dir(&hf_hub) {
            for ent in ents.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.starts_with("models--") {
                    continue;
                }
                let p = ent.path();
                if self.policy.validate_under_root(&p, &hf_hub, false).is_err() {
                    continue;
                }
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if !identity.is_dir {
                    continue;
                }
                let (sz, _files) = dir_size_allocated_quick(&p, identity.dev, 50_000);
                if sz == 0 {
                    continue;
                }
                let display_name = name
                    .strip_prefix("models--")
                    .unwrap_or(&name)
                    .replace("--", "/");
                let mtime_ms = fs::symlink_metadata(&p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let id = Self::make_id(p.as_os_str().as_encoded_bytes());
                push_model(
                    id,
                    display_name,
                    hf_hub.to_string_lossy().to_string(),
                    p,
                    String::new(),
                    "Hugging Face Hub (repo folder)",
                    sz,
                    mtime_ms,
                    false,
                    false,
                    "trash",
                    None,
                    "huggingface",
                    Some(identity),
                    ModelKind::HfRepoFolder {
                        allowed_root: hf_hub.clone(),
                    },
                    false,
                );
            }
        }

        // 2. Ollama models: read manifests only, NEVER delete raw blobs directly.
        //    Removal executes `ollama rm <model_ref>` (permanent, skips Trash).
        let ollama_models_root = self.home.join(".ollama/models");
        for (model_ref, manifest_path, sz, mtime_ms) in list_ollama_models(&ollama_models_root) {
            let id = Self::make_id(format!("ollama:{model_ref}").as_bytes());
            push_model(
                id,
                model_ref.clone(),
                ollama_models_root.to_string_lossy().to_string(),
                manifest_path,
                String::new(),
                "Ollama (manifest)",
                sz,
                mtime_ms,
                false,
                false,
                "ollama_rm",
                Some("Removes this Ollama model permanently using 'ollama rm' (skips Trash)."),
                "ollama",
                None,
                ModelKind::OllamaModel { model_ref },
                false,
            );
        }

        // 3. Standalone local model files under narrow explicit roots (never HF hub or Ollama)
        type RawModelFile = (
            PathBuf,
            PathBuf,
            String,
            String,
            String,
            u64,
            i64,
            FileIdentity,
            bool,
        );
        let mut raw_files: Vec<RawModelFile> = Vec::new();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        for root in self.policy.standalone_model_roots() {
            if !root.exists() {
                continue;
            }
            for ent in WalkDir::new(&root)
                .max_depth(7)
                .skip_hidden(false)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if ent.file_type.is_symlink() || !ent.file_type.is_file() {
                    continue;
                }
                let p = ent.path();
                if self.policy.validate_under_root(&p, &root, false).is_err() {
                    continue;
                }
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
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                let shared_link = !seen_inodes.insert((meta.dev(), meta.ino()));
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
                raw_files.push((
                    p,
                    root.clone(),
                    parent,
                    name,
                    ext,
                    sz,
                    mtime_ms,
                    identity,
                    shared_link,
                ));
            }
        }

        let mut size_count: HashMap<u64, usize> = HashMap::new();
        let mut name_count: HashMap<String, usize> = HashMap::new();
        for r in &raw_files {
            *size_count.entry(r.5).or_insert(0) += 1;
            *name_count.entry(r.3.to_lowercase()).or_insert(0) += 1;
        }
        for (pb, root, parent, name, ext, sz, mtime_ms, identity, shared_link) in raw_files {
            let id = Self::make_id(pb.as_os_str().as_encoded_bytes());
            let is_dup = !shared_link
                && ((sz >= 50 * 1_048_576 && *size_count.get(&sz).unwrap_or(&0) > 1)
                    || (sz >= 50 * 1_048_576
                        && name.len() > 10
                        && *name_count.get(&name.to_lowercase()).unwrap_or(&0) > 1));
            push_model(
                id,
                name.clone(),
                parent,
                pb,
                ext.clone(),
                detect_model_format(&name, &ext),
                sz,
                mtime_ms,
                shared_link,
                is_dup,
                "trash",
                None,
                "file",
                Some(identity),
                ModelKind::StandaloneFile { allowed_root: root },
                false,
            );
        }

        models.sort_by(|a, b| b["sizeBytes"].as_u64().cmp(&a["sizeBytes"].as_u64()));

        if let Ok(mut g) = self.model_index.lock() {
            *g = new_idx;
        }
        if let Ok(mut pv) = self.model_previews.lock() {
            pv.clear();
        }

        json!({
            "hasScan": scan.is_some() || !models.is_empty(),
            "gpu": gpu.map(|g| json!({
                "name": g.get("name").cloned().unwrap_or(Value::Null),
                "vendor": g.get("vendor").cloned().unwrap_or(Value::Null),
                "suspended": g.get("suspended").cloned().unwrap_or(json!(false)),
                "vramCached": vram_cached,
                "memoryTotalMB": gpu_vram_mb,
                "memoryUsedMB": g.get("memoryUsedMB").cloned().unwrap_or(Value::Null),
                "memoryTotalBytes": gpu_vram_bytes,
                "utilizationPercent": g.get("utilizationPercent").cloned().unwrap_or(Value::Null),
                "temperatureC": g.get("temperatureC").cloned().unwrap_or(Value::Null),
            })),
            "summary": {
                "count": models.len(),
                "totalBytes": total_bytes,
                "fitsCount": fits_count,
                "offloadCount": offload_count,
                "tooLargeCount": too_large_count,
                "unknownCount": unknown_count,
                "duplicateCount": dup_count,
            },
            "models": models,
        })
    }

    /// Safely previews or removes an indexed AI model by ID (never raw paths).
    /// HF models are trashed as whole `models--*` folders; Ollama models are removed
    /// via `ollama rm` after explicit permanent-removal preview confirmation.
    pub fn trash_model(
        &self,
        model_id: &str,
        dry_run: bool,
        preview_id: Option<&str>,
    ) -> AppResult<Value> {
        if dry_run {
            let mut item = self
                .model_index
                .lock()
                .map_err(AppError::from_lock)?
                .get(model_id)
                .cloned()
                .ok_or(AppError::UnknownItemId)?;
            let path_str = item.path.display().to_string();
            let (mode_str, warning) = match &item.kind {
                ModelKind::OllamaModel { model_ref } => {
                    if !is_valid_ollama_ref(model_ref) {
                        return Err(AppError::SafetyBlocked(format!(
                            "Invalid Ollama model reference: {model_ref}"
                        )));
                    }
                    (
                        "ollama_rm",
                        Some(format!(
                            "This permanently removes Ollama model '{model_ref}' via 'ollama rm' (skips Trash)."
                        )),
                    )
                }
                ModelKind::HfRepoFolder { allowed_root } => {
                    self.policy
                        .validate_under_root(&item.path, allowed_root, false)?;
                    let fresh = FileIdentity::from_path_nofollow(&item.path)?;
                    if !fresh.is_dir {
                        return Err(AppError::ItemChanged(path_str));
                    }
                    item.identity = Some(fresh);
                    ("trash", None)
                }
                ModelKind::StandaloneFile { allowed_root } => {
                    self.policy
                        .validate_under_root(&item.path, allowed_root, false)?;
                    let fresh = FileIdentity::from_path_nofollow(&item.path)?;
                    if fresh.is_dir {
                        return Err(AppError::ItemChanged(path_str));
                    }
                    item.identity = Some(fresh);
                    ("trash", None)
                }
            };
            let pid = Uuid::new_v4().to_string();
            if let Ok(mut pv) = self.model_previews.lock() {
                pv.insert(pid.clone(), item.clone());
            }
            return Ok(json!({
                "dryRun": true,
                "previewId": pid,
                "id": model_id,
                "path": path_str,
                "sizeBytes": item.size_bytes,
                "mode": mode_str,
                "warning": warning,
            }));
        }

        let Some(pid) = preview_id.filter(|s| !s.trim().is_empty()) else {
            return Err(AppError::PreviewRequired);
        };
        let item = self
            .model_previews
            .lock()
            .map_err(AppError::from_lock)?
            .remove(pid)
            .ok_or(AppError::PreviewRequired)?;
        if item.id != model_id {
            return Err(AppError::PreviewMismatch);
        }

        let path_str = item.path.display().to_string();
        match &item.kind {
            ModelKind::OllamaModel { model_ref } => {
                if !is_valid_ollama_ref(model_ref) {
                    return Err(AppError::SafetyBlocked(format!(
                        "Invalid Ollama model reference: {model_ref}"
                    )));
                }
                match run_cmd_with_timeout("ollama", &["rm", model_ref], Duration::from_secs(30)) {
                    Ok(out) if out.success => {
                        self.db.log_deletion(
                            "model.ollama_rm",
                            Some(model_id),
                            model_ref,
                            item.size_bytes,
                            item.size_bytes,
                            "ollama_rm",
                            "ok",
                            None,
                        );
                        if let Ok(mut g) = self.model_index.lock() {
                            g.remove(model_id);
                        }
                        Ok(json!({
                            "ok": true,
                            "id": model_id,
                            "path": model_ref,
                            "bytesFreed": item.size_bytes,
                            "mode": "ollama_rm",
                        }))
                    }
                    Ok(out) => {
                        let msg = if out.stderr.trim().is_empty() {
                            format!("ollama rm failed (exit {:?})", out.code)
                        } else {
                            out.stderr.trim().to_string()
                        };
                        self.db.log_deletion(
                            "model.ollama_rm",
                            Some(model_id),
                            model_ref,
                            item.size_bytes,
                            0,
                            "ollama_rm",
                            "error",
                            Some(&msg),
                        );
                        Err(AppError::InvalidInput(msg))
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.db.log_deletion(
                            "model.ollama_rm",
                            Some(model_id),
                            model_ref,
                            item.size_bytes,
                            0,
                            "ollama_rm",
                            "error",
                            Some(&msg),
                        );
                        Err(e)
                    }
                }
            }
            ModelKind::HfRepoFolder { allowed_root }
            | ModelKind::StandaloneFile { allowed_root } => {
                let Some(expected) = item.identity else {
                    return Err(AppError::ItemChanged(path_str));
                };
                match self.policy.safe_delete_under(
                    &item.path,
                    allowed_root,
                    expected,
                    DeleteMode::Trash,
                    false,
                    None,
                ) {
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
                        Ok(json!({
                            "ok": true,
                            "id": model_id,
                            "path": outcome.path,
                            "bytesFreed": outcome.bytes_freed,
                            "mode": "trash",
                        }))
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
        }
    }

    // ---------- 3. STALE PROJECT FINDER (strict markers, git-tracked guard, Trash for dist/build/venv) ----------
    pub fn last_graveyard(&self) -> Option<Value> {
        self.last_graveyard.lock().ok().and_then(|g| g.clone())
    }

    pub fn scan_graveyard(&self) -> Value {
        let started = Instant::now();
        let mut new_index = HashMap::new();
        let mut projects = Vec::new();
        let rebuild: HashSet<&str> = REBUILDABLE_DIRS.iter().copied().collect();
        let skip_dirs: HashSet<&str> = GLOBAL_OR_EDITOR_SKIP_DIRS.iter().copied().collect();
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.home.clone(), 0)];
        let mut walked = 0usize;
        let mut truncated = false;

        while let Some((dir, depth)) = stack.pop() {
            if depth > 5 || dir.starts_with(&self.policy.kleenix_data_dir) {
                continue;
            }
            if walked >= 12_000 {
                truncated = true;
                break;
            }
            if is_inside_global_or_editor_dir(&self.home, &dir) {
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
            let has_code_marker = depth >= 1
                && [
                    "package.json",
                    "Cargo.toml",
                    "pom.xml",
                    "pyproject.toml",
                    "requirements.txt",
                    "setup.py",
                    "setup.cfg",
                    "go.mod",
                ]
                .iter()
                .any(|m| names.contains(*m))
                && !dir_str.contains("/node_modules/")
                && !dir_str.contains("/.venv/");

            if has_code_marker {
                let mut artifacts = Vec::new();
                for (name, p, is_dir, is_sym) in &entries {
                    if !*is_dir || *is_sym || !rebuild.contains(name.as_str()) {
                        continue;
                    }
                    // Strict marker match per artifact folder (`.git` alone is NEVER enough!)
                    let req_markers = required_markers_for(name);
                    if !req_markers.iter().any(|m| names.contains(*m)) {
                        continue;
                    }
                    if self.policy.validate_scoped_artifact(p, &dir).is_err() {
                        continue;
                    }
                    let Ok(identity) = FileIdentity::from_path_nofollow(p) else {
                        continue;
                    };
                    if !identity.is_dir {
                        continue;
                    }
                    // Refuse folders containing git-tracked files (fail closed if git check fails)
                    if check_git_tracked_files(&dir, name).is_err() {
                        continue;
                    }
                    let (bytes, files) = dir_size_allocated_quick(p, identity.dev, 25_000);
                    if bytes >= 512 * 1024 {
                        let id = Self::make_id(p.as_os_str().as_encoded_bytes());
                        let ps = p.to_string_lossy().to_string();
                        let rebuild_cmd = rebuild_command_for(name);
                        let mode = graveyard_delete_mode(name);
                        let mode_str = if mode == DeleteMode::Trash {
                            "trash"
                        } else {
                            "permanent"
                        };
                        new_index.insert(
                            id.clone(),
                            IndexedArtifact {
                                id: id.clone(),
                                name: name.clone(),
                                path: p.clone(),
                                project_dir: dir.clone(),
                                size_bytes: bytes,
                                identity,
                                mode,
                            },
                        );
                        artifacts.push(json!({
                            "id": id,
                            "name": name,
                            "path": ps,
                            "projectPath": dir_str.to_string(),
                            "sizeBytes": bytes,
                            "fileCount": files,
                            "deleteMode": mode_str,
                            "rebuildCmd": rebuild_cmd,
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
                    if names.contains("pyproject.toml")
                        || names.contains("requirements.txt")
                        || names.contains("setup.py")
                    {
                        stack_tags.push("Python");
                    }
                    if names.contains("Cargo.toml") {
                        stack_tags.push("Rust");
                    }
                    if names.contains("pom.xml") {
                        stack_tags.push("Java");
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
                            && !skip_dirs.contains(name.as_str())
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
                if depth == 0 && (name.starts_with('.') || skip_dirs.contains(name.as_str())) {
                    continue;
                }
                if rebuild.contains(name.as_str())
                    || name == ".git"
                    || skip_dirs.contains(name.as_str())
                {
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
        if let Ok(mut pv) = self.graveyard_previews.lock() {
            pv.clear();
        }
        let result = json!({
            "scannedAt": Utc::now().to_rfc3339(),
            "durationMs": started.elapsed().as_millis() as u64,
            "projectCount": projects.len(),
            "totalReclaimableBytes": total_reclaim,
            "truncated": truncated,
            "projects": projects,
        });
        if let Ok(mut g) = self.last_graveyard.lock() {
            *g = Some(result.clone());
        }
        result
    }

    /// Previews or cleans rebuildable project folders by ID.
    /// Re-verifies project marker, global/editor exclusion, git-tracked files, and
    /// `preview_id` snapshot identity right before deleting.
    pub fn clean_graveyard(
        &self,
        ids: &[String],
        dry_run: bool,
        preview_id: Option<&str>,
    ) -> AppResult<Value> {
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

        if dry_run {
            let mut snap: HashMap<String, IndexedArtifact> = HashMap::new();
            for id in ids {
                let item = self
                    .graveyard_index
                    .lock()
                    .map_err(AppError::from_lock)?
                    .get(id)
                    .cloned();
                let Some(mut item) = item else {
                    errors.push(
                        json!({ "id": id, "path": "", "error": AppError::UnknownItemId.to_string() }),
                    );
                    continue;
                };
                let ps = item.path.display().to_string();
                if !rebuild.contains(item.name.as_str()) {
                    errors.push(json!({ "id": id, "path": ps, "error": "Not a recognized rebuildable directory" }));
                    continue;
                }
                if !required_markers_for(&item.name)
                    .iter()
                    .any(|m| item.project_dir.join(m).exists())
                {
                    errors.push(json!({ "id": id, "path": ps, "error": "Matching project marker is missing" }));
                    continue;
                }
                if let Err(e) = check_git_tracked_files(&item.project_dir, &item.name) {
                    errors.push(json!({ "id": id, "path": ps, "error": e.to_string() }));
                    continue;
                }
                let valid = self
                    .policy
                    .validate_scoped_artifact(&item.path, &item.project_dir)
                    .and_then(|_| FileIdentity::from_path_nofollow(&item.path));
                match valid {
                    Ok(fresh) => {
                        if fresh.dev != item.identity.dev
                            || fresh.ino != item.identity.ino
                            || !fresh.is_dir
                        {
                            errors.push(json!({ "id": id, "path": ps, "error": AppError::ItemChanged(ps).to_string() }));
                            continue;
                        }
                        item.identity = fresh;
                        let mode_str = if item.mode == DeleteMode::Trash {
                            "trash"
                        } else {
                            "permanent"
                        };
                        snap.insert(item.id.clone(), item.clone());
                        preview.push(json!({
                            "id": item.id,
                            "path": ps,
                            "sizeBytes": item.size_bytes,
                            "mode": mode_str,
                        }));
                    }
                    Err(e) => errors.push(json!({ "id": id, "path": ps, "error": e.to_string() })),
                }
            }
            let pid = Uuid::new_v4().to_string();
            if let Ok(mut pv) = self.graveyard_previews.lock() {
                pv.insert(pid.clone(), snap);
            }
            return Ok(json!({
                "dryRun": true,
                "previewId": pid,
                "preview": preview,
                "freedBytes": 0,
                "cleanedCount": 0,
                "errors": errors,
                "updatedScan": self.last_graveyard(),
            }));
        }

        let Some(pid) = preview_id.filter(|s| !s.trim().is_empty()) else {
            return Err(AppError::PreviewRequired);
        };
        let approved = self
            .graveyard_previews
            .lock()
            .map_err(AppError::from_lock)?
            .remove(pid)
            .ok_or(AppError::PreviewRequired)?;

        let removed: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut skipped_protected: Vec<String> = Vec::new();
        for id in ids {
            let Some(item) = approved.get(id) else {
                errors.push(
                    json!({ "id": id, "path": "", "error": AppError::PreviewMismatch.to_string() }),
                );
                continue;
            };
            let ps = item.path.display().to_string();
            let mode_str = if item.mode == DeleteMode::Trash {
                "trash"
            } else {
                "permanent"
            };
            if !rebuild.contains(item.name.as_str())
                || !required_markers_for(&item.name)
                    .iter()
                    .any(|m| item.project_dir.join(m).exists())
            {
                let msg = "Matching project marker is missing or folder is no longer eligible"
                    .to_string();
                self.db.log_deletion(
                    "graveyard.clean",
                    Some(id),
                    &ps,
                    item.size_bytes,
                    0,
                    mode_str,
                    "error",
                    Some(&msg),
                );
                errors.push(json!({ "id": id, "path": ps, "error": msg }));
                continue;
            }
            if let Err(e) = self
                .policy
                .validate_scoped_artifact(&item.path, &item.project_dir)
            {
                let msg = e.to_string();
                self.db.log_deletion(
                    "graveyard.clean",
                    Some(id),
                    &ps,
                    item.size_bytes,
                    0,
                    mode_str,
                    "error",
                    Some(&msg),
                );
                errors.push(json!({ "id": id, "path": ps, "error": msg }));
                continue;
            }
            if let Err(e) = check_git_tracked_files(&item.project_dir, &item.name) {
                let msg = e.to_string();
                self.db.log_deletion(
                    "graveyard.clean",
                    Some(id),
                    &ps,
                    item.size_bytes,
                    0,
                    mode_str,
                    "error",
                    Some(&msg),
                );
                errors.push(json!({ "id": id, "path": ps, "error": msg }));
                continue;
            }
            match self.policy.safe_delete_under(
                &item.path,
                &item.project_dir,
                item.identity,
                item.mode,
                false,
                None,
            ) {
                Ok(outcome) => {
                    freed_bytes = freed_bytes.saturating_add(outcome.bytes_freed);
                    cleaned_count = cleaned_count.saturating_add(1);
                    let skip_reason = if outcome.skipped_paths.is_empty() {
                        None
                    } else {
                        for sp in &outcome.skipped_paths {
                            skipped_protected.push(sp.clone());
                            errors.push(json!({
                                "id": id,
                                "path": sp,
                                "error": "Skipped protected nested entry"
                            }));
                        }
                        Some(format!("skipped_protected={}", outcome.skipped_paths.len()))
                    };
                    self.db.log_deletion(
                        "graveyard.clean",
                        Some(id),
                        &outcome.path,
                        item.size_bytes,
                        outcome.bytes_freed,
                        mode_str,
                        if outcome.skipped_paths.is_empty() {
                            "ok"
                        } else {
                            "partial"
                        },
                        skip_reason.as_deref(),
                    );
                    if outcome.skipped_paths.is_empty() {
                        if let Ok(mut g) = self.graveyard_index.lock() {
                            g.remove(id);
                        }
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
                        mode_str,
                        "error",
                        Some(&msg),
                    );
                    errors.push(json!({ "id": id, "path": ps, "error": msg }));
                }
            }
        }

        let updated = if let Ok(mut g) = self.last_graveyard.lock() {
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
            "dryRun": false,
            "preview": [],
            "freedBytes": freed_bytes,
            "cleanedCount": cleaned_count,
            "skippedPaths": skipped_protected,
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
        let gpu_temp = tel
            .as_ref()
            .and_then(|t| t.get("gpu"))
            .and_then(crate::telemetry::select_primary_gpu)
            .and_then(|g| g.get("temperatureC").and_then(Value::as_f64));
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
            return json!({ "files": [], "processes": [] });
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

        json!({ "files": files, "processes": processes })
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

fn compute_vram_fit(size_bytes: u64, gpu_vram_bytes: Option<u64>, ram_total_bytes: u64) -> Value {
    let est = (size_bytes as f64) * 1.18;
    let Some(vram_bytes) = gpu_vram_bytes.filter(|b| *b > 0) else {
        return json!({ "status": "unknown", "label": "VRAM unknown", "estVramBytes": est, "tone": "neutral" });
    };
    let vram = vram_bytes as f64;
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

fn is_inside_global_or_editor_dir(home: &Path, dir: &Path) -> bool {
    let Ok(rel) = dir.strip_prefix(home) else {
        return false;
    };
    if let Some(std::path::Component::Normal(first)) = rel.components().next() {
        let s = first.to_string_lossy();
        return GLOBAL_OR_EDITOR_SKIP_DIRS.contains(&s.as_ref());
    }
    false
}

fn has_nested_git(artifact_dir: &Path) -> AppResult<bool> {
    if !artifact_dir.exists() {
        return Ok(false);
    }
    const MAX_SCAN: usize = 50_000;
    for (idx, ent) in WalkDir::new(artifact_dir)
        .follow_links(false)
        .skip_hidden(false)
        .into_iter()
        .enumerate()
    {
        if idx >= MAX_SCAN {
            // Fail closed if we cannot finish checking for nested repositories.
            return Ok(true);
        }
        let Ok(e) = ent else {
            return Ok(true);
        };
        if e.file_name == ".git" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `Ok(())` only if `artifact_name` inside `project_dir` contains zero nested `.git`
/// entries and zero git-tracked files.
/// Fails closed if `project_dir` is inside a git repository and `git` fails or times out.
fn check_git_tracked_files(project_dir: &Path, artifact_name: &str) -> AppResult<()> {
    let artifact_path = project_dir.join(artifact_name);
    if has_nested_git(&artifact_path)? {
        return Err(AppError::GitTrackedFiles(format!(
            "{} (contains nested .git repository or could not be scanned)",
            artifact_path.display()
        )));
    }
    let in_git = project_dir.ancestors().any(|anc| anc.join(".git").exists());
    if !in_git {
        return Ok(());
    }
    let proj_str = project_dir.to_string_lossy();
    let out = run_cmd_with_timeout(
        "git",
        &["-C", &proj_str, "ls-files", "--", artifact_name],
        Duration::from_secs(5),
    )
    .map_err(|_| {
        AppError::GitTrackedFiles(format!(
            "{}/{} (could not verify git tracking status)",
            project_dir.display(),
            artifact_name
        ))
    })?;
    if !out.success {
        return Err(AppError::GitTrackedFiles(format!(
            "{}/{} (git ls-files failed)",
            project_dir.display(),
            artifact_name
        )));
    }
    if !out.stdout.trim().is_empty() {
        return Err(AppError::GitTrackedFiles(format!(
            "{}/{}",
            project_dir.display(),
            artifact_name
        )));
    }
    Ok(())
}

/// Strict validation for Ollama model references passed as argv to `ollama rm`.
fn is_valid_ollama_ref(model_ref: &str) -> bool {
    if model_ref.is_empty() || model_ref.len() > 160 || model_ref.starts_with('-') {
        return false;
    }
    let Ok(re) = Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*(:[a-zA-Z0-9._-]+)?$") else {
        return false;
    };
    re.is_match(model_ref) && !model_ref.contains("..")
}

/// Lists Ollama models by reading `~/.ollama/models/manifests` and summing unique referenced
/// blob sizes from `~/.ollama/models/blobs` (never deletes raw blobs directly).
fn list_ollama_models(ollama_models_root: &Path) -> Vec<(String, PathBuf, u64, i64)> {
    let manifests_root = ollama_models_root.join("manifests");
    let blobs_root = ollama_models_root.join("blobs");
    if !manifests_root.is_dir() {
        return Vec::new();
    }
    let mut results = Vec::new();
    for ent in WalkDir::new(&manifests_root)
        .max_depth(6)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if ent.file_type.is_symlink() || !ent.file_type.is_file() {
            continue;
        }
        let path = ent.path();
        let Ok(rel) = path.strip_prefix(&manifests_root) else {
            continue;
        };
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        // Typical layout: <registry>/<namespace>/<model>/<tag>
        let model_ref = if parts.len() == 4 {
            if parts[0] == "registry.ollama.ai" && parts[1] == "library" {
                format!("{}:{}", parts[2], parts[3])
            } else if parts[0] == "registry.ollama.ai" {
                format!("{}/{}:{}", parts[1], parts[2], parts[3])
            } else {
                format!("{}/{}/{}:{}", parts[0], parts[1], parts[2], parts[3])
            }
        } else if parts.len() >= 2 {
            let tag = &parts[parts.len() - 1];
            let name = parts[..parts.len() - 1].join("/");
            format!("{name}:{tag}")
        } else {
            continue;
        };
        if !is_valid_ollama_ref(&model_ref) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let mut seen_digests = HashSet::new();
        let mut total_bytes = 0u64;
        let mut add_digest = |d: Option<&str>, fallback_size: u64| {
            if let Some(dig) = d {
                if !seen_digests.insert(dig.to_string()) {
                    return;
                }
                let fname = dig.replace(':', "-");
                let blob_path = blobs_root.join(&fname);
                if let Ok(m) = fs::symlink_metadata(&blob_path) {
                    if m.is_file() {
                        total_bytes = total_bytes
                            .saturating_add(allocated_bytes(m.blocks() as i64, m.size() as i64));
                        return;
                    }
                }
            }
            total_bytes = total_bytes.saturating_add(fallback_size);
        };
        if let Some(cfg) = manifest.get("config") {
            add_digest(
                cfg.get("digest").and_then(Value::as_str),
                cfg.get("size").and_then(Value::as_u64).unwrap_or(0),
            );
        }
        if let Some(layers) = manifest.get("layers").and_then(Value::as_array) {
            for layer in layers {
                add_digest(
                    layer.get("digest").and_then(Value::as_str),
                    layer.get("size").and_then(Value::as_u64).unwrap_or(0),
                );
            }
        }
        let mtime_ms = fs::symlink_metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        results.push((model_ref, path, total_bytes, mtime_ms));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    fn make_service() -> (TempDir, TempDir, InnovationsService) {
        let home = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let db = Database::open(&data.path().join("inno.db")).unwrap();
        let policy = SafetyPolicy::new(home.path().to_path_buf(), data.path().to_path_buf());
        let tel = TelemetryService::new(db.clone());
        let scanner = SystemScanner::new(db.clone(), policy);
        let cleaner = JunkCleaner::new(
            home.path().to_path_buf(),
            data.path().to_path_buf(),
            db.clone(),
        );
        let svc = InnovationsService::new(
            db,
            scanner,
            tel,
            cleaner,
            home.path().to_path_buf(),
            data.path().to_path_buf(),
        );
        (home, data, svc)
    }

    #[test]
    fn hf_groups_whole_models_dir_and_never_lists_tokens_or_individual_files() {
        let (home, _data, svc) = make_service();
        let hf_root = home.path().join(".cache/huggingface");
        let hub = hf_root.join("hub");
        let repo = hub.join("models--org--tiny-llm");
        fs::create_dir_all(repo.join("blobs")).unwrap();
        fs::write(hf_root.join("token"), b"hf_secret_token").unwrap();
        fs::write(hf_root.join("stored_tokens"), b"hf_stored").unwrap();
        fs::write(repo.join("blobs/weights.safetensors"), vec![1u8; 32 * 1024]).unwrap();

        let report = svc.ai_models_report();
        let models = report["models"].as_array().unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0]["source"], "huggingface");
        assert_eq!(models[0]["deleteMode"], "trash");
        assert_eq!(models[0]["name"], "org/tiny-llm");
        assert!(models[0]["path"]
            .as_str()
            .unwrap()
            .ends_with("models--org--tiny-llm"));

        let id = models[0]["id"].as_str().unwrap();
        assert!(matches!(
            svc.trash_model(id, false, None),
            Err(AppError::PreviewRequired)
        ));
        let dry = svc.trash_model(id, true, None).unwrap();
        assert_eq!(dry["mode"], "trash");
        assert!(dry["previewId"].as_str().is_some());
    }

    #[test]
    fn ollama_lists_from_manifests_and_warns_permanent_ollama_rm() {
        let (home, _data, svc) = make_service();
        let ollama = home.path().join(".ollama/models");
        let manifest_dir = ollama.join("manifests/registry.ollama.ai/library/llama3");
        let blobs_dir = ollama.join("blobs");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::write(blobs_dir.join("sha256-aaa"), vec![2u8; 16 * 1024]).unwrap();
        fs::write(blobs_dir.join("sha256-bbb"), vec![3u8; 4096]).unwrap();
        let manifest = json!({
            "config": { "digest": "sha256:bbb", "size": 4096 },
            "layers": [{ "digest": "sha256:aaa", "size": 16384 }]
        });
        fs::write(manifest_dir.join("latest"), manifest.to_string()).unwrap();

        let report = svc.ai_models_report();
        let models = report["models"].as_array().unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0]["source"], "ollama");
        assert_eq!(models[0]["name"], "llama3:latest");
        assert_eq!(models[0]["deleteMode"], "ollama_rm");
        assert!(models[0]["warning"].as_str().unwrap().contains("ollama rm"));

        let id = models[0]["id"].as_str().unwrap();
        let dry = svc.trash_model(id, true, None).unwrap();
        assert_eq!(dry["mode"], "ollama_rm");
        assert!(dry["warning"].as_str().unwrap().contains("skips Trash"));

        assert!(!is_valid_ollama_ref("--force"));
        assert!(!is_valid_ollama_ref("bad;rm -rf /"));
        assert!(!is_valid_ollama_ref("../escape:latest"));
        assert!(is_valid_ollama_ref("llama3:latest"));
        assert!(is_valid_ollama_ref("qwen/qwen2.5:7b-instruct"));
    }

    #[test]
    fn graveyard_enforces_strict_markers_trash_modes_and_skips_globals() {
        let (home, _data, svc) = make_service();
        let big = vec![9u8; 600 * 1024];

        // 1. `.git` alone MUST NOT qualify
        let git_only = home.path().join("projects/git-only");
        fs::create_dir_all(git_only.join(".git")).unwrap();
        fs::create_dir_all(git_only.join("node_modules")).unwrap();
        fs::write(git_only.join("node_modules/a.js"), &big).unwrap();

        // 2. Python project with `node_modules` MUST NOT match `node_modules`
        let py_proj = home.path().join("projects/py-app");
        fs::create_dir_all(py_proj.join("node_modules")).unwrap();
        fs::write(py_proj.join("pyproject.toml"), b"[project]\nname='x'\n").unwrap();
        fs::write(py_proj.join("node_modules/a.js"), &big).unwrap();
        fs::create_dir_all(py_proj.join(".venv")).unwrap();
        fs::write(py_proj.join(".venv/lib.so"), &big).unwrap();

        // 3. Node project with `package.json`: `node_modules` = permanent, `dist` = trash, `target` ignored
        let js_proj = home.path().join("projects/js-app");
        fs::create_dir_all(js_proj.join("node_modules")).unwrap();
        fs::create_dir_all(js_proj.join("dist")).unwrap();
        fs::create_dir_all(js_proj.join("target")).unwrap();
        fs::write(js_proj.join("package.json"), b"{}").unwrap();
        fs::write(js_proj.join("node_modules/bundle.js"), &big).unwrap();
        fs::write(js_proj.join("dist/out.js"), &big).unwrap();
        fs::write(js_proj.join("target/bin"), &big).unwrap();

        // 4. Global install / editor extension MUST be skipped
        let nvm_proj = home.path().join(".nvm/versions/node/v22/lib");
        fs::create_dir_all(nvm_proj.join("node_modules")).unwrap();
        fs::write(nvm_proj.join("package.json"), b"{}").unwrap();
        fs::write(nvm_proj.join("node_modules/g.js"), &big).unwrap();

        let scan = svc.scan_graveyard();
        let projs = scan["projects"].as_array().unwrap();
        assert!(projs.iter().all(|p| p["name"] != "git-only"));
        assert!(projs
            .iter()
            .all(|p| !p["path"].as_str().unwrap().contains(".nvm")));

        let js = projs.iter().find(|p| p["name"] == "js-app").unwrap();
        let js_arts = js["artifacts"].as_array().unwrap();
        assert!(js_arts.iter().all(|a| a["name"] != "target"));
        let nm = js_arts
            .iter()
            .find(|a| a["name"] == "node_modules")
            .unwrap();
        assert_eq!(nm["deleteMode"], "permanent");
        let dist = js_arts.iter().find(|a| a["name"] == "dist").unwrap();
        assert_eq!(dist["deleteMode"], "trash");

        let py = projs.iter().find(|p| p["name"] == "py-app").unwrap();
        let py_arts = py["artifacts"].as_array().unwrap();
        assert!(py_arts.iter().all(|a| a["name"] != "node_modules"));
        let venv = py_arts.iter().find(|a| a["name"] == ".venv").unwrap();
        assert_eq!(venv["deleteMode"], "trash");

        // Preview-bound check on node_modules
        let nm_id = nm["id"].as_str().unwrap().to_string();
        assert!(matches!(
            svc.clean_graveyard(std::slice::from_ref(&nm_id), false, None),
            Err(AppError::PreviewRequired)
        ));
        let dry = svc
            .clean_graveyard(std::slice::from_ref(&nm_id), true, None)
            .unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();
        let cleaned = svc
            .clean_graveyard(std::slice::from_ref(&nm_id), false, Some(&pid))
            .unwrap();
        assert_eq!(cleaned["cleanedCount"], 1);
        assert!(!js_proj.join("node_modules").exists());
        assert!(js_proj.join("package.json").exists());
    }

    #[test]
    fn graveyard_refuses_folder_with_git_tracked_files() {
        let (home, _data, svc) = make_service();
        let repo = home.path().join("projects/tracked");
        let dist = repo.join("dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(repo.join("package.json"), b"{}").unwrap();
        fs::write(dist.join("committed.js"), vec![5u8; 600 * 1024]).unwrap();

        let init = Command::new("git")
            .args(["init"])
            .current_dir(&repo)
            .output();
        if let Ok(out) = init {
            if out.status.success() {
                let _ = Command::new("git")
                    .args(["add", "dist/committed.js"])
                    .current_dir(&repo)
                    .output()
                    .unwrap();
                assert!(matches!(
                    check_git_tracked_files(&repo, "dist"),
                    Err(AppError::GitTrackedFiles(_))
                ));
                let scan = svc.scan_graveyard();
                assert!(scan["projects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|p| p["name"] != "tracked"));
            }
        }
    }

    #[test]
    fn graveyard_refuses_git_tracked_file_added_after_preview() {
        let (home, _data, svc) = make_service();
        let repo = home.path().join("projects/late-tracked");
        let nm = repo.join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        fs::write(repo.join("package.json"), b"{}").unwrap();
        fs::write(nm.join("keep.js"), vec![7u8; 600 * 1024]).unwrap();

        let Ok(out) = Command::new("git")
            .args(["init"])
            .current_dir(&repo)
            .output()
        else {
            return;
        };
        if !out.status.success() {
            return;
        }

        let scan = svc.scan_graveyard();
        let proj = scan["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "late-tracked")
            .unwrap();
        let art_id = proj["artifacts"][0]["id"].as_str().unwrap().to_string();
        let dry = svc
            .clean_graveyard(std::slice::from_ref(&art_id), true, None)
            .unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();

        // Now git-track the file AFTER preview was generated
        let _ = Command::new("git")
            .args(["add", "-f", "node_modules/keep.js"])
            .current_dir(&repo)
            .output()
            .unwrap();

        let res = svc
            .clean_graveyard(std::slice::from_ref(&art_id), false, Some(&pid))
            .unwrap();
        assert_eq!(res["cleanedCount"], 0);
        assert!(!res["errors"].as_array().unwrap().is_empty());
        assert!(
            nm.join("keep.js").exists(),
            "git-tracked file added after preview must remain intact"
        );
    }

    #[test]
    fn trash_model_refuses_preview_mismatch_and_replay() {
        let (home, _data, svc) = make_service();
        let hub = home.path().join(".cache/huggingface/hub");
        let repo = hub.join("models--org--demo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("weights.bin"), vec![1u8; 16 * 1024]).unwrap();

        let report = svc.ai_models_report();
        let id = report["models"][0]["id"].as_str().unwrap().to_string();
        let dry = svc.trash_model(&id, true, None).unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();

        let mismatch = svc.trash_model("other-id", false, Some(&pid));
        assert!(matches!(mismatch, Err(AppError::PreviewMismatch)));
        // Preview was consumed, so replay must require a new preview
        let replay = svc.trash_model(&id, false, Some(&pid));
        assert!(matches!(replay, Err(AppError::PreviewRequired)));
        assert!(repo.exists());
    }

    #[test]
    fn vram_fit_reports_unknown_when_vram_unreadable() {
        let gib = 1_073_741_824u64;
        let none_fit = compute_vram_fit(4 * gib, None, 32 * gib);
        assert_eq!(none_fit["status"], "unknown");
        assert_eq!(none_fit["label"], "VRAM unknown");

        let zero_fit = compute_vram_fit(4 * gib, Some(0), 32 * gib);
        assert_eq!(zero_fit["status"], "unknown");
        assert_eq!(zero_fit["label"], "VRAM unknown");

        assert_eq!(
            compute_vram_fit(4 * gib, Some(16 * gib), 32 * gib)["status"],
            "fits"
        );
        assert_eq!(
            compute_vram_fit(10 * gib, Some(8 * gib), 32 * gib)["status"],
            "offload"
        );
        assert_eq!(
            compute_vram_fit(30 * gib, Some(8 * gib), 16 * gib)["status"],
            "too_large"
        );
    }

    #[test]
    fn graveyard_refuses_removed_marker_and_nested_git() {
        let (home, _data, svc) = make_service();
        let proj = home.path().join("projects/app");
        let nm = proj.join("node_modules");
        fs::create_dir_all(nm.join("pkg")).unwrap();
        fs::write(proj.join("package.json"), b"{}").unwrap();
        fs::write(nm.join("pkg/index.js"), vec![1u8; 600 * 1024]).unwrap();

        let scan = svc.scan_graveyard();
        let aid = scan["projects"][0]["artifacts"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let dry = svc
            .clean_graveyard(std::slice::from_ref(&aid), true, None)
            .unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();

        // Removing the marker after preview must refuse deletion.
        fs::remove_file(proj.join("package.json")).unwrap();
        let res = svc
            .clean_graveyard(std::slice::from_ref(&aid), false, Some(&pid))
            .unwrap();
        assert_eq!(res["cleanedCount"], 0);
        assert!(!res["errors"].as_array().unwrap().is_empty());
        assert!(nm.exists());

        // Restore marker and plant a nested .git inside node_modules.
        fs::write(proj.join("package.json"), b"{}").unwrap();
        fs::create_dir_all(nm.join("pkg/.git")).unwrap();
        assert!(check_git_tracked_files(&proj, "node_modules").is_err());
    }
}
