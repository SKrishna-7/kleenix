use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::safety::{
    allocated_bytes, is_safe_readable_path, DeleteMode, FileIdentity, SafetyPolicy,
};
use chrono::Utc;
use jwalk::WalkDir;
use rayon::prelude::*;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};
use uuid::Uuid;

const VIRTUAL_EXCLUDES: &[&str] = &["/proc", "/sys", "/dev", "/run", "/snap", "/lost+found"];
const MAX_FILES_PER_SCAN: usize = 1_000_000;

pub fn classify_category(ext: &str) -> &'static str {
    match ext.to_lowercase().as_str() {
        ".gguf" | ".safetensors" | ".ckpt" | ".pt" | ".pth" | ".onnx" | ".bin" | ".pkl" | ".h5"
        | ".parquet" | ".arrow" | ".weights" => "model",
        ".db" | ".sqlite" | ".sqlite3" | ".mdb" | ".dump" | ".bak" => "database",
        ".log" | ".out" | ".journal" => "log",
        ".png" | ".jpg" | ".jpeg" | ".webp" | ".gif" | ".svg" | ".bmp" | ".ico" | ".avif"
        | ".tiff" | ".heic" => "image",
        ".mp4" | ".mkv" | ".avi" | ".mov" | ".webm" | ".flv" | ".m4v" => "video",
        ".mp3" | ".wav" | ".flac" | ".ogg" | ".m4a" | ".aac" | ".opus" => "audio",
        ".zip" | ".tar" | ".gz" | ".xz" | ".bz2" | ".7z" | ".rar" | ".iso" | ".deb" | ".rpm"
        | ".appimage" => "archive",
        ".pdf" | ".doc" | ".docx" | ".xls" | ".xlsx" | ".ppt" | ".pptx" | ".odt" | ".csv"
        | ".md" | ".txt" => "document",
        ".js" | ".jsx" | ".ts" | ".tsx" | ".py" | ".rs" | ".go" | ".c" | ".cpp" | ".h"
        | ".java" | ".json" | ".yaml" | ".yml" | ".toml" | ".sh" | ".html" | ".css" | ".xml" => {
            "code"
        }
        _ => "other",
    }
}

fn format_mode(mode: u32) -> String {
    if mode == 0 {
        "—".to_string()
    } else {
        format!("{:04o}", mode & 0o777)
    }
}

type ScanCompleteHook = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone, Debug)]
struct ScanPreview {
    file_id: i64,
    path: PathBuf,
    allowed_root: PathBuf,
    alloc_bytes: u64,
    identity: FileIdentity,
}

#[derive(Clone)]
pub struct SystemScanner {
    db: Database,
    policy: SafetyPolicy,
    active: Arc<Mutex<Option<Value>>>,
    cancelled: Arc<AtomicBool>,
    previews: Arc<Mutex<HashMap<String, ScanPreview>>>,
    on_complete: Arc<Mutex<Option<ScanCompleteHook>>>,
}

impl SystemScanner {
    pub fn new(db: Database, policy: SafetyPolicy) -> Self {
        Self {
            db,
            policy,
            active: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
            previews: Arc::new(Mutex::new(HashMap::new())),
            on_complete: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_on_complete(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut g) = self.on_complete.lock() {
            *g = Some(cb);
        }
    }

    pub fn status(&self) -> Value {
        self.active
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| json!({ "status": "idle" }))
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn latest_completed_scan(&self) -> Option<Value> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT id, root_path, status, files_scanned, dirs_scanned, total_bytes, error_count,
                            started_at, completed_at, elapsed_ms, truncated, note
                     FROM sys_scans WHERE status = 'completed' ORDER BY completed_at DESC LIMIT 1",
                    [],
                    |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "root_path": r.get::<_, String>(1)?,
                            "status": r.get::<_, String>(2)?,
                            "files_scanned": r.get::<_, i64>(3)?,
                            "dirs_scanned": r.get::<_, i64>(4)?,
                            "total_bytes": r.get::<_, i64>(5)?,
                            "error_count": r.get::<_, i64>(6)?,
                            "started_at": r.get::<_, String>(7)?,
                            "completed_at": r.get::<_, Option<String>>(8)?,
                            "elapsed_ms": r.get::<_, i64>(9)?,
                            "truncated": r.get::<_, i64>(10)? != 0,
                            "note": r.get::<_, String>(11)?,
                        }))
                    },
                )
                .optional()
            })
            .ok()
            .flatten()
    }

    pub fn start_scan(
        &self,
        raw_root: &str,
        include_hidden: bool,
        exclude_paths: Vec<String>,
    ) -> AppResult<Value> {
        if let Ok(g) = self.active.lock() {
            if let Some(a) = g.as_ref() {
                if a.get("status").and_then(Value::as_str) == Some("running") {
                    return Err(AppError::InvalidInput(
                        "A system scan is already running.".to_string(),
                    ));
                }
            }
        }

        let root_path = PathBuf::from(raw_root)
            .canonicalize()
            .map_err(|e| AppError::InvalidInput(format!("Invalid root path: {e}")))?;
        let root_meta = fs::symlink_metadata(&root_path)?;
        let root_dev = root_meta.dev();
        let root_str = root_path.to_string_lossy().to_string();
        let scan_id = Uuid::new_v4().to_string();

        self.cancelled.store(false, Ordering::SeqCst);
        let initial = json!({
            "id": scan_id,
            "rootPath": root_str,
            "status": "running",
            "phase": "walking",
            "filesScanned": 0,
            "dirsScanned": 0,
            "savedRows": 0,
            "dirsSaved": 0,
            "dirsTotal": 0,
            "indexesDone": 0,
            "indexesTotal": 6,
            "totalBytes": 0,
            "errorCount": 0,
            "elapsedMs": 0,
            "truncated": false,
            "currentPath": root_str,
        });
        if let Ok(mut g) = self.active.lock() {
            *g = Some(initial.clone());
        }

        tracing::info!(scan_id = %scan_id, root = %root_str, include_hidden = include_hidden, "starting system scan");

        let scanner = self.clone();
        let excludes: HashSet<String> = exclude_paths.into_iter().collect();
        std::thread::spawn(move || {
            scanner.run_scan_parallel(scan_id, root_path, root_dev, include_hidden, excludes);
        });

        Ok(initial)
    }

    fn run_scan_parallel(
        &self,
        scan_id: String,
        root_path: PathBuf,
        root_dev: u64,
        include_hidden: bool,
        excludes: HashSet<String>,
    ) {
        let start = Instant::now();
        let root_str = root_path.to_string_lossy().to_string();
        let root_clone = root_path.clone();

        struct FileRec {
            path: String,
            parent_dir: String,
            name: String,
            ext: String,
            category: &'static str,
            size_bytes: i64,
            alloc_bytes: i64,
            mtime_ms: i64,
            uid: i64,
            mode: i64,
            dev: i64,
            ino: i64,
        }

        #[derive(Default)]
        struct DirAgg {
            parent_dir: String,
            name: String,
            own_bytes: i64,
            total_bytes: i64,
            file_count: i64,
            dir_count: i64,
        }

        let mut files: Vec<FileRec> = Vec::with_capacity(16_384);
        let mut dirs: HashMap<String, DirAgg> = HashMap::new();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

        dirs.insert(
            root_str.clone(),
            DirAgg {
                parent_dir: root_path
                    .parent()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                name: root_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "/".to_string()),
                ..Default::default()
            },
        );

        let started_at = Utc::now().to_rfc3339();
        let mut total_bytes: i64 = 0;
        let mut dirs_scanned: i64 = 1;
        let mut error_count: i64 = 0;
        let mut truncated = false;
        let mut skipped_cross_mount: u64 = 0;
        let is_scanning_root = root_path == Path::new("/");
        let mut last_progress = Instant::now();

        let walker = WalkDir::new(&root_path)
            .skip_hidden(!include_hidden)
            .follow_links(false)
            .process_read_dir(move |depth, _path, _state, children| {
                children.retain(|res| {
                    let Ok(entry) = res else { return true };
                    if !entry.file_type.is_dir() {
                        return true;
                    }
                    let full = entry.path();
                    let s = full.to_string_lossy();
                    if VIRTUAL_EXCLUDES.contains(&s.as_ref()) {
                        return false;
                    }
                    if s == "/var/lib/docker/overlay2" || s == "/var/lib/containerd" {
                        return false;
                    }
                    if excludes
                        .iter()
                        .any(|ex| s.as_ref() == ex || s.starts_with(&format!("{ex}/")))
                    {
                        return false;
                    }
                    if !include_hidden
                        && full != root_clone
                        && entry.file_name.to_string_lossy().starts_with('.')
                    {
                        return false;
                    }
                    true
                });
                if depth == Some(0) && root_clone == Path::new("/") {
                    children.sort_by_key(|res| {
                        let name = res
                            .as_ref()
                            .ok()
                            .map(|e| e.file_name.to_string_lossy().to_string())
                            .unwrap_or_default();
                        match name.as_str() {
                            "home" => 0,
                            "opt" => 1,
                            "var" => 2,
                            "usr" => 3,
                            _ => 4,
                        }
                    });
                }
            });

        for entry_res in walker {
            if self.cancelled.load(Ordering::SeqCst) {
                break;
            }
            let Ok(entry) = entry_res else {
                error_count += 1;
                continue;
            };
            if entry.file_type.is_symlink() {
                continue;
            }
            let p = entry.path();
            let p_str = p.to_string_lossy().to_string();

            if entry.file_type.is_dir() {
                if !is_scanning_root {
                    if let Ok(m) = entry.metadata() {
                        if m.dev() != root_dev {
                            skipped_cross_mount += 1;
                            continue;
                        }
                    }
                }
                if p_str != root_str {
                    let parent = p
                        .parent()
                        .map(|pp| pp.to_string_lossy().to_string())
                        .unwrap_or_else(|| "/".to_string());
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| p_str.clone());
                    dirs.entry(p_str.clone()).or_insert_with(|| DirAgg {
                        parent_dir: parent.clone(),
                        name,
                        ..Default::default()
                    });
                    if let Some(pd) = dirs.get_mut(&parent) {
                        pd.dir_count += 1;
                    }
                    dirs_scanned += 1;
                }
                if last_progress.elapsed().as_millis() >= 150 {
                    last_progress = Instant::now();
                    if let Ok(mut g) = self.active.lock() {
                        if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                            a.insert("filesScanned".to_string(), json!(files.len()));
                            a.insert("dirsScanned".to_string(), json!(dirs_scanned));
                            a.insert("totalBytes".to_string(), json!(total_bytes));
                            a.insert("currentPath".to_string(), json!(p_str));
                            a.insert(
                                "elapsedMs".to_string(),
                                json!(start.elapsed().as_millis() as u64),
                            );
                        }
                    }
                }
                continue;
            }
            if !entry.file_type.is_file() {
                continue;
            }
            if files.len() >= MAX_FILES_PER_SCAN {
                truncated = true;
                break;
            }

            let Ok(meta) = entry.metadata() else {
                error_count += 1;
                continue;
            };
            if !is_scanning_root && meta.dev() != root_dev {
                skipped_cross_mount += 1;
                continue;
            }

            // Hard-link deduplication: count allocated space once per (dev, ino)
            let is_first_link = seen_inodes.insert((meta.dev(), meta.ino()));
            let alloc = if is_first_link {
                allocated_bytes(meta.blocks() as i64, meta.size() as i64) as i64
            } else {
                0
            };
            let size = meta.len() as i64;
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let parent = p
                .parent()
                .map(|pp| pp.to_string_lossy().to_string())
                .unwrap_or_else(|| "/".to_string());
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let ext = p
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            let category = classify_category(&ext);

            total_bytes += alloc;
            if let Some(d) = dirs.get_mut(&parent) {
                d.own_bytes += alloc;
                d.total_bytes += alloc;
                d.file_count += 1;
            }

            let need_progress = (files.len() + 1).is_multiple_of(2000)
                || last_progress.elapsed().as_millis() >= 150;
            let progress_path = if need_progress {
                Some(p_str.clone())
            } else {
                None
            };

            files.push(FileRec {
                path: p_str,
                parent_dir: parent,
                name,
                ext,
                category,
                size_bytes: size,
                alloc_bytes: alloc,
                mtime_ms,
                uid: meta.uid() as i64,
                mode: meta.mode() as i64,
                dev: meta.dev() as i64,
                ino: meta.ino() as i64,
            });

            if let Some(cur_path) = progress_path {
                last_progress = Instant::now();
                if let Ok(mut g) = self.active.lock() {
                    if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                        a.insert("filesScanned".to_string(), json!(files.len()));
                        a.insert("dirsScanned".to_string(), json!(dirs_scanned));
                        a.insert("totalBytes".to_string(), json!(total_bytes));
                        a.insert("currentPath".to_string(), json!(cur_path));
                        a.insert(
                            "elapsedMs".to_string(),
                            json!(start.elapsed().as_millis() as u64),
                        );
                    }
                }
            }
        }

        // Propagate allocated directory sizes bottom-up (no panicking indexing)
        if let Ok(mut g) = self.active.lock() {
            if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                a.insert("phase".to_string(), json!("aggregating"));
                a.insert("filesScanned".to_string(), json!(files.len()));
                a.insert("dirsScanned".to_string(), json!(dirs_scanned));
                a.insert("totalBytes".to_string(), json!(total_bytes));
                a.insert(
                    "elapsedMs".to_string(),
                    json!(start.elapsed().as_millis() as u64),
                );
            }
        }
        let walk_ms = start.elapsed().as_millis() as i64;
        tracing::info!(
            scan_id = %scan_id,
            files = files.len(),
            dirs = dirs_scanned,
            bytes = total_bytes,
            truncated = truncated,
            walk_ms = walk_ms,
            "system scan walk complete; aggregating and saving"
        );

        let mut dir_keys: Vec<String> = dirs.keys().cloned().collect();
        dir_keys.sort_by_key(|k| std::cmp::Reverse(k.matches('/').count()));
        for key in dir_keys {
            if key == root_str {
                continue;
            }
            let Some((parent, tbytes, fcount, dcount)) = dirs.get(&key).map(|d| {
                (
                    d.parent_dir.clone(),
                    d.total_bytes,
                    d.file_count,
                    d.dir_count,
                )
            }) else {
                continue;
            };
            if let Some(pd) = dirs.get_mut(&parent) {
                pd.total_bytes = pd.total_bytes.saturating_add(tbytes);
                pd.file_count = pd.file_count.saturating_add(fcount);
                pd.dir_count = pd.dir_count.saturating_add(dcount);
            }
        }

        // Precompute category totals and size buckets in memory (~5 ms for 850k files)
        // so overview() loads instantaneously without full-table random I/O.
        let mut cat_map: HashMap<&'static str, (i64, i64)> = HashMap::new();
        let mut b_gt1g = (0i64, 0i64);
        let mut b_100m = (0i64, 0i64);
        let mut b_10m = (0i64, 0i64);
        let mut b_lt10m = (0i64, 0i64);
        for f in &files {
            let entry = cat_map.entry(f.category).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(f.alloc_bytes);
            if f.size_bytes >= 1_073_741_824 {
                b_gt1g.0 += 1;
                b_gt1g.1 = b_gt1g.1.saturating_add(f.alloc_bytes);
            } else if f.size_bytes >= 104_857_600 {
                b_100m.0 += 1;
                b_100m.1 = b_100m.1.saturating_add(f.alloc_bytes);
            } else if f.size_bytes >= 10_485_760 {
                b_10m.0 += 1;
                b_10m.1 = b_10m.1.saturating_add(f.alloc_bytes);
            } else {
                b_lt10m.0 += 1;
                b_lt10m.1 = b_lt10m.1.saturating_add(f.alloc_bytes);
            }
        }
        let mut by_category: Vec<(&'static str, i64, i64)> = cat_map
            .into_iter()
            .map(|(cat, (cnt, bytes))| (cat, cnt, bytes))
            .collect();
        by_category.sort_by_key(|a| std::cmp::Reverse(a.2));
        let summary_json = json!({
            "byCategory": by_category
                .into_iter()
                .map(|(cat, count, bytes)| json!({ "category": cat, "count": count, "bytes": bytes }))
                .collect::<Vec<_>>(),
            "sizeBuckets": [
                { "label": "> 1 GB", "count": b_gt1g.0, "bytes": b_gt1g.1, "color": "#ef4444" },
                { "label": "100 MB – 1 GB", "count": b_100m.0, "bytes": b_100m.1, "color": "#f59e0b" },
                { "label": "10 – 100 MB", "count": b_10m.0, "bytes": b_10m.1, "color": "#4f46e5" },
                { "label": "< 10 MB", "count": b_lt10m.0, "bytes": b_lt10m.1, "color": "#10b981" },
            ],
        })
        .to_string();

        let files_scanned = files.len() as i64;
        let mut note_parts = Vec::new();
        if truncated {
            note_parts.push(format!(
                "Partial scan: stopped at {MAX_FILES_PER_SCAN} file cap"
            ));
        }
        if error_count > 0 {
            note_parts.push(format!("{error_count} unreadable paths skipped"));
        }
        if skipped_cross_mount > 0 {
            note_parts.push(format!("{skipped_cross_mount} cross-mount entries skipped"));
        }
        let note = note_parts.join(" • ");

        let dirs_total = dirs.len();
        if let Ok(mut g) = self.active.lock() {
            if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                a.insert("phase".to_string(), json!("saving"));
                a.insert("saveKind".to_string(), json!("files"));
                a.insert("savedRows".to_string(), json!(0));
                a.insert("dirsSaved".to_string(), json!(0));
                a.insert("dirsTotal".to_string(), json!(dirs_total));
                a.insert(
                    "elapsedMs".to_string(),
                    json!(start.elapsed().as_millis() as u64),
                );
            }
        }

        const SAVE_CHUNK: usize = 25_000;
        let mut cancelled_during_save = self.cancelled.load(Ordering::SeqCst);
        let save_start = Instant::now();
        let mut index_ms: i64 = 0;
        let mut swap_ms: i64 = 0;

        let persist_res: AppResult<()> = (|| {
            let mut conn = self.db.open_writer()?;
            conn.execute(
                "INSERT OR IGNORE INTO sys_scans (id, root_path, status, started_at) VALUES (?, ?, 'running', ?)",
                params![scan_id, root_str, started_at],
            )?;

            if cancelled_during_save {
                let completed_at = Utc::now().to_rfc3339();
                let elapsed_ms = start.elapsed().as_millis() as i64;
                conn.execute(
                    "UPDATE sys_scans SET status = 'cancelled', files_scanned = ?, dirs_scanned = ?, total_bytes = ?,
                            error_count = ?, completed_at = ?, elapsed_ms = ?, truncated = ?, note = 'Scan cancelled by user'
                     WHERE id = ?",
                    params![
                        files_scanned, dirs_scanned, total_bytes,
                        error_count, completed_at, elapsed_ms, i64::from(truncated), scan_id
                    ],
                )?;
                return Ok(());
            }

            // Build the new scan inside unindexed staging tables so inserts are sequential
            // heap appends and cancelling leaves the previous completed scan intact.
            conn.execute_batch(
                "DROP TABLE IF EXISTS sys_files_staging;
                 DROP TABLE IF EXISTS sys_dirs_staging;
                 CREATE TABLE sys_files_staging (
                   id INTEGER PRIMARY KEY,
                   scan_id TEXT NOT NULL,
                   path TEXT NOT NULL,
                   parent_dir TEXT NOT NULL,
                   name TEXT NOT NULL,
                   ext TEXT NOT NULL DEFAULT '',
                   category TEXT NOT NULL DEFAULT 'other',
                   size_bytes INTEGER NOT NULL DEFAULT 0,
                   allocated_bytes INTEGER NOT NULL DEFAULT 0,
                   mtime_ms INTEGER NOT NULL DEFAULT 0,
                   uid INTEGER DEFAULT 0,
                   mode INTEGER DEFAULT 0,
                   dev INTEGER DEFAULT 0,
                   ino INTEGER DEFAULT 0
                 );
                 CREATE TABLE sys_dirs_staging (
                   scan_id TEXT NOT NULL,
                   path TEXT NOT NULL,
                   parent_dir TEXT NOT NULL,
                   name TEXT NOT NULL,
                   own_bytes INTEGER NOT NULL DEFAULT 0,
                   total_bytes INTEGER NOT NULL DEFAULT 0,
                   file_count INTEGER NOT NULL DEFAULT 0,
                   dir_count INTEGER NOT NULL DEFAULT 0,
                   PRIMARY KEY (scan_id, path)
                 );",
            )?;

            let mut saved: usize = 0;
            for chunk in files.chunks(SAVE_CHUNK) {
                if self.cancelled.load(Ordering::SeqCst) {
                    cancelled_during_save = true;
                    break;
                }
                let tx = conn.transaction()?;
                {
                    let mut fstmt = tx.prepare(
                        "INSERT INTO sys_files_staging (scan_id, path, parent_dir, name, ext, category, size_bytes, allocated_bytes, mtime_ms, uid, mode, dev, ino)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )?;
                    for f in chunk {
                        fstmt.execute(params![
                            scan_id,
                            f.path,
                            f.parent_dir,
                            f.name,
                            f.ext,
                            f.category,
                            f.size_bytes,
                            f.alloc_bytes,
                            f.mtime_ms,
                            f.uid,
                            f.mode,
                            f.dev,
                            f.ino
                        ])?;
                    }
                }
                tx.commit()?;
                saved += chunk.len();
                if let Ok(mut g) = self.active.lock() {
                    if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                        a.insert("savedRows".to_string(), json!(saved));
                        a.insert(
                            "elapsedMs".to_string(),
                            json!(start.elapsed().as_millis() as u64),
                        );
                    }
                }
            }

            if !cancelled_during_save {
                if let Ok(mut g) = self.active.lock() {
                    if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                        a.insert("saveKind".to_string(), json!("dirs"));
                        a.insert("dirsSaved".to_string(), json!(0));
                        a.insert(
                            "elapsedMs".to_string(),
                            json!(start.elapsed().as_millis() as u64),
                        );
                    }
                }
                let dir_entries: Vec<(&String, &DirAgg)> = dirs.iter().collect();
                let mut dirs_saved: usize = 0;
                for chunk in dir_entries.chunks(SAVE_CHUNK) {
                    if self.cancelled.load(Ordering::SeqCst) {
                        cancelled_during_save = true;
                        break;
                    }
                    let tx = conn.transaction()?;
                    {
                        let mut dstmt = tx.prepare(
                            "INSERT INTO sys_dirs_staging (scan_id, path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        )?;
                        for (path, d) in chunk {
                            dstmt.execute(params![
                                scan_id,
                                path,
                                d.parent_dir,
                                d.name,
                                d.own_bytes,
                                d.total_bytes,
                                d.file_count,
                                d.dir_count
                            ])?;
                        }
                    }
                    tx.commit()?;
                    dirs_saved += chunk.len();
                    if let Ok(mut g) = self.active.lock() {
                        if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                            a.insert("dirsSaved".to_string(), json!(dirs_saved));
                            a.insert(
                                "elapsedMs".to_string(),
                                json!(start.elapsed().as_millis() as u64),
                            );
                        }
                    }
                }
            }

            if cancelled_during_save {
                let _ = conn.execute_batch(
                    "DROP TABLE IF EXISTS sys_files_staging;
                     DROP TABLE IF EXISTS sys_dirs_staging;",
                );
                let completed_at = Utc::now().to_rfc3339();
                let elapsed_ms = start.elapsed().as_millis() as i64;
                conn.execute(
                    "UPDATE sys_scans SET status = 'cancelled', files_scanned = ?, dirs_scanned = ?, total_bytes = ?,
                            error_count = ?, completed_at = ?, elapsed_ms = ?, truncated = ?, note = 'Scan cancelled by user'
                     WHERE id = ?",
                    params![
                        files_scanned, dirs_scanned, total_bytes,
                        error_count, completed_at, elapsed_ms, i64::from(truncated), scan_id
                    ],
                )?;
                return Ok(());
            }

            // Build all secondary indexes in bulk before swapping (much faster than
            // maintaining live B-trees per row, and keeps the previous scan readable).
            if let Ok(mut g) = self.active.lock() {
                if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                    a.insert("phase".to_string(), json!("indexing"));
                    a.insert("indexesDone".to_string(), json!(0));
                    a.insert("indexesTotal".to_string(), json!(6));
                    a.insert(
                        "elapsedMs".to_string(),
                        json!(start.elapsed().as_millis() as u64),
                    );
                }
            }
            let idx_start = Instant::now();
            let existing_has_b: bool = {
                let mut stmt = conn.prepare("PRAGMA index_list(sys_files)")?;
                let names = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(Result::ok)
                    .collect::<Vec<_>>();
                names.iter().any(|n| n.ends_with("_b"))
            };
            let files_suffix = if existing_has_b { "_a" } else { "_b" };
            let dirs_has_b: bool = {
                let mut stmt = conn.prepare("PRAGMA index_list(sys_dirs)")?;
                let names = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(Result::ok)
                    .collect::<Vec<_>>();
                names.iter().any(|n| n.ends_with("_b"))
            };
            let dirs_suffix = if dirs_has_b { "_a" } else { "_b" };

            let index_stmts = [
                format!("CREATE INDEX idx_sys_files_scan_alloc{files_suffix} ON sys_files_staging(scan_id, allocated_bytes DESC)"),
                format!("CREATE INDEX idx_sys_files_scan_size{files_suffix} ON sys_files_staging(scan_id, size_bytes DESC)"),
                format!("CREATE INDEX idx_sys_files_scan_cat{files_suffix} ON sys_files_staging(scan_id, category, size_bytes DESC)"),
                format!("CREATE INDEX idx_sys_files_scan_parent{files_suffix} ON sys_files_staging(scan_id, parent_dir)"),
                format!("CREATE INDEX idx_sys_dirs_scan_parent{dirs_suffix} ON sys_dirs_staging(scan_id, parent_dir, total_bytes DESC)"),
                format!("CREATE INDEX idx_sys_dirs_scan_total{dirs_suffix} ON sys_dirs_staging(scan_id, total_bytes DESC)"),
            ];
            for (idx, sql) in index_stmts.iter().enumerate() {
                if self.cancelled.load(Ordering::SeqCst) {
                    cancelled_during_save = true;
                    break;
                }
                conn.execute_batch(sql)?;
                if let Ok(mut g) = self.active.lock() {
                    if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                        a.insert("indexesDone".to_string(), json!(idx + 1));
                        a.insert(
                            "elapsedMs".to_string(),
                            json!(start.elapsed().as_millis() as u64),
                        );
                    }
                }
            }
            index_ms = idx_start.elapsed().as_millis() as i64;

            if cancelled_during_save {
                let _ = conn.execute_batch(
                    "DROP TABLE IF EXISTS sys_files_staging;
                     DROP TABLE IF EXISTS sys_dirs_staging;",
                );
                let completed_at = Utc::now().to_rfc3339();
                let elapsed_ms = start.elapsed().as_millis() as i64;
                conn.execute(
                    "UPDATE sys_scans SET status = 'cancelled', files_scanned = ?, dirs_scanned = ?, total_bytes = ?,
                            error_count = ?, completed_at = ?, elapsed_ms = ?, truncated = ?, note = 'Scan cancelled by user'
                     WHERE id = ?",
                    params![
                        files_scanned, dirs_scanned, total_bytes,
                        error_count, completed_at, elapsed_ms, i64::from(truncated), scan_id
                    ],
                )?;
                return Ok(());
            }

            if let Ok(mut g) = self.active.lock() {
                if let Some(a) = g.as_mut().and_then(Value::as_object_mut) {
                    a.insert("phase".to_string(), json!("cleanup"));
                    a.insert(
                        "elapsedMs".to_string(),
                        json!(start.elapsed().as_millis() as u64),
                    );
                }
            }

            // Atomically replace the previous scan tables in one transaction; DROP TABLE
            // avoids deleting 850k rows one by one across 4 live B-tree indexes.
            let swap_start = Instant::now();
            let completed_at = Utc::now().to_rfc3339();
            let elapsed_ms = start.elapsed().as_millis() as i64;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "DROP TABLE IF EXISTS sys_files;
                 ALTER TABLE sys_files_staging RENAME TO sys_files;
                 DROP TABLE IF EXISTS sys_dirs;
                 ALTER TABLE sys_dirs_staging RENAME TO sys_dirs;",
            )?;
            tx.execute("DELETE FROM sys_scans WHERE id != ?", params![scan_id])?;
            tx.execute(
                "UPDATE sys_scans SET status = 'completed', files_scanned = ?, dirs_scanned = ?, total_bytes = ?,
                        error_count = ?, completed_at = ?, elapsed_ms = ?, truncated = ?, note = ?, summary_json = ?
                 WHERE id = ?",
                params![
                    files_scanned, dirs_scanned, total_bytes,
                    error_count, completed_at, elapsed_ms, i64::from(truncated), note, summary_json, scan_id
                ],
            )?;
            tx.commit()?;
            swap_ms = swap_start.elapsed().as_millis() as i64;

            // Invalidate any trash previews issued against the replaced scan's row IDs.
            if let Ok(mut pv) = self.previews.lock() {
                pv.clear();
            }
            Ok(())
        })();

        let save_ms = save_start.elapsed().as_millis() as i64;
        let elapsed_ms = start.elapsed().as_millis() as i64;
        let final_status = if cancelled_during_save {
            "cancelled"
        } else {
            "completed"
        };
        let (reported_status, reported_note) = match persist_res {
            Ok(()) => (final_status.to_string(), note),
            Err(err) => {
                tracing::error!(scan_id = %scan_id, error = %err, "failed to persist scan results");
                let err_note = format!("Failed to save scan results: {err}");
                if let Ok(c) = self.db.open_writer() {
                    let _ = c.execute_batch(
                        "DROP TABLE IF EXISTS sys_files_staging;
                         DROP TABLE IF EXISTS sys_dirs_staging;",
                    );
                    let _ = c.execute(
                        "UPDATE sys_scans SET status = 'error', completed_at = ?, elapsed_ms = ?, note = ? WHERE id = ?",
                        params![Utc::now().to_rfc3339(), elapsed_ms, err_note, scan_id],
                    );
                }
                ("error".to_string(), err_note)
            }
        };

        tracing::info!(
            scan_id = %scan_id,
            status = %reported_status,
            files = files_scanned,
            dirs = dirs_scanned,
            bytes = total_bytes,
            truncated = truncated,
            walk_ms = walk_ms,
            save_ms = save_ms,
            index_ms = index_ms,
            swap_ms = swap_ms,
            elapsed_ms = elapsed_ms,
            "system scan finished"
        );

        // Publish completion to the UI before running a passive WAL checkpoint so
        // the progress bar never hangs at 99%.
        if let Ok(mut g) = self.active.lock() {
            *g = Some(json!({
                "id": scan_id,
                "rootPath": root_str,
                "status": reported_status,
                "phase": "done",
                "filesScanned": files_scanned,
                "dirsScanned": dirs_scanned,
                "savedRows": if reported_status == "completed" { files_scanned } else { 0 },
                "dirsSaved": if reported_status == "completed" { dirs_total } else { 0 },
                "dirsTotal": dirs_total,
                "indexesDone": if reported_status == "completed" { 6 } else { 0 },
                "indexesTotal": 6,
                "totalBytes": total_bytes,
                "errorCount": error_count,
                "elapsedMs": elapsed_ms,
                "truncated": truncated,
                "currentPath": "",
                "note": reported_note,
            }));
        }

        if reported_status == "completed" {
            let cb = self.on_complete.lock().ok().and_then(|g| g.clone());
            if let Some(f) = cb {
                f();
            }
            if let Ok(c) = self.db.open_writer() {
                let _ = c.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
        }
    }

    fn is_explorer_protected(&self, path: &Path) -> bool {
        self.policy
            .validate_under_roots(path, &self.policy.explorer_trash_roots(), false)
            .is_err()
    }

    /// Safely moves a scanned file to Trash **by scan record ID** (never accepts raw paths).
    /// Enforces narrow `explorer_trash_roots`, requires valid `(dev, ino)` from the scan,
    /// and requires a matching `preview_id` when `dry_run == false`.
    pub fn trash_file_by_id(
        &self,
        file_id: i64,
        dry_run: bool,
        preview_id: Option<&str>,
    ) -> AppResult<Value> {
        if dry_run {
            let row: Option<(String, i64, i64, i64, i64)> = self.db.with_conn(|conn| {
                conn.query_row(
                    "SELECT path, size_bytes, allocated_bytes, dev, ino FROM sys_files WHERE id = ?",
                    params![file_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
            })?;
            let Some((path_str, size_bytes, alloc_bytes, dev, ino)) = row else {
                return Err(AppError::UnknownItemId);
            };
            let path = PathBuf::from(&path_str);
            let allowed_root = self.policy.validate_under_roots(
                &path,
                &self.policy.explorer_trash_roots(),
                false,
            )?;
            let Some(scan_id) = FileIdentity::from_scan_row(dev, ino, size_bytes) else {
                return Err(AppError::ItemChanged(format!(
                    "{path_str} (missing file identity; please re-scan)"
                )));
            };
            let fresh_id = FileIdentity::from_path_nofollow(&path)?;
            if fresh_id.is_dir || fresh_id.dev != scan_id.dev || fresh_id.ino != scan_id.ino {
                return Err(AppError::ItemChanged(path_str));
            }
            let pid = Uuid::new_v4().to_string();
            let preview = ScanPreview {
                file_id,
                path: path.clone(),
                allowed_root,
                alloc_bytes: alloc_bytes.max(0) as u64,
                identity: fresh_id,
            };
            if let Ok(mut pv) = self.previews.lock() {
                pv.insert(pid.clone(), preview);
            }
            return Ok(json!({
                "dryRun": true,
                "previewId": pid,
                "id": file_id,
                "path": path_str,
                "sizeBytes": alloc_bytes.max(0),
                "mode": "trash",
            }));
        }

        let Some(pid) = preview_id.filter(|s| !s.trim().is_empty()) else {
            return Err(AppError::PreviewRequired);
        };
        let preview = self
            .previews
            .lock()
            .map_err(AppError::from_lock)?
            .remove(pid)
            .ok_or(AppError::PreviewRequired)?;
        if preview.file_id != file_id {
            return Err(AppError::PreviewMismatch);
        }

        let path_str = preview.path.display().to_string();
        let id_str = file_id.to_string();
        match self.policy.safe_delete_under(
            &preview.path,
            &preview.allowed_root,
            preview.identity,
            DeleteMode::Trash,
            false,
            None,
        ) {
            Ok(outcome) => {
                if let Err(err) = self.db.with_conn(|c| {
                    c.execute(
                        "UPDATE sys_scans SET summary_json = NULL
                         WHERE id = (SELECT scan_id FROM sys_files WHERE id = ?)",
                        params![file_id],
                    )?;
                    c.execute("DELETE FROM sys_files WHERE id = ?", params![file_id])
                }) {
                    tracing::warn!(error = %err, file_id = file_id, "failed to remove trashed file row from scan index");
                }
                self.db.log_deletion(
                    "system.trash",
                    Some(&id_str),
                    &outcome.path,
                    preview.alloc_bytes,
                    outcome.bytes_freed,
                    "trash",
                    "ok",
                    None,
                );
                Ok(json!({
                    "ok": true,
                    "id": file_id,
                    "path": outcome.path,
                    "bytesFreed": outcome.bytes_freed,
                    "mode": "trash",
                }))
            }
            Err(e) => {
                let msg = e.to_string();
                self.db.log_deletion(
                    "system.trash",
                    Some(&id_str),
                    &path_str,
                    preview.alloc_bytes,
                    0,
                    "trash",
                    "error",
                    Some(&msg),
                );
                Err(e)
            }
        }
    }

    pub fn overview(&self) -> Value {
        let Some(scan) = self.latest_completed_scan() else {
            return json!({ "hasScan": false, "scan": Value::Null, "status": self.status() });
        };
        let scan_id = scan["id"].as_str().unwrap_or("");
        let root_path = scan["root_path"].as_str().unwrap_or("/");

        let cached_summary: Option<Value> = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT summary_json FROM sys_scans WHERE id = ?",
                    params![scan_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
            })
            .ok()
            .flatten()
            .flatten()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());

        let (by_category, buckets) = if let Some(sum) = cached_summary.filter(|v| {
            v.get("byCategory").and_then(Value::as_array).is_some()
                && v.get("sizeBuckets").and_then(Value::as_array).is_some()
        }) {
            (sum["byCategory"].clone(), sum["sizeBuckets"].clone())
        } else {
            // Single-pass fallback computes both category totals and size buckets in one table scan.
            self.db
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT category,
                                COUNT(*),
                                COALESCE(SUM(allocated_bytes), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 1073741824 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 1073741824 THEN allocated_bytes ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 104857600 AND size_bytes < 1073741824 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 104857600 AND size_bytes < 1073741824 THEN allocated_bytes ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 10485760 AND size_bytes < 104857600 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes >= 10485760 AND size_bytes < 104857600 THEN allocated_bytes ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes < 10485760 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN size_bytes < 10485760 THEN allocated_bytes ELSE 0 END), 0)
                         FROM sys_files WHERE scan_id = ? GROUP BY category",
                    )?;
                    let mut cats: Vec<(String, i64, i64)> = Vec::new();
                    let mut b = [(0i64, 0i64); 4];
                    let rows = stmt.query_map(params![scan_id], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i64>(9)?,
                            r.get::<_, i64>(10)?,
                        ))
                    })?;
                    for row in rows {
                        let (cat, cnt, bytes, c0, b0, c1, b1, c2, b2, c3, b3) = row?;
                        cats.push((cat, cnt, bytes));
                        b[0].0 += c0; b[0].1 += b0;
                        b[1].0 += c1; b[1].1 += b1;
                        b[2].0 += c2; b[2].1 += b2;
                        b[3].0 += c3; b[3].1 += b3;
                    }
                    cats.sort_by_key(|a| std::cmp::Reverse(a.2));
                    let cats_json = Value::Array(
                        cats.into_iter()
                            .map(|(cat, count, bytes)| json!({ "category": cat, "count": count, "bytes": bytes }))
                            .collect(),
                    );
                    let buckets_json = json!([
                        { "label": "> 1 GB", "count": b[0].0, "bytes": b[0].1, "color": "#ef4444" },
                        { "label": "100 MB – 1 GB", "count": b[1].0, "bytes": b[1].1, "color": "#f59e0b" },
                        { "label": "10 – 100 MB", "count": b[2].0, "bytes": b[2].1, "color": "#4f46e5" },
                        { "label": "< 10 MB", "count": b[3].0, "bytes": b[3].1, "color": "#10b981" },
                    ]);
                    Ok((cats_json, buckets_json))
                })
                .unwrap_or_else(|_| (json!([]), json!([])))
        };

        let top_files = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, path, parent_dir, name, ext, category, size_bytes, allocated_bytes, mtime_ms, mode
                     FROM sys_files WHERE scan_id = ? ORDER BY allocated_bytes DESC LIMIT 20",
                )?;
                let rows = stmt
                    .query_map(params![scan_id], |r| {
                        let path: String = r.get(1)?;
                        let mode: i64 = r.get(9)?;
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "path": path,
                            "parentDir": r.get::<_, String>(2)?,
                            "name": r.get::<_, String>(3)?,
                            "ext": r.get::<_, String>(4)?,
                            "category": r.get::<_, String>(5)?,
                            "sizeBytes": r.get::<_, i64>(7)?.max(r.get::<_, i64>(6)?),
                            "mtimeMs": r.get::<_, i64>(8)?,
                            "protected": self.is_explorer_protected(Path::new(&path)),
                            "permissions": format_mode(mode as u32),
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        let top_dirs = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count
                     FROM sys_dirs WHERE scan_id = ? AND parent_dir = ? ORDER BY total_bytes DESC LIMIT 25",
                )?;
                let rows = stmt
                    .query_map(params![scan_id, root_path], |r| {
                        Ok(json!({
                            "path": r.get::<_, String>(0)?, "parentDir": r.get::<_, String>(1)?,
                            "name": r.get::<_, String>(2)?, "ownBytes": r.get::<_, i64>(3)?,
                            "totalBytes": r.get::<_, i64>(4)?, "fileCount": r.get::<_, i64>(5)?, "dirCount": r.get::<_, i64>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        let (dup_groups, dup_bytes) = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(extra_bytes), 0) FROM (
                       SELECT (COUNT(*) - 1) * size_bytes as extra_bytes
                       FROM sys_files WHERE scan_id = ? AND size_bytes >= 1048576 AND allocated_bytes > 0
                       GROUP BY size_bytes HAVING COUNT(*) > 1
                     )",
                    params![scan_id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                )
            })
            .unwrap_or((0, 0));

        json!({
            "hasScan": true,
            "scan": scan,
            "status": self.status(),
            "byCategory": by_category,
            "topFiles": top_files,
            "topDirs": top_dirs,
            "sizeBuckets": buckets,
            "duplicatePotential": {
                "candidateGroups": dup_groups,
                "reclaimableBytes": dup_bytes,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_files(
        &self,
        search: &str,
        category: &str,
        ext: &str,
        min_size: i64,
        dir: &str,
        sort: &str,
        order: &str,
        page: i64,
        limit: i64,
    ) -> Value {
        let Some(scan) = self.latest_completed_scan() else {
            return json!({ "hasScan": false, "files": [], "total": 0, "page": 1, "limit": limit });
        };
        let scan_id = scan["id"].as_str().unwrap_or("");
        let mut clauses = vec!["scan_id = ?".to_string()];
        let mut bind: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Text(scan_id.to_string())];

        if !search.trim().is_empty() {
            let q = format!("%{}%", search.trim());
            clauses.push("(name LIKE ? OR path LIKE ?)".to_string());
            bind.push(rusqlite::types::Value::Text(q.clone()));
            bind.push(rusqlite::types::Value::Text(q));
        }
        if !category.is_empty() && category != "all" {
            clauses.push("category = ?".to_string());
            bind.push(rusqlite::types::Value::Text(category.to_string()));
        }
        if !ext.trim().is_empty() {
            let clean = if ext.trim().starts_with('.') {
                ext.trim().to_lowercase()
            } else {
                format!(".{}", ext.trim().to_lowercase())
            };
            clauses.push("ext = ?".to_string());
            bind.push(rusqlite::types::Value::Text(clean));
        }
        if min_size > 0 {
            clauses.push("size_bytes >= ?".to_string());
            bind.push(rusqlite::types::Value::Integer(min_size));
        }
        if !dir.trim().is_empty() {
            let d = dir.trim().trim_end_matches('/');
            let d = if d.is_empty() { "/" } else { d };
            let like = if d == "/" {
                "/%".to_string()
            } else {
                format!("{d}/%")
            };
            clauses.push("(parent_dir = ? OR parent_dir LIKE ?)".to_string());
            bind.push(rusqlite::types::Value::Text(d.to_string()));
            bind.push(rusqlite::types::Value::Text(like));
        }

        let col = match sort {
            "mtime" => "mtime_ms",
            "name" => "name",
            "category" => "category",
            _ => "allocated_bytes",
        };
        let dir_sql = if order == "asc" { "ASC" } else { "DESC" };
        let safe_limit = limit.clamp(10, 200);
        let safe_page = page.max(1);
        let offset = (safe_page - 1) * safe_limit;
        let where_sql = clauses.join(" AND ");

        let total: i64 = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM sys_files WHERE {where_sql}"),
                    rusqlite::params_from_iter(bind.iter()),
                    |r| r.get(0),
                )
            })
            .unwrap_or(0);

        bind.push(rusqlite::types::Value::Integer(safe_limit));
        bind.push(rusqlite::types::Value::Integer(offset));

        let files = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT id, path, parent_dir, name, ext, category, size_bytes, allocated_bytes, mtime_ms, mode
                     FROM sys_files WHERE {where_sql} ORDER BY {col} {dir_sql} LIMIT ? OFFSET ?"
                ))?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
                        let path: String = r.get(1)?;
                        let mode: i64 = r.get(9)?;
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "path": path,
                            "parentDir": r.get::<_, String>(2)?,
                            "name": r.get::<_, String>(3)?,
                            "ext": r.get::<_, String>(4)?,
                            "category": r.get::<_, String>(5)?,
                            "sizeBytes": r.get::<_, i64>(7)?.max(r.get::<_, i64>(6)?),
                            "mtimeMs": r.get::<_, i64>(8)?,
                            "permissions": format_mode(mode as u32),
                            "protected": self.is_explorer_protected(Path::new(&path)),
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        json!({
            "hasScan": true,
            "scanId": scan_id,
            "rootPath": scan["root_path"],
            "truncated": scan["truncated"],
            "total": total,
            "page": safe_page,
            "limit": safe_limit,
            "files": files,
        })
    }

    pub fn dir_sizes(&self, target_path: Option<&str>) -> Value {
        let Some(scan) = self.latest_completed_scan() else {
            return json!({ "hasScan": false, "current": Value::Null, "children": [] });
        };
        let scan_id = scan["id"].as_str().unwrap_or("");
        let scan_root = scan["root_path"].as_str().unwrap_or("/");
        let resolved = target_path
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(scan_root);
        let resolved = if resolved.len() > 1 {
            resolved.trim_end_matches('/')
        } else {
            resolved
        };

        let current = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count
                     FROM sys_dirs WHERE scan_id = ? AND path = ?",
                    params![scan_id, resolved],
                    |r| {
                        Ok(json!({
                            "path": r.get::<_, String>(0)?, "parentDir": r.get::<_, String>(1)?,
                            "name": r.get::<_, String>(2)?, "ownBytes": r.get::<_, i64>(3)?,
                            "totalBytes": r.get::<_, i64>(4)?, "fileCount": r.get::<_, i64>(5)?, "dirCount": r.get::<_, i64>(6)?,
                        }))
                    },
                )
                .optional()
            })
            .ok()
            .flatten();

        let children = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT path, parent_dir, name, own_bytes, total_bytes, file_count, dir_count
                     FROM sys_dirs WHERE scan_id = ? AND parent_dir = ? ORDER BY total_bytes DESC LIMIT 50",
                )?;
                let rows = stmt
                    .query_map(params![scan_id, resolved], |r| {
                        Ok(json!({
                            "path": r.get::<_, String>(0)?, "parentDir": r.get::<_, String>(1)?,
                            "name": r.get::<_, String>(2)?, "ownBytes": r.get::<_, i64>(3)?,
                            "totalBytes": r.get::<_, i64>(4)?, "fileCount": r.get::<_, i64>(5)?, "dirCount": r.get::<_, i64>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        let files = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, path, name, ext, category, size_bytes, allocated_bytes, mtime_ms, mode
                     FROM sys_files WHERE scan_id = ? AND parent_dir = ? ORDER BY allocated_bytes DESC LIMIT 30",
                )?;
                let rows = stmt
                    .query_map(params![scan_id, resolved], |r| {
                        let path: String = r.get(1)?;
                        let mode: i64 = r.get(8)?;
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "path": path,
                            "name": r.get::<_, String>(2)?,
                            "ext": r.get::<_, String>(3)?,
                            "category": r.get::<_, String>(4)?,
                            "sizeBytes": r.get::<_, i64>(6)?.max(r.get::<_, i64>(5)?),
                            "mtimeMs": r.get::<_, i64>(7)?,
                            "permissions": format_mode(mode as u32),
                            "protected": self.is_explorer_protected(Path::new(&path)),
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap_or_default();

        json!({ "hasScan": true, "scanRoot": scan_root, "current": current, "children": children, "files": files })
    }

    pub fn browse(
        &self,
        target_path: Option<&str>,
        show_hidden: bool,
        home: &Path,
    ) -> AppResult<Value> {
        let resolved = target_path
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.to_path_buf());
        let resolved_str = resolved.to_string_lossy().to_string();
        if !is_safe_readable_path(&resolved_str) {
            return Err(AppError::SafetyBlocked(
                "Cannot browse virtual kernel filesystem path (/proc, /sys, /dev) or traversal path.".to_string(),
            ));
        }

        let mut dir_sizes_map: HashMap<String, (i64, i64)> = HashMap::new();
        let mut file_id_map: HashMap<String, i64> = HashMap::new();
        if let Some(scan) = self.latest_completed_scan() {
            let sid = scan["id"].as_str().unwrap_or("");
            if let Ok(rows) = self.db.with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT path, total_bytes, file_count FROM sys_dirs WHERE scan_id = ? AND parent_dir = ?",
                )?;
                let res = stmt
                    .query_map(params![sid, resolved_str], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(res)
            }) {
                for (p, b, c) in rows {
                    dir_sizes_map.insert(p, (b, c));
                }
            }
            if let Ok(rows) = self.db.with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, path FROM sys_files WHERE scan_id = ? AND parent_dir = ?",
                )?;
                let res = stmt
                    .query_map(params![sid, resolved_str], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(res)
            }) {
                for (id, p) in rows {
                    file_id_map.insert(p, id);
                }
            }
        }

        let read_dir = fs::read_dir(&resolved)?;
        let mut dirs = Vec::new();
        let mut files = Vec::new();

        for ent in read_dir.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            let full = ent.path();
            let full_str = full.to_string_lossy().to_string();
            let Ok(ft) = ent.file_type() else { continue };
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let perms = format_mode(meta.mode());
            let is_sym = ft.is_symlink();

            if ft.is_dir() {
                let sc = dir_sizes_map.get(&full_str);
                dirs.push(json!({
                    "name": name, "path": full_str, "isDir": true, "isSymlink": is_sym,
                    "sizeBytes": sc.map(|v| v.0), "fileCount": sc.map(|v| v.1),
                    "mtimeMs": mtime_ms, "permissions": perms,
                    "protected": self.is_explorer_protected(&full),
                }));
            } else if ft.is_file() {
                let ext = full
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                    .unwrap_or_default();
                let alloc = allocated_bytes(meta.blocks() as i64, meta.size() as i64);
                files.push(json!({
                    "id": file_id_map.get(&full_str).copied(),
                    "name": name, "path": full_str, "isDir": false, "isSymlink": is_sym,
                    "ext": ext, "category": classify_category(&ext),
                    "sizeBytes": alloc, "mtimeMs": mtime_ms, "permissions": perms,
                    "protected": self.is_explorer_protected(&full),
                }));
            }
        }

        dirs.sort_by(|a, b| {
            b["sizeBytes"]
                .as_i64()
                .unwrap_or(-1)
                .cmp(&a["sizeBytes"].as_i64().unwrap_or(-1))
                .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
        });
        files.sort_by(|a, b| b["sizeBytes"].as_i64().cmp(&a["sizeBytes"].as_i64()));

        let parent = if resolved_str == "/" {
            Value::Null
        } else {
            json!(resolved
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "/".to_string()))
        };

        Ok(json!({
            "path": resolved_str,
            "parent": parent,
            "home": home.to_string_lossy(),
            "dirs": dirs,
            "files": files,
            "hasScanSizes": !dir_sizes_map.is_empty(),
        }))
    }

    pub fn find_duplicates(&self, min_bytes: i64, max_groups: i64) -> Value {
        let Some(scan) = self.latest_completed_scan() else {
            return json!({ "hasScan": false, "groups": [], "totalReclaimableBytes": 0 });
        };
        let scan_id = scan["id"].as_str().unwrap_or("");
        let min_b = min_bytes.max(65_536);
        let max_g = max_groups.clamp(1, 50);

        let candidate_sizes: Vec<i64> = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT size_bytes FROM sys_files WHERE scan_id = ? AND size_bytes >= ? AND allocated_bytes > 0
                     GROUP BY size_bytes HAVING COUNT(*) > 1
                     ORDER BY (COUNT(*) - 1) * size_bytes DESC LIMIT ?",
                )?;
                let res = stmt
                    .query_map(params![scan_id, min_b, max_g], |r| r.get::<_, i64>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(res)
            })
            .unwrap_or_default();

        let mut groups = Vec::new();
        let mut total_reclaim: i64 = 0;

        for size in candidate_sizes {
            let candidates: Vec<(i64, String, String, String, i64, i64)> = self
                .db
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT id, path, name, category, size_bytes, mtime_ms
                         FROM sys_files WHERE scan_id = ? AND size_bytes = ? AND allocated_bytes > 0 LIMIT 15",
                    )?;
                    let res = stmt
                        .query_map(params![scan_id, size], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(res)
                })
                .unwrap_or_default();

            let hashed: Vec<(String, Value)> = candidates
                .into_par_iter()
                .filter_map(|(id, p, name, cat, sz, mtime)| {
                    if !is_safe_readable_path(&p) {
                        return None;
                    }
                    let meta = fs::symlink_metadata(&p).ok()?;
                    if !meta.is_file() || meta.len() as i64 != sz {
                        return None;
                    }
                    let h = hash_file_sample(Path::new(&p), sz as u64).ok()?;
                    Some((
                        h,
                        json!({
                            "id": id,
                            "path": p,
                            "name": name,
                            "category": cat,
                            "sizeBytes": sz,
                            "mtimeMs": mtime,
                            "protected": self.is_explorer_protected(Path::new(&p)),
                        }),
                    ))
                })
                .collect();

            let mut by_hash: HashMap<String, Vec<Value>> = HashMap::new();
            for (h, val) in hashed {
                by_hash.entry(h).or_default().push(val);
            }
            for (h, list) in by_hash {
                if list.len() > 1 {
                    let reclaim = (list.len() as i64 - 1) * size;
                    total_reclaim += reclaim;
                    groups.push(json!({
                        "hash": &h[..16.min(h.len())],
                        "sizeBytes": size,
                        "reclaimableBytes": reclaim,
                        "files": list,
                    }));
                }
            }
        }

        groups.sort_by(|a, b| {
            b["reclaimableBytes"]
                .as_i64()
                .cmp(&a["reclaimableBytes"].as_i64())
        });
        json!({ "hasScan": true, "groups": groups, "totalReclaimableBytes": total_reclaim })
    }
}

fn hash_file_sample(path: &Path, size: u64) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    hasher.update(size.to_string().as_bytes());
    let mut buf = vec![0u8; 1024 * 1024];
    if size <= 64 * 1024 * 1024 {
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else {
        let n1 = file.read(&mut buf)?;
        hasher.update(&buf[..n1]);
        file.seek(SeekFrom::Start(size.saturating_sub(1024 * 1024)))?;
        let n2 = file.read(&mut buf)?;
        hasher.update(&buf[..n2]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_scanner() -> (TempDir, TempDir, SystemScanner) {
        let home = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let db = Database::open(&data.path().join("scan.db")).unwrap();
        let policy = SafetyPolicy::new(home.path().to_path_buf(), data.path().to_path_buf());
        (home, data, SystemScanner::new(db, policy))
    }

    fn insert_scan_file(scanner: &SystemScanner, path: &Path, dev: i64, ino: i64, sz: i64) -> i64 {
        scanner
            .db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO sys_files (scan_id, path, parent_dir, name, ext, category, size_bytes, allocated_bytes, mtime_ms, uid, mode, dev, ino)
                     VALUES ('s1', ?, ?, ?, '', 'other', ?, ?, 0, 0, 0, ?, ?)",
                    params![
                        path.display().to_string(),
                        path.parent().map(|p| p.display().to_string()).unwrap_or_default(),
                        path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                        sz,
                        sz,
                        dev,
                        ino
                    ],
                )?;
                Ok(c.last_insert_rowid())
            })
            .unwrap()
    }

    #[test]
    fn refuses_trash_outside_narrow_explorer_roots() {
        let (home, _data, scanner) = make_scanner();
        let docs = home.path().join("Documents");
        fs::create_dir(&docs).unwrap();
        let f = docs.join("thesis.pdf");
        fs::write(&f, b"keep").unwrap();
        let meta = fs::symlink_metadata(&f).unwrap();
        let id = insert_scan_file(&scanner, &f, meta.dev() as i64, meta.ino() as i64, 4);

        let res = scanner.trash_file_by_id(id, true, None);
        assert!(matches!(res, Err(AppError::OutsideAllowlist(_))));
    }

    #[test]
    fn refuses_trash_when_scan_row_missing_identity() {
        let (home, _data, scanner) = make_scanner();
        let dl = home.path().join("Downloads");
        fs::create_dir(&dl).unwrap();
        let f = dl.join("legacy.bin");
        fs::write(&f, b"keep").unwrap();
        let id = insert_scan_file(&scanner, &f, 0, 0, 4);

        let res = scanner.trash_file_by_id(id, true, None);
        assert!(matches!(res, Err(AppError::ItemChanged(_))));
    }

    #[test]
    fn requires_preview_id_and_refuses_mismatch() {
        let (home, _data, scanner) = make_scanner();
        let dl = home.path().join("Downloads");
        fs::create_dir(&dl).unwrap();
        let f = dl.join("sample.bin");
        fs::write(&f, b"hello").unwrap();
        let meta = fs::symlink_metadata(&f).unwrap();
        let id = insert_scan_file(&scanner, &f, meta.dev() as i64, meta.ino() as i64, 5);

        let no_preview = scanner.trash_file_by_id(id, false, None);
        assert!(matches!(no_preview, Err(AppError::PreviewRequired)));

        let dry = scanner.trash_file_by_id(id, true, None).unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();

        let mismatch = scanner.trash_file_by_id(id + 999, false, Some(&pid));
        assert!(matches!(mismatch, Err(AppError::PreviewMismatch)));
        assert!(f.exists(), "file must remain intact on preview mismatch");
    }

    #[test]
    fn refuses_trash_inside_managed_caches() {
        let (home, _data, scanner) = make_scanner();
        let protected_rels = [
            ".cache/huggingface/hub/models--org--m/blobs/weights.safetensors",
            ".cache/huggingface/token",
            ".cache/huggingface/stored_tokens",
            ".cache/torch/hub/checkpoints/resnet.pt",
            ".cache/google-chrome/Default/Cache/data_0",
            ".cache/chromium/Default/Cache/data_0",
            ".cache/BraveSoftware/Brave-Browser/Default/Cache/data_0",
            ".cache/mozilla/firefox/abc/cache2/entry",
            ".cache/pip/http/wheel.whl",
            ".cache/yarn/v6/pkg.tgz",
            ".cache/go-build/00/obj",
            ".cache/uv/archive/pkg.whl",
            ".cache/thumbnails/large/thumb.png",
            ".cache/mesa_shader_cache/index",
            ".npm/_cacache/index-v5/entry",
            ".cargo/registry/cache/crate.crate",
            ".local/share/pnpm/store/v3/file",
            ".ollama/models/blobs/sha256-abc",
        ];
        for rel in protected_rels {
            let p = home.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"cache").unwrap();
            let meta = fs::symlink_metadata(&p).unwrap();
            let id = insert_scan_file(&scanner, &p, meta.dev() as i64, meta.ino() as i64, 5);
            let res = scanner.trash_file_by_id(id, true, None);
            assert!(
                res.is_err(),
                "System Explorer must refuse {rel}, got {res:?}"
            );
            assert!(p.exists(), "{rel} must stay untouched");
        }
    }

    #[test]
    fn scan_persists_hard_links_once_and_non_utf8_files() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let (home, _data, scanner) = make_scanner();
        let root = home.path().join("scan_root");
        fs::create_dir(&root).unwrap();
        let orig = root.join("orig.bin");
        let link = root.join("hardlink.bin");
        fs::write(&orig, vec![0u8; 64 * 1024]).unwrap();
        fs::hard_link(&orig, &link).unwrap();

        let odd = root.join(OsString::from_vec(vec![
            b'o', b'd', b'd', 0xff, b'.', b't', b'x', b't',
        ]));
        fs::write(&odd, b"hi").unwrap();

        let root_dev = fs::symlink_metadata(&root).unwrap().dev();
        let scan_id = "test-scan-hl".to_string();
        scanner
            .db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO sys_scans (id, root_path, status, started_at) VALUES (?, ?, 'running', '2026-01-01T00:00:00Z')",
                    params![scan_id, root.to_string_lossy().to_string()],
                )
            })
            .unwrap();

        scanner.run_scan_parallel(scan_id.clone(), root, root_dev, false, HashSet::new());

        let (files_scanned, status): (i64, String) = scanner
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT files_scanned, status FROM sys_scans WHERE id = ?",
                    params![scan_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(status, "completed");
        assert_eq!(files_scanned, 3);

        let total_big: i64 = scanner
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM sys_files WHERE scan_id = ? AND size_bytes = ?",
                    params![scan_id, 64 * 1024_i64],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(total_big, 2);

        let nonzero_alloc_big: i64 = scanner
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM sys_files WHERE scan_id = ? AND size_bytes = ? AND allocated_bytes > 0",
                    params![scan_id, 64 * 1024_i64],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(
            nonzero_alloc_big, 1,
            "hard link allocated space must be counted once"
        );
    }

    #[test]
    fn staging_swap_replaces_old_scan_without_duplicate_indexes_or_leftover_staging() {
        let (home, data, scanner) = make_scanner();
        let root = home.path().join("swap_root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a.txt"), vec![1u8; 4096]).unwrap();
        let root_dev = fs::symlink_metadata(&root).unwrap().dev();

        scanner.run_scan_parallel(
            "scan-1".to_string(),
            root.clone(),
            root_dev,
            false,
            HashSet::new(),
        );
        fs::write(root.join("b.rs"), vec![2u8; 8192]).unwrap();
        scanner.run_scan_parallel(
            "scan-2".to_string(),
            root.clone(),
            root_dev,
            false,
            HashSet::new(),
        );
        // Third scan exercises alternating `_a`/`_b` index swap back again.
        scanner.run_scan_parallel("scan-3".to_string(), root, root_dev, false, HashSet::new());

        let (scan_count, latest_id): (i64, String) = scanner
            .db
            .with_conn(|c| {
                let cnt: i64 = c.query_row("SELECT COUNT(*) FROM sys_scans", [], |r| r.get(0))?;
                let id: String =
                    c.query_row("SELECT id FROM sys_scans LIMIT 1", [], |r| r.get(0))?;
                Ok((cnt, id))
            })
            .unwrap();
        assert_eq!(scan_count, 1);
        assert_eq!(latest_id, "scan-3");

        let staging_left: i64 = scanner
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE '%_staging'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(staging_left, 0, "staging tables must be cleaned up");

        // Reopening Database must not add duplicate indexes on top of `_a`/`_b` sets.
        let reopened = Database::open(&data.path().join("scan.db")).unwrap();
        let file_idx_count: usize = reopened
            .with_conn(|c| {
                let mut stmt = c.prepare("PRAGMA index_list(sys_files)")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows.len())
            })
            .unwrap();
        let dir_idx_count: usize = reopened
            .with_conn(|c| {
                let mut stmt = c.prepare("PRAGMA index_list(sys_dirs)")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(Result::ok)
                    .filter(|n| !n.starts_with("sqlite_autoindex_"))
                    .count();
                Ok(rows)
            })
            .unwrap();
        assert_eq!(file_idx_count, 4, "sys_files must keep exactly 4 indexes");
        assert_eq!(
            dir_idx_count, 2,
            "sys_dirs must keep exactly 2 secondary indexes"
        );
    }

    #[test]
    fn cancelled_scan_preserves_previous_completed_scan() {
        let (home, _data, scanner) = make_scanner();
        let root = home.path().join("cancel_root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("keep.log"), vec![0u8; 4096]).unwrap();
        let root_dev = fs::symlink_metadata(&root).unwrap().dev();

        scanner.run_scan_parallel(
            "good-scan".to_string(),
            root.clone(),
            root_dev,
            false,
            HashSet::new(),
        );

        scanner.cancel();
        scanner.run_scan_parallel(
            "cancelled-scan".to_string(),
            root,
            root_dev,
            false,
            HashSet::new(),
        );

        let latest = scanner.latest_completed_scan().unwrap();
        assert_eq!(latest["id"].as_str(), Some("good-scan"));
        assert_eq!(latest["files_scanned"].as_i64(), Some(1));
    }

    #[test]
    fn cached_summary_matches_single_pass_fallback() {
        let (home, _data, scanner) = make_scanner();
        let root = home.path().join("summary_root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("notes.md"), vec![0u8; 4096]).unwrap();
        fs::write(root.join("main.rs"), vec![0u8; 8192]).unwrap();
        let root_dev = fs::symlink_metadata(&root).unwrap().dev();

        scanner.run_scan_parallel(
            "sum-scan".to_string(),
            root,
            root_dev,
            false,
            HashSet::new(),
        );
        let cached = scanner.overview();

        scanner
            .db
            .with_conn(|c| c.execute("UPDATE sys_scans SET summary_json = NULL", []))
            .unwrap();
        let fallback = scanner.overview();

        assert_eq!(cached["byCategory"], fallback["byCategory"]);
        assert_eq!(cached["sizeBuckets"], fallback["sizeBuckets"]);
        assert!(
            cached["byCategory"].as_array().unwrap().len() == 2,
            "expected document and code categories"
        );
    }
}
