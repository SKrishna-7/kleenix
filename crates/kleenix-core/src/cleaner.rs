use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::safety::{
    allocated_bytes, DeleteMode, FileIdentity, SafetyPolicy, GLOBAL_OR_EDITOR_SKIP_DIRS,
};
use chrono::Utc;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

#[derive(Clone, Debug)]
struct CatDef {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    safety: &'static str,
    color: &'static str,
    keep_dir_root: bool,
    prefer_trash: bool,
    allow_default_select: bool,
}

const CATEGORIES: &[CatDef] = &[
    CatDef {
        id: "trash",
        name: "Trash Bin",
        description: "Files you already moved to ~/.local/share/Trash (never preselected).",
        safety: "moderate",
        color: "#ef4444",
        keep_dir_root: true,
        prefer_trash: false,
        allow_default_select: false,
    },
    CatDef {
        id: "thumbnails",
        name: "Thumbnail Cache",
        description: "Cached image/video preview thumbnails (auto-regenerated when needed).",
        safety: "safe",
        color: "#10b981",
        keep_dir_root: true,
        prefer_trash: false,
        allow_default_select: true,
    },
    CatDef {
        id: "browsers",
        name: "Browser Caches",
        description: "Temporary web cache from Chrome, Chromium, Brave, and Firefox (profiles, bookmarks, and passwords are blocked).",
        safety: "safe",
        color: "#0ea5e9",
        keep_dir_root: true,
        prefer_trash: false,
        allow_default_select: true,
    },
    CatDef {
        id: "pkg_caches",
        name: "Package Manager Caches",
        description: "Downloaded caches from pip, npm, yarn, pnpm, Go build, Cargo, and uv.",
        safety: "safe",
        color: "#4f46e5",
        keep_dir_root: true,
        prefer_trash: false,
        allow_default_select: true,
    },
    CatDef {
        id: "temp_files",
        name: "Temporary & Shader Files",
        description: "User-owned files in /tmp (>24h old) and GPU shader caches.",
        safety: "safe",
        color: "#06b6d4",
        keep_dir_root: true,
        prefer_trash: false,
        allow_default_select: true,
    },
    CatDef {
        id: "dev_caches",
        name: "Python & Test Caches",
        description: "Safe-to-rebuild __pycache__, .pytest_cache, .mypy_cache, and .ruff_cache directories (excludes global installs & editor extensions).",
        safety: "safe",
        color: "#14b8a6",
        keep_dir_root: false,
        prefer_trash: false,
        allow_default_select: true,
    },
    CatDef {
        id: "installers",
        name: "Downloaded Installers & Archives",
        description: ".deb, .AppImage, .iso, and large archives inside ~/Downloads (moved to Trash).",
        safety: "caution",
        color: "#f97316",
        keep_dir_root: false,
        prefer_trash: true,
        allow_default_select: false,
    },
    CatDef {
        id: "ai_caches",
        name: "AI / ML Cache Directories",
        description: "Cached Hugging Face hub (~/.cache/huggingface/hub) and PyTorch hub caches (moved to Trash; tokens are blocked, Ollama is managed in AI Model Hub).",
        safety: "caution",
        color: "#ec4899",
        keep_dir_root: true,
        prefer_trash: true,
        allow_default_select: false,
    },
];

fn cat_def(id: &str) -> Option<&'static CatDef> {
    CATEGORIES.iter().find(|c| c.id == id)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanPreviewItem {
    pub id: String,
    pub path: String,
    pub size_bytes: u64,
    pub mode: DeleteMode,
    pub warning: Option<String>,
}

#[derive(Clone, Debug)]
struct IndexedItem {
    id: String,
    category_id: String,
    path: PathBuf,
    allowed_root: PathBuf,
    require_uid: Option<u32>,
    label: String,
    size_bytes: u64,
    file_count: u64,
    is_dir: bool,
    detail: String,
    identity: FileIdentity,
    running_warning: Option<String>,
    truncated: bool,
}

impl IndexedItem {
    fn to_json(&self) -> Value {
        let def = cat_def(&self.category_id);
        let mode = def
            .filter(|d| d.prefer_trash)
            .map(|_| "trash")
            .unwrap_or("permanent");
        let default_selected = def.is_some_and(|d| d.allow_default_select) && self.id != "trash";
        json!({
            "id": self.id,
            "categoryId": self.category_id,
            "path": self.path.display().to_string(),
            "label": self.label,
            "sizeBytes": self.size_bytes,
            "fileCount": self.file_count,
            "isDir": self.is_dir,
            "detail": self.detail,
            "deleteMode": mode,
            "defaultSelected": default_selected,
            "warning": self.running_warning,
            "truncated": self.truncated,
        })
    }
}

#[derive(Clone)]
pub struct JunkCleaner {
    home: PathBuf,
    policy: SafetyPolicy,
    db: Database,
    item_index: Arc<Mutex<HashMap<String, IndexedItem>>>,
    previews: Arc<Mutex<HashMap<String, HashMap<String, IndexedItem>>>>,
    last_scan: Arc<Mutex<Option<Value>>>,
    cancelled: Arc<AtomicBool>,
    progress: Arc<Mutex<Value>>,
}

impl JunkCleaner {
    pub fn new(home: PathBuf, data_dir: PathBuf, db: Database) -> Self {
        let policy = SafetyPolicy::new(home.clone(), data_dir);
        Self {
            home,
            policy,
            db,
            item_index: Arc::new(Mutex::new(HashMap::new())),
            previews: Arc::new(Mutex::new(HashMap::new())),
            last_scan: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(Mutex::new(json!({ "phase": "idle" }))),
        }
    }

    pub fn last_scan(&self) -> Option<Value> {
        self.last_scan.lock().ok().and_then(|g| g.clone())
    }

    pub fn status(&self) -> Value {
        self.progress
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_else(|| json!({ "phase": "idle" }))
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    fn set_progress(&self, val: Value) {
        if let Ok(mut g) = self.progress.lock() {
            *g = val;
        }
    }

    fn make_id(p: &Path) -> String {
        let mut h = Sha256::new();
        h.update(p.as_os_str().as_encoded_bytes());
        hex::encode(h.finalize())[..16].to_string()
    }

    fn rel_label(&self, p: &Path) -> String {
        p.strip_prefix(&self.home)
            .map(|r| r.to_string_lossy().to_string())
            .unwrap_or_else(|_| p.to_string_lossy().to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_dir(
        &self,
        seen: &mut HashSet<PathBuf>,
        items: &mut Vec<IndexedItem>,
        cat: &str,
        path: PathBuf,
        allowed_root: PathBuf,
        require_uid: Option<u32>,
        allow_exact_root: bool,
        detail: &str,
        max_entries: usize,
        running_warning: Option<String>,
    ) {
        if self
            .policy
            .validate_under_root(&path, &allowed_root, allow_exact_root)
            .is_err()
        {
            return;
        }
        let Ok(identity) = FileIdentity::from_path_nofollow(&path) else {
            return;
        };
        if !identity.is_dir || !seen.insert(path.clone()) {
            return;
        }
        let (bytes, files, truncated) = dir_size_allocated(&path, identity.dev, max_entries);
        if bytes > 0 {
            items.push(IndexedItem {
                id: Self::make_id(&path),
                category_id: cat.to_string(),
                label: self.rel_label(&path),
                path,
                allowed_root,
                require_uid,
                size_bytes: bytes,
                file_count: files,
                is_dir: true,
                detail: detail.to_string(),
                identity,
                running_warning,
                truncated,
            });
        }
    }

    pub fn scan(&self, running_apps: &HashSet<String>) -> Value {
        self.cancelled.store(false, Ordering::SeqCst);
        self.set_progress(json!({
            "phase": "scanning",
            "currentLabel": "Trash & thumbnails",
            "itemsFound": 0,
            "cancelled": false,
        }));
        let started = Instant::now();
        let mut items: Vec<IndexedItem> = Vec::new();
        let mut seen = HashSet::new();
        let mut any_truncated = false;

        let is_running = |hints: &[&str]| -> bool {
            hints
                .iter()
                .any(|h| running_apps.iter().any(|p| p.contains(h)))
        };

        // 1. Trash (NEVER preselected) & Thumbnails
        let trash_dir = self.home.join(".local/share/Trash/files");
        self.push_dir(
            &mut seen,
            &mut items,
            "trash",
            trash_dir.clone(),
            trash_dir,
            None,
            true,
            "Deleted files in Trash (never preselected)",
            50_000,
            None,
        );
        let thumb_dir = self.home.join(".cache/thumbnails");
        self.push_dir(
            &mut seen,
            &mut items,
            "thumbnails",
            thumb_dir.clone(),
            thumb_dir,
            None,
            true,
            "Preview thumbnail cache",
            50_000,
            None,
        );

        // 2. Browser caches (never profiles!) — warns if browser is running
        for (sub, label, proc_hints) in [
            (
                ".cache/google-chrome",
                "Google Chrome cache",
                &["chrome"][..],
            ),
            (".cache/chromium", "Chromium cache", &["chromium"][..]),
            (
                ".cache/BraveSoftware",
                "Brave Browser cache",
                &["brave"][..],
            ),
            (".cache/mozilla", "Firefox cache", &["firefox"][..]),
        ] {
            let warn = if is_running(proc_hints) {
                Some("Close this browser before cleaning so its cache clears cleanly.".to_string())
            } else {
                None
            };
            let dir = self.home.join(sub);
            self.push_dir(
                &mut seen,
                &mut items,
                "browsers",
                dir.clone(),
                dir,
                None,
                true,
                label,
                50_000,
                warn,
            );
        }

        // 3. Package manager caches
        for (sub, label) in [
            (".cache/pip", "pip download cache"),
            (".npm/_cacache", "npm cache"),
            (".cache/yarn", "Yarn cache"),
            (".local/share/pnpm/store", "pnpm store cache"),
            (".cache/go-build", "Go build cache"),
            (".cargo/registry/cache", "Cargo crate cache"),
            (".cache/uv", "uv Python cache"),
        ] {
            let dir = self.home.join(sub);
            self.push_dir(
                &mut seen,
                &mut items,
                "pkg_caches",
                dir.clone(),
                dir,
                None,
                true,
                label,
                50_000,
                None,
            );
        }

        // 4. Shader & old user-owned /tmp files (>24h)
        for (sub, label) in [
            (".cache/mesa_shader_cache", "Mesa GPU shader cache"),
            (".nv/ComputeCache", "NVIDIA compute cache"),
        ] {
            let dir = self.home.join(sub);
            self.push_dir(
                &mut seen,
                &mut items,
                "temp_files",
                dir.clone(),
                dir,
                None,
                true,
                label,
                20_000,
                None,
            );
        }

        let my_uid = nix::unistd::Uid::current().as_raw();
        let tmp_root = self.policy.cleaner_tmp_root();
        let cutoff = SystemTime::now().checked_sub(Duration::from_secs(24 * 3600));
        if let Ok(ents) = fs::read_dir(&tmp_root) {
            for ent in ents.flatten() {
                let p = ent.path();
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if identity.uid != Some(my_uid) {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                let is_old = cutoff
                    .and_then(|c| meta.modified().ok().map(|m| m < c))
                    .unwrap_or(false);
                if !is_old
                    || self
                        .policy
                        .validate_under_root(&p, &tmp_root, false)
                        .is_err()
                    || !seen.insert(p.clone())
                {
                    continue;
                }
                if identity.is_dir {
                    let (bytes, files, trunc) = dir_size_allocated(&p, identity.dev, 10_000);
                    if bytes > 1_048_576 {
                        items.push(IndexedItem {
                            id: Self::make_id(&p),
                            category_id: "temp_files".to_string(),
                            label: p.display().to_string(),
                            path: p,
                            allowed_root: tmp_root.clone(),
                            require_uid: Some(my_uid),
                            size_bytes: bytes,
                            file_count: files,
                            is_dir: true,
                            detail: "Stale /tmp directory (>24h old)".to_string(),
                            identity,
                            running_warning: None,
                            truncated: trunc,
                        });
                    }
                } else {
                    let bytes = allocated_bytes(meta.blocks() as i64, meta.size() as i64);
                    if bytes > 256 * 1024 {
                        items.push(IndexedItem {
                            id: Self::make_id(&p),
                            category_id: "temp_files".to_string(),
                            label: p.display().to_string(),
                            path: p,
                            allowed_root: tmp_root.clone(),
                            require_uid: Some(my_uid),
                            size_bytes: bytes,
                            file_count: 1,
                            is_dir: false,
                            detail: "Stale /tmp file (>24h old)".to_string(),
                            identity,
                            running_warning: None,
                            truncated: false,
                        });
                    }
                }
            }
        }

        // 5. AI caches (Trash mode, NEVER ~/.cache/huggingface root so tokens stay blocked,
        //    and NEVER Ollama here — Ollama models are managed via `ollama rm` in AI Model Hub).
        for (sub, label) in [
            (".cache/huggingface/hub", "HuggingFace Hub cache"),
            (".cache/torch", "PyTorch hub cache"),
        ] {
            let dir = self.home.join(sub);
            self.push_dir(
                &mut seen,
                &mut items,
                "ai_caches",
                dir.clone(),
                dir,
                None,
                true,
                label,
                30_000,
                None,
            );
        }

        // 6. Downloaded installers in ~/Downloads (Trash mode, direct regular files only)
        let downloads = self.policy.cleaner_downloads_root();
        if let Ok(ents) = fs::read_dir(&downloads) {
            for ent in ents.flatten() {
                let p = ent.path();
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if identity.is_dir
                    || self
                        .policy
                        .validate_under_root(&p, &downloads, false)
                        .is_err()
                {
                    continue;
                }
                let lower = ent.file_name().to_string_lossy().to_lowercase();
                let is_installer = lower.ends_with(".deb")
                    || lower.ends_with(".appimage")
                    || lower.ends_with(".iso")
                    || lower.ends_with(".rpm")
                    || lower.ends_with(".tar.gz")
                    || lower.ends_with(".tar.xz")
                    || lower.ends_with(".zip");
                if !is_installer {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    let bytes = allocated_bytes(meta.blocks() as i64, meta.size() as i64);
                    if bytes >= 10 * 1_048_576 && seen.insert(p.clone()) {
                        items.push(IndexedItem {
                            id: Self::make_id(&p),
                            category_id: "installers".to_string(),
                            label: self.rel_label(&p),
                            path: p,
                            allowed_root: downloads.clone(),
                            require_uid: None,
                            size_bytes: bytes,
                            file_count: 1,
                            is_dir: false,
                            detail: "Downloaded installer / archive (moves to Trash)".to_string(),
                            identity,
                            running_warning: None,
                            truncated: false,
                        });
                    }
                }
            }
        }

        // 7. Python & test caches ONLY (`node_modules` is handled exclusively by Project Graveyard;
        //    `logs_old` was removed so `.bak`/`.old` backups are never touched).
        let dev_cache_names: HashSet<&str> =
            ["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"]
                .into_iter()
                .collect();
        let skip_subtrees: HashSet<&str> = [
            ".git",
            ".venv",
            "venv",
            "dist",
            "build",
            "target",
            "node_modules",
        ]
        .into_iter()
        .chain(GLOBAL_OR_EDITOR_SKIP_DIRS.iter().copied())
        .collect();
        let home_clone = self.home.clone();
        let data_clone = self.policy.kleenix_data_dir.clone();

        for ent in WalkDir::new(&self.home)
            .max_depth(4)
            .skip_hidden(false)
            .follow_links(false)
            .process_read_dir(move |depth, _path, _state, children| {
                children.retain(|res| {
                    let Ok(e) = res else { return false };
                    let p = e.path();
                    if p.starts_with(&data_clone) {
                        return false;
                    }
                    let n = e.file_name.to_string_lossy();
                    if depth == Some(0)
                        && p == home_clone
                        && e.file_type.is_dir()
                        && n.starts_with('.')
                    {
                        return false;
                    }
                    if e.file_type.is_dir() && skip_subtrees.contains(n.as_ref()) {
                        return false;
                    }
                    true
                });
            })
            .into_iter()
            .flatten()
        {
            if ent.file_type.is_symlink() || !ent.file_type.is_dir() {
                continue;
            }
            let p = ent.path();
            let name = ent.file_name.to_string_lossy().to_string();
            if dev_cache_names.contains(name.as_str()) {
                let Some(parent) = p.parent().map(Path::to_path_buf) else {
                    continue;
                };
                if self.policy.validate_scoped_artifact(&p, &parent).is_err() {
                    continue;
                }
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if !identity.is_dir || !seen.insert(p.clone()) {
                    continue;
                }
                let (bytes, files, truncated) = dir_size_allocated(&p, identity.dev, 10_000);
                if bytes > 0 {
                    items.push(IndexedItem {
                        id: Self::make_id(&p),
                        category_id: "dev_caches".to_string(),
                        label: self.rel_label(&p),
                        path: p,
                        allowed_root: parent,
                        require_uid: None,
                        size_bytes: bytes,
                        file_count: files,
                        is_dir: true,
                        detail: "Auto-recreated Python/tool cache".to_string(),
                        identity,
                        running_warning: None,
                        truncated,
                    });
                }
            }
        }

        for it in &items {
            if it.truncated {
                any_truncated = true;
            }
        }

        if let Ok(mut idx) = self.item_index.lock() {
            idx.clear();
            for it in &items {
                idx.insert(it.id.clone(), it.clone());
            }
        }
        if let Ok(mut pv) = self.previews.lock() {
            pv.clear();
        }

        let scan_cancelled = self.cancelled.load(Ordering::SeqCst);
        self.set_progress(json!({
            "phase": if scan_cancelled { "cancelled" } else { "done" },
            "currentLabel": "",
            "itemsFound": items.len(),
            "cancelled": scan_cancelled,
        }));

        let result =
            build_scan_summary(&items, started.elapsed().as_millis() as u64, any_truncated);
        if let Ok(mut g) = self.last_scan.lock() {
            *g = Some(result.clone());
        }
        result
    }

    /// Previews or executes cleanup using scan item IDs.
    /// When `dry_run == false`, `preview_id` is **mandatory** and only items captured in that
    /// preview (unchanged on disk since preview) may be deleted.
    pub fn clean(
        &self,
        item_ids: &[String],
        dry_run: bool,
        preview_id: Option<&str>,
    ) -> AppResult<Value> {
        if item_ids.is_empty() {
            return Err(AppError::InvalidInput(
                "Select at least one junk item to clean.".to_string(),
            ));
        }
        let started = Instant::now();
        let mut freed_bytes: u64 = 0;
        let mut items_cleaned: u64 = 0;
        let mut errors = Vec::new();
        let mut cleaned_paths = Vec::new();
        let mut preview = Vec::new();

        if dry_run {
            let mut snap: HashMap<String, IndexedItem> = HashMap::new();
            for id in item_ids {
                let item = self
                    .item_index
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
                let def = cat_def(&item.category_id);
                let keep_root = def.is_some_and(|d| d.keep_dir_root);
                let mode = if def.is_some_and(|d| d.prefer_trash) {
                    DeleteMode::Trash
                } else {
                    DeleteMode::Permanent
                };
                let mode_str = if mode == DeleteMode::Trash {
                    "trash"
                } else {
                    "permanent"
                };
                let path_str = item.path.display().to_string();

                let valid = self
                    .policy
                    .validate_under_root(&item.path, &item.allowed_root, keep_root)
                    .and_then(|_| FileIdentity::from_path_nofollow(&item.path));
                match valid {
                    Ok(fresh_id) => {
                        if fresh_id.dev != item.identity.dev
                            || fresh_id.ino != item.identity.ino
                            || fresh_id.is_dir != item.identity.is_dir
                        {
                            errors.push(json!({
                                "id": item.id,
                                "path": path_str,
                                "error": AppError::ItemChanged(path_str).to_string()
                            }));
                            continue;
                        }
                        if let Some(uid) = item.require_uid {
                            if fresh_id.uid != Some(uid) {
                                errors.push(json!({
                                    "id": item.id,
                                    "path": path_str,
                                    "error": AppError::PermissionDenied(path_str).to_string()
                                }));
                                continue;
                            }
                        }
                        item.identity = fresh_id;
                        snap.insert(item.id.clone(), item.clone());
                        preview.push(json!({
                            "id": item.id,
                            "path": path_str,
                            "sizeBytes": item.size_bytes,
                            "mode": mode_str,
                            "warning": item.running_warning,
                        }));
                        self.db.log_deletion(
                            "cleaner.dry_run",
                            Some(&item.id),
                            &path_str,
                            item.size_bytes,
                            0,
                            mode_str,
                            "dry_run",
                            None,
                        );
                    }
                    Err(e) => {
                        errors.push(
                            json!({ "id": item.id, "path": path_str, "error": e.to_string() }),
                        );
                    }
                }
            }
            let pid = Uuid::new_v4().to_string();
            if let Ok(mut pv) = self.previews.lock() {
                pv.insert(pid.clone(), snap);
            }
            return Ok(json!({
                "dryRun": true,
                "previewId": pid,
                "preview": preview,
                "freedBytes": 0,
                "itemsCleaned": 0,
                "errors": errors,
                "cleanedPaths": [],
                "durationMs": started.elapsed().as_millis() as u64,
                "updatedScan": self.last_scan(),
            }));
        }

        let Some(pid) = preview_id.filter(|s| !s.trim().is_empty()) else {
            return Err(AppError::PreviewRequired);
        };
        let approved = self
            .previews
            .lock()
            .map_err(AppError::from_lock)?
            .remove(pid)
            .ok_or(AppError::PreviewRequired)?;

        let total = item_ids.len() as u64;
        let mut cancelled_now = false;
        let mut skipped_count: u64 = 0;
        let mut skipped_protected: Vec<String> = Vec::new();

        self.set_progress(json!({
            "phase": "cleaning",
            "itemsProcessed": 0,
            "itemsTotal": total,
            "itemsCleaned": 0,
            "freedBytes": 0,
            "currentLabel": "",
            "cancelled": false,
        }));

        for (idx, id) in item_ids.iter().enumerate() {
            if self.cancelled.load(Ordering::SeqCst) {
                cancelled_now = true;
                skipped_count = (item_ids.len() - idx) as u64;
                break;
            }
            let Some(item) = approved.get(id) else {
                errors.push(json!({
                    "id": id,
                    "path": "",
                    "error": AppError::PreviewMismatch.to_string()
                }));
                continue;
            };
            self.set_progress(json!({
                "phase": "cleaning",
                "itemsProcessed": idx as u64,
                "itemsTotal": total,
                "itemsCleaned": items_cleaned,
                "freedBytes": freed_bytes,
                "currentLabel": item.label,
                "cancelled": false,
            }));
            let def = cat_def(&item.category_id);
            let keep_root = def.is_some_and(|d| d.keep_dir_root);
            let mode = if def.is_some_and(|d| d.prefer_trash) {
                DeleteMode::Trash
            } else {
                DeleteMode::Permanent
            };
            let mode_str = if mode == DeleteMode::Trash {
                "trash"
            } else {
                "permanent"
            };
            let path_str = item.path.display().to_string();

            match self.policy.safe_delete_under(
                &item.path,
                &item.allowed_root,
                item.identity,
                mode,
                keep_root,
                item.require_uid,
            ) {
                Ok(outcome) => {
                    freed_bytes = freed_bytes.saturating_add(outcome.bytes_freed);
                    items_cleaned = items_cleaned.saturating_add(1);
                    cleaned_paths.push(outcome.path.clone());
                    let skip_reason = if outcome.skipped_paths.is_empty() {
                        None
                    } else {
                        for sp in &outcome.skipped_paths {
                            skipped_protected.push(sp.clone());
                            errors.push(json!({
                                "id": item.id,
                                "path": sp,
                                "error": "Skipped protected or different-user nested entry"
                            }));
                        }
                        Some(format!("skipped_protected={}", outcome.skipped_paths.len()))
                    };
                    self.db.log_deletion(
                        "cleaner.clean",
                        Some(&item.id),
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
                        if let Ok(mut g) = self.item_index.lock() {
                            g.remove(id);
                        }
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.db.log_deletion(
                        "cleaner.clean",
                        Some(&item.id),
                        &path_str,
                        item.size_bytes,
                        0,
                        mode_str,
                        "error",
                        Some(&msg),
                    );
                    errors.push(json!({ "id": item.id, "path": path_str, "error": msg }));
                }
            }
        }

        self.cancelled.store(false, Ordering::SeqCst);
        self.set_progress(json!({
            "phase": if cancelled_now { "cancelled" } else { "done" },
            "itemsProcessed": items_cleaned + errors.len() as u64,
            "itemsTotal": total,
            "itemsCleaned": items_cleaned,
            "freedBytes": freed_bytes,
            "currentLabel": "",
            "cancelled": cancelled_now,
        }));

        let remaining: Vec<IndexedItem> = self
            .item_index
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        let any_trunc = remaining.iter().any(|i| i.truncated);
        let upd = build_scan_summary(&remaining, 0, any_trunc);
        if let Ok(mut g) = self.last_scan.lock() {
            *g = Some(upd.clone());
        }

        Ok(json!({
            "dryRun": false,
            "cancelled": cancelled_now,
            "skippedCount": skipped_count,
            "skippedPaths": skipped_protected,
            "preview": [],
            "freedBytes": freed_bytes,
            "itemsCleaned": items_cleaned,
            "errors": errors,
            "cleanedPaths": cleaned_paths,
            "durationMs": started.elapsed().as_millis() as u64,
            "updatedScan": upd,
        }))
    }
}

fn build_scan_summary(items: &[IndexedItem], duration_ms: u64, truncated: bool) -> Value {
    let mut cats = Vec::new();
    for def in CATEGORIES {
        let mut cat_items: Vec<&IndexedItem> =
            items.iter().filter(|i| i.category_id == def.id).collect();
        if cat_items.is_empty() {
            continue;
        }
        cat_items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        let total_bytes: u64 = cat_items.iter().map(|i| i.size_bytes).sum();
        let file_count: u64 = cat_items.iter().map(|i| i.file_count).sum();
        cats.push(json!({
            "id": def.id,
            "name": def.name,
            "description": def.description,
            "safety": def.safety,
            "color": def.color,
            "deleteMode": if def.prefer_trash { "trash" } else { "permanent" },
            "allowDefaultSelect": def.allow_default_select,
            "items": cat_items.iter().map(|i| i.to_json()).collect::<Vec<_>>(),
            "totalBytes": total_bytes,
            "fileCount": file_count,
            "itemCount": cat_items.len(),
        }));
    }
    cats.sort_by(|a, b| b["totalBytes"].as_u64().cmp(&a["totalBytes"].as_u64()));

    let total_bytes: u64 = cats
        .iter()
        .map(|c| c["totalBytes"].as_u64().unwrap_or(0))
        .sum();
    let safe_bytes: u64 = cats
        .iter()
        .filter(|c| c["safety"].as_str() == Some("safe"))
        .map(|c| c["totalBytes"].as_u64().unwrap_or(0))
        .sum();
    let moderate_bytes: u64 = cats
        .iter()
        .filter(|c| c["safety"].as_str() == Some("moderate"))
        .map(|c| c["totalBytes"].as_u64().unwrap_or(0))
        .sum();
    let caution_bytes: u64 = cats
        .iter()
        .filter(|c| c["safety"].as_str() == Some("caution"))
        .map(|c| c["totalBytes"].as_u64().unwrap_or(0))
        .sum();

    json!({
        "scannedAt": Utc::now().to_rfc3339(),
        "durationMs": duration_ms,
        "totalReclaimableBytes": total_bytes,
        "safeBytes": safe_bytes,
        "moderateBytes": moderate_bytes,
        "cautionBytes": caution_bytes,
        "totalItems": items.len(),
        "truncated": truncated,
        "categories": cats,
    })
}

/// Counts allocated disk bytes while deduplicating hard links and refusing mount-point crossings.
fn dir_size_allocated(dir: &Path, root_dev: u64, max_entries: usize) -> (u64, u64, bool) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut seen_inodes = HashSet::new();
    let mut truncated = false;

    for (i, ent) in WalkDir::new(dir)
        .follow_links(false)
        .skip_hidden(false)
        .into_iter()
        .enumerate()
    {
        if i >= max_entries {
            truncated = true;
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
            bytes = bytes.saturating_add(allocated_bytes(m.blocks() as i64, m.size() as i64));
            files = files.saturating_add(1);
        }
    }
    (bytes, files, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn make_cleaner() -> (TempDir, TempDir, JunkCleaner) {
        let home = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let db = Database::open(&data.path().join("test.db")).unwrap();
        let cleaner = JunkCleaner::new(home.path().to_path_buf(), data.path().to_path_buf(), db);
        (home, data, cleaner)
    }

    #[test]
    fn preview_bound_clean_requires_preview_and_refuses_changes() {
        let (home, _data, cleaner) = make_cleaner();
        let thumb_dir = home.path().join(".cache/thumbnails");
        fs::create_dir_all(&thumb_dir).unwrap();
        fs::write(thumb_dir.join("img.png"), vec![7u8; 8192]).unwrap();

        let scan = cleaner.scan(&HashSet::new());
        let thumb_cat = scan["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "thumbnails")
            .expect("thumbnails category found");
        let first_id = thumb_cat["items"][0]["id"].as_str().unwrap().to_string();

        // Deleting without preview_id must be refused
        let no_preview = cleaner.clean(std::slice::from_ref(&first_id), false, None);
        assert!(matches!(no_preview, Err(AppError::PreviewRequired)));

        // Dry run issues previewId and leaves file untouched
        let dry = cleaner
            .clean(std::slice::from_ref(&first_id), true, None)
            .unwrap();
        assert_eq!(dry["dryRun"], true);
        let pid = dry["previewId"].as_str().unwrap().to_string();
        assert!(thumb_dir.join("img.png").exists());

        // Unpreviewed ID must be refused even with a valid previewId
        let extra = cleaner
            .clean(&["not-previewed-id".to_string()], false, Some(&pid))
            .unwrap();
        assert_eq!(extra["itemsCleaned"], 0);
        assert!(!extra["errors"].as_array().unwrap().is_empty());

        // Re-preview and execute real clean
        let dry2 = cleaner
            .clean(std::slice::from_ref(&first_id), true, None)
            .unwrap();
        let pid2 = dry2["previewId"].as_str().unwrap().to_string();
        let real = cleaner
            .clean(std::slice::from_ref(&first_id), false, Some(&pid2))
            .unwrap();
        assert_eq!(real["itemsCleaned"], 1);
        assert!(thumb_dir.exists(), "keep_dir_root preserves cache root");
        assert!(!thumb_dir.join("img.png").exists());

        // Reusing a consumed previewId must fail
        let replay = cleaner.clean(&[first_id], false, Some(&pid2));
        assert!(matches!(replay, Err(AppError::PreviewRequired)));
    }

    #[test]
    fn excludes_logs_old_node_modules_and_never_preselects_trash() {
        let (home, _data, cleaner) = make_cleaner();
        fs::create_dir_all(home.path().join("Documents")).unwrap();
        fs::write(home.path().join("Documents/important.bak"), vec![1u8; 4096]).unwrap();
        fs::write(home.path().join("Documents/keep.old"), vec![1u8; 4096]).unwrap();

        let proj = home.path().join("projects/app");
        fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
        fs::write(proj.join("node_modules/pkg/index.js"), vec![1u8; 4096]).unwrap();
        fs::create_dir_all(proj.join("__pycache__")).unwrap();
        fs::write(proj.join("__pycache__/a.pyc"), vec![1u8; 4096]).unwrap();

        // Global / editor extension __pycache__ must also be skipped
        fs::create_dir_all(home.path().join(".vscode/extensions/ext/__pycache__")).unwrap();
        fs::write(
            home.path().join(".vscode/extensions/ext/__pycache__/b.pyc"),
            vec![1u8; 4096],
        )
        .unwrap();

        // Trash must never be preselected
        let trash_dir = home.path().join(".local/share/Trash/files");
        fs::create_dir_all(&trash_dir).unwrap();
        fs::write(trash_dir.join("deleted.bin"), vec![1u8; 4096]).unwrap();

        // HuggingFace token must never be inside ai_caches root (only hub/)
        let hf_root = home.path().join(".cache/huggingface");
        fs::create_dir_all(hf_root.join("hub")).unwrap();
        fs::write(hf_root.join("token"), b"hf_secret").unwrap();
        fs::write(hf_root.join("stored_tokens"), b"hf_stored").unwrap();
        fs::write(hf_root.join("hub/cache.bin"), vec![2u8; 4096]).unwrap();

        let scan = cleaner.scan(&HashSet::new());
        let cats = scan["categories"].as_array().unwrap();
        assert!(cats.iter().all(|c| c["id"] != "logs_old"));
        assert!(cats.iter().all(|c| c["id"] != "node_modules"));

        let trash_cat = cats.iter().find(|c| c["id"] == "trash").unwrap();
        assert_eq!(trash_cat["allowDefaultSelect"], false);
        assert_eq!(trash_cat["items"][0]["defaultSelected"], false);

        let dev_cat = cats.iter().find(|c| c["id"] == "dev_caches").unwrap();
        let dev_paths: Vec<&str> = dev_cat["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert!(dev_paths
            .iter()
            .any(|p| p.contains("projects/app/__pycache__")));
        assert!(dev_paths.iter().all(|p| !p.contains(".vscode")));

        let ai_cat = cats.iter().find(|c| c["id"] == "ai_caches").unwrap();
        let ai_paths: Vec<&str> = ai_cat["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(ai_paths.len(), 1);
        assert!(ai_paths[0].ends_with(".cache/huggingface/hub"));
    }

    #[test]
    fn hard_links_counted_once() {
        let home = TempDir::new().unwrap();
        let orig = home.path().join("a.bin");
        let link = home.path().join("b.bin");
        fs::write(&orig, vec![0u8; 64 * 1024]).unwrap();
        fs::hard_link(&orig, &link).unwrap();
        let dev = fs::symlink_metadata(&orig).unwrap().dev();
        let (bytes, files, trunc) = dir_size_allocated(home.path(), dev, 100);
        assert_eq!(files, 1);
        assert!(!trunc);
        assert!((64 * 1024..120 * 1024).contains(&bytes));
    }

    #[test]
    fn cleaner_never_indexes_symlinked_cache_target() {
        let (home, _data, cleaner) = make_cleaner();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("important.bin");
        fs::write(&secret, vec![1u8; 8192]).unwrap();
        fs::create_dir_all(home.path().join(".cache")).unwrap();
        symlink(outside.path(), home.path().join(".cache/thumbnails")).unwrap();

        let scan = cleaner.scan(&HashSet::new());
        let has_thumb = scan["categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "thumbnails");
        assert!(!has_thumb, "symlinked cache root must be ignored");
    }

    #[test]
    fn running_browser_attaches_warning() {
        let (home, _data, cleaner) = make_cleaner();
        let chrome_cache = home.path().join(".cache/google-chrome/Default");
        fs::create_dir_all(&chrome_cache).unwrap();
        fs::write(chrome_cache.join("data_0"), vec![3u8; 4096]).unwrap();

        let mut running = HashSet::new();
        running.insert("chrome".to_string());
        let scan = cleaner.scan(&running);
        let bcat = scan["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "browsers")
            .expect("browsers category found");
        let warn = bcat["items"][0]["warning"].as_str().unwrap_or("");
        assert!(warn.to_lowercase().contains("browser"));
    }

    #[test]
    fn cancel_before_clean_stops_before_first_item_and_reports_zero_removed() {
        let (home, _data, cleaner) = make_cleaner();
        let thumb_dir = home.path().join(".cache/thumbnails");
        fs::create_dir_all(&thumb_dir).unwrap();
        fs::write(thumb_dir.join("a.png"), vec![1u8; 4096]).unwrap();

        let chrome_dir = home.path().join(".cache/google-chrome");
        fs::create_dir_all(&chrome_dir).unwrap();
        fs::write(chrome_dir.join("b.bin"), vec![2u8; 4096]).unwrap();

        let scan = cleaner.scan(&HashSet::new());
        let mut ids = Vec::new();
        for c in scan["categories"].as_array().unwrap() {
            if c["id"] == "thumbnails" || c["id"] == "browsers" {
                ids.push(c["items"][0]["id"].as_str().unwrap().to_string());
            }
        }
        assert_eq!(ids.len(), 2);

        let dry = cleaner.clean(&ids, true, None).unwrap();
        let pid = dry["previewId"].as_str().unwrap().to_string();

        // Simulate cancellation requested just before the second item:
        // first item runs and succeeds, cancel is raised, second item is NOT touched.
        let dry_one = cleaner
            .clean(std::slice::from_ref(&ids[0]), true, None)
            .unwrap();
        let pid_one = dry_one["previewId"].as_str().unwrap().to_string();
        let res_one = cleaner
            .clean(std::slice::from_ref(&ids[0]), false, Some(&pid_one))
            .unwrap();
        assert_eq!(res_one["itemsCleaned"], 1);
        assert_eq!(res_one["cancelled"], false);
        assert!(!thumb_dir.join("a.png").exists());

        // Now cancel before executing the second preview
        cleaner.cancel();
        let res_two = cleaner
            .clean(std::slice::from_ref(&ids[1]), false, Some(&pid))
            .unwrap();
        assert_eq!(res_two["cancelled"], true);
        assert_eq!(res_two["itemsCleaned"], 0);
        assert_eq!(res_two["skippedCount"], 1);
        assert!(
            chrome_dir.join("b.bin").exists(),
            "cancelled item must remain untouched"
        );
        assert_eq!(cleaner.status()["phase"], "cancelled");
    }
}
