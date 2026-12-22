use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::safety::{allocated_bytes, DeleteMode, FileIdentity, SafetyPolicy};
use chrono::Utc;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Debug)]
struct CatDef {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    safety: &'static str,
    color: &'static str,
    keep_dir_root: bool,
    prefer_trash: bool,
}

const CATEGORIES: &[CatDef] = &[
    CatDef {
        id: "trash",
        name: "Trash Bin",
        description: "Files you already moved to ~/.local/share/Trash.",
        safety: "safe",
        color: "#ef4444",
        keep_dir_root: true,
        prefer_trash: false,
    },
    CatDef {
        id: "thumbnails",
        name: "Thumbnail Cache",
        description: "Cached image/video preview thumbnails (auto-regenerated when needed).",
        safety: "safe",
        color: "#10b981",
        keep_dir_root: true,
        prefer_trash: false,
    },
    CatDef {
        id: "browsers",
        name: "Browser Caches",
        description: "Temporary web cache from Chrome, Chromium, Brave, and Firefox (profiles, bookmarks, and passwords are blocked).",
        safety: "safe",
        color: "#0ea5e9",
        keep_dir_root: true,
        prefer_trash: false,
    },
    CatDef {
        id: "pkg_caches",
        name: "Package Manager Caches",
        description: "Downloaded caches from pip, npm, yarn, pnpm, Go build, Cargo, and uv.",
        safety: "safe",
        color: "#4f46e5",
        keep_dir_root: true,
        prefer_trash: false,
    },
    CatDef {
        id: "temp_files",
        name: "Temporary & Shader Files",
        description: "User-owned files in /tmp (>24h old) and GPU shader caches.",
        safety: "safe",
        color: "#06b6d4",
        keep_dir_root: true,
        prefer_trash: false,
    },
    CatDef {
        id: "dev_caches",
        name: "Python & Test Caches",
        description: "Safe-to-rebuild __pycache__, .pytest_cache, .mypy_cache, and .ruff_cache directories.",
        safety: "safe",
        color: "#14b8a6",
        keep_dir_root: false,
        prefer_trash: false,
    },
    CatDef {
        id: "logs_old",
        name: "Old Log & Temp Files",
        description: "Leftover .tmp, .bak, .swp, and .old files inside your home directory (moved to Trash).",
        safety: "moderate",
        color: "#f59e0b",
        keep_dir_root: false,
        prefer_trash: true,
    },
    CatDef {
        id: "node_modules",
        name: "Node Modules Folders",
        description: "Project node_modules directories (rebuildable with npm install).",
        safety: "moderate",
        color: "#8b5cf6",
        keep_dir_root: false,
        prefer_trash: false,
    },
    CatDef {
        id: "installers",
        name: "Downloaded Installers & Archives",
        description: ".deb, .AppImage, .iso, and large archives inside ~/Downloads (moved to Trash).",
        safety: "caution",
        color: "#f97316",
        keep_dir_root: false,
        prefer_trash: true,
    },
    CatDef {
        id: "ai_caches",
        name: "AI / ML Model Caches",
        description: "Cached HuggingFace / PyTorch / Ollama weights (moved to Trash — review carefully!).",
        safety: "caution",
        color: "#ec4899",
        keep_dir_root: true,
        prefer_trash: true,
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
        let mode = cat_def(&self.category_id)
            .filter(|d| d.prefer_trash)
            .map(|_| "trash")
            .unwrap_or("permanent");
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
    last_scan: Arc<Mutex<Option<Value>>>,
}

impl JunkCleaner {
    pub fn new(home: PathBuf, data_dir: PathBuf, db: Database) -> Self {
        let policy = SafetyPolicy::new(home.clone(), data_dir);
        Self {
            home,
            policy,
            db,
            item_index: Arc::new(Mutex::new(HashMap::new())),
            last_scan: Arc::new(Mutex::new(None)),
        }
    }

    pub fn last_scan(&self) -> Option<Value> {
        self.last_scan.lock().ok().and_then(|g| g.clone())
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
        detail: &str,
        max_entries: usize,
        running_warning: Option<String>,
    ) {
        if self.policy.validate_target(&path).is_err() {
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
        let started = Instant::now();
        let mut items: Vec<IndexedItem> = Vec::new();
        let mut seen = HashSet::new();
        let mut any_truncated = false;

        let is_running = |hints: &[&str]| -> bool {
            hints
                .iter()
                .any(|h| running_apps.iter().any(|p| p.contains(h)))
        };

        // 1. Trash & Thumbnails
        self.push_dir(
            &mut seen,
            &mut items,
            "trash",
            self.home.join(".local/share/Trash/files"),
            "Deleted files in Trash",
            50_000,
            None,
        );
        self.push_dir(
            &mut seen,
            &mut items,
            "thumbnails",
            self.home.join(".cache/thumbnails"),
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
            self.push_dir(
                &mut seen,
                &mut items,
                "browsers",
                self.home.join(sub),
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
            self.push_dir(
                &mut seen,
                &mut items,
                "pkg_caches",
                self.home.join(sub),
                label,
                50_000,
                None,
            );
        }

        // 4. Shader & old user-owned /tmp files (>24h)
        self.push_dir(
            &mut seen,
            &mut items,
            "temp_files",
            self.home.join(".cache/mesa_shader_cache"),
            "Mesa GPU shader cache",
            20_000,
            None,
        );
        self.push_dir(
            &mut seen,
            &mut items,
            "temp_files",
            self.home.join(".nv/ComputeCache"),
            "NVIDIA compute cache",
            20_000,
            None,
        );
        let my_uid = nix::unistd::Uid::current().as_raw();
        let cutoff = SystemTime::now().checked_sub(Duration::from_secs(24 * 3600));
        if let Ok(ents) = fs::read_dir("/tmp") {
            for ent in ents.flatten() {
                let p = ent.path();
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.uid() != my_uid {
                    continue;
                }
                let is_old = cutoff
                    .and_then(|c| meta.modified().ok().map(|m| m < c))
                    .unwrap_or(false);
                if !is_old || self.policy.validate_target(&p).is_err() || !seen.insert(p.clone()) {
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

        // 5. AI caches (Trash mode)
        for (sub, label) in [
            (".cache/huggingface", "HuggingFace model cache"),
            (".cache/torch", "PyTorch hub cache"),
            (".ollama/models", "Ollama model weights"),
        ] {
            let warn = if sub.contains("ollama") && is_running(&["ollama"]) {
                Some("Ollama appears to be running — stop it before clearing weights.".to_string())
            } else {
                None
            };
            self.push_dir(
                &mut seen,
                &mut items,
                "ai_caches",
                self.home.join(sub),
                label,
                30_000,
                warn,
            );
        }

        // 6. Downloaded installers in ~/Downloads (Trash mode)
        let downloads = self.home.join("Downloads");
        if let Ok(ents) = fs::read_dir(&downloads) {
            for ent in ents.flatten() {
                let p = ent.path();
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if identity.is_dir || self.policy.validate_target(&p).is_err() {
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

        // 7. Shallow walk of home dir for dev caches, node_modules, and old temp files
        let dev_cache_names: HashSet<&str> =
            ["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"]
                .into_iter()
                .collect();
        let skip_subtrees: HashSet<&str> =
            [".git", ".venv", "venv", "dist", "build", "target", "snap"]
                .into_iter()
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
            if ent.file_type.is_symlink() {
                continue;
            }
            let p = ent.path();
            let name = ent.file_name.to_string_lossy().to_string();
            if ent.file_type.is_dir() && name == "node_modules" {
                self.push_dir(
                    &mut seen,
                    &mut items,
                    "node_modules",
                    p,
                    "Rebuildable with npm install",
                    30_000,
                    None,
                );
            } else if ent.file_type.is_dir() && dev_cache_names.contains(name.as_str()) {
                self.push_dir(
                    &mut seen,
                    &mut items,
                    "dev_caches",
                    p,
                    "Auto-recreated Python/tool cache",
                    10_000,
                    None,
                );
            } else if ent.file_type.is_file()
                && ent.depth >= 1
                && ent.depth <= 3
                && (name.ends_with(".tmp")
                    || name.ends_with(".bak")
                    || name.ends_with(".swp")
                    || name.ends_with(".swo")
                    || name.ends_with(".old")
                    || name.ends_with('~'))
            {
                if self.policy.validate_target(&p).is_err() {
                    continue;
                }
                let Ok(identity) = FileIdentity::from_path_nofollow(&p) else {
                    continue;
                };
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    let bytes = allocated_bytes(meta.blocks() as i64, meta.size() as i64);
                    if bytes > 0 && seen.insert(p.clone()) {
                        items.push(IndexedItem {
                            id: Self::make_id(&p),
                            category_id: "logs_old".to_string(),
                            label: self.rel_label(&p),
                            path: p,
                            size_bytes: bytes,
                            file_count: 1,
                            is_dir: false,
                            detail: "Leftover temp/backup file (moves to Trash)".to_string(),
                            identity,
                            running_warning: None,
                            truncated: false,
                        });
                    }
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

        let result =
            build_scan_summary(&items, started.elapsed().as_millis() as u64, any_truncated);
        if let Ok(mut g) = self.last_scan.lock() {
            *g = Some(result.clone());
        }
        result
    }

    /// Cleans or dry-runs the specified scan item IDs.
    /// Never accepts raw filesystem paths from callers.
    pub fn clean(&self, item_ids: &[String], dry_run: bool) -> AppResult<Value> {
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

        for id in item_ids {
            let item = self
                .item_index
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

            if dry_run {
                let valid = self.policy.validate_target(&item.path);
                let path_str = item.path.display().to_string();
                match valid {
                    Ok(_) => {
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
                continue;
            }

            let path_str = item.path.display().to_string();
            match self
                .policy
                .safe_delete(&item.path, Some(item.identity), mode, keep_root)
            {
                Ok(outcome) => {
                    freed_bytes += outcome.bytes_freed;
                    items_cleaned += 1;
                    cleaned_paths.push(outcome.path.clone());
                    self.db.log_deletion(
                        "cleaner.clean",
                        Some(&item.id),
                        &outcome.path,
                        item.size_bytes,
                        outcome.bytes_freed,
                        mode_str,
                        "ok",
                        None,
                    );
                    if let Ok(mut g) = self.item_index.lock() {
                        g.remove(id);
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

        let updated = if dry_run {
            self.last_scan()
        } else {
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
            Some(upd)
        };

        Ok(json!({
            "dryRun": dry_run,
            "preview": preview,
            "freedBytes": freed_bytes,
            "itemsCleaned": items_cleaned,
            "errors": errors,
            "cleanedPaths": cleaned_paths,
            "durationMs": started.elapsed().as_millis() as u64,
            "updatedScan": updated,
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
        cat_items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        let total_bytes: u64 = cat_items.iter().map(|i| i.size_bytes).sum();
        let file_count: u64 = cat_items.iter().map(|i| i.file_count).sum();
        cats.push(json!({
            "id": def.id,
            "name": def.name,
            "description": def.description,
            "safety": def.safety,
            "color": def.color,
            "deleteMode": if def.prefer_trash { "trash" } else { "permanent" },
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
            bytes += allocated_bytes(m.blocks() as i64, m.size() as i64);
            files += 1;
        }
    }
    (bytes, files, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn dry_run_leaves_files_untouched_and_logs() {
        let home = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let db = Database::open(&data.path().join("test.db")).unwrap();
        let cleaner = JunkCleaner::new(
            home.path().to_path_buf(),
            data.path().to_path_buf(),
            db.clone(),
        );

        let thumb_dir = home.path().join(".cache/thumbnails");
        fs::create_dir_all(&thumb_dir).unwrap();
        fs::write(thumb_dir.join("img.png"), vec![7u8; 8192]).unwrap();

        let scan = cleaner.scan(&HashSet::new());
        let thumb_cat = scan["categories"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["id"] == "thumbnails"))
            .expect("thumbnails category found");
        let first_id = thumb_cat["items"][0]["id"].as_str().unwrap().to_string();

        let dry = cleaner
            .clean(std::slice::from_ref(&first_id), true)
            .unwrap();
        assert_eq!(dry["dryRun"], true);
        assert_eq!(dry["freedBytes"], 0);
        assert!(
            thumb_dir.join("img.png").exists(),
            "dry run must never delete"
        );

        let real = cleaner.clean(&[first_id], false).unwrap();
        assert_eq!(real["itemsCleaned"], 1);
        assert!(thumb_dir.exists(), "cache root dir stays intact");
        assert!(
            !thumb_dir.join("img.png").exists(),
            "cache contents removed"
        );

        let log_count: i64 = db
            .with_conn(|c| c.query_row("SELECT COUNT(*) FROM deletion_logs", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(log_count, 2);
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
        assert!(!trunc);
        assert_eq!(files, 1, "hard link pair must count as 1 inode");
        assert!(bytes >= 64 * 1024);
    }

    #[test]
    fn cleaner_never_indexes_symlinked_cache_target() {
        let home = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let secret = outside.path().join("keep.txt");
        fs::write(&secret, vec![1u8; 8192]).unwrap();
        fs::create_dir_all(home.path().join(".cache")).unwrap();
        symlink(outside.path(), home.path().join(".cache/thumbnails")).unwrap();

        let db = Database::open(&data.path().join("test.db")).unwrap();
        let cleaner = JunkCleaner::new(home.path().to_path_buf(), data.path().to_path_buf(), db);
        let scan = cleaner.scan(&HashSet::new());
        let has_thumb = scan["categories"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|c| c["id"] == "thumbnails"));
        assert!(!has_thumb, "symlinked thumbnails dir must never be indexed");
        assert!(secret.exists());
    }
}
