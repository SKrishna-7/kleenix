use crate::error::{AppError, AppResult};
use rustix::fd::OwnedFd;
use rustix::fs::{openat, statat, unlinkat, AtFlags, Mode, OFlags, RawDir};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Critical OS roots that must never be deleted or descended into for deletion.
const PROTECTED_SYSTEM_ROOTS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root",
    "/run", "/sbin", "/snap", "/sys", "/usr", "/var/lib", "/var/run",
];

/// Relative paths inside `$HOME` that hold credentials, keys, tokens, or browser/editor profiles.
/// Used as a **second guard** on top of each feature's narrow allowed roots.
const BLOCKED_HOME_REL: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".pki",
    ".password-store",
    ".aws",
    ".kube",
    ".netrc",
    ".git-credentials",
    ".docker/config.json",
    ".local/share/keyrings",
    ".config/gcloud",
    ".config/gh",
    ".config/azure",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    ".config/Code/User",
    ".config/VSCodium/User",
    ".config/Cursor/User",
    ".mozilla/firefox",
    ".thunderbird",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".npmrc",
    ".pypirc",
    ".cache/huggingface/token",
    ".cache/huggingface/stored_tokens",
];

/// Sensitive filenames refused anywhere (e.g. browser credential DBs, key stores, env files).
const BLOCKED_BASENAMES: &[&str] = &[
    "Cookies",
    "Login Data",
    "Login Data For Account",
    "Bookmarks",
    "History",
    "Web Data",
    "logins.json",
    "key4.db",
    "key3.db",
    "cert9.db",
    "cookies.sqlite",
    "places.sqlite",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "authorized_keys",
    ".env",
    "stored_tokens",
];

/// Exact directory basenames holding global tool installs or editor extensions that
/// cleaners and Project Graveyard must never descend into or delete.
pub const GLOBAL_OR_EDITOR_SKIP_DIRS: &[&str] = &[
    ".nvm",
    ".rustup",
    ".cargo",
    ".npm",
    ".bun",
    ".deno",
    ".asdf",
    ".pyenv",
    ".conda",
    ".vscode",
    ".vscode-server",
    ".cursor",
    ".vscodium",
    ".config",
    ".local",
    "snap",
];

/// Unique filesystem identity captured at scan/preview time to defend against TOCTOU swaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub mtime_ns: Option<i64>,
    #[serde(default)]
    pub uid: Option<u32>,
}

impl FileIdentity {
    pub fn from_path_nofollow(path: &Path) -> AppResult<Self> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| map_io_err(e, path))?;
        if meta.file_type().is_symlink() {
            return Err(AppError::SymlinkRefused(path.display().to_string()));
        }
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            is_dir: meta.is_dir(),
            size_bytes: if meta.is_file() {
                Some(meta.size())
            } else {
                None
            },
            mtime_ns: Some(
                meta.mtime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(meta.mtime_nsec()),
            ),
            uid: Some(meta.uid()),
        })
    }

    pub fn from_scan_row(dev: i64, ino: i64, size_bytes: i64) -> Option<Self> {
        if dev <= 0 || ino <= 0 {
            return None;
        }
        Some(Self {
            dev: dev as u64,
            ino: ino as u64,
            is_dir: false,
            size_bytes: if size_bytes >= 0 {
                Some(size_bytes as u64)
            } else {
                None
            },
            mtime_ns: None,
            uid: None,
        })
    }

    /// True if `self` matches the live `stat` metadata captured right before deletion.
    fn matches_stat(&self, st: &rustix::fs::Stat, target_is_dir: bool) -> bool {
        if st.st_dev != self.dev || st.st_ino != self.ino || target_is_dir != self.is_dir {
            return false;
        }
        if let Some(exp_size) = self.size_bytes {
            if !target_is_dir && st.st_size.max(0) as u64 != exp_size {
                return false;
            }
        }
        if let Some(exp_mtime_ns) = self.mtime_ns {
            let actual_ns = st
                .st_mtime
                .saturating_mul(1_000_000_000)
                .saturating_add(st.st_mtime_nsec as i64);
            if actual_ns != exp_mtime_ns {
                return false;
            }
        }
        if let Some(exp_uid) = self.uid {
            if st.st_uid != exp_uid {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteMode {
    Trash,
    Permanent,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeleteOutcome {
    pub path: String,
    pub bytes_freed: u64,
    pub entries_removed: u64,
    pub mode: DeleteMode,
    #[serde(default)]
    pub skipped_paths: Vec<String>,
}

/// Centralized safety policy with **no blanket `$HOME` deletion root**.
/// Every feature supplies its own narrow allowed roots via the helper constructors below,
/// while the blocklist always runs as a second defense-in-depth guard.
#[derive(Clone, Debug)]
pub struct SafetyPolicy {
    pub home_dir: PathBuf,
    pub kleenix_data_dir: PathBuf,
}

impl SafetyPolicy {
    pub fn new(home_dir: PathBuf, kleenix_data_dir: PathBuf) -> Self {
        Self {
            home_dir: canonical_or_raw(&home_dir),
            kleenix_data_dir: canonical_or_raw(&kleenix_data_dir),
        }
    }

    // ---------- Narrow per-feature allowed roots ----------

    /// Exact cache/Trash roots eligible for handle-relative permanent cleanup (keep root dir).
    pub fn cleaner_cache_roots(&self) -> Vec<PathBuf> {
        let h = &self.home_dir;
        vec![
            h.join(".local/share/Trash/files"),
            h.join(".cache/thumbnails"),
            h.join(".cache/google-chrome"),
            h.join(".cache/chromium"),
            h.join(".cache/BraveSoftware"),
            h.join(".cache/mozilla"),
            h.join(".cache/pip"),
            h.join(".npm/_cacache"),
            h.join(".cache/yarn"),
            h.join(".local/share/pnpm/store"),
            h.join(".cache/go-build"),
            h.join(".cargo/registry/cache"),
            h.join(".cache/uv"),
            h.join(".cache/mesa_shader_cache"),
            h.join(".nv/ComputeCache"),
        ]
    }

    /// Exact Hugging Face / PyTorch cache roots in Junk Cleaner (Trash mode, keep root).
    /// Deliberately excludes `~/.cache/huggingface` root so `token` / `stored_tokens` are untouched.
    pub fn cleaner_ai_cache_roots(&self) -> Vec<PathBuf> {
        vec![
            self.home_dir.join(".cache/huggingface/hub"),
            self.home_dir.join(".cache/torch"),
        ]
    }

    /// Downloads folder eligible for direct installer/archive file Trash cleanup.
    pub fn cleaner_downloads_root(&self) -> PathBuf {
        self.home_dir.join("Downloads")
    }

    /// Shared temp root (`/tmp`), always enforcing `st_uid == current_uid`.
    pub fn cleaner_tmp_root(&self) -> PathBuf {
        canonical_or_raw(Path::new("/tmp"))
    }

    /// Explicit roots eligible for Trash-only deletion from System Explorer.
    /// Deliberately excludes `~/.cache` (and `~/.ollama`, `~/.npm`, `~/.cargo`, `~/.local`)
    /// so System Explorer cannot bypass feature-specific rules for Hugging Face (`models--*`),
    /// PyTorch, browser caches (running-app warnings), or package-manager caches.
    pub fn explorer_trash_roots(&self) -> Vec<PathBuf> {
        let h = &self.home_dir;
        vec![
            h.join("Downloads"),
            h.join("Videos"),
            h.join("Music"),
            h.join("Pictures"),
        ]
    }

    /// Explicit roots for Hugging Face hub `models--*` folders (Trash mode).
    pub fn hf_hub_root(&self) -> PathBuf {
        self.home_dir.join(".cache/huggingface/hub")
    }

    /// Explicit roots for standalone local model files (Trash mode).
    /// Ollama is intentionally excluded because it is managed via `ollama rm`.
    pub fn standalone_model_roots(&self) -> Vec<PathBuf> {
        let h = &self.home_dir;
        vec![
            h.join(".cache/torch"),
            h.join(".insightface"),
            h.join("models"),
            h.join("Models"),
            h.join("Downloads"),
        ]
    }

    /// True if `path` contains `..`, is not absolute, or fails basic lexical safety.
    pub fn has_traversal(path: &Path) -> bool {
        if !path.is_absolute() {
            return true;
        }
        path.components().any(|c| matches!(c, Component::ParentDir))
    }

    /// Second guard: refuses OS roots, Kleenix data dir, exact `$HOME`, credentials,
    /// Hugging Face tokens, browser/editor profiles, and sensitive basenames.
    pub fn check_not_blocked(&self, path: &Path) -> AppResult<()> {
        if Self::has_traversal(path) {
            return Err(AppError::SafetyBlocked(format!(
                "Path contains traversal or is not absolute: {}",
                path.display()
            )));
        }

        if path == Path::new("/") {
            return Err(AppError::SafetyBlocked("Filesystem root '/'".to_string()));
        }

        for root in PROTECTED_SYSTEM_ROOTS {
            let rp = Path::new(root);
            if path == rp || path.starts_with(rp) {
                return Err(AppError::SafetyBlocked(format!(
                    "System directory '{root}' is protected"
                )));
            }
        }

        if path == self.kleenix_data_dir || path.starts_with(&self.kleenix_data_dir) {
            return Err(AppError::SafetyBlocked(
                "Kleenix internal data directory is protected".to_string(),
            ));
        }

        if path == self.home_dir {
            return Err(AppError::SafetyBlocked(
                "Home directory itself cannot be deleted".to_string(),
            ));
        }

        for rel in BLOCKED_HOME_REL {
            let blocked = self.home_dir.join(rel);
            if path == blocked || path.starts_with(&blocked) {
                return Err(AppError::SafetyBlocked(format!(
                    "Protected credential, token, or profile path: ~/{rel}"
                )));
            }
        }

        for comp in path.components() {
            if let Component::Normal(os_name) = comp {
                let s = os_name.to_string_lossy();
                if BLOCKED_BASENAMES.contains(&s.as_ref())
                    || (s.starts_with(".env.") && s != ".env.example")
                {
                    return Err(AppError::SafetyBlocked(format!(
                        "Protected sensitive file name: {s}"
                    )));
                }
            }
        }

        for user_folder in [
            "Desktop",
            "Documents",
            "Pictures",
            "Music",
            "Videos",
            "Downloads",
        ] {
            if path == self.home_dir.join(user_folder) {
                return Err(AppError::SafetyBlocked(format!(
                    "Top-level folder '~/{user_folder}' cannot be deleted as a whole"
                )));
            }
        }

        Ok(())
    }

    /// Validates `path` against an explicit list of allowed roots (`allow_exact_root = true`
    /// only when clearing the *contents* of a cache root directory with `keep_dir_root = true`).
    pub fn validate_under_roots(
        &self,
        path: &Path,
        allowed_roots: &[PathBuf],
        allow_exact_root: bool,
    ) -> AppResult<PathBuf> {
        self.check_not_blocked(path)?;
        for root in allowed_roots {
            if allow_exact_root && path == root {
                return Ok(root.clone());
            }
            if path.starts_with(root) && path != root {
                return Ok(root.clone());
            }
        }
        Err(AppError::OutsideAllowlist(path.display().to_string()))
    }

    /// Validates a target located strictly beneath one exact root (never equal to `root`
    /// unless `allow_exact_root` is true).
    pub fn validate_under_root(
        &self,
        path: &Path,
        root: &Path,
        allow_exact_root: bool,
    ) -> AppResult<PathBuf> {
        self.validate_under_roots(path, &[root.to_path_buf()], allow_exact_root)
    }

    /// Validates a path inside a verified directory (used for strict dev caches and
    /// Project Graveyard artifacts whose parent/project markers are checked by the caller).
    /// Always checks blocklist and requires `path` to be strictly inside `anchor_dir`.
    pub fn validate_scoped_artifact(&self, path: &Path, anchor_dir: &Path) -> AppResult<PathBuf> {
        self.check_not_blocked(path)?;
        if !anchor_dir.is_absolute() || Self::has_traversal(anchor_dir) {
            return Err(AppError::OutsideAllowlist(anchor_dir.display().to_string()));
        }
        if !path.starts_with(anchor_dir) || path == anchor_dir {
            return Err(AppError::OutsideAllowlist(path.display().to_string()));
        }
        // Extra guard: never delete inside global tool installs or editor extension directories
        if let Ok(rel) = path.strip_prefix(&self.home_dir) {
            if let Some(Component::Normal(first)) = rel.components().next() {
                let first_s = first.to_string_lossy();
                if GLOBAL_OR_EDITOR_SKIP_DIRS.contains(&first_s.as_ref()) {
                    return Err(AppError::SafetyBlocked(format!(
                        "Global install or editor directory '~/{first_s}' is protected"
                    )));
                }
            }
        }
        Ok(anchor_dir.to_path_buf())
    }

    /// Hardened deletion relative to an explicit feature `allowed_root`:
    /// 1. Checks blocklist (OS roots, Kleenix data, credentials, HF tokens, browser/editor profiles).
    /// 2. Checks `path` is inside `allowed_root` (or equal only when `keep_dir_root == true`).
    /// 3. Opens `allowed_root` and every parent segment without following symlinks (`O_NOFOLLOW`).
    /// 4. Re-stats the target via `statat(AT_SYMLINK_NOFOLLOW)`.
    /// 5. Refuses symlinks, mount-point crossings (`st_dev`), UID mismatches (`require_uid`),
    ///    and identity changes (`st_dev`, `st_ino`, `is_dir`, `size`, `mtime_ns`).
    /// 6. For `DeleteMode::Trash`: delegates to `trash::delete(path)`.
    ///    **Known residual race:** the `trash` crate accepts a path rather than a directory fd,
    ///    leaving a brief TOCTOU window between the `statat(AT_SYMLINK_NOFOLLOW)` check above and
    ///    `trash::delete(path)`. Do not replace with a custom Trash implementation without explicit approval.
    /// 7. For `DeleteMode::Permanent`: unlinks recursively relative to open directory handles (`openat` + `unlinkat`).
    pub fn safe_delete_under(
        &self,
        path: &Path,
        allowed_root: &Path,
        expected: FileIdentity,
        mode: DeleteMode,
        keep_dir_root: bool,
        require_uid: Option<u32>,
    ) -> AppResult<DeleteOutcome> {
        self.check_not_blocked(path)?;
        let exact_ok = keep_dir_root;
        if !(path.starts_with(allowed_root) && (exact_ok || path != allowed_root)) {
            return Err(AppError::OutsideAllowlist(path.display().to_string()));
        }

        let root_meta =
            std::fs::symlink_metadata(allowed_root).map_err(|e| map_io_err(e, allowed_root))?;
        if root_meta.file_type().is_symlink() {
            return Err(AppError::SymlinkRefused(allowed_root.display().to_string()));
        }
        let root_dev = root_meta.dev();

        // Special case: clearing contents of an exact cache root directory (`keep_dir_root = true`)
        if path == allowed_root {
            if !keep_dir_root {
                return Err(AppError::OutsideAllowlist(path.display().to_string()));
            }
            let dir_fd = open_dir_nofollow(None, allowed_root.as_os_str())
                .map_err(|e| map_rustix_err(e, allowed_root))?;
            let root_stat = verify_opened_root(&dir_fd, &root_meta, allowed_root)?;
            if let Some(uid) = require_uid {
                if root_stat.st_uid != uid {
                    return Err(AppError::PermissionDenied(path.display().to_string()));
                }
            }
            if !expected.matches_stat(&root_stat, true) {
                return Err(AppError::ItemChanged(path.display().to_string()));
            }

            return match mode {
                DeleteMode::Trash => {
                    // Trash each direct child entry instead of removing the cache root itself
                    let names =
                        collect_entry_names(&dir_fd).map_err(|e| map_rustix_err(e, path))?;
                    let mut bytes = 0u64;
                    let mut entries = 0u64;
                    let mut skipped = Vec::new();
                    for raw_name in names {
                        let os_name = os_str_from_bytes(&raw_name);
                        let child_path = allowed_root.join(os_name);
                        if self.check_not_blocked(&child_path).is_err() {
                            skipped.push(child_path.display().to_string());
                            continue;
                        }
                        let st = match statat(&dir_fd, os_name, AtFlags::SYMLINK_NOFOLLOW) {
                            Ok(s) => s,
                            Err(rustix::io::Errno::NOENT) => continue,
                            Err(e) => return Err(map_rustix_err(e, &child_path)),
                        };
                        if is_symlink_mode(st.st_mode) || st.st_dev != root_dev {
                            skipped.push(child_path.display().to_string());
                            continue;
                        }
                        if let Some(uid) = require_uid {
                            if st.st_uid != uid {
                                skipped.push(child_path.display().to_string());
                                continue;
                            }
                        }
                        let (b, c) = if is_dir_mode(st.st_mode) {
                            measure_dir_at(&dir_fd, os_name, root_dev).unwrap_or((0, 0))
                        } else {
                            (allocated_bytes(st.st_blocks, st.st_size), 1)
                        };
                        // Known residual race: trash::delete takes a path, not a dirfd.
                        trash::delete(&child_path).map_err(|e| {
                            AppError::InvalidInput(format!(
                                "Could not move '{}' to Trash: {e}",
                                child_path.display()
                            ))
                        })?;
                        bytes = bytes.saturating_add(b);
                        entries = entries.saturating_add(c);
                    }
                    Ok(DeleteOutcome {
                        path: path.display().to_string(),
                        bytes_freed: bytes,
                        entries_removed: entries,
                        mode,
                        skipped_paths: skipped,
                    })
                }
                DeleteMode::Permanent => {
                    let (bytes, entries, skipped) =
                        remove_dir_contents_at(self, &dir_fd, root_dev, require_uid, path)?;
                    Ok(DeleteOutcome {
                        path: path.display().to_string(),
                        bytes_freed: bytes,
                        entries_removed: entries,
                        mode,
                        skipped_paths: skipped,
                    })
                }
            };
        }

        // Walk from allowed_root down to parent without following symlinks on any segment
        let rel = path
            .strip_prefix(allowed_root)
            .map_err(|_| AppError::OutsideAllowlist(path.display().to_string()))?;
        let mut comps: Vec<&std::ffi::OsStr> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n),
                _ => None,
            })
            .collect();
        let Some(target_name) = comps.pop() else {
            return Err(AppError::OutsideAllowlist(path.display().to_string()));
        };

        let mut dir_fd = open_dir_nofollow(None, allowed_root.as_os_str())
            .map_err(|e| map_rustix_err(e, allowed_root))?;
        let _ = verify_opened_root(&dir_fd, &root_meta, allowed_root)?;

        let mut cur_path = allowed_root.to_path_buf();
        for seg in comps {
            cur_path.push(seg);
            let seg_stat = statat(&dir_fd, seg, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| map_rustix_err(e, &cur_path))?;
            if is_symlink_mode(seg_stat.st_mode) {
                return Err(AppError::SymlinkRefused(cur_path.display().to_string()));
            }
            if seg_stat.st_dev != root_dev {
                return Err(AppError::MountBoundary(cur_path.display().to_string()));
            }
            dir_fd =
                open_dir_nofollow(Some(&dir_fd), seg).map_err(|e| map_rustix_err(e, &cur_path))?;
        }

        // Re-check final target just before deleting
        let target_stat = statat(&dir_fd, target_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| map_rustix_err(e, path))?;
        if is_symlink_mode(target_stat.st_mode) {
            return Err(AppError::SymlinkRefused(path.display().to_string()));
        }
        if target_stat.st_dev != root_dev {
            return Err(AppError::MountBoundary(path.display().to_string()));
        }
        if let Some(uid) = require_uid {
            if target_stat.st_uid != uid {
                return Err(AppError::PermissionDenied(path.display().to_string()));
            }
        }
        let target_is_dir = is_dir_mode(target_stat.st_mode);
        if !expected.matches_stat(&target_stat, target_is_dir) {
            return Err(AppError::ItemChanged(path.display().to_string()));
        }

        match mode {
            DeleteMode::Trash => {
                let (bytes, entries) = if target_is_dir {
                    measure_dir_at(&dir_fd, target_name, root_dev).unwrap_or((0, 0))
                } else {
                    (
                        allocated_bytes(target_stat.st_blocks, target_stat.st_size),
                        1,
                    )
                };
                // Known residual race: the `trash` crate takes a path instead of a directory fd,
                // so a brief TOCTOU window exists after the `statat(AT_SYMLINK_NOFOLLOW)` check.
                trash::delete(path).map_err(|e| {
                    AppError::InvalidInput(format!(
                        "Could not move '{}' to Trash: {e}",
                        path.display()
                    ))
                })?;
                Ok(DeleteOutcome {
                    path: path.display().to_string(),
                    bytes_freed: bytes,
                    entries_removed: entries,
                    mode,
                    skipped_paths: Vec::new(),
                })
            }
            DeleteMode::Permanent => {
                if target_is_dir {
                    let sub_fd = open_dir_nofollow(Some(&dir_fd), target_name)
                        .map_err(|e| map_rustix_err(e, path))?;
                    let (mut bytes, mut entries, skipped) =
                        remove_dir_contents_at(self, &sub_fd, root_dev, require_uid, path)?;
                    drop(sub_fd);
                    if !keep_dir_root && skipped.is_empty() {
                        unlinkat(&dir_fd, target_name, AtFlags::REMOVEDIR)
                            .map_err(|e| map_rustix_err(e, path))?;
                        bytes = bytes.saturating_add(allocated_bytes(
                            target_stat.st_blocks,
                            target_stat.st_size,
                        ));
                        entries = entries.saturating_add(1);
                    }
                    Ok(DeleteOutcome {
                        path: path.display().to_string(),
                        bytes_freed: bytes,
                        entries_removed: entries,
                        mode,
                        skipped_paths: skipped,
                    })
                } else {
                    let bytes = allocated_bytes(target_stat.st_blocks, target_stat.st_size);
                    unlinkat(&dir_fd, target_name, AtFlags::empty())
                        .map_err(|e| map_rustix_err(e, path))?;
                    Ok(DeleteOutcome {
                        path: path.display().to_string(),
                        bytes_freed: bytes,
                        entries_removed: 1,
                        mode,
                        skipped_paths: Vec::new(),
                    })
                }
            }
        }
    }
}

/// Allocated disk bytes (prefers `st_blocks * 512`, matching `du`, falls back safely).
pub fn allocated_bytes(st_blocks: i64, st_size: i64) -> u64 {
    if st_blocks > 0 {
        (st_blocks as u64).saturating_mul(512)
    } else if st_size > 0 {
        st_size as u64
    } else {
        0
    }
}

pub fn is_safe_readable_path(target: &str) -> bool {
    if target.is_empty() || !target.starts_with('/') {
        return false;
    }
    let p = Path::new(target);
    if SafetyPolicy::has_traversal(p) {
        return false;
    }
    for v in ["/proc", "/sys", "/dev"] {
        let vp = Path::new(v);
        if p == vp || p.starts_with(vp) {
            return false;
        }
    }
    true
}

fn canonical_or_raw(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn is_symlink_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o120000
}

fn is_dir_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o040000
}

fn open_dir_nofollow(
    parent: Option<&OwnedFd>,
    name: &std::ffi::OsStr,
) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match parent {
        Some(fd) => openat(fd, name, flags, Mode::empty()),
        None => rustix::fs::open(name, flags, Mode::empty()),
    }
}

fn collect_entry_names(dir_fd: &OwnedFd) -> rustix::io::Result<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 8192];
    let mut raw = RawDir::new(dir_fd, &mut buf);
    while let Some(entry_res) = raw.next() {
        let entry = entry_res?;
        let c_name: &CStr = entry.file_name();
        let bytes = c_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(bytes.to_vec());
    }
    Ok(names)
}

fn os_str_from_bytes(b: &[u8]) -> &std::ffi::OsStr {
    std::ffi::OsStr::from_bytes(b)
}

fn verify_opened_root(
    dir_fd: &OwnedFd,
    root_meta: &std::fs::Metadata,
    allowed_root: &Path,
) -> AppResult<rustix::fs::Stat> {
    let root_stat = rustix::fs::fstat(dir_fd).map_err(|e| map_rustix_err(e, allowed_root))?;
    if root_stat.st_dev != root_meta.dev()
        || root_stat.st_ino != root_meta.ino()
        || !is_dir_mode(root_stat.st_mode)
    {
        return Err(AppError::ItemChanged(allowed_root.display().to_string()));
    }
    Ok(root_stat)
}

fn remove_dir_contents_at(
    policy: &SafetyPolicy,
    dir_fd: &OwnedFd,
    root_dev: u64,
    require_uid: Option<u32>,
    display_path: &Path,
) -> AppResult<(u64, u64, Vec<String>)> {
    let names = collect_entry_names(dir_fd).map_err(|e| map_rustix_err(e, display_path))?;
    let mut bytes_freed = 0u64;
    let mut entries_removed = 0u64;
    let mut skipped = Vec::new();

    for raw_name in names {
        let os_name = os_str_from_bytes(&raw_name);
        let child_path = display_path.join(os_name);

        if policy.check_not_blocked(&child_path).is_err() {
            skipped.push(child_path.display().to_string());
            continue;
        }

        let st = match statat(dir_fd, os_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(map_rustix_err(e, &child_path)),
        };

        if st.st_dev != root_dev {
            return Err(AppError::MountBoundary(child_path.display().to_string()));
        }

        if let Some(uid) = require_uid {
            if st.st_uid != uid {
                skipped.push(child_path.display().to_string());
                continue;
            }
        }

        // Unlink ONLY the symlink itself; never follow it.
        if is_symlink_mode(st.st_mode) {
            unlinkat(dir_fd, os_name, AtFlags::empty())
                .map_err(|e| map_rustix_err(e, &child_path))?;
            entries_removed = entries_removed.saturating_add(1);
            continue;
        }

        if is_dir_mode(st.st_mode) {
            let sub_fd = open_dir_nofollow(Some(dir_fd), os_name)
                .map_err(|e| map_rustix_err(e, &child_path))?;
            let (b, c, child_skipped) =
                remove_dir_contents_at(policy, &sub_fd, root_dev, require_uid, &child_path)?;
            drop(sub_fd);
            bytes_freed = bytes_freed.saturating_add(b);
            entries_removed = entries_removed.saturating_add(c);
            if child_skipped.is_empty() {
                unlinkat(dir_fd, os_name, AtFlags::REMOVEDIR)
                    .map_err(|e| map_rustix_err(e, &child_path))?;
                bytes_freed = bytes_freed.saturating_add(allocated_bytes(st.st_blocks, st.st_size));
                entries_removed = entries_removed.saturating_add(1);
            } else {
                skipped.extend(child_skipped);
            }
        } else {
            unlinkat(dir_fd, os_name, AtFlags::empty())
                .map_err(|e| map_rustix_err(e, &child_path))?;
            bytes_freed = bytes_freed.saturating_add(allocated_bytes(st.st_blocks, st.st_size));
            entries_removed = entries_removed.saturating_add(1);
        }
    }

    Ok((bytes_freed, entries_removed, skipped))
}

fn measure_dir_at(
    parent_fd: &OwnedFd,
    name: &std::ffi::OsStr,
    root_dev: u64,
) -> AppResult<(u64, u64)> {
    let dir_fd =
        open_dir_nofollow(Some(parent_fd), name).map_err(|e| map_rustix_err(e, Path::new(name)))?;
    let mut bytes = 0u64;
    let mut count = 0u64;
    let mut stack = vec![dir_fd];
    let mut seen_inodes = std::collections::HashSet::new();

    while let Some(fd) = stack.pop() {
        let Ok(names) = collect_entry_names(&fd) else {
            continue;
        };
        for raw_name in names {
            let os_name = os_str_from_bytes(&raw_name);
            let Ok(st) = statat(&fd, os_name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if st.st_dev != root_dev || is_symlink_mode(st.st_mode) {
                continue;
            }
            if is_dir_mode(st.st_mode) {
                if let Ok(sub) = open_dir_nofollow(Some(&fd), os_name) {
                    stack.push(sub);
                }
            } else if seen_inodes.insert((st.st_dev, st.st_ino)) {
                bytes = bytes.saturating_add(allocated_bytes(st.st_blocks, st.st_size));
                count = count.saturating_add(1);
            }
        }
    }
    Ok((bytes, count))
}

fn map_io_err(err: std::io::Error, path: &Path) -> AppError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        AppError::PermissionDenied(path.display().to_string())
    } else {
        AppError::Io(err)
    }
}

fn map_rustix_err(err: rustix::io::Errno, path: &Path) -> AppError {
    match err {
        rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => {
            AppError::PermissionDenied(path.display().to_string())
        }
        rustix::io::Errno::LOOP => AppError::SymlinkRefused(path.display().to_string()),
        _ => AppError::Io(std::io::Error::from_raw_os_error(err.raw_os_error())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn test_policy() -> (TempDir, TempDir, SafetyPolicy) {
        let home = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let policy = SafetyPolicy::new(home.path().to_path_buf(), data.path().to_path_buf());
        (home, data, policy)
    }

    #[test]
    fn blocks_sensitive_dirs_tokens_and_env_files() {
        let (home, _data, policy) = test_policy();
        let roots = policy.explorer_trash_roots();
        assert!(policy.check_not_blocked(Path::new("/etc/passwd")).is_err());
        assert!(policy
            .check_not_blocked(Path::new("/usr/bin/bash"))
            .is_err());
        assert!(policy.check_not_blocked(Path::new("/")).is_err());
        assert!(policy.check_not_blocked(home.path()).is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".ssh/id_rsa"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".gnupg/private-keys-v1.d"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".local/share/keyrings/login.keyring"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".config/google-chrome/Default"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".config/gcloud/credentials.db"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".config/gh/hosts.yml"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".config/Cursor/User/settings.json"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".cargo/credentials.toml"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".npmrc"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".pypirc"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".cache/huggingface/token"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join(".cache/huggingface/stored_tokens"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join("Downloads/.env"))
            .is_err());
        assert!(policy
            .check_not_blocked(&home.path().join("Downloads/.env.production"))
            .is_err());
        // `.env.example` is allowed by blocklist
        assert!(policy
            .validate_under_roots(&home.path().join("Downloads/.env.example"), &roots, false)
            .is_ok());
        // Documents and Desktop are NOT in explorer_trash_roots (no blanket $HOME!)
        assert!(policy
            .validate_under_roots(&home.path().join("Documents/notes.txt"), &roots, false)
            .is_err());
        assert!(policy
            .validate_under_roots(&home.path().join("Desktop/todo.txt"), &roots, false)
            .is_err());
        assert!(policy
            .validate_under_roots(&home.path().join("Downloads/foo/../bar"), &roots, false)
            .is_err());
        assert!(policy
            .validate_under_roots(Path::new("relative/file"), &roots, false)
            .is_err());
    }

    #[test]
    fn hf_tokens_blocked_even_under_cache_root() {
        let (home, _data, policy) = test_policy();
        let hf_root = policy.hf_hub_root();
        let token = home.path().join(".cache/huggingface/token");
        let stored = home.path().join(".cache/huggingface/stored_tokens");
        assert!(policy.validate_under_root(&token, &hf_root, false).is_err());
        assert!(policy
            .validate_under_root(&stored, &hf_root, false)
            .is_err());
        assert!(policy
            .validate_under_roots(&token, &policy.explorer_trash_roots(), false)
            .is_err());
        assert!(policy
            .validate_under_roots(&stored, &policy.explorer_trash_roots(), false)
            .is_err());
    }

    #[test]
    fn scoped_artifact_blocks_global_installs_and_editor_extensions() {
        let (home, _data, policy) = test_policy();
        let global_nm = home
            .path()
            .join(".nvm/versions/node/v22/lib/node_modules/pkg");
        let ext_nm = home.path().join(".vscode/extensions/foo/node_modules");
        assert!(policy
            .validate_scoped_artifact(&global_nm, &home.path().join(".nvm"))
            .is_err());
        assert!(policy
            .validate_scoped_artifact(&ext_nm, &home.path().join(".vscode"))
            .is_err());
        let proj = home.path().join("projects/demo");
        assert!(policy
            .validate_scoped_artifact(&proj.join("node_modules"), &proj)
            .is_ok());
    }

    #[test]
    fn blocks_kleenix_data_dir() {
        let (_home, data, policy) = test_policy();
        assert!(policy
            .check_not_blocked(&data.path().join("kleenix.db"))
            .is_err());
    }

    #[test]
    fn refuses_top_level_symlink_escape() {
        let (home, _data, policy) = test_policy();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("important.txt");
        std::fs::write(&secret, b"do not delete").unwrap();

        let root = home.path().join("cache");
        std::fs::create_dir(&root).unwrap();
        let link = root.join("cache_link");
        symlink(&secret, &link).unwrap();

        let fake_id = FileIdentity {
            dev: 1,
            ino: 1,
            is_dir: false,
            size_bytes: None,
            mtime_ns: None,
            uid: None,
        };
        let res =
            policy.safe_delete_under(&link, &root, fake_id, DeleteMode::Permanent, false, None);
        assert!(matches!(res, Err(AppError::SymlinkRefused(_))));
        assert!(secret.exists(), "target of symlink must never be deleted");
    }

    #[test]
    fn unlinks_nested_symlink_without_deleting_target() {
        let (home, _data, policy) = test_policy();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("keep_me.txt");
        std::fs::write(&secret, b"precious").unwrap();

        let dir = home.path().join("safe_cache");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("junk.bin"), vec![1u8; 4096]).unwrap();
        symlink(&secret, dir.join("evil_link")).unwrap();

        let id = FileIdentity::from_path_nofollow(&dir).unwrap();
        let outcome = policy
            .safe_delete_under(&dir, &dir, id, DeleteMode::Permanent, true, None)
            .unwrap();
        assert!(outcome.entries_removed >= 2);
        assert!(dir.exists(), "keep_dir_root preserves cache dir itself");
        assert!(
            secret.exists(),
            "nested symlink target must remain untouched"
        );
    }

    #[test]
    fn refuses_toctou_inode_and_size_swap() {
        let (home, _data, policy) = test_policy();
        let root = home.path().join("Downloads");
        std::fs::create_dir(&root).unwrap();
        let target = root.join("cache.tmp");
        std::fs::write(&target, b"original").unwrap();
        let scanned_id = FileIdentity::from_path_nofollow(&target).unwrap();

        let replacement = root.join("replacement.tmp");
        std::fs::write(&replacement, b"replacement").unwrap();
        std::fs::rename(&replacement, &target).unwrap();

        let res = policy.safe_delete_under(
            &target,
            &root,
            scanned_id,
            DeleteMode::Permanent,
            false,
            None,
        );
        assert!(matches!(res, Err(AppError::ItemChanged(_))));
        assert!(target.exists(), "swapped file must not be deleted");

        // Same inode modified in place (size/mtime mismatch) must also be refused
        let fresh = root.join("inplace.tmp");
        std::fs::write(&fresh, b"abc").unwrap();
        let fresh_id = FileIdentity::from_path_nofollow(&fresh).unwrap();
        std::fs::write(&fresh, b"abcdef").unwrap();
        let res2 =
            policy.safe_delete_under(&fresh, &root, fresh_id, DeleteMode::Permanent, false, None);
        assert!(matches!(res2, Err(AppError::ItemChanged(_))));
        assert!(fresh.exists(), "modified file must not be deleted");
    }

    #[test]
    fn enforces_require_uid_guard() {
        let (home, _data, policy) = test_policy();
        let root = home.path().join("shared");
        std::fs::create_dir(&root).unwrap();
        let target = root.join("mine.tmp");
        std::fs::write(&target, b"data").unwrap();
        let id = FileIdentity::from_path_nofollow(&target).unwrap();
        let wrong_uid = id.uid.unwrap_or(0).wrapping_add(1);
        let res = policy.safe_delete_under(
            &target,
            &root,
            id,
            DeleteMode::Permanent,
            false,
            Some(wrong_uid),
        );
        assert!(matches!(res, Err(AppError::PermissionDenied(_))));
        assert!(target.exists());
    }

    #[test]
    fn handles_non_utf8_and_weird_filenames() {
        let (home, _data, policy) = test_policy();
        let root = home.path().join("cache");
        std::fs::create_dir(&root).unwrap();
        let dir = root.join("weird 'dir\" with\nnewline");
        std::fs::create_dir(&dir).unwrap();
        let odd_name = OsString::from_vec(vec![b'a', b' ', 0xff, 0xfe, b'.', b't', b'm', b'p']);
        let odd_file = dir.join(odd_name);
        std::fs::write(&odd_file, b"bytes").unwrap();

        let id = FileIdentity::from_path_nofollow(&dir).unwrap();
        let outcome = policy
            .safe_delete_under(&dir, &root, id, DeleteMode::Permanent, false, None)
            .unwrap();
        assert!(outcome.entries_removed >= 2);
        assert!(!dir.exists());
    }

    #[test]
    fn skips_and_reports_nested_blocked_and_foreign_uid_entries() {
        let (home, _data, policy) = test_policy();
        let root = home.path().join("cache");
        let target = root.join("sub");
        std::fs::create_dir_all(target.join("inner")).unwrap();
        let safe_file = target.join("disposable.tmp");
        let env_file = target.join("inner/.env");
        std::fs::write(&safe_file, b"temp").unwrap();
        std::fs::write(&env_file, b"SECRET=1").unwrap();

        let id = FileIdentity::from_path_nofollow(&target).unwrap();
        let outcome = policy
            .safe_delete_under(&target, &root, id, DeleteMode::Permanent, false, None)
            .unwrap();
        assert!(!safe_file.exists(), "safe sibling should be removed");
        assert!(env_file.exists(), "nested .env must be kept");
        assert!(
            target.join("inner").exists(),
            "non-empty parent must be kept"
        );
        assert!(target.exists(), "non-empty target must be kept");
        assert_eq!(outcome.skipped_paths.len(), 1);
        assert!(outcome.skipped_paths[0].ends_with(".env"));

        // Direct call to remove_dir_contents_at verifies nested require_uid skipping too.
        let uid_dir = root.join("uid_test");
        std::fs::create_dir_all(uid_dir.join("nested")).unwrap();
        let nested_file = uid_dir.join("nested/other.tmp");
        std::fs::write(&nested_file, b"x").unwrap();
        let dir_fd = open_dir_nofollow(None, uid_dir.as_os_str()).unwrap();
        let root_dev = std::fs::symlink_metadata(&uid_dir).unwrap().dev();
        let wrong_uid = nix::unistd::Uid::current().as_raw().wrapping_add(1);
        let (_, removed, skipped) =
            remove_dir_contents_at(&policy, &dir_fd, root_dev, Some(wrong_uid), &uid_dir).unwrap();
        assert_eq!(removed, 0);
        assert_eq!(skipped.len(), 1);
        assert!(nested_file.exists());
    }

    #[test]
    fn verify_opened_root_rejects_swapped_inode() {
        let dir = tempfile::TempDir::new().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();

        let meta_a = std::fs::symlink_metadata(&a).unwrap();
        let fd_a = open_dir_nofollow(None, a.as_os_str()).unwrap();
        assert!(verify_opened_root(&fd_a, &meta_a, &a).is_ok());

        let meta_b = std::fs::symlink_metadata(&b).unwrap();
        let err = verify_opened_root(&fd_a, &meta_b, &a);
        assert!(matches!(err, Err(AppError::ItemChanged(_))));
    }
}
