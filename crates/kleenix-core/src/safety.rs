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

/// Relative paths inside `$HOME` that hold credentials, keys, or browser profile data.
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
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    ".config/Code/User",
    ".mozilla/firefox",
    ".thunderbird",
];

/// Sensitive filenames refused anywhere (e.g. browser credential DBs, key stores).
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
];

/// Unique filesystem identity captured at scan time to defend against TOCTOU swaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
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
        })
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
}

#[derive(Clone, Debug)]
pub struct SafetyPolicy {
    pub allowed_roots: Vec<PathBuf>,
    pub home_dir: PathBuf,
    pub kleenix_data_dir: PathBuf,
}

impl SafetyPolicy {
    pub fn new(home_dir: PathBuf, kleenix_data_dir: PathBuf) -> Self {
        let home = canonical_or_raw(&home_dir);
        let data = canonical_or_raw(&kleenix_data_dir);
        let allowed_roots = vec![
            home.clone(),
            PathBuf::from("/tmp"),
            PathBuf::from("/var/crash"),
        ];
        Self {
            allowed_roots,
            home_dir: home,
            kleenix_data_dir: data,
        }
    }

    /// True if `path` contains `..`, is not absolute, or fails basic lexical safety.
    pub fn has_traversal(path: &Path) -> bool {
        if !path.is_absolute() {
            return true;
        }
        path.components().any(|c| matches!(c, Component::ParentDir))
    }

    /// Returns true if `path` is strictly protected (OS root, Kleenix data, credentials, browser profiles).
    pub fn check_not_blocked(&self, path: &Path) -> AppResult<()> {
        if Self::has_traversal(path) {
            return Err(AppError::SafetyBlocked(format!(
                "Path contains traversal or is not absolute: {}",
                path.display()
            )));
        }

        // Exact `/`
        if path == Path::new("/") {
            return Err(AppError::SafetyBlocked("Filesystem root '/'".to_string()));
        }

        // System roots
        for root in PROTECTED_SYSTEM_ROOTS {
            let rp = Path::new(root);
            if path == rp || path.starts_with(rp) {
                return Err(AppError::SafetyBlocked(format!(
                    "System directory '{root}' is protected"
                )));
            }
        }

        // Kleenix internal database / logs
        if path == self.kleenix_data_dir || path.starts_with(&self.kleenix_data_dir) {
            return Err(AppError::SafetyBlocked(
                "Kleenix internal data directory is protected".to_string(),
            ));
        }

        // Exact home dir itself must never be deleted
        if path == self.home_dir {
            return Err(AppError::SafetyBlocked(
                "Home directory itself cannot be deleted".to_string(),
            ));
        }

        // Sensitive directories / files inside home
        for rel in BLOCKED_HOME_REL {
            let blocked = self.home_dir.join(rel);
            if path == blocked || path.starts_with(&blocked) {
                return Err(AppError::SafetyBlocked(format!(
                    "Protected credential or browser profile path: ~/{rel}"
                )));
            }
        }

        // Sensitive basenames anywhere inside the target path
        for comp in path.components() {
            if let Component::Normal(os_name) = comp {
                let s = os_name.to_string_lossy();
                if BLOCKED_BASENAMES.contains(&s.as_ref()) {
                    return Err(AppError::SafetyBlocked(format!(
                        "Protected sensitive file name: {s}"
                    )));
                }
            }
        }

        // Also disallow deleting top-level Desktop/Documents/Pictures/Music/Videos folders directly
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

    /// Returns the matching allowlisted root directory for `path`.
    pub fn validate_target(&self, path: &Path) -> AppResult<PathBuf> {
        self.check_not_blocked(path)?;
        for root in &self.allowed_roots {
            if path.starts_with(root) && path != root {
                return Ok(root.clone());
            }
        }
        Err(AppError::OutsideAllowlist(path.display().to_string()))
    }

    /// Hardened deletion:
    /// 1. Validates allowlist + blocklist (no `..`, no credentials, no OS paths, no browser profiles).
    /// 2. Opens parent directory without following symlinks on any segment.
    /// 3. Re-stats the final entry via `statat(AT_SYMLINK_NOFOLLOW)`.
    /// 4. Refuses symlinks, mount-point crossings (`st_dev`), and inode mismatches (`st_ino`).
    /// 5. For `DeleteMode::Trash`, sends to the freedesktop Trash via `trash::delete`.
    /// 6. For `DeleteMode::Permanent`, unlinks recursively relative to open directory handles (`openat` + `unlinkat`).
    pub fn safe_delete(
        &self,
        path: &Path,
        expected: Option<FileIdentity>,
        mode: DeleteMode,
        keep_dir_root: bool,
    ) -> AppResult<DeleteOutcome> {
        let allowed_root = self.validate_target(path)?;
        let root_meta =
            std::fs::symlink_metadata(&allowed_root).map_err(|e| map_io_err(e, &allowed_root))?;
        let root_dev = root_meta.dev();

        // Walk from allowed_root down to parent without following symlinks
        let rel = path
            .strip_prefix(&allowed_root)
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
            .map_err(|e| map_rustix_err(e, &allowed_root))?;

        let mut cur_path = allowed_root.clone();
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
        let target_is_dir = is_dir_mode(target_stat.st_mode);
        if let Some(exp) = expected {
            if target_stat.st_dev != exp.dev
                || target_stat.st_ino != exp.ino
                || target_is_dir != exp.is_dir
            {
                return Err(AppError::ItemChanged(path.display().to_string()));
            }
        }

        match mode {
            DeleteMode::Trash => {
                // Measure allocated bytes before moving to Trash
                let (bytes, entries) = if target_is_dir {
                    measure_dir_at(&dir_fd, target_name, root_dev).unwrap_or((0, 0))
                } else {
                    (
                        allocated_bytes(target_stat.st_blocks, target_stat.st_size),
                        1,
                    )
                };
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
                })
            }
            DeleteMode::Permanent => {
                if target_is_dir {
                    let sub_fd = open_dir_nofollow(Some(&dir_fd), target_name)
                        .map_err(|e| map_rustix_err(e, path))?;
                    let (mut bytes, mut entries) = remove_dir_contents_at(&sub_fd, root_dev, path)?;
                    drop(sub_fd);
                    if !keep_dir_root {
                        unlinkat(&dir_fd, target_name, AtFlags::REMOVEDIR)
                            .map_err(|e| map_rustix_err(e, path))?;
                        bytes += allocated_bytes(target_stat.st_blocks, target_stat.st_size);
                        entries += 1;
                    }
                    Ok(DeleteOutcome {
                        path: path.display().to_string(),
                        bytes_freed: bytes,
                        entries_removed: entries,
                        mode,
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

fn remove_dir_contents_at(
    dir_fd: &OwnedFd,
    root_dev: u64,
    display_path: &Path,
) -> AppResult<(u64, u64)> {
    let names = collect_entry_names(dir_fd).map_err(|e| map_rustix_err(e, display_path))?;
    let mut bytes_freed = 0u64;
    let mut entries_removed = 0u64;

    for raw_name in names {
        let os_name = os_str_from_bytes(&raw_name);
        let child_path = display_path.join(os_name);
        let st = match statat(dir_fd, os_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(map_rustix_err(e, &child_path)),
        };

        // Never cross mount points
        if st.st_dev != root_dev {
            return Err(AppError::MountBoundary(child_path.display().to_string()));
        }

        // For symlinks inside a directory we are removing: unlink ONLY the link itself, never follow!
        if is_symlink_mode(st.st_mode) {
            unlinkat(dir_fd, os_name, AtFlags::empty())
                .map_err(|e| map_rustix_err(e, &child_path))?;
            entries_removed += 1;
            continue;
        }

        if is_dir_mode(st.st_mode) {
            let sub_fd = open_dir_nofollow(Some(dir_fd), os_name)
                .map_err(|e| map_rustix_err(e, &child_path))?;
            let (b, c) = remove_dir_contents_at(&sub_fd, root_dev, &child_path)?;
            drop(sub_fd);
            unlinkat(dir_fd, os_name, AtFlags::REMOVEDIR)
                .map_err(|e| map_rustix_err(e, &child_path))?;
            bytes_freed += b + allocated_bytes(st.st_blocks, st.st_size);
            entries_removed += c + 1;
        } else {
            unlinkat(dir_fd, os_name, AtFlags::empty())
                .map_err(|e| map_rustix_err(e, &child_path))?;
            bytes_freed += allocated_bytes(st.st_blocks, st.st_size);
            entries_removed += 1;
        }
    }

    Ok((bytes_freed, entries_removed))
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
                bytes += allocated_bytes(st.st_blocks, st.st_size);
                count += 1;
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
    fn blocks_sensitive_dirs_and_profiles() {
        let (home, _data, policy) = test_policy();
        assert!(policy.validate_target(Path::new("/etc/passwd")).is_err());
        assert!(policy.validate_target(Path::new("/usr/bin/bash")).is_err());
        assert!(policy.validate_target(Path::new("/")).is_err());
        assert!(policy.validate_target(home.path()).is_err());
        assert!(policy
            .validate_target(&home.path().join(".ssh/id_rsa"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join(".gnupg/private-keys-v1.d"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join(".local/share/keyrings/login.keyring"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join(".config/google-chrome/Default"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join(".mozilla/firefox/abc.default/logins.json"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join("Downloads/Cookies"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join("Downloads"))
            .is_err());
        assert!(policy
            .validate_target(&home.path().join("foo/../bar"))
            .is_err());
        assert!(policy.validate_target(Path::new("relative/file")).is_err());
    }

    #[test]
    fn blocks_kleenix_data_dir() {
        let (_home, data, policy) = test_policy();
        assert!(policy
            .validate_target(&data.path().join("kleenix.db"))
            .is_err());
    }

    #[test]
    fn refuses_top_level_symlink_escape() {
        let (home, _data, policy) = test_policy();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("important.txt");
        std::fs::write(&secret, b"do not delete").unwrap();

        let link = home.path().join("cache_link");
        symlink(&secret, &link).unwrap();

        let res = policy.safe_delete(&link, None, DeleteMode::Permanent, false);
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
            .safe_delete(&dir, Some(id), DeleteMode::Permanent, true)
            .unwrap();
        assert!(outcome.entries_removed >= 2);
        assert!(dir.exists(), "keep_dir_root preserves cache dir itself");
        assert!(
            secret.exists(),
            "nested symlink target must remain untouched"
        );
    }

    #[test]
    fn refuses_toctou_inode_swap() {
        let (home, _data, policy) = test_policy();
        let target = home.path().join("cache.tmp");
        std::fs::write(&target, b"original").unwrap();
        let scanned_id = FileIdentity::from_path_nofollow(&target).unwrap();

        // Create replacement while original still exists so it gets a guaranteed distinct inode,
        // then atomically swap it into place with rename().
        let replacement = home.path().join("replacement.tmp");
        std::fs::write(&replacement, b"replacement").unwrap();
        std::fs::rename(&replacement, &target).unwrap();

        let res = policy.safe_delete(&target, Some(scanned_id), DeleteMode::Permanent, false);
        assert!(matches!(res, Err(AppError::ItemChanged(_))));
        assert!(target.exists(), "swapped file must not be deleted");
    }

    #[test]
    fn handles_non_utf8_and_weird_filenames() {
        let (home, _data, policy) = test_policy();
        let dir = home.path().join("weird 'dir\" with\nnewline");
        std::fs::create_dir(&dir).unwrap();
        let odd_name = OsString::from_vec(vec![b'a', b' ', 0xff, 0xfe, b'.', b't', b'm', b'p']);
        let odd_file = dir.join(odd_name);
        std::fs::write(&odd_file, b"bytes").unwrap();

        let outcome = policy
            .safe_delete(&dir, None, DeleteMode::Permanent, false)
            .unwrap();
        assert!(outcome.entries_removed >= 2);
        assert!(!dir.exists());
    }
}
