use crate::error::{AppError, AppResult};
use rustix::fd::AsFd;
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_CMD_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

const PROTECTED_NAMES: &[&str] = &[
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "Xorg",
    "Xwayland",
    "gdm",
    "gdm-x-session",
    "gdm-wayland-session",
    "sddm",
    "lightdm",
    "NetworkManager",
    "sshd",
    "pipewire",
    "wireplumber",
    "pulseaudio",
    "gnome-shell",
    "kwin_x11",
    "kwin_wayland",
    "sway",
    "hyprland",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
    pub code: Option<i32>,
    pub truncated: bool,
}

fn set_nonblocking(fd: impl AsFd) {
    if let Ok(flags) = fcntl_getfl(&fd) {
        let _ = fcntl_setfl(&fd, flags | OFlags::NONBLOCK);
    }
}

fn read_bounded_cancelable(
    pipe: Option<impl Read + Send + 'static>,
    limit: usize,
    cancel: Arc<AtomicBool>,
) -> (String, bool) {
    let Some(mut p) = pipe else {
        return (String::new(), false);
    };
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        match p.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = n.min(limit - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&buf).to_string(), truncated)
}

/// Runs an external program with explicit argv (never `sh -c`), bounded output capture,
/// non-blocking pipe readers, and a strict deadline timeout.
/// On timeout, kills and waits the child, signals the reader threads to stop via `cancel`,
/// and joins both threads without hanging even if a grandchild inherited the pipe fds.
pub fn run_cmd_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> AppResult<CmdOutput> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::ToolMissing {
                    tool: program.to_string(),
                }
            } else {
                AppError::Io(e)
            }
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    if let Some(ref p) = stdout_pipe {
        set_nonblocking(p);
    }
    if let Some(ref p) = stderr_pipe {
        set_nonblocking(p);
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_out = cancel.clone();
    let cancel_err = cancel.clone();

    let out_handle = std::thread::spawn(move || {
        read_bounded_cancelable(stdout_pipe, MAX_CMD_OUTPUT_BYTES, cancel_out)
    });
    let err_handle = std::thread::spawn(move || {
        read_bounded_cancelable(stderr_pipe, MAX_CMD_OUTPUT_BYTES, cancel_err)
    });

    let start = Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) => {
                // Give readers a brief window to finish draining any buffered bytes, then stop
                // cleanly even if a stray grandchild kept the pipe write end open.
                let drain_deadline = Instant::now() + Duration::from_millis(200);
                while (!out_handle.is_finished() || !err_handle.is_finished())
                    && Instant::now() < drain_deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                cancel.store(true, Ordering::Release);
                let (stdout, out_trunc) = out_handle.join().unwrap_or_default();
                let (stderr, err_trunc) = err_handle.join().unwrap_or_default();
                return Ok(CmdOutput {
                    stdout,
                    stderr,
                    success: status.success(),
                    code: status.code(),
                    truncated: out_trunc || err_trunc,
                });
            }
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    cancel.store(true, Ordering::Release);
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(AppError::CommandTimeout {
                        tool: program.to_string(),
                        secs: timeout.as_secs().max(1),
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Reads `/proc/<pid>/stat` field 22 (`starttime` in clock ticks since boot) to defeat PID reuse.
pub fn read_process_start_time(pid: i32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = text.rsplit_once(')')?.1;
    // After ')': state(0), ppid(1), ..., starttime(19)
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn read_parent_pid(pid: i32) -> Option<i32> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = text.rsplit_once(')')?.1;
    after_comm.split_whitespace().nth(1)?.parse::<i32>().ok()
}

pub fn read_process_comm(pid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn is_protected_process(pid: i32, comm: &str) -> bool {
    let self_pid = std::process::id() as i32;
    let ppid = read_parent_pid(self_pid).unwrap_or(0);
    if pid <= 1 || pid == self_pid || pid == ppid {
        return true;
    }
    let names: HashSet<&str> = PROTECTED_NAMES.iter().copied().collect();
    names.contains(comm)
}

/// Safely signals a user-owned process after checking PID protections, UID ownership,
/// and **required** `expected_start_time` to defeat PID reuse races.
pub fn signal_process_safe(
    pid: i32,
    expected_start_time: u64,
    signal_name: &str,
) -> AppResult<(String, &'static str)> {
    let self_pid = std::process::id() as i32;
    let ppid = read_parent_pid(self_pid).unwrap_or(0);
    if pid <= 1 || pid == self_pid || pid == ppid {
        return Err(AppError::ProcessProtected {
            pid,
            reason: "OS kernel/init or Kleenix process".to_string(),
        });
    }

    let comm = read_process_comm(pid);
    if comm.is_empty() {
        return Err(AppError::ProcessIdentityChanged { pid });
    }
    if is_protected_process(pid, &comm) {
        return Err(AppError::ProcessProtected {
            pid,
            reason: format!("system process '{comm}'"),
        });
    }

    // Refuse signalling processes owned by other users (e.g. root)
    let proc_meta = fs::metadata(format!("/proc/{pid}"))
        .map_err(|_| AppError::ProcessIdentityChanged { pid })?;
    let my_uid = nix::unistd::Uid::current().as_raw();
    if proc_meta.uid() != my_uid {
        return Err(AppError::ProcessProtected {
            pid,
            reason: "owned by another user".to_string(),
        });
    }

    // Mandatory start time verification to defeat PID reuse race
    let actual = read_process_start_time(pid).ok_or(AppError::ProcessIdentityChanged { pid })?;
    if actual != expected_start_time {
        return Err(AppError::ProcessIdentityChanged { pid });
    }

    let (sig, label) = if signal_name.eq_ignore_ascii_case("KILL")
        || signal_name.eq_ignore_ascii_case("SIGKILL")
    {
        (nix::sys::signal::Signal::SIGKILL, "KILL")
    } else {
        (nix::sys::signal::Signal::SIGTERM, "TERM")
    };

    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), sig)
        .map_err(|e| AppError::InvalidInput(format!("Failed to signal PID {pid}: {e}")))?;

    Ok((comm, label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_protected_pids() {
        assert!(signal_process_safe(0, 1, "TERM").is_err());
        assert!(signal_process_safe(1, 1, "TERM").is_err());
        let me = std::process::id() as i32;
        let my_st = read_process_start_time(me).unwrap_or(1);
        assert!(signal_process_safe(me, my_st, "TERM").is_err());
    }

    #[test]
    fn detects_pid_start_time_mismatch_and_allows_matching_child() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id() as i32;
        let st = read_process_start_time(pid).expect("sleep start time");

        let mismatch = signal_process_safe(pid, st.wrapping_add(999), "TERM");
        assert!(matches!(
            mismatch,
            Err(AppError::ProcessIdentityChanged { .. })
        ));

        let ok = signal_process_safe(pid, st, "TERM");
        assert!(ok.is_ok(), "matching start time on own child must succeed");
        let _ = child.wait();
    }

    #[test]
    fn handles_missing_tool_and_timeout() {
        let missing = run_cmd_with_timeout(
            "definitely-not-a-real-tool-xyz",
            &[],
            Duration::from_secs(1),
        );
        assert!(matches!(missing, Err(AppError::ToolMissing { .. })));

        let start = Instant::now();
        let timed = run_cmd_with_timeout("sleep", &["5"], Duration::from_millis(120));
        assert!(matches!(timed, Err(AppError::CommandTimeout { .. })));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn timeout_joins_readers_without_hang_when_grandchild_holds_pipe() {
        // Spawn a test process that starts a grandchild inheriting stdout/stderr,
        // writes the grandchild PID to a temp file, and sleeps so we hit timeout.
        // We clean up the grandchild at the end of the test.
        let tmp = tempfile::TempDir::new().unwrap();
        let pid_file = tmp.path().join("grandchild.pid");
        let script = format!(
            "import subprocess, time; p = subprocess.Popen(['sleep', '30']); open({:?}, 'w').write(str(p.pid)); time.sleep(30)",
            pid_file.to_string_lossy()
        );
        let start = Instant::now();
        let res = run_cmd_with_timeout("python3", &["-c", &script], Duration::from_millis(250));
        assert!(matches!(res, Err(AppError::CommandTimeout { .. })));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timeout must join reader threads promptly even if grandchild holds pipe"
        );
        if let Ok(s) = fs::read_to_string(&pid_file) {
            if let Ok(gpid) = s.trim().parse::<i32>() {
                if let Some(gst) = read_process_start_time(gpid) {
                    let _ = signal_process_safe(gpid, gst, "KILL");
                }
            }
        }
    }

    #[test]
    fn bounds_command_output() {
        let cursor = std::io::Cursor::new(vec![b'x'; 200]);
        let cancel = Arc::new(AtomicBool::new(false));
        let (out, trunc) = read_bounded_cancelable(Some(cursor), 64, cancel);
        assert_eq!(out.len(), 64);
        assert!(trunc);
    }
}
