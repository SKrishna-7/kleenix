use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
}

/// Runs an external program with explicit argv (never `sh -c`) and a strict deadline timeout.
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

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    let start = Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) => {
                let stdout = out_handle.join().unwrap_or_default();
                let stderr = err_handle.join().unwrap_or_default();
                return Ok(CmdOutput {
                    stdout,
                    stderr,
                    success: status.success(),
                    code: status.code(),
                });
            }
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AppError::CommandTimeout {
                        tool: program.to_string(),
                        secs: timeout.as_secs().max(1),
                    });
                }
                std::thread::sleep(Duration::from_millis(25));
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

/// Safely signals a user-owned process after checking PID protections and start time.
pub fn signal_process_safe(
    pid: i32,
    expected_start_time: Option<u64>,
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

    // Defend against PID reuse race
    if let Some(expected) = expected_start_time {
        let actual =
            read_process_start_time(pid).ok_or(AppError::ProcessIdentityChanged { pid })?;
        if actual != expected {
            return Err(AppError::ProcessIdentityChanged { pid });
        }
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
        assert!(signal_process_safe(0, None, "TERM").is_err());
        assert!(signal_process_safe(1, None, "TERM").is_err());
        let me = std::process::id() as i32;
        assert!(signal_process_safe(me, None, "TERM").is_err());
    }

    #[test]
    fn detects_pid_start_time_mismatch() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id() as i32;
        let st = read_process_start_time(pid).expect("sleep start time");
        let res = signal_process_safe(pid, Some(st.wrapping_add(999)), "TERM");
        assert!(matches!(res, Err(AppError::ProcessIdentityChanged { .. })));
        let _ = child.kill();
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

        let timed = run_cmd_with_timeout("sleep", &["5"], Duration::from_millis(120));
        assert!(matches!(timed, Err(AppError::CommandTimeout { .. })));
    }
}
