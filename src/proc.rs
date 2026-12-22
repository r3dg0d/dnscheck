//! Bounded subprocess execution.
//!
//! Every external command dnscheck runs goes through [`run`]: argv only (no
//! shell), stdin closed, a hard timeout, an output cap, and kill + reap on
//! timeout. The outcome distinguishes "not installed", "failed", and
//! "timed out" so callers never mistake missing evidence for a clean result.

use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Captured output above this many bytes per stream is discarded (but still drained).
pub const OUTPUT_CAP: usize = 1 << 20;

/// Default per-command timeout when the config does not set one.
#[cfg(test)]
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

/// Why a command produced no usable output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CmdError {
    /// The program is not on PATH.
    NotInstalled { program: String },
    /// The program could not be started.
    SpawnFailed { program: String, message: String },
    /// The program ran past its deadline and was killed.
    TimedOut { program: String, secs: u64 },
    /// The program exited unsuccessfully.
    Failed {
        program: String,
        code: Option<i32>,
        stderr: String,
    },
}

impl CmdError {
    pub fn describe(&self) -> String {
        match self {
            Self::NotInstalled { program } => format!("{program} not found on PATH"),
            Self::SpawnFailed { program, message } => {
                format!("{program} could not start: {message}")
            }
            Self::TimedOut { program, secs } => format!("{program} timed out after {secs}s"),
            Self::Failed {
                program,
                code,
                stderr,
            } => {
                let code = code.map_or_else(|| "signal".to_string(), |c| c.to_string());
                let stderr = stderr.trim();
                if stderr.is_empty() {
                    format!("{program} exited with {code}")
                } else {
                    format!("{program} exited with {code}: {}", truncate(stderr, 300))
                }
            }
        }
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::TimedOut { .. })
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Find a program on PATH (only regular, executable files).
pub fn which(program: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|p| p.join(program))
        .find(|p| {
            std::fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
}

fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() + n <= OUTPUT_CAP {
                        buf.extend_from_slice(&chunk[..n]);
                    } else {
                        let room = OUTPUT_CAP.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..room]);
                        truncated = true;
                    }
                }
            }
        }
        (buf, truncated)
    })
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `program args…` with a deadline. Success requires exit status 0.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, CmdError> {
    let out = run_any_status(program, args, timeout)?;
    if out.status.success() {
        Ok(out)
    } else {
        Err(CmdError::Failed {
            program: program.to_string(),
            code: out.status.code(),
            stderr: truncate(out.stderr.trim(), 2000),
        })
    }
}

/// Like [`run`] but returns the output whatever the exit status.
pub fn run_any_status(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CmdOutput, CmdError> {
    let Some(bin) = which(program) else {
        return Err(CmdError::NotInstalled {
            program: program.to_string(),
        });
    };
    let args = with_no_ask_password(program, args);
    run_path(&bin, program, &args, timeout)
}

/// systemd CLIs that may ask polkit for authorisation.
const SYSTEMD_CLIS: &[&str] = &[
    "resolvectl",
    "busctl",
    "systemctl",
    "networkctl",
    "hostnamectl",
    "loginctl",
    "timedatectl",
    "localectl",
];

/// Every systemd CLI call gets `--no-ask-password`: a missing privilege must
/// become an error ("unavailable"), never a password dialog on the desktop.
pub fn with_no_ask_password<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&'a str> = Vec::with_capacity(args.len() + 1);
    if SYSTEMD_CLIS.contains(&program) && !args.contains(&"--no-ask-password") {
        v.push("--no-ask-password");
    }
    v.extend_from_slice(args);
    v
}

fn run_path(
    bin: &Path,
    label: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CmdOutput, CmdError> {
    let mut child = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CmdError::SpawnFailed {
            program: label.to_string(),
            message: e.to_string(),
        })?;
    let out = drain(child.stdout.take().expect("piped stdout"));
    let err = drain(child.stderr.take().expect("piped stderr"));
    let start = Instant::now();
    let deadline = start + timeout;
    let mut poll = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                kill_and_reap(&mut child);
                // Readers finish once the pipes close; grandchildren holding
                // the pipe open are not waited for.
                return Err(CmdError::TimedOut {
                    program: label.to_string(),
                    secs: timeout.as_secs().max(1),
                });
            }
            Ok(None) => {
                thread::sleep(poll);
                poll = (poll * 2).min(Duration::from_millis(20));
            }
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(CmdError::SpawnFailed {
                    program: label.to_string(),
                    message: e.to_string(),
                });
            }
        }
    };
    let (stdout, t1) = out.join().unwrap_or_default();
    let (stderr, t2) = err.join().unwrap_or_default();
    tracing::debug!(
        program = label,
        ?args,
        elapsed_ms = start.elapsed().as_millis() as u64,
        "command finished"
    );
    if t1 || t2 {
        tracing::warn!("{label}: output exceeded {OUTPUT_CAP} bytes and was truncated");
    }
    Ok(CmdOutput {
        status,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        // Written by another process: if this one had the file open for writing while
        // a parallel test forks, running it would fail with "text file busy".
        let ok = Command::new("sh")
            .args(["-c", "printf '%s\\n' \"$2\" > \"$1\"", "sh"])
            .arg(&p)
            .arg(format!("#!/bin/sh\n{body}"))
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn timeout_kills_and_reports() {
        let dir = tempfile::tempdir().unwrap();
        let p = script(dir.path(), "spin", "while :; do :; done");
        let start = Instant::now();
        let r = run_path(&p, "spin", &[], Duration::from_millis(200));
        assert!(matches!(r, Err(CmdError::TimedOut { .. })));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn failure_is_not_success() {
        let dir = tempfile::tempdir().unwrap();
        let p = script(
            dir.path(),
            "bad",
            "printf 'IP4.DNS:192.0.2.1\\n'; printf 'nope' >&2; exit 3",
        );
        let out = run_path(&p, "bad", &[], DEFAULT_TIMEOUT).unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.contains("192.0.2.1"));
    }

    #[test]
    fn output_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        // ~2 MiB from shell builtins only.
        let p = script(
            dir.path(),
            "big",
            "s=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=0; while [ $i -lt 16500 ]; do printf '%s\\n' $s; i=$((i+1)); done",
        );
        let out = run_path(&p, "big", &[], Duration::from_secs(20)).unwrap();
        assert_eq!(out.stdout.len(), OUTPUT_CAP);
    }

    #[test]
    fn missing_program_is_not_installed() {
        let r = run("dnscheck-definitely-missing-binary", &[], DEFAULT_TIMEOUT);
        assert!(matches!(r, Err(CmdError::NotInstalled { .. })));
    }

    #[test]
    fn systemd_clis_never_ask_for_passwords() {
        assert_eq!(
            with_no_ask_password("resolvectl", &["statistics"]),
            vec!["--no-ask-password", "statistics"]
        );
        assert_eq!(
            with_no_ask_password("resolvectl", &["--no-ask-password", "status"]),
            vec!["--no-ask-password", "status"]
        );
        assert_eq!(
            with_no_ask_password("systemctl", &[]),
            vec!["--no-ask-password"]
        );
        assert_eq!(with_no_ask_password("nmcli", &["general"]), vec!["general"]);
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("ééé", 3), "é…");
        assert_eq!(truncate("abc", 5), "abc");
    }
}
