//! `speculor report`: one text file with what is needed to look into a
//! problem on this host, written for the operator to read before sending it.
//!
//! Nothing leaves the host: the file is written where the operator asks and
//! that is all. It names the host, programs, services and users; the
//! candidate policy (which lists every program learned) only goes in when
//! asked for.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use crate::learn::names;
use crate::posture::{self, render, sysroot::SysRoot};

#[derive(Debug)]
pub struct Options {
    /// The file to write; default `speculor-report-<host>-<time>.txt` here.
    pub out: Option<PathBuf>,
    /// How far back the journal goes (`journalctl --since`).
    pub since: String,
    /// Include the candidate policy.
    pub with_learned: bool,
    pub policy: PathBuf,
    pub learned: PathBuf,
    pub env: PathBuf,
    /// The daemon's `status` reply, rendered, or why there is none.
    pub status: Result<(String, String), String>,
}

/// What was written: the path and the sections, with their line counts.
#[derive(Debug)]
pub struct Written {
    pub path: PathBuf,
    pub bytes: usize,
    pub sections: Vec<(String, usize)>,
}

const JOURNAL_LINES: &str = "5000";

pub fn write(opts: &Options) -> Result<Written, String> {
    let now = names::utc(SystemTime::now());
    let host = read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "host".into());
    let path = opts.out.clone().unwrap_or_else(|| {
        let stamp: String = now.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        PathBuf::from(format!("speculor-report-{}-{stamp}.txt", safe_name(&host)))
    });

    let mut sections: Vec<(String, String)> = Vec::new();
    sections.push(("host".into(), host_section(&host)));
    sections.push((
        "service".into(),
        run(
            "systemctl",
            &[
                "show",
                "speculor.service",
                "--no-pager",
                "-p",
                "ActiveState,SubState,MainPID,NRestarts,NFileDescriptorStore,\
                 ExecMainStartTimestamp,FragmentPath,UnitFileState",
            ],
        ),
    ));
    match &opts.status {
        Ok((text, json)) => {
            sections.push(("status".into(), text.clone()));
            sections.push(("status (json)".into(), json.clone()));
        }
        Err(why) => sections.push((
            "status".into(),
            format!("(no reply from the daemon: {why})\n"),
        )),
    }
    let report = posture::collect(&SysRoot::at("/"));
    sections.push(("posture".into(), render::text(&report, false)));
    sections.push(("policy".into(), file_or_note(&opts.policy)));
    sections.push(("environment".into(), file_or_note(&opts.env)));
    sections.push((
        format!("journal (since {})", opts.since),
        run(
            "journalctl",
            &[
                "-u",
                "speculor.service",
                "--since",
                &opts.since,
                "--no-pager",
                "-o",
                "short-iso",
                "-n",
                JOURNAL_LINES,
            ],
        ),
    ));
    sections.push((
        format!("kernel messages about BPF (since {})", opts.since),
        run(
            "journalctl",
            &[
                "-k",
                "--since",
                &opts.since,
                "--no-pager",
                "-o",
                "short-iso",
                "-g",
                "bpf|BPF|lsm|speculor",
            ],
        ),
    ));
    if opts.with_learned {
        sections.push(("candidate policy".into(), file_or_note(&opts.learned)));
    }

    let mut text = String::new();
    let _ = writeln!(text, "speculor report");
    let _ = writeln!(
        text,
        "version {} · written {now}",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        text,
        "This file names this host, and the programs, services and users seen on it.\n\
         Read it before sending it."
    );
    for (name, body) in &sections {
        let _ = write!(text, "\n===== {name} =====\n{body}");
        if !body.ends_with('\n') {
            text.push('\n');
        }
    }
    write_private(&path, &text)?;
    Ok(Written {
        path,
        bytes: text.len(),
        sections: sections
            .iter()
            .map(|(n, b)| (n.clone(), b.lines().count()))
            .collect(),
    })
}

fn host_section(host: &str) -> String {
    let mut s = String::new();
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into());
    let _ = writeln!(s, "host       {host}");
    let _ = writeln!(s, "system     {os}");
    let _ = writeln!(
        s,
        "kernel     {}",
        read_trim("/proc/sys/kernel/osrelease").unwrap_or_default()
    );
    let _ = writeln!(
        s,
        "build      {}",
        read_trim("/proc/version").unwrap_or_default()
    );
    let _ = writeln!(s, "arch       {}", std::env::consts::ARCH);
    let _ = writeln!(
        s,
        "lsm        {}",
        read_trim("/sys/kernel/security/lsm").unwrap_or_else(|| "(unreadable)".into())
    );
    let _ = writeln!(
        s,
        "btf        {}",
        if Path::new("/sys/kernel/btf/vmlinux").exists() {
            "yes"
        } else {
            "no"
        }
    );
    if let Some(up) = read_trim("/proc/uptime").and_then(|u| {
        u.split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
    }) {
        let up = up as u64;
        let _ = writeln!(
            s,
            "uptime     {}d {:02}h {:02}m",
            up / 86_400,
            up % 86_400 / 3600,
            up % 3600 / 60
        );
    }
    s
}

fn run(cmd: &str, args: &[&str]) -> String {
    match Command::new(cmd)
        .args(args)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => {
            let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr);
            if !out.status.success() && !err.trim().is_empty() {
                let _ = writeln!(s, "({cmd} said: {})", err.trim());
            }
            if s.trim().is_empty() {
                s = "(nothing)\n".into();
            }
            s
        }
        Err(e) => format!("(cannot run {cmd}: {e})\n"),
    }
}

fn file_or_note(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(t) => format!("# {}\n{t}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            format!("(no file at {})\n", path.display())
        }
        Err(e) => format!("(cannot read {}: {e})\n", path.display()),
    }
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

fn safe_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Writes owner-only, refusing to replace a file; under sudo, the file is
/// handed to the user who ran sudo, so they can read and attach it.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    if let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) {
        let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_every_section_owner_only_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.toml");
        std::fs::write(&policy, "[cut]\nsocket_families = [38]\n").unwrap();
        let out = dir.path().join("r.txt");
        let opts = Options {
            out: Some(out.clone()),
            since: "-1h".into(),
            with_learned: false,
            policy,
            learned: dir.path().join("learned.toml"),
            env: dir.path().join("missing.env"),
            status: Err("not running".into()),
        };
        let w = write(&opts).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        for s in [
            "===== host =====",
            "===== status =====",
            "===== posture =====",
            "===== policy =====",
            "socket_families = [38]",
            "(no file at",
            "Read it before sending it.",
        ] {
            assert!(text.contains(s), "{s}");
        }
        assert!(!text.contains("===== candidate policy"), "only when asked");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(w.sections.iter().any(|(n, _)| n == "posture"));
        assert!(write(&opts).is_err(), "an existing file is never replaced");
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(safe_name("vps 73827/x"), "vps_73827_x");
    }
}
