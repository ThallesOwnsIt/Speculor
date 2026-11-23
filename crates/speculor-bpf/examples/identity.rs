//! Lab check for ADR 0004: the identity facts the kernel reports must match
//! what userspace computes.
//!
//! - executable key: (stat device, inode, generation), kernel vs userspace;
//! - effective uid of a child dropped to 65534 with `setpriv`;
//! - cgroup v2 id of a child moved into a test cgroup.
//!
//! Run as root. `docs/research/identity_kernel_check.sh` copies this binary
//! to btrfs (two subvolumes), ext4 and tmpfs inside a VM and runs it from
//! each copy. Only canary events are used; no rule is ever set.

use std::net::UdpSocket;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use speculor_bpf::guard::{EventKind, Guard, GuardEvent, Hook, kernel_dev_to_user, select_tiers};
use speculor_bpf::identity::{self, KeyError};

const NOBODY: u32 = 65534;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const TEST_CGROUP: &str = "/sys/fs/cgroup/speculor-identity-test";

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--child") {
        // Passes through socket_create once, then exits.
        let _ = UdpSocket::bind(("127.0.0.1", 0));
        return ExitCode::SUCCESS;
    }
    let exe = match std::fs::read_link("/proc/self/exe") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("identity: cannot resolve own executable: {e}");
            return ExitCode::from(2);
        }
    };
    let selection = select_tiers(&[Hook::SocketCreate]);
    let mut guard = match Guard::load(&selection.chosen) {
        Ok(g) if !selection.chosen.is_empty() => g,
        Ok(_) => {
            eprintln!("identity: socket_create works at no tier here");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("identity: cannot load guard (run as root): {e:#}");
            return ExitCode::from(2);
        }
    };
    let me = std::process::id();
    if let Err(e) = guard.arm_canary(me) {
        eprintln!("identity: cannot arm canary: {e:#}");
        return ExitCode::from(2);
    }

    println!("exe {}", exe.display());
    check_exe_key(&mut guard, &exe, me);
    check_euid(&mut guard, &exe);
    check_cgroup(&mut guard, &exe);

    let _ = guard.disarm_canary();
    ExitCode::SUCCESS
}

fn line(name: &str, verdict: &str, detail: &str) {
    let dots = ".".repeat(46usize.saturating_sub(name.len()));
    println!("  {name} {dots} {verdict}");
    if !detail.is_empty() {
        println!("    {detail}");
    }
}

/// Waits for a socket_create canary event from `tgid`.
fn canary_from(guard: &mut Guard, tgid: u32) -> Option<GuardEvent> {
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        let found = guard
            .poll_events(Duration::from_millis(50))
            .unwrap_or_default()
            .into_iter()
            .find(|e| {
                e.kind == EventKind::Canary && e.hook == Hook::SocketCreate && e.tgid == tgid
            });
        if found.is_some() {
            return found;
        }
    }
    None
}

fn check_exe_key(guard: &mut Guard, exe: &Path, me: u32) {
    let _ = UdpSocket::bind(("127.0.0.1", 0));
    let Some(event) = canary_from(guard, me) else {
        line("executable key", "FAIL", "no canary event");
        return;
    };
    let fs = identity::fs_name(event.fs_magic);
    println!(
        "  kernel: fs {fs} · stat dev {} · superblock dev {:#x} · ino {} · gen {}",
        if event.exe_stat_dev == 0 {
            "unknown".to_string()
        } else {
            format!("{:#x}", kernel_dev_to_user(event.exe_stat_dev))
        },
        kernel_dev_to_user(event.exe_dev),
        event.exe_ino,
        event.exe_gen
    );
    match (event.exe_key(), identity::key_of(exe)) {
        (Some(kernel), Ok(user)) => {
            println!("  user:   {user}");
            line(
                "executable key: kernel equals userspace",
                if kernel == user { "PASS" } else { "FAIL" },
                &format!("kernel {kernel}"),
            );
        }
        (None, Err(KeyError::NotEligible { fs, .. })) => line(
            "executable key: not eligible on both sides",
            "PASS",
            &format!("{fs}: never matched by executable (ADR 0004)"),
        ),
        (kernel, user) => line(
            "executable key: eligibility agrees",
            "FAIL",
            &format!("kernel {kernel:?} · userspace {user:?}"),
        ),
    }
}

fn check_euid(guard: &mut Guard, exe: &Path) {
    let child = Command::new("setpriv")
        .args([
            &format!("--reuid={NOBODY}"),
            &format!("--regid={NOBODY}"),
            "--clear-groups",
        ])
        .arg(exe)
        .arg("--child")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        line(
            "euid of a child dropped to 65534",
            "skip",
            "setpriv not available",
        );
        return;
    };
    let pid = child.id();
    let event = canary_from(guard, pid);
    let _ = child.wait();
    match event {
        Some(e) => line(
            "euid of a child dropped to 65534",
            if e.euid == NOBODY { "PASS" } else { "FAIL" },
            &format!("kernel euid {}", e.euid),
        ),
        None => line(
            "euid of a child dropped to 65534",
            "FAIL",
            "no canary event",
        ),
    }
}

fn check_cgroup(guard: &mut Guard, exe: &Path) {
    if !Path::new(CGROUP_ROOT).join("cgroup.controllers").exists() {
        line(
            "cgroup id of a child in a test cgroup",
            "skip",
            "cgroup v2 not mounted",
        );
        return;
    }
    let dir = PathBuf::from(TEST_CGROUP);
    let _ = std::fs::create_dir(&dir);
    let Ok(meta) = std::fs::metadata(&dir) else {
        line(
            "cgroup id of a child in a test cgroup",
            "skip",
            "cannot create test cgroup",
        );
        return;
    };
    let script = format!("echo $$ > {TEST_CGROUP}/cgroup.procs && exec \"$0\" --child");
    let child = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .arg(exe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        line(
            "cgroup id of a child in a test cgroup",
            "FAIL",
            "cannot spawn child",
        );
        return;
    };
    let pid = child.id();
    let event = canary_from(guard, pid);
    let _ = child.wait();
    let _ = std::fs::remove_dir(&dir);
    match event {
        Some(e) => line(
            "cgroup id of a child in a test cgroup",
            if e.cgroup_id == meta.ino() {
                "PASS"
            } else {
                "FAIL"
            },
            &format!("kernel {} · cgroupfs inode {}", e.cgroup_id, meta.ino()),
        ),
        None => line(
            "cgroup id of a child in a test cgroup",
            "FAIL",
            "no canary event",
        ),
    }
}
