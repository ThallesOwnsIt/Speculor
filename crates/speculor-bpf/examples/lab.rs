//! Lab experiment: does the `socket_create` guard work at T1 and at T1b on
//! this kernel?
//!
//! Build as a regular user, run as root:
//!
//! ```sh
//! cargo build -p speculor-bpf --example lab
//! sudo ./target/debug/examples/lab
//! ```
//!
//! Safety: rules only ever apply to this process (target tgid), they are set
//! after attaching, and every program is detached when the guard is dropped
//! or the process exits. Nothing is pinned.

use std::os::unix::fs::MetadataExt;
use std::process::ExitCode;
use std::time::Duration;

use socket2::{Domain, Socket, Type};
use speculor_bpf::socket::{AF_ALG, Action, Attach, SocketEvent, SocketGuard, kernel_dev_to_user};

const EPERM: i32 = 1;
const SOCK_SEQPACKET: i32 = 5;
const WAIT: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Works,
    AttachedButSilent,
    Partial,
    LoadFailed,
}

fn main() -> ExitCode {
    let release = read_trimmed("/proc/sys/kernel/osrelease");
    let lsms = read_trimmed("/sys/kernel/security/lsm");
    println!("Speculor lab · socket_create guard");
    println!("kernel {release} · active LSMs: {lsms}\n");

    if effective_uid() != Some(0) {
        eprintln!("lab: must run as root (loading BPF programs needs privileges)");
        return ExitCode::from(2);
    }

    let mut outcomes = Vec::new();
    for attach in [Attach::Lsm, Attach::FmodRet] {
        let outcome = run(attach);
        outcomes.push((attach, outcome));
        println!();
    }

    println!("Summary");
    for (attach, outcome) in &outcomes {
        let text = match outcome {
            Outcome::Works => "works: audits and denies at the hook",
            Outcome::AttachedButSilent => {
                "attached but never fired (is `bpf` in the active LSM list?)"
            }
            Outcome::Partial => "partially works: see the failed checks above",
            Outcome::LoadFailed => "could not load or attach on this kernel",
        };
        println!("  {:<4} {:<34} {text}", attach.tier(), attach.section());
    }
    ExitCode::SUCCESS
}

fn run(attach: Attach) -> Outcome {
    println!("[{} · {}]", attach.tier(), attach.section());
    let guard = match SocketGuard::load(attach) {
        Ok(g) => {
            println!("  load and attach ................................ ok");
            g
        }
        Err(e) => {
            println!("  load and attach ................................ FAILED");
            println!("    {e:#}");
            return Outcome::LoadFailed;
        }
    };
    let me = std::process::id();
    let mut failed = 0;
    let mut check = |name: &str, ok: bool, detail: String| {
        let mark = if ok { "PASS" } else { "FAIL" };
        let dots = ".".repeat(48usize.saturating_sub(name.len()));
        println!("  {name} {dots} {mark}");
        if !detail.is_empty() {
            println!("    {detail}");
        }
        if !ok {
            failed += 1;
        }
    };

    // Scope first, rules second: nothing outside this process is ever affected.
    if let Err(e) = guard.set_target_tgid(me) {
        println!("  cannot set target: {e:#}");
        return Outcome::Partial;
    }

    // 1. Audit: the socket is created and the decision is reported.
    let _ = guard.set_family(AF_ALG, Action::Audit);
    let created = alg_socket();
    let events = guard.poll_events(WAIT).unwrap_or_default();
    let audited = events
        .iter()
        .find(|e| e.family == AF_ALG as i32 && e.tgid == me && !e.denied);
    check(
        "audit: AF_ALG allowed and reported",
        created.is_ok() && audited.is_some(),
        if audited.is_none() {
            "no event received".into()
        } else {
            String::new()
        },
    );
    let fired = audited.is_some();
    if let Some(e) = audited {
        check_identity(&mut check, e);
    }

    // 2. Deny: creation fails with EPERM, before the module would load.
    let _ = guard.set_family(AF_ALG, Action::Deny);
    let denied = alg_socket();
    let events = guard.poll_events(WAIT).unwrap_or_default();
    let refused = matches!(&denied, Err(e) if e.raw_os_error() == Some(EPERM));
    check(
        "deny: AF_ALG refused with EPERM",
        refused && events.iter().any(|e| e.denied),
        match &denied {
            Ok(_) => "socket was created".into(),
            Err(e) if !refused => format!("unexpected error: {e}"),
            Err(_) => String::new(),
        },
    );

    // 3. Other families are untouched.
    check(
        "scope: AF_INET still allowed",
        Socket::new(Domain::IPV4, Type::DGRAM, None).is_ok(),
        String::new(),
    );

    // 4. Rules aimed at another process do not touch this one.
    let _ = guard.set_target_tgid(1);
    check(
        "scope: rule aimed at another process ignored",
        alg_socket().is_ok(),
        String::new(),
    );

    match guard.dropped() {
        Ok(0) => {}
        Ok(n) => println!("  note: {n} event(s) dropped"),
        Err(e) => println!("  note: cannot read drop counter: {e:#}"),
    }

    // 5. Detach restores normal behaviour.
    drop(guard);
    check(
        "detach: AF_ALG allowed again after unload",
        alg_socket().is_ok(),
        String::new(),
    );

    // A program that never fired makes the scope checks pass trivially, so
    // "never fired" wins over any pass count.
    if !fired {
        Outcome::AttachedButSilent
    } else if failed == 0 {
        Outcome::Works
    } else {
        Outcome::Partial
    }
}

/// The executable identity seen by the kernel must match this binary.
fn check_identity(check: &mut impl FnMut(&str, bool, String), e: &SocketEvent) {
    match std::fs::metadata("/proc/self/exe") {
        Ok(meta) => {
            let user_dev = kernel_dev_to_user(e.exe_dev);
            check(
                "identity: executable inode matches",
                e.exe_ino == meta.ino(),
                format!(
                    "kernel ino {} dev {:#x} · stat ino {} dev {:#x}{}",
                    e.exe_ino,
                    user_dev,
                    meta.ino(),
                    meta.dev(),
                    if user_dev == meta.dev() {
                        ""
                    } else {
                        "\n    device differs: the filesystem reports a per-subvolume device to stat \
                         (btrfs), so (device, inode) is not a safe identity here; see ADR 0003"
                    }
                ),
            );
        }
        Err(err) => check("identity: executable inode matches", false, err.to_string()),
    }
}

fn alg_socket() -> std::io::Result<Socket> {
    Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    )
}

fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn effective_uid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}
