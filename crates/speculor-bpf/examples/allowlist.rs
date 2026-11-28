//! Lab check for allow rules (ADR 0004). Run as root, inside a VM.
//!
//! The binary copies itself twice onto an eligible filesystem (same content,
//! two inodes), denies AF_ALG sockets and user namespaces for its own
//! children, and allows them only for one copy with a given user or service.
//! Each case runs a child that tries the operation and reports the outcome.
//!
//! Usage: allowlist <work directory on ext4 or btrfs>
//! Child modes (used by this lab and by `scripts/vm-learn.sh` and
//! `scripts/vm-userns.sh`): `--child-alg`, `--child-userns`,
//! `--child-socket <family> [type] [protocol]`,
//! `--child-userns-socket <family> [type] [protocol]`,
//! `--child-alg-bind <type> <name>`.
//! `scripts/vm-allowlist.sh` prepares the filesystems and runs it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use speculor_bpf::allowlist::{AllowSpec, Resolver, Service};
use speculor_bpf::guard::{AF_ALG, Action, AllowRule, EventKind, Guard, Hook, select_tiers};
use speculor_bpf::identity::{self, ExeKey, KeyError};
use speculor_bpf::watch::Watcher;

const NOBODY: u32 = 65534;
const SOCK_SEQPACKET: i32 = 5;
const TEST_CGROUP: &str = "/sys/fs/cgroup/speculor-allowlist-test";

/// Child exit codes.
const OK: i32 = 0;
const DENIED: i32 = 1;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--child-alg") => child_alg(),
        Some("--child-userns") => child_userns(),
        Some("--child-alg-on") => child_alg_on(args.get(2).map(Path::new)),
        Some("--child-socket") => child_socket(
            args.get(2).and_then(|f| f.parse().ok()),
            args.get(3).and_then(|t| t.parse().ok()).unwrap_or(2),
            args.get(4).and_then(|p| p.parse().ok()),
        ),
        Some("--child-userns-socket") => child_userns_socket(
            args.get(2).and_then(|f| f.parse().ok()),
            args.get(3).and_then(|t| t.parse().ok()).unwrap_or(2),
            args.get(4).and_then(|p| p.parse().ok()),
        ),
        Some("--child-alg-bind") => child_alg_bind(
            args.get(2).map_or("", String::as_str),
            args.get(3).map_or("", String::as_str),
        ),
        Some(dir) => run(Path::new(dir)),
        None => {
            eprintln!("usage: allowlist <work directory on ext4 or btrfs>");
            ExitCode::from(2)
        }
    }
}

fn child_alg() -> ExitCode {
    match Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    ) {
        Ok(_) => ExitCode::from(OK as u8),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        Err(_) => ExitCode::from(2),
    }
}

/// Asks for a socket of any family, type (default SOCK_DGRAM) and protocol,
/// e.g. family 19 (the kernel requests module `net-pf-19`) or 2 1 132
/// (SCTP over IPv4). Exit 0 if created, 1 if denied, 2 otherwise.
fn child_socket(family: Option<i32>, kind: i32, protocol: Option<i32>) -> ExitCode {
    let Some(family) = family else {
        return ExitCode::from(2);
    };
    match Socket::new(
        Domain::from(family),
        Type::from(kind),
        protocol.map(Protocol::from),
    ) {
        Ok(_) => ExitCode::from(OK as u8),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        Err(_) => ExitCode::from(2),
    }
}

/// Enters a new user and network namespace, as an unprivileged exploit does
/// to gain CAP_NET_ADMIN there, then asks for a socket like `--child-socket`
/// (e.g. 16 3 12: netlink, NETLINK_NETFILTER, which configures nf_tables).
/// Exit 0 if created, 1 if the socket was denied, 3 if the namespaces could
/// not be created (EPERM: user namespace creation cut), 2 otherwise.
#[allow(unsafe_code)]
fn child_userns_socket(family: Option<i32>, kind: i32, protocol: Option<i32>) -> ExitCode {
    // SAFETY: unshare takes a flag word and touches no memory of ours. This
    // process is single-threaded, as CLONE_NEWUSER requires.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EPERM) => ExitCode::from(3),
            _ => ExitCode::from(2),
        };
    }
    child_socket(family, kind, protocol)
}

/// Binds an AF_ALG socket to `name` of `kind` ("aead", "skcipher"), which
/// makes the kernel look the algorithm up and, for a template that is not
/// loaded, probe it from a kernel thread (`cryptomgr_probe`). Exit 0 if the
/// bind worked, 1 if denied, 2 otherwise.
#[allow(unsafe_code)]
fn child_alg_bind(kind: &str, name: &str) -> ExitCode {
    let Ok(sock) = Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    ) else {
        return ExitCode::from(DENIED as u8);
    };
    // SAFETY: sockaddr_alg is plain data; all-zero is a valid value.
    let mut sa: libc::sockaddr_alg = unsafe { std::mem::zeroed() };
    sa.salg_family = AF_ALG as libc::sa_family_t;
    if kind.len() >= sa.salg_type.len() || name.len() >= sa.salg_name.len() {
        return ExitCode::from(2);
    }
    sa.salg_type[..kind.len()].copy_from_slice(kind.as_bytes());
    sa.salg_name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: the descriptor is open and `sa` is a valid sockaddr_alg of
    // the length given.
    let rc = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&sock),
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_alg>() as libc::socklen_t,
        )
    };
    let err = std::io::Error::last_os_error();
    if rc == 0 {
        ExitCode::from(OK as u8)
    } else if err.raw_os_error() == Some(libc::EPERM) {
        ExitCode::from(DENIED as u8)
    } else {
        eprintln!("bind {kind} {name}: {err}");
        ExitCode::from(2)
    }
}

/// Waits (up to 20 s) for `go` to exist, then tries the socket: stands for
/// a daemon that keeps running the old file across an upgrade.
fn child_alg_on(go: Option<&Path>) -> ExitCode {
    let Some(go) = go else {
        return ExitCode::from(2);
    };
    for _ in 0..400 {
        if go.exists() {
            return child_alg();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ExitCode::from(3)
}

#[allow(unsafe_code)]
fn child_userns() -> ExitCode {
    // SAFETY: unshare takes a flag word and touches no memory of ours. This
    // process is single-threaded, as CLONE_NEWUSER requires.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    if rc == 0 {
        return ExitCode::from(OK as u8);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        _ => ExitCode::from(2),
    }
}

struct Lab {
    guard: Guard,
    failed: usize,
}

impl Lab {
    fn line(&mut self, name: &str, ok: bool, detail: &str) {
        let dots = ".".repeat(56usize.saturating_sub(name.len()));
        println!("  {name} {dots} {}", if ok { "PASS" } else { "FAIL" });
        if !detail.is_empty() {
            println!("    {detail}");
        }
        if !ok {
            self.failed += 1;
        }
    }

    /// Runs `cmd` (a child of this process), expects `want` as its exit
    /// code, and checks the decision event agrees.
    fn case(&mut self, name: &str, mut cmd: Command, hook: Hook, want: i32) {
        let child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        let Ok(mut child) = child else {
            self.line(name, false, "cannot spawn child");
            return;
        };
        let pid = child.id();
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let events = self
            .guard
            .poll_events(Duration::from_millis(300))
            .unwrap_or_default();
        let event = events
            .iter()
            .find(|e| e.kind == EventKind::Decision && e.hook == hook && e.tgid == pid);
        let event_ok = match (want, event) {
            (OK, Some(e)) => e.allowed && !e.denied,
            (DENIED, Some(e)) => e.denied && !e.allowed,
            _ => false,
        };
        let outcome = |c: i32| match c {
            OK => "allowed",
            DENIED => "denied (EPERM)",
            _ => "error",
        };
        let detail = format!(
            "child {}, event {}",
            outcome(code),
            match event {
                Some(e) if e.allowed => "allowed by rule",
                Some(e) if e.denied => "denied",
                Some(_) => "audit only",
                None => "missing",
            }
        );
        self.line(name, code == want && event_ok, &detail);
    }
}

fn as_nobody(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new("setpriv");
    c.args([
        format!("--reuid={NOBODY}"),
        format!("--regid={NOBODY}"),
        "--clear-groups".into(),
    ])
    .arg(exe)
    .arg(mode);
    c
}

fn as_root(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new(exe);
    c.arg(mode);
    c
}

fn in_cgroup(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new("sh");
    c.arg("-c")
        .arg(format!(
            "echo $$ > {TEST_CGROUP}/cgroup.procs && exec \"$0\" {mode}"
        ))
        .arg(exe);
    c
}

fn rule(hook: Hook, exe: ExeKey) -> AllowRule {
    AllowRule {
        hook,
        family: (hook == Hook::SocketCreate).then_some(AF_ALG),
        protocol: None,
        module: None,
        exe: Some(exe),
        cgroup_id: None,
        euid: None,
    }
}

fn copy_self(to: &Path) -> std::io::Result<()> {
    let me = std::fs::read_link("/proc/self/exe")?;
    let tmp = to.with_extension("new");
    std::fs::copy(&me, &tmp)?;
    std::fs::rename(&tmp, to)
}

fn run(work: &Path) -> ExitCode {
    let selection = select_tiers(&[Hook::SocketCreate, Hook::UsernsCreate]);
    let Some(_) = selection.tier_of(Hook::SocketCreate) else {
        eprintln!("allowlist: socket_create works at no tier here (run as root?)");
        return ExitCode::from(2);
    };
    let userns = selection.tier_of(Hook::UsernsCreate).is_some();
    let guard = match Guard::load(&selection.chosen) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("allowlist: cannot load guard: {e:#}");
            return ExitCode::from(2);
        }
    };
    let mut lab = Lab { guard, failed: 0 };
    let me = std::process::id();
    let _ = lab.guard.set_target_tgid(me);

    let allowed: PathBuf = work.join("allowed");
    let other: PathBuf = work.join("other");
    if let Err(e) = copy_self(&allowed).and_then(|()| copy_self(&other)) {
        eprintln!("allowlist: cannot copy self into {}: {e}", work.display());
        return ExitCode::from(2);
    }
    let (key_a, key_b) = match (
        identity::resolve_trusted(&allowed),
        identity::resolve_trusted(&other),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            eprintln!("allowlist: cannot resolve keys: {a:?} / {b:?}");
            return ExitCode::from(2);
        }
    };
    println!(
        "work {} · tiers {:?}\n  allowed copy: {key_a}\n  other copy:   {key_b}",
        work.display(),
        selection.chosen
    );

    let _ = lab.guard.set_socket_family(AF_ALG, Action::Deny);
    if userns {
        let _ = lab.guard.set_userns(Action::Deny);
    }

    // What + who.
    let mut rules = vec![AllowRule {
        euid: Some(NOBODY),
        ..rule(Hook::SocketCreate, key_a)
    }];
    if userns {
        rules.push(AllowRule {
            euid: Some(NOBODY),
            ..rule(Hook::UsernsCreate, key_a)
        });
    }
    if let Err(e) = lab.guard.set_allow_rules(&rules) {
        eprintln!("allowlist: cannot set rules: {e:#}");
        return ExitCode::from(2);
    }
    println!("\nrules: allowed copy + uid {NOBODY}");
    lab.case(
        "AF_ALG: allowed copy, allowed user",
        as_nobody(&allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    lab.case(
        "AF_ALG: allowed copy, other user (root)",
        as_root(&allowed, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    lab.case(
        "AF_ALG: other copy (same bytes), allowed user",
        as_nobody(&other, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    if userns {
        lab.case(
            "userns: allowed copy, allowed user",
            as_nobody(&allowed, "--child-userns"),
            Hook::UsernsCreate,
            OK,
        );
        lab.case(
            "userns: allowed copy, other user (root)",
            as_root(&allowed, "--child-userns"),
            Hook::UsernsCreate,
            DENIED,
        );
        lab.case(
            "userns: other copy (same bytes), allowed user",
            as_nobody(&other, "--child-userns"),
            Hook::UsernsCreate,
            DENIED,
        );
    } else {
        println!("  userns cases skipped: userns_create works at no tier on this kernel");
    }

    // What + where.
    let _ = std::fs::create_dir(TEST_CGROUP);
    match identity::cgroup_id(Path::new(TEST_CGROUP)) {
        Ok(cg) => {
            let rules = [AllowRule {
                cgroup_id: Some(cg),
                ..rule(Hook::SocketCreate, key_a)
            }];
            let set = lab.guard.set_allow_rules(&rules);
            println!("\nrules: allowed copy + test cgroup {cg}");
            lab.line("rule with executable and service accepted", set.is_ok(), "");
            lab.case(
                "AF_ALG: allowed copy inside the service",
                in_cgroup(&allowed, "--child-alg"),
                Hook::SocketCreate,
                OK,
            );
            lab.case(
                "AF_ALG: allowed copy outside the service",
                as_root(&allowed, "--child-alg"),
                Hook::SocketCreate,
                DENIED,
            );
        }
        Err(e) => println!("  cgroup cases skipped: {e}"),
    }
    let _ = std::fs::remove_dir(TEST_CGROUP);

    // Validation.
    println!("\nvalidation");
    let exe_only = lab
        .guard
        .set_allow_rules(&[rule(Hook::SocketCreate, key_a)]);
    lab.line(
        "rule with the executable alone is refused",
        exe_only
            .as_ref()
            .is_err_and(|e| e.to_string().contains("ADR 0004")),
        &exe_only.err().map(|e| e.to_string()).unwrap_or_default(),
    );

    automatic(&mut lab, work, &allowed, key_a);

    // Untrusted location.
    println!("\ntrust");
    let open_dir = work.join("world-writable");
    let _ = std::fs::create_dir(&open_dir);
    let _ = Command::new("chmod").arg("0777").arg(&open_dir).status();
    let planted = open_dir.join("tool");
    let refused = copy_self(&planted).is_ok()
        && matches!(
            identity::resolve_trusted(&planted),
            Err(KeyError::Untrusted(_))
        );
    lab.line(
        "a copy in a world-writable directory is untrusted",
        refused,
        "",
    );

    let _ = lab.guard.set_allow_rules(&[]);
    println!(
        "\nSummary: {}",
        if lab.failed == 0 {
            "all checks passed".to_string()
        } else {
            format!("{} check(s) failed", lab.failed)
        }
    );
    ExitCode::SUCCESS
}

/// Upgrades and restarts handled by the resolver and the watcher, with no
/// manual step: what the daemon will do.
fn automatic(lab: &mut Lab, work: &Path, allowed: &Path, old_key: ExeKey) {
    println!("\nautomatic re-resolution (resolver + watcher)");
    let _ = std::fs::create_dir(TEST_CGROUP);
    let specs = vec![
        AllowSpec {
            hook: Hook::SocketCreate,
            family: Some(AF_ALG),
            protocol: None,
            module: None,
            exe: Some(allowed.to_path_buf()),
            service: None,
            euid: Some(NOBODY),
        },
        AllowSpec {
            hook: Hook::SocketCreate,
            family: Some(AF_ALG),
            protocol: None,
            module: None,
            exe: Some(allowed.to_path_buf()),
            service: Some(Service::Cgroup(TEST_CGROUP.into())),
            euid: None,
        },
    ];
    let (mut resolver, watcher) = match (Resolver::new(specs), Watcher::new()) {
        (Ok(r), Ok(w)) => (r, w),
        (r, w) => {
            lab.line(
                "set up resolver and watcher",
                false,
                &format!("{r:?} / {w:?}"),
            );
            return;
        }
    };
    let apply = |lab: &mut Lab, resolver: &mut Resolver| {
        let res = resolver.resolve();
        let set = lab.guard.set_allow_rules(&res.rules);
        for dir in resolver.watch_dirs() {
            let _ = watcher.watch(&dir);
        }
        (res, set.is_ok())
    };
    let (res, set) = apply(lab, &mut resolver);
    lab.line(
        "initial resolution: 2 rules, no problems",
        set && res.rules.len() == 2 && res.problems.is_empty(),
        &format!("{} rules, problems {:?}", res.rules.len(), res.problems),
    );

    // A daemon that started before the upgrade keeps running the old inode.
    let go = work.join("go");
    let _ = std::fs::remove_file(&go);
    let old_daemon = {
        let mut c = as_nobody(allowed, "--child-alg-on");
        c.arg(&go).stdout(Stdio::null()).stderr(Stdio::null());
        c.spawn()
    };
    std::thread::sleep(Duration::from_millis(200));

    // Upgrade: rename a new inode over the path, as package managers do.
    if copy_self(allowed).is_err() {
        lab.line("replace the allowed file", false, "copy failed");
        return;
    }
    lab.case(
        "AF_ALG: new file before re-resolution (stale key)",
        as_nobody(allowed, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    let woke = watcher.wait(Duration::from_secs(2)).unwrap_or(false);
    lab.line("watcher noticed the upgrade", woke, "");
    let (res, _) = apply(lab, &mut resolver);
    let new_key = identity::resolve_trusted(allowed).ok();
    lab.line(
        "old key kept while a process still runs it",
        res.retained.iter().any(|(_, k)| *k == old_key) && new_key != Some(old_key),
        &format!(
            "now {}, retained {:?}",
            new_key.map(|k| k.to_string()).unwrap_or_default(),
            res.retained
                .iter()
                .map(|(i, k)| format!("spec {i}: {k}"))
                .collect::<Vec<_>>()
        ),
    );
    lab.case(
        "AF_ALG: new file after automatic re-resolution",
        as_nobody(allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    let _ = std::fs::write(&go, b"");
    let old_code = old_daemon
        .ok()
        .and_then(|mut c| c.wait().ok())
        .and_then(|s| s.code());
    let _ = lab.guard.poll_events(Duration::from_millis(200));
    lab.line(
        "AF_ALG: process running the old file still allowed",
        old_code == Some(OK),
        &format!("child exit {old_code:?}"),
    );
    let (res, _) = apply(lab, &mut resolver);
    lab.line(
        "old key dropped once no process runs it",
        res.retained.is_empty() && res.rules.len() == 2,
        &format!("{} rules, retained {}", res.rules.len(), res.retained.len()),
    );

    // Restart: the service's cgroup is removed and created again.
    let old_cg = identity::cgroup_id(Path::new(TEST_CGROUP)).ok();
    let _ = watcher.wait(Duration::from_millis(50));
    let restarted =
        std::fs::remove_dir(TEST_CGROUP).is_ok() && std::fs::create_dir(TEST_CGROUP).is_ok();
    let new_cg = identity::cgroup_id(Path::new(TEST_CGROUP)).ok();
    lab.line(
        "service restart gives a new cgroup id",
        restarted && old_cg.is_some() && new_cg != old_cg,
        &format!("{old_cg:?} -> {new_cg:?}"),
    );
    let woke = watcher.wait(Duration::from_secs(2)).unwrap_or(false);
    lab.line("watcher noticed the restart", woke, "");
    let (res, _) = apply(lab, &mut resolver);
    lab.line(
        "rule follows the new cgroup",
        res.rules
            .iter()
            .any(|r| r.cgroup_id.is_some() && r.cgroup_id == new_cg),
        "",
    );
    lab.case(
        "AF_ALG: allowed file in the restarted service",
        in_cgroup(allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    let _ = std::fs::remove_dir(TEST_CGROUP);
}
