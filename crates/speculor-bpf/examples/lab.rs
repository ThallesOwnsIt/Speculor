//! Lab experiment for the guard engine.
//!
//! Part 1 forces every hook at every tier and checks that it audits, denies
//! and respects its scope. Part 2 runs the engine's own tier selection
//! (canary self-test) and loads the resulting combined guard.
//!
//! Build as a regular user, run as root:
//!
//! ```sh
//! cargo build -p speculor-bpf --example lab
//! sudo ./target/debug/examples/lab
//! ```
//!
//! Safety: rules apply only to this process and its direct children (the
//! `unshare` helper), they are set after attaching, and everything is
//! detached when a guard is dropped or the process exits. Nothing is pinned.
//! To prove a module request was really blocked, the lab loads a harmless TCP
//! congestion-control module once and unloads it again.

use std::os::unix::fs::MetadataExt;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use speculor_bpf::guard::{
    AF_ALG, AF_ECONET, Action, AllowRule, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook,
    LoadPolicy, REASON_BLOCKED, REASON_UNTRUSTED, SelfTest, Tier, hook_in_kernel,
    kernel_dev_to_user, kernel_target, select_tiers,
};

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const SOCK_SEQPACKET: i32 = 5;
const WAIT: Duration = Duration::from_millis(300);
/// No process can have this tgid (pid_max is at most 2^22), so a rule aimed
/// at it affects nobody. PID 1 would be wrong: the scope includes direct
/// children, and almost every service is a child of PID 1.
const NOBODY_TGID: u32 = 0x7fff_fff0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    NotInKernel,
    LoadFailed,
    Silent,
    Inconclusive,
    Partial,
    Works,
}

impl Outcome {
    fn text(self) -> &'static str {
        match self {
            Outcome::NotInKernel => "not in this kernel",
            Outcome::LoadFailed => "load or attach failed",
            Outcome::Silent => "attached but never fired",
            Outcome::Inconclusive => "inconclusive (canary trigger failed)",
            Outcome::Partial => "partially works: see failed checks",
            Outcome::Works => "works: audits and denies",
        }
    }
}

struct Checks {
    failed: usize,
}

impl Checks {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let mark = if ok { "PASS" } else { "FAIL" };
        let dots = ".".repeat(52usize.saturating_sub(name.len()));
        println!("  {name} {dots} {mark}");
        let detail = detail.into();
        if !detail.is_empty() {
            println!("    {detail}");
        }
        if !ok {
            self.failed += 1;
        }
    }

    fn skip(&self, name: &str, why: &str) {
        let dots = ".".repeat(52usize.saturating_sub(name.len()));
        println!("  {name} {dots} skip");
        println!("    {why}");
    }
}

fn main() -> ExitCode {
    println!("Speculor lab · guard engine");
    println!(
        "kernel {} · active LSMs: {}\n",
        read_trimmed("/proc/sys/kernel/osrelease"),
        read_trimmed("/sys/kernel/security/lsm")
    );
    if effective_uid() != Some(0) {
        eprintln!("lab: must run as root (loading BPF programs needs privileges)");
        return ExitCode::from(2);
    }

    println!("PART 1 · every hook at every tier\n");
    let btf = libbpf_rs::btf::Btf::from_vmlinux().ok();
    let mut matrix = Vec::new();
    for hook in Hook::ALL {
        for tier in [Tier::T1, Tier::T1b] {
            println!(
                "[{} · {} · {}]",
                hook.name(),
                tier.label(),
                hook.section(tier)
            );
            let outcome = run_forced(hook, tier, btf.as_ref());
            matrix.push((hook, tier, outcome));
            println!();
        }
    }

    println!("PART 2 · engine tier selection (canary self-test)\n");
    let selection = select_tiers(&Hook::ALL);
    for hook in Hook::ALL {
        let trail: Vec<String> = selection
            .probes
            .iter()
            .filter(|(h, _, _)| *h == hook)
            .map(|(_, t, o)| format!("{}: {}", t.label(), o.summary()))
            .collect();
        let chosen = selection.tier_of(hook).map(Tier::label).unwrap_or("none");
        println!("  {:<22} {:<5} ({})", hook.name(), chosen, trail.join("; "));
    }
    let mut checks = Checks { failed: 0 };
    match Guard::load(&selection.chosen) {
        Ok(mut guard) => {
            for (hook, _) in &selection.chosen {
                let result = guard.self_test(*hook, CANARY_TIMEOUT);
                checks.check(
                    &format!("combined guard: {} self-test", hook.name()),
                    result == SelfTest::Fired,
                    if result == SelfTest::Fired {
                        String::new()
                    } else {
                        format!("{result:?}")
                    },
                );
            }
        }
        Err(e) => checks.check("combined guard loads", false, format!("{e:#}")),
    }

    println!("\nSummary");
    for (hook, tier, outcome) in &matrix {
        println!(
            "  {:<22} {:<4} {}",
            hook.name(),
            tier.label(),
            outcome.text()
        );
    }
    let chosen: Vec<String> = selection
        .chosen
        .iter()
        .map(|(h, t)| format!("{}={}", h.name(), t.label()))
        .collect();
    println!(
        "  engine selection: {}",
        if chosen.is_empty() {
            "no hook usable".into()
        } else {
            chosen.join(", ")
        }
    );
    ExitCode::SUCCESS
}

fn run_forced(hook: Hook, tier: Tier, btf: Option<&libbpf_rs::btf::Btf<'_>>) -> Outcome {
    let mut c = Checks { failed: 0 };
    if btf.is_some_and(|btf| !hook_in_kernel(btf, hook, tier)) {
        c.skip(
            "attach target present in kernel BTF",
            hook.attach_target(tier),
        );
        return Outcome::NotInKernel;
    }
    if let Some(target) = btf.and_then(|btf| kernel_target(btf, hook, tier)) {
        println!("  attaches to {target}");
    }
    let mut guard = match Guard::load(&[(hook, tier)]) {
        Ok(g) => {
            c.check("load and attach", true, "");
            g
        }
        Err(e) => {
            c.check("load and attach", false, format!("{e:#}"));
            return Outcome::LoadFailed;
        }
    };

    match guard.self_test(hook, CANARY_TIMEOUT) {
        SelfTest::Fired => c.check("self-test: canary reported by the hook", true, ""),
        SelfTest::Silent => {
            c.check(
                "self-test: canary reported by the hook",
                false,
                "no canary event",
            );
            c.skip("remaining checks", "the hook never runs at this tier");
            return Outcome::Silent;
        }
        SelfTest::TriggerFailed(why) => {
            c.skip("self-test: canary reported by the hook", &why);
            return Outcome::Inconclusive;
        }
        other => {
            c.check(
                "self-test: canary reported by the hook",
                false,
                format!("{other:?}"),
            );
            return Outcome::LoadFailed;
        }
    }

    let me = std::process::id();
    if let Err(e) = guard.set_target_tgid(me) {
        c.check("scope rules to this process", false, format!("{e:#}"));
        return Outcome::Partial;
    }
    match hook {
        Hook::SocketCreate => socket_checks(&mut guard, &mut c, me),
        Hook::UsernsCreate => userns_checks(&mut guard, &mut c),
        Hook::KernelModuleRequest => kmod_checks(&mut guard, &mut c, me),
        Hook::KernelReadFile => modload_checks(&mut guard, &mut c),
        Hook::BprmCheck => c.skip(
            "executor: untrusted usermode-helper exec refused",
            "changes kernel.modprobe, so only scripts/vm-matrix.sh runs it",
        ),
        Hook::SocketSetsockopt => c.skip(
            "x_tables options refused in a user namespace's network",
            "needs a user and network namespace, so scripts/vm-userns.sh runs it",
        ),
        Hook::FsContextParseParam => c.skip(
            "mount parameters refused for a user namespace's mount",
            "needs a user and mount namespace, so scripts/vm-userns.sh runs it",
        ),
        Hook::NetlinkSend => c.skip(
            "traffic control refused on a user namespace's network",
            "needs a user and network namespace, so scripts/vm-userns.sh runs it",
        ),
        Hook::FileIoctl => c.skip(
            "setting a terminal's line discipline refused",
            "scripts/vm-userns.sh runs it, with its allow rules",
        ),
        Hook::IoUring => uring_checks(&mut guard, &mut c),
    }
    match guard.dropped() {
        Ok(0) => {}
        Ok(n) => println!("  note: {n} event(s) dropped"),
        Err(e) => println!("  note: cannot read drop counter: {e:#}"),
    }
    drop(guard);

    if c.failed == 0 {
        Outcome::Works
    } else {
        Outcome::Partial
    }
}

fn decisions(guard: &mut Guard, hook: Hook) -> Vec<GuardEvent> {
    guard
        .poll_events(WAIT)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.kind == EventKind::Decision && e.hook == hook)
        .collect()
}

fn socket_checks(guard: &mut Guard, c: &mut Checks, me: u32) {
    let _ = guard.set_socket_family(AF_ALG, Action::Audit);
    let created = alg_socket();
    let events = decisions(guard, Hook::SocketCreate);
    let audited = events
        .iter()
        .find(|e| e.family == AF_ALG as i32 && e.tgid == me && !e.denied);
    c.check(
        "audit: AF_ALG allowed and reported",
        created.is_ok() && audited.is_some(),
        if audited.is_none() {
            "no decision event"
        } else {
            ""
        },
    );
    if let Some(e) = audited {
        identity_check(c, e);
    }

    let _ = guard.set_socket_family(AF_ALG, Action::Deny);
    let denied = alg_socket();
    let events = decisions(guard, Hook::SocketCreate);
    let refused = matches!(&denied, Err(e) if e.raw_os_error() == Some(EPERM));
    c.check(
        "deny: AF_ALG refused with EPERM",
        refused && events.iter().any(|e| e.denied),
        if denied.is_ok() {
            "socket was created".to_string()
        } else {
            String::new()
        },
    );

    c.check(
        "scope: AF_INET still allowed",
        Socket::new(Domain::IPV4, Type::DGRAM, None).is_ok(),
        "",
    );
    let _ = guard.set_target_tgid(NOBODY_TGID);
    c.check(
        "scope: rule aimed at another process ignored",
        alg_socket().is_ok(),
        "",
    );
}

fn userns_checks(guard: &mut Guard, c: &mut Checks) {
    let _ = guard.set_userns(Action::Audit);
    let allowed = unshare_user();
    let events = decisions(guard, Hook::UsernsCreate);
    c.check(
        "audit: user namespace created and reported",
        allowed.is_ok() && events.iter().any(|e| !e.denied),
        match &allowed {
            Err(why) => why.clone(),
            Ok(()) if events.is_empty() => "no decision event".into(),
            Ok(()) => String::new(),
        },
    );

    let _ = guard.set_userns(Action::Deny);
    let denied = unshare_user();
    let events = decisions(guard, Hook::UsernsCreate);
    let refused = matches!(&denied, Err(why) if why.contains("Operation not permitted"));
    c.check(
        "deny: user namespace refused with EPERM",
        refused && events.iter().any(|e| e.denied),
        match &denied {
            Ok(()) => "namespace was created".into(),
            Err(why) if !refused => why.clone(),
            Err(_) => String::new(),
        },
    );

    let _ = guard.set_target_tgid(NOBODY_TGID);
    c.check(
        "scope: rule aimed at another process ignored",
        unshare_user().is_ok(),
        "",
    );
}

fn uring_checks(guard: &mut Guard, c: &mut Checks) {
    let _ = guard.set_uring(Action::Audit);
    let allowed = io_uring();
    let events = decisions(guard, Hook::IoUring);
    c.check(
        "audit: io_uring created and reported",
        allowed.is_ok() && events.iter().any(|e| !e.denied),
        match &allowed {
            Err(e) => e.to_string(),
            Ok(()) if events.is_empty() => "no decision event".into(),
            Ok(()) => String::new(),
        },
    );

    let _ = guard.set_uring(Action::Deny);
    let denied = io_uring();
    let events = decisions(guard, Hook::IoUring);
    let refused = matches!(&denied, Err(e) if e.raw_os_error() == Some(EPERM));
    c.check(
        "deny: io_uring_setup refused with EPERM",
        refused && events.iter().any(|e| e.denied),
        match &denied {
            Ok(()) => "a ring was created".into(),
            Err(e) if !refused => e.to_string(),
            Err(_) => String::new(),
        },
    );

    let rule = AllowRule {
        hook: Hook::IoUring,
        family: None,
        protocol: None,
        module: None,
        exe: None,
        cgroup_id: None,
        euid: Some(0),
    };
    let set = guard.set_allow_rules(&[rule]);
    c.check(
        "allow rule: the user it names creates a ring",
        set.is_ok() && io_uring().is_ok(),
        "",
    );
    let _ = guard.set_allow_rules(&[]);

    let _ = guard.set_target_tgid(NOBODY_TGID);
    c.check(
        "scope: rule aimed at another process ignored",
        io_uring().is_ok(),
        "",
    );
}

/// Creates an io_uring of one entry and closes it.
#[allow(unsafe_code)]
fn io_uring() -> std::io::Result<()> {
    // `struct io_uring_params`, 120 bytes; all zero asks for the defaults.
    let mut params = [0u64; 15];
    // SAFETY: the kernel reads and writes within `params`, which has the size
    // of the struct.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is ours and closed once.
    unsafe { libc::close(fd as libc::c_int) };
    Ok(())
}

fn kmod_checks(guard: &mut Guard, c: &mut Checks, me: u32) {
    // Harmless request: the module `net-pf-19` never exists.
    let _ = guard.set_module("net-pf-19", Action::Audit);
    let _ = Socket::new(Domain::from(AF_ECONET), Type::DGRAM, None);
    let events = decisions(guard, Hook::KernelModuleRequest);
    c.check(
        "audit: request for net-pf-19 reported",
        events
            .iter()
            .any(|e| e.module == "net-pf-19" && e.tgid == me && !e.denied),
        if events.is_empty() {
            "no decision event"
        } else {
            ""
        },
    );
    let _ = guard.set_module("net-pf-19", Action::None);

    // Observable enforcement: a TCP congestion-control module autoloads on
    // setsockopt(TCP_CONGESTION) and the call fails if the request is denied.
    let Some((alg, module)) = tcp_cc_candidate() else {
        c.skip(
            "deny: module autoload refused",
            "no unloaded TCP congestion-control module available",
        );
        return;
    };
    let _ = guard.set_module(&module, Action::Deny);
    let denied = set_congestion(&alg);
    let events = decisions(guard, Hook::KernelModuleRequest);
    let refused = matches!(&denied, Err(e) if e.raw_os_error() == Some(ENOENT));
    c.check(
        &format!("deny: autoload of {module} refused"),
        refused && !module_loaded(&module) && events.iter().any(|e| e.denied && e.module == module),
        match &denied {
            Ok(_) => "the algorithm was set, so the module loaded".to_string(),
            Err(e) if !refused => format!("unexpected error: {e}"),
            Err(_) => String::new(),
        },
    );

    // The same rule aimed elsewhere: the module now loads, which proves the
    // refusal above came from the guard. Unload it again afterwards.
    let _ = guard.set_target_tgid(NOBODY_TGID);
    let loaded = set_congestion(&alg).is_ok() && module_loaded(&module);
    c.check("scope: rule aimed at another process ignored", loaded, "");
    if module_loaded(&module) {
        let unloaded = Command::new("modprobe")
            .args(["-r", &module])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !unloaded {
            println!("  note: could not unload {module}; run `modprobe -r {module}`");
        }
    }
}

/// Asks the kernel to load `path` as a module; returns the errno (0 = ok).
#[allow(unsafe_code)]
fn finit(path: &std::path::Path) -> i32 {
    use std::os::fd::AsRawFd;
    let Ok(file) = std::fs::File::open(path) else {
        return -1;
    };
    // SAFETY: the descriptor is open and the parameter string is a valid C
    // string; nothing of ours is written.
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) };
    if rc == 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }
}

fn modprobe(module: &str) -> bool {
    Command::new("modprobe")
        .arg(module)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Load stage: integrity gate and shield blocks.
fn modload_checks(guard: &mut Guard, c: &mut Checks) {
    // A file in the temp directory is outside the module tree (and is not a
    // module, so the kernel refuses it anyway): only the gate's verdict
    // differs. Empty files are refused before the hook runs.
    let path = std::env::temp_dir().join(format!("speculor-lab-{}.ko", std::process::id()));
    if std::fs::write(&path, b"speculor lab: not a kernel module\n").is_err() {
        c.skip(
            "integrity: untrusted module file refused",
            "cannot create a temp file",
        );
        return;
    }
    let gate = |integrity, blocked| LoadPolicy {
        integrity,
        blocked,
        executor: Action::None,
    };
    let _ = guard.set_load_policy(&gate(Action::Deny, Action::None));
    let errno = finit(&path);
    let events = decisions(guard, Hook::KernelReadFile);
    c.check(
        "integrity: module file outside the trusted tree refused",
        errno == EPERM
            && events
                .iter()
                .any(|e| e.denied && e.reason & REASON_UNTRUSTED != 0),
        format!("finit_module errno {errno}"),
    );
    let _ = guard.set_load_policy(&gate(Action::Audit, Action::None));
    let errno = finit(&path);
    let events = decisions(guard, Hook::KernelReadFile);
    c.check(
        "audit: the same file reported, not refused by the guard",
        errno != EPERM
            && events
                .iter()
                .any(|e| !e.denied && e.reason & REASON_UNTRUSTED != 0),
        format!("finit_module errno {errno}"),
    );
    let _ = std::fs::remove_file(&path);

    // A real module from the tree: blocked by a shield, then allowed.
    let Some((_, module)) = tcp_cc_candidate() else {
        c.skip(
            "shield: module load blocked",
            "no unloaded TCP congestion-control module available",
        );
        let _ = guard.set_load_policy(&LoadPolicy::OFF);
        return;
    };
    let _ = guard.set_load_policy(&gate(Action::Deny, Action::Deny));
    let _ = guard.set_blocked_modules(&[(module.as_str(), Action::Deny)]);
    let loaded = modprobe(&module);
    let events = decisions(guard, Hook::KernelReadFile);
    if events.is_empty() && loaded {
        c.skip(
            &format!("shield: load of {module} blocked"),
            "modprobe did not use finit_module (compressed module the kernel cannot decompress)",
        );
    } else {
        c.check(
            &format!("shield: load of {module} blocked"),
            !loaded
                && !module_loaded(&module)
                && events
                    .iter()
                    .any(|e| e.denied && e.reason & REASON_BLOCKED != 0 && e.module == module),
            "",
        );
    }
    let _ = guard.set_blocked_modules(&[]);

    // A module whose name is longer than a path component the guard reads
    // (31 bytes): blocked by its whole name, with only the block on.
    match long_name_candidate() {
        None => c.skip(
            "shield: module with a long name blocked",
            "no unloaded module with a name of 32 bytes or more in this tree",
        ),
        Some(long) => {
            let _ = guard.set_load_policy(&gate(Action::None, Action::Deny));
            let _ = guard.set_blocked_modules(&[(long.as_str(), Action::Deny)]);
            let _ = modprobe(&long);
            let events = decisions(guard, Hook::KernelReadFile);
            c.check(
                &format!(
                    "shield: module with a long name blocked ({long}, {} bytes)",
                    long.len()
                ),
                !module_loaded(&long)
                    && events
                        .iter()
                        .any(|e| e.denied && e.reason & REASON_BLOCKED != 0 && e.module == long),
                format!(
                    "module names seen: {:?}",
                    events.iter().map(|e| e.module.clone()).collect::<Vec<_>>()
                ),
            );
            let _ = guard.set_blocked_modules(&[]);
            let _ = guard.set_load_policy(&gate(Action::Deny, Action::Deny));
        }
    }
    // Where the module really lives decides what the gate must do: VM labs
    // on downloaded kernels serve modules from a tree the user owns.
    let file = Command::new("modinfo")
        .args(["-F", "filename", &module])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .and_then(|f| std::fs::canonicalize(f).ok());
    let trusted_tree = file.as_ref().is_some_and(|f| {
        (f.starts_with("/lib/modules") || f.starts_with("/usr/lib/modules"))
            && f.ancestors()
                .all(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
    });
    let loaded = modprobe(&module);
    let events = decisions(guard, Hook::KernelReadFile);
    let detail: Vec<String> = events
        .iter()
        .filter(|e| e.denied)
        .map(|e| {
            format!(
                "denied: reason {:#x}, path flags {:#x}, path {:?}",
                e.reason, e.path_flags, e.exe_path
            )
        })
        .collect();
    if trusted_tree {
        c.check(
            &format!("integrity: {module} from the module tree loads"),
            loaded && module_loaded(&module) && events.iter().all(|e| !e.denied),
            detail.join("; "),
        );
    } else {
        c.check(
            &format!("integrity: {module} from an untrusted tree refused"),
            !loaded
                && !module_loaded(&module)
                && events
                    .iter()
                    .any(|e| e.denied && e.reason & REASON_UNTRUSTED != 0),
            format!(
                "the lab serves modules from {} (not root-owned under /lib/modules)",
                file.as_ref()
                    .map_or("?".into(), |f| f.display().to_string())
            ),
        );
    }
    let _ = guard.set_load_policy(&LoadPolicy::OFF);
    if module_loaded(&module)
        && !Command::new("modprobe")
            .args(["-r", &module])
            .status()
            .is_ok_and(|s| s.success())
    {
        println!("  note: could not unload {module}; run `modprobe -r {module}`");
    }
}

/// The executable identity seen by the kernel must match this binary.
fn identity_check(c: &mut Checks, e: &GuardEvent) {
    match std::fs::metadata("/proc/self/exe") {
        Ok(meta) => {
            let user_dev = kernel_dev_to_user(e.exe_dev);
            let mut detail = format!(
                "kernel ino {} dev {:#x} · stat ino {} dev {:#x}",
                e.exe_ino,
                user_dev,
                meta.ino(),
                meta.dev()
            );
            if user_dev != meta.dev() {
                detail.push_str(
                    "\n    device differs: the filesystem reports a per-subvolume device to stat \
                     (btrfs), so (device, inode) is not a safe identity here",
                );
            }
            c.check(
                "identity: executable inode matches",
                e.exe_ino == meta.ino(),
                detail,
            );
        }
        Err(err) => c.check("identity: executable inode matches", false, err.to_string()),
    }
}

fn alg_socket() -> std::io::Result<Socket> {
    Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    )
}

/// Creates a user namespace in a child process (`unshare --user true`).
fn unshare_user() -> Result<(), String> {
    match Command::new("unshare")
        .args(["--user", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        Err(e) => Err(format!("cannot run unshare: {e}")),
    }
}

/// A TCP congestion-control algorithm that is available as a module but not
/// registered yet, so selecting it makes the kernel request the module.
/// An unloaded module of the running kernel whose name has 32 bytes or more
/// (more than a path component the guard reads), the shortest such name.
fn long_name_candidate() -> Option<String> {
    let release = read_trimmed("/proc/sys/kernel/osrelease");
    let index = ["/lib/modules", "/usr/lib/modules"]
        .iter()
        .find_map(|base| std::fs::read_to_string(format!("{base}/{release}/modules.dep")).ok())?;
    index
        .lines()
        .filter_map(|l| {
            let leaf = l.split(':').next()?.rsplit('/').next()?;
            Some(leaf.split(".ko").next()?.replace('-', "_"))
        })
        .filter(|n| (32..56).contains(&n.len()) && !module_loaded(n))
        .min_by_key(|n| (n.len(), n.clone()))
}

fn tcp_cc_candidate() -> Option<(String, String)> {
    let registered = read_trimmed("/proc/sys/net/ipv4/tcp_available_congestion_control");
    let release = read_trimmed("/proc/sys/kernel/osrelease");
    let index = ["/lib/modules", "/usr/lib/modules"]
        .iter()
        .find_map(|base| std::fs::read_to_string(format!("{base}/{release}/modules.dep")).ok())?;
    let modules: Vec<&str> = index
        .lines()
        .filter_map(|l| l.split(':').next()?.rsplit('/').next()?.split(".ko").next())
        .collect();
    [
        "vegas",
        "westwood",
        "htcp",
        "illinois",
        "hybla",
        "scalable",
        "veno",
        "yeah",
        "lp",
        "highspeed",
        "nv",
        "bic",
    ]
    .iter()
    .find(|alg| {
        let module = format!("tcp_{alg}");
        !registered.split_whitespace().any(|r| r == **alg)
            && modules.contains(&module.as_str())
            && !module_loaded(&module)
    })
    .map(|alg| (alg.to_string(), format!("tcp_{alg}")))
}

fn set_congestion(alg: &str) -> std::io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_tcp_congestion(alg.as_bytes())
}

fn module_loaded(module: &str) -> bool {
    std::fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().next() == Some(module))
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
