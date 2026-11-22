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
    AF_ALG, AF_ECONET, Action, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, SelfTest, Tier,
    hook_in_kernel, kernel_dev_to_user, select_tiers,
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
                     (btrfs), so (device, inode) is not a safe identity here; see ADR 0003",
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
