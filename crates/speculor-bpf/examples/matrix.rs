//! Lab check for module autoload: the request matrix, the load stage and the
//! executor stage. Run as root, **inside a VM only**: it applies rules to
//! every process (kernel threads and usermode-helper execs belong to no
//! process scope) and temporarily points `kernel.modprobe` at a file owned
//! by `nobody`, as a kernel exploit would.
//!
//! Usage: matrix <app> <template>...
//!   <app>       the `allowlist` example binary, on a trusted filesystem
//!               (its child modes trigger the operations)
//!   <template>  `module:type:algorithm` crypto templates whose modules are
//!               not loaded, e.g. `ccm:aead:ccm(aes)`; one per kernel-thread
//!               case, used in order
//! `scripts/vm-matrix.sh` prepares everything and runs it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use speculor_bpf::guard::{
    Action, AllowRule, EventKind, Guard, GuardEvent, Hook, KmodClass, KmodMatrix, LoadPolicy,
    REASON_RISKY, REASON_UNTRUSTED, select_tiers,
};
use speculor_bpf::identity;
use speculor_bpf::ksyms::Ksyms;

const NOBODY: u32 = 65534;
const WAIT: Duration = Duration::from_millis(700);

struct Lab {
    guard: Guard,
    failed: usize,
}

impl Lab {
    fn line(&mut self, name: &str, ok: bool, detail: &str) {
        let dots = ".".repeat(62usize.saturating_sub(name.len()));
        println!("  {name} {dots} {}", if ok { "PASS" } else { "FAIL" });
        if !detail.is_empty() {
            println!("    {detail}");
        }
        if !ok {
            self.failed += 1;
        }
    }

    fn skip(&self, name: &str, why: &str) {
        let dots = ".".repeat(62usize.saturating_sub(name.len()));
        println!("  {name} {dots} SKIP\n    {why}");
    }

    fn events(&mut self, hook: Hook) -> Vec<GuardEvent> {
        self.guard
            .poll_events(WAIT)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.kind == EventKind::Decision && e.hook == hook)
            .collect()
    }
}

fn run(cmd: &mut Command) -> Option<i32> {
    cmd.stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|s| s.code())
}

fn as_nobody(app: &Path, args: &[&str]) -> Command {
    let mut c = Command::new("setpriv");
    c.args([
        format!("--reuid={NOBODY}"),
        format!("--regid={NOBODY}"),
        "--clear-groups".into(),
    ])
    .arg(app)
    .args(args);
    c
}

fn as_root(app: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(app);
    c.args(args);
    c
}

fn module_loaded(module: &str) -> bool {
    std::fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().next() == Some(module))
}

fn describe(events: &[GuardEvent]) -> String {
    events
        .iter()
        .map(|e| {
            format!(
                "{} {:?}{}{}",
                e.module,
                e.kclass,
                if e.denied { " denied" } else { "" },
                if e.allowed { " allowed-by-rule" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

struct Template {
    module: String,
    kind: String,
    alg: String,
}

impl Template {
    fn parse(s: &str) -> Option<Self> {
        let mut it = s.splitn(3, ':');
        Some(Self {
            module: it.next()?.to_string(),
            kind: it.next()?.to_string(),
            alg: it.next()?.to_string(),
        })
    }

    /// What the probe kernel thread requests: `crypto-<template name>`.
    fn request(&self) -> String {
        format!("crypto-{}", self.alg.split('(').next().unwrap_or(&self.alg))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((app, templates)) = args.split_first() else {
        eprintln!("usage: matrix <app> <module:type:algorithm>...");
        return ExitCode::from(2);
    };
    let app = PathBuf::from(app);
    let mut templates: Vec<Template> = templates
        .iter()
        .filter_map(|t| Template::parse(t))
        .collect();
    templates.reverse(); // pop() takes them in order

    let selection = select_tiers(&Hook::ALL);
    let guard = match Guard::load(&selection.chosen) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("matrix: cannot load guard: {e:#}");
            return ExitCode::from(2);
        }
    };
    let mut lab = Lab { guard, failed: 0 };
    println!("tiers {:?}", selection.chosen);
    let kmod = selection.tier_of(Hook::KernelModuleRequest).is_some();
    let exec = selection.tier_of(Hook::BprmCheck).is_some();
    let ksyms = Ksyms::load().unwrap_or_default();
    let cryptomgr = ksyms.address("cryptomgr_probe");
    let app_key = match identity::resolve_trusted(&app) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("matrix: {}: {e}", app.display());
            return ExitCode::from(2);
        }
    };

    if kmod {
        request_matrix(&mut lab, &app, app_key, cryptomgr, &mut templates);
    } else {
        lab.skip("request matrix", "kernel_module_request works at no tier");
    }
    if exec {
        executor(&mut lab, &app);
    } else {
        lab.skip("executor stage", "bprm_check_security works at no tier");
    }

    let _ = lab.guard.disable_kmod_matrix();
    let _ = lab.guard.set_load_policy(&LoadPolicy::OFF);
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

fn request_matrix(
    lab: &mut Lab,
    app: &Path,
    app_key: identity::ExeKey,
    cryptomgr: Option<u64>,
    templates: &mut Vec<Template>,
) {
    let g = &lab.guard;
    let _ = g.set_kmod_matrix(&KmodMatrix::ENFORCE);
    if let Some(a) = cryptomgr {
        let _ = g.set_handoff_functions(&[a]);
    }
    let socket19 = ["--child-socket", "19"];

    println!("\nrequest matrix: user processes (net-pf-19, never a real module)");
    let _ = lab.guard.set_risky_modules(&["net-pf-19"]);
    let _ = run(&mut as_nobody(app, &socket19));
    let ev = lab.events(Hook::KernelModuleRequest);
    let hit = ev.iter().any(|e| {
        e.module == "net-pf-19"
            && e.kclass == Some(KmodClass::UserUnprivileged)
            && e.denied
            && e.reason & REASON_RISKY != 0
    });
    lab.line(
        "unprivileged, no rule, risky module: denied",
        hit,
        &describe(&ev),
    );

    let _ = lab.guard.set_risky_modules(&[]);
    let _ = run(&mut as_nobody(app, &socket19));
    let ev = lab.events(Hook::KernelModuleRequest);
    let hit = ev.iter().any(|e| {
        e.module == "net-pf-19" && e.kclass == Some(KmodClass::UserUnprivileged) && e.denied
    });
    lab.line(
        "unprivileged, no rule, other module: denied",
        hit,
        &describe(&ev),
    );

    let rule = AllowRule {
        hook: Hook::KernelModuleRequest,
        family: None,
        protocol: None,
        module: Some("net-pf-19".into()),
        exe: Some(app_key),
        cgroup_id: None,
        euid: Some(NOBODY),
    };
    let _ = lab.guard.set_allow_rules(std::slice::from_ref(&rule));
    let _ = run(&mut as_nobody(app, &socket19));
    let ev = lab.events(Hook::KernelModuleRequest);
    let hit = ev
        .iter()
        .any(|e| e.module == "net-pf-19" && e.allowed && !e.denied);
    lab.line(
        "unprivileged, allow rule (exe + user): allowed",
        hit,
        &describe(&ev),
    );
    let _ = lab.guard.set_allow_rules(&[]);

    let _ = lab.guard.set_risky_modules(&["net-pf-19"]);
    let _ = run(&mut as_root(app, &socket19));
    let ev = lab.events(Hook::KernelModuleRequest);
    let hit = ev.iter().any(|e| {
        e.module == "net-pf-19"
            && e.kclass == Some(KmodClass::UserPrivileged)
            && !e.denied
            && e.reason & REASON_RISKY != 0
    });
    lab.line(
        "privileged (CAP_SYS_MODULE), no rule, risky: allowed, recorded",
        hit,
        &describe(&ev),
    );

    println!("\nrequest matrix: kernel threads (AF_ALG binds as root; cryptomgr_probe)");
    let Some(addr) = cryptomgr else {
        lab.skip("kernel-thread cases", "cryptomgr_probe not in kallsyms");
        return;
    };
    // Denied cases leave the template module unloaded, so they can share a
    // template with the case after them; a case that loads it uses it up.
    let (Some(first), second) = (templates.pop(), templates.pop()) else {
        lab.skip(
            "kernel-thread cases",
            "no unloaded crypto template module available",
        );
        return;
    };
    let cases: [(&str, bool, bool, bool, KmodClass, bool, &Template); 4] = [
        (
            "handoff, not correlated, risky: denied, template not loaded",
            true,
            false,
            true,
            KmodClass::KernelHandoff,
            false,
            &first,
        ),
        (
            "internal function, not approved, risky: denied",
            false,
            false,
            true,
            KmodClass::KernelInternal,
            false,
            &first,
        ),
        (
            "handoff, not correlated, other: allowed, recorded",
            true,
            false,
            false,
            KmodClass::KernelHandoff,
            true,
            &first,
        ),
        (
            "internal function, pair approved, risky: allowed",
            false,
            true,
            true,
            KmodClass::KernelInternal,
            true,
            second.as_ref().unwrap_or(&first),
        ),
    ];
    for (name, handoff, approve, risky, want_class, want_loaded, t) in cases {
        if module_loaded(&t.module) {
            lab.skip(
                name,
                &format!("{} is already loaded (no second template)", t.module),
            );
            continue;
        }
        let g = &lab.guard;
        let handoff_set = [addr];
        let _ = g.set_handoff_functions(if handoff { &handoff_set } else { &[] });
        let request = t.request();
        let approvals = [(addr, Some(request.as_str()))];
        let _ = g.set_kernel_approvals(if approve { &approvals } else { &[] });
        let _ = g.set_risky_modules(if risky { &["crypto-*"] } else { &[] });
        let code = run(&mut as_root(app, &["--child-alg-bind", &t.kind, &t.alg]));
        let ev = lab.events(Hook::KernelModuleRequest);
        let kev: Vec<GuardEvent> = ev
            .into_iter()
            .filter(|e| e.origin.kthread && e.module == request)
            .collect();
        let loaded = module_loaded(&t.module);
        let detail = format!(
            "{} ({}): bind exit {code:?}, module {}, events: {}",
            t.alg,
            request,
            if loaded { "loaded" } else { "not loaded" },
            describe(&kev)
        );
        if kev.is_empty() && !loaded {
            lab.skip(
                name,
                &format!("the kernel never probed the template ({detail})"),
            );
            continue;
        }
        let class_ok = kev.iter().any(|e| e.kclass == Some(want_class));
        let denied = kev.iter().any(|e| e.denied);
        lab.line(
            name,
            class_ok && loaded == want_loaded && denied != want_loaded,
            &detail,
        );
    }
    let _ = lab.guard.set_kernel_approvals(&[]);
    let _ = lab.guard.set_handoff_functions(&[]);
    let _ = lab.guard.set_risky_modules(&[]);
    let _ = lab.guard.disable_kmod_matrix();
}

/// The modprobe_path overwrite: point `kernel.modprobe` at a file owned by
/// `nobody`, trigger an autoload, and check the kernel never runs it.
fn executor(lab: &mut Lab, app: &Path) {
    println!("\nexecutor stage (kernel.modprobe pointed at a file owned by nobody)");
    let original = std::fs::read_to_string("/proc/sys/kernel/modprobe")
        .unwrap_or_default()
        .trim()
        .to_string();
    if original.is_empty() {
        lab.skip("executor stage", "cannot read kernel.modprobe");
        return;
    }
    let dir = Path::new("/tmp/speculor-matrix-evil");
    let _ = std::fs::create_dir_all(dir);
    let evil = dir.join("evil");
    let marker = dir.join("ran");
    let _ = std::fs::remove_file(&marker);
    let script = format!("#!/bin/sh\ntouch {}\n", marker.display());
    if std::fs::write(&evil, script).is_err()
        || run(Command::new("chmod").arg("0755").arg(&evil)) != Some(0)
        || run(Command::new("chown")
            .arg(format!("{NOBODY}:{NOBODY}"))
            .arg(&evil))
            != Some(0)
    {
        lab.skip("executor stage", "cannot prepare the planted file");
        return;
    }
    let set_modprobe = |p: &str| std::fs::write("/proc/sys/kernel/modprobe", p).is_ok();
    let trigger = || run(&mut as_root(app, &["--child-socket", "19"]));

    // Legitimate modprobe, gate on: runs.
    let _ = lab.guard.set_load_policy(&LoadPolicy {
        integrity: Action::None,
        blocked: Action::None,
        executor: Action::Deny,
    });
    let _ = trigger();
    let ev = lab.events(Hook::BprmCheck);
    lab.line(
        "trusted modprobe runs with the gate on",
        ev.iter()
            .any(|e| !e.denied && e.reason & REASON_UNTRUSTED == 0),
        &ev.iter()
            .map(|e| format!("{} denied={}", e.module, e.denied))
            .collect::<Vec<_>>()
            .join(", "),
    );

    // Planted file, gate on: never runs.
    if !set_modprobe(&evil.display().to_string()) {
        lab.skip("executor stage", "cannot write kernel.modprobe");
        return;
    }
    let _ = trigger();
    let ev = lab.events(Hook::BprmCheck);
    let ran = marker.exists();
    lab.line(
        "planted modprobe_path: exec refused, file never ran",
        !ran && ev
            .iter()
            .any(|e| e.denied && e.reason & REASON_UNTRUSTED != 0),
        &format!(
            "marker {}; events: {}",
            if ran { "created" } else { "absent" },
            ev.iter()
                .map(|e| format!("{} denied={}", e.module, e.denied))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );

    // Same, gate only auditing: it runs, which shows the refusal above came
    // from the guard.
    let _ = lab.guard.set_load_policy(&LoadPolicy {
        integrity: Action::None,
        blocked: Action::None,
        executor: Action::Audit,
    });
    let _ = trigger();
    let _ = lab.events(Hook::BprmCheck);
    std::thread::sleep(Duration::from_millis(300));
    lab.line(
        "same with the gate auditing: the planted file runs",
        marker.exists(),
        "",
    );

    let restored = set_modprobe(&original);
    lab.line("kernel.modprobe restored", restored, &original);
    let _ = lab.guard.set_load_policy(&LoadPolicy::OFF);
    let _ = std::fs::remove_dir_all(dir);
}
