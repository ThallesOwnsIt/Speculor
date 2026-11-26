//! `speculor enforce`: applies a policy in the foreground.
//!
//! It loads the guard at the best working tier per hook, proves each hook
//! with its canary self-test, applies the policy's `[cut]`, allow rules
//! (ADR 0004) and kernel approvals (ADR 0005), and keeps the rules current
//! across upgrades and restarts. Every decision is reported as one line.
//!
//! Nothing is pinned: when the process exits, by any means, the programs
//! detach and the host is as it was. `--observe` turns every denial into an
//! audit, to rehearse a policy before enforcing it.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use speculor_bpf::allowlist::Resolver;
use speculor_bpf::guard::{
    Action, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, KmodClass, KmodMatrix, LoadPolicy,
    REASON_BLOCKED, REASON_RISKY, REASON_UNTRUSTED, SelfTest, select_tiers,
};
use speculor_bpf::ksyms::Ksyms;
use speculor_bpf::watch::Watcher;

use crate::learn::{self, HANDOFF_FUNCTIONS, Operation, names, stop};
use crate::policy::{self, Cut};

/// How often rules are re-resolved without a directory change, so that
/// old executable keys are dropped once no process runs them.
const REFRESH_EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Report what would be denied, deny nothing.
    pub observe: bool,
    pub duration: Option<Duration>,
}

/// Counts for the closing summary.
#[derive(Debug, Default)]
pub struct Summary {
    pub denied: u64,
    pub allowed_by_rule: u64,
    pub audited: u64,
    pub dropped: u64,
    pub resolutions: u64,
}

/// Hooks a cut needs, with what it is for.
fn needs(cut: &Cut) -> Vec<(Hook, &'static str)> {
    let mut v = Vec::new();
    if !cut.socket_families.resolve().is_empty() {
        v.push((Hook::SocketCreate, "socket families"));
    }
    if cut.userns {
        v.push((Hook::UsernsCreate, "user namespaces"));
    }
    if cut.module_autoload {
        v.push((Hook::KernelModuleRequest, "module autoload"));
    }
    if cut.module_integrity || !cut.blocked_modules.is_empty() {
        v.push((Hook::KernelReadFile, "module loads"));
    }
    if cut.executor {
        v.push((Hook::BprmCheck, "usermode-helper execs"));
    }
    v
}

pub fn run(policy_path: &Path, opts: Options, out: &mut dyn Write) -> Result<Summary, String> {
    if !learn::is_root() {
        return Err("enforcing needs root: it loads BPF programs".into());
    }
    let policy = policy::load_policy(policy_path)?;
    let Some(cut) = policy.cut.clone() else {
        return Err(format!(
            "{}: no [cut] table, so nothing would be denied",
            policy_path.display()
        ));
    };
    let ksyms = Ksyms::load().unwrap_or_default();
    let mut resolver = Resolver::new(policy.allow.clone())?;
    let watcher = Watcher::new().map_err(|e| format!("cannot watch directories: {e}"))?;

    let selection = select_tiers(&Hook::ALL);
    let mut g = Guard::load(&selection.chosen).map_err(|e| format!("cannot load guard: {e}"))?;
    let mut working = Vec::new();
    for (hook, tier) in g.plan() {
        match g.self_test(hook, CANARY_TIMEOUT) {
            SelfTest::Fired => working.push(hook),
            other => {
                let _ = writeln!(
                    out,
                    "warning: {} at {} failed its self-test: {other:?}",
                    hook.name(),
                    tier.label()
                );
            }
        }
    }
    let _ = g.poll_events(Duration::ZERO);
    for (hook, what) in needs(&cut) {
        if !working.contains(&hook) {
            let _ = writeln!(
                out,
                "warning: cannot enforce {what}: {} works at no tier on this kernel",
                hook.name()
            );
        }
    }

    let act = if opts.observe {
        Action::Audit
    } else {
        Action::Deny
    };
    let res = resolver.resolve();
    g.set_allow_rules(&res.rules)
        .map_err(|e| format!("cannot set allow rules: {e}"))?;
    for (i, p) in &res.problems {
        let _ = writeln!(
            out,
            "warning: allow rule {}: {p} (no rule: denied)",
            rule_no(*i)
        );
    }
    apply_cut(&g, &cut, &policy.kernel, &ksyms, act, out)?;
    for dir in resolver.watch_dirs() {
        let _ = watcher.watch(&dir);
    }
    stop::install().map_err(|e| format!("cannot install signal handlers: {e}"))?;
    let plan: Vec<String> = g
        .plan()
        .iter()
        .map(|(h, t)| format!("{} {}", h.name(), t.label()))
        .collect();
    let _ = writeln!(
        out,
        "speculor: {} {} ({} allow rules; {}); Ctrl-C detaches everything",
        if opts.observe {
            "observing"
        } else {
            "enforcing"
        },
        policy_path.display(),
        res.rules.len(),
        plan.join(", ")
    );
    let _ = out.flush();

    let users = names::users();
    let mut summary = Summary {
        resolutions: 1,
        ..Summary::default()
    };
    let deadline = opts.duration.map(|d| Instant::now() + d);
    let mut next_refresh = Instant::now() + REFRESH_EVERY;
    let mut last_rules = res.rules;
    while !stop::requested() && deadline.is_none_or(|d| Instant::now() < d) {
        match g.poll_events(Duration::from_millis(250)) {
            Ok(events) => {
                for e in events.iter().filter(|e| e.kind == EventKind::Decision) {
                    if e.denied {
                        summary.denied += 1;
                    } else if e.allowed {
                        summary.allowed_by_rule += 1;
                    } else {
                        summary.audited += 1;
                    }
                    let _ = writeln!(out, "{}", describe(e, &ksyms, &users));
                }
                let _ = out.flush();
            }
            Err(_) if stop::requested() => break,
            Err(e) => return Err(format!("reading events: {e}")),
        }
        let changed = watcher.wait(Duration::ZERO).unwrap_or(false);
        if changed || Instant::now() >= next_refresh {
            let res = resolver.resolve();
            summary.resolutions += 1;
            if res.rules != last_rules {
                g.set_allow_rules(&res.rules)
                    .map_err(|e| format!("cannot set allow rules: {e}"))?;
                let _ = writeln!(
                    out,
                    "{} rules re-resolved: {} allow rules ({} old keys kept while still running)",
                    names::utc(SystemTime::now()),
                    res.rules.len(),
                    res.retained.len()
                );
                for (i, p) in &res.problems {
                    let _ = writeln!(
                        out,
                        "warning: allow rule {}: {p} (no rule: denied)",
                        rule_no(*i)
                    );
                }
                last_rules = res.rules;
            }
            for dir in resolver.watch_dirs() {
                let _ = watcher.watch(&dir);
            }
            next_refresh = Instant::now() + REFRESH_EVERY;
        }
    }
    if let Ok(events) = g.poll_events(Duration::from_millis(100)) {
        for e in events.iter().filter(|e| e.kind == EventKind::Decision) {
            let _ = writeln!(out, "{}", describe(e, &ksyms, &users));
        }
    }
    summary.dropped = g.dropped().unwrap_or(0);
    drop(g);
    Ok(summary)
}

fn rule_no(i: usize) -> String {
    if i == usize::MAX {
        "(all)".into()
    } else {
        (i + 1).to_string()
    }
}

fn apply_cut(
    g: &Guard,
    cut: &Cut,
    kernel: &[policy::KernelApproval],
    ksyms: &Ksyms,
    act: Action,
    out: &mut dyn Write,
) -> Result<(), String> {
    let err = |what: &str, e: &dyn std::fmt::Display| format!("cannot set {what}: {e}");
    for f in cut.socket_families.resolve() {
        g.set_socket_family(f, act)
            .map_err(|e| err("socket families", &e))?;
    }
    if cut.userns {
        g.set_userns(act).map_err(|e| err("user namespaces", &e))?;
    }
    if cut.module_autoload {
        let risky: Vec<&str> = cut.risky_modules.iter().map(String::as_str).collect();
        g.set_risky_modules(&risky)
            .map_err(|e| err("risky modules", &e))?;
        let handoff: Vec<u64> = HANDOFF_FUNCTIONS
            .iter()
            .filter_map(|f| ksyms.address(f))
            .collect();
        g.set_handoff_functions(&handoff)
            .map_err(|e| err("handoff functions", &e))?;
        let mut approvals = Vec::new();
        for k in kernel {
            match ksyms.address(&k.function) {
                Some(a) => approvals.push((a, k.module.as_deref())),
                None => {
                    let _ = writeln!(
                        out,
                        "warning: kernel rule for {}: no such function in this kernel",
                        k.function
                    );
                }
            }
        }
        g.set_kernel_approvals(&approvals)
            .map_err(|e| err("kernel approvals", &e))?;
        let matrix = if act == Action::Deny {
            KmodMatrix::ENFORCE
        } else {
            KmodMatrix::ENFORCE.observe()
        };
        g.set_kmod_matrix(&matrix)
            .map_err(|e| err("module matrix", &e))?;
    }
    let blocked: Vec<&str> = cut.blocked_modules.iter().map(String::as_str).collect();
    g.set_blocked_modules(&blocked)
        .map_err(|e| err("blocked modules", &e))?;
    let on = |b: bool| if b { act } else { Action::None };
    g.set_load_policy(&LoadPolicy {
        integrity: on(cut.module_integrity),
        blocked: on(!blocked.is_empty()),
        executor: on(cut.executor),
    })
    .map_err(|e| err("load and executor stages", &e))?;
    Ok(())
}

/// One decision as a line: time, verdict, operation, who, why.
pub fn describe(e: &GuardEvent, ksyms: &Ksyms, users: &HashMap<u32, String>) -> String {
    let verdict = if e.denied {
        "DENY "
    } else if e.allowed {
        "ALLOW"
    } else {
        "AUDIT"
    };
    let who = if e.origin.kthread {
        match ksyms.name(e.origin.kfunc) {
            Some(f) => format!("kernel thread {f}"),
            None => "kernel thread (function unknown)".into(),
        }
    } else {
        let user = match users.get(&e.euid) {
            Some(n) => format!("uid {} ({n})", e.euid),
            None => format!("uid {}", e.euid),
        };
        let prog = if e.hook.takes_allow_rules() {
            e.exe_path
                .as_ref()
                .map_or_else(|| format!("[{}]", e.comm), |p| p.display().to_string())
        } else {
            format!("[{}]", e.comm)
        };
        format!("{prog} {user} pid {}", e.tgid)
    };
    let mut why = Vec::new();
    match e.kclass {
        Some(KmodClass::UserPrivileged) => why.push("holds CAP_SYS_MODULE"),
        Some(KmodClass::UserUnprivileged) => why.push("unprivileged"),
        Some(KmodClass::KernelInternal) => why.push("internal kernel function"),
        Some(KmodClass::KernelHandoff) => why.push("kernel work for a user request"),
        Some(KmodClass::KernelUnknown) => why.push("unknown kernel origin"),
        None => {}
    }
    if e.reason & REASON_RISKY != 0 {
        why.push("risky module");
    }
    if e.reason & REASON_UNTRUSTED != 0 {
        why.push("untrusted file");
    }
    if e.reason & REASON_BLOCKED != 0 {
        why.push("blocked by a shield");
    }
    if e.allowed {
        why.push("allow rule");
    } else if e.hook.takes_allow_rules() && e.kclass.is_none() && e.denied {
        why.push("no allow rule");
    }
    let file = match (e.hook, &e.exe_path) {
        (Hook::KernelReadFile, Some(p)) => format!(" file {}", p.display()),
        _ => String::new(),
    };
    format!(
        "{} {verdict} {}{file}  {who}  [{}]",
        names::utc(SystemTime::now()),
        Operation::of(e).describe(),
        why.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Families;

    #[test]
    fn a_cut_names_the_hooks_it_needs() {
        let cut = Cut {
            socket_families: Families::Rare,
            userns: true,
            module_autoload: false,
            risky_modules: vec![],
            blocked_modules: vec!["algif_aead".into()],
            module_integrity: false,
            executor: true,
        };
        let hooks: Vec<Hook> = needs(&cut).into_iter().map(|(h, _)| h).collect();
        assert_eq!(
            hooks,
            vec![
                Hook::SocketCreate,
                Hook::UsernsCreate,
                Hook::KernelReadFile,
                Hook::BprmCheck
            ]
        );
    }
}
