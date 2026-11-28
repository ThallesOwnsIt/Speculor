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
//!
//! While running (ADR 0006): SIGHUP reloads the policy file (a file that
//! does not parse leaves the current policy in force); SIGUSR1 stops cutting
//! the creation of user namespaces at once, keeping the operations cut
//! inside them, so relaxing never leaves the host without that protection;
//! SIGUSR2 cuts creation again. A denial a person may need to undo is
//! followed, once per program, by a hint saying how.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use speculor_bpf::allowlist::Resolver;
use speculor_bpf::guard::{
    Action, AllowRule, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, KmodClass, KmodMatrix,
    LoadPolicy, MAX_FAMILY, REASON_BLOCKED, REASON_RISKY, REASON_UNTRUSTED, REASON_USERNS,
    SelfTest, select_tiers,
};
use speculor_bpf::ksyms::Ksyms;
use speculor_bpf::watch::Watcher;

use crate::learn::{self, HANDOFF_FUNCTIONS, Operation, names, stop};
use crate::policy::{self, Cut, KernelApproval, UsernsOp};

/// How often rules are re-resolved without a directory change, so that
/// old executable keys are dropped once no process runs them.
const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// Hints are printed once per program and kind of denial, up to this many.
const MAX_HINTS: usize = 32;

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
        v.push((Hook::UsernsCreate, "user namespace creation"));
    }
    if !cut.userns_inside.is_empty() {
        v.push((Hook::SocketCreate, "operations inside user namespaces"));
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

/// The policy in force: what `apply` wrote to the guard.
struct Active {
    cut: Cut,
    kernel: Vec<KernelApproval>,
    resolver: Resolver,
    rules: Vec<AllowRule>,
}

pub fn run(policy_path: &Path, opts: Options, out: &mut dyn Write) -> Result<Summary, String> {
    if !learn::is_root() {
        return Err("enforcing needs root: it loads BPF programs".into());
    }
    let Pending {
        cut,
        kernel,
        mut resolver,
    } = prepare(policy_path)?;
    let ksyms = Ksyms::load().unwrap_or_default();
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

    let act = if opts.observe {
        Action::Audit
    } else {
        Action::Deny
    };
    let res = resolver.resolve();
    warn_unenforceable(&cut, &working, out);
    apply(&g, &cut, &kernel, &res.rules, &ksyms, act, out)?;
    warn_problems(&res.problems, out);
    for dir in resolver.watch_dirs() {
        let _ = watcher.watch(&dir);
    }
    let mut active = Active {
        cut,
        kernel,
        rules: res.rules,
        resolver,
    };
    stop::install_control().map_err(|e| format!("cannot install signal handlers: {e}"))?;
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
        active.rules.len(),
        plan.join(", ")
    );
    let _ = writeln!(out, "{}", controls(&active.cut));
    let _ = out.flush();

    let users = names::users();
    let mut summary = Summary {
        resolutions: 1,
        ..Summary::default()
    };
    let mut hinted: HashSet<String> = HashSet::new();
    // SIGUSR1 stopped cutting user namespace creation.
    let mut relaxed = false;
    let deadline = opts.duration.map(|d| Instant::now() + d);
    let mut next_refresh = Instant::now() + REFRESH_EVERY;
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
                    if let Some((key, text)) = hint(e, std::process::id())
                        && hinted.len() < MAX_HINTS
                        && hinted.insert(key)
                    {
                        let _ = writeln!(out, "{text}");
                    }
                }
                let _ = out.flush();
            }
            Err(_) if stop::requested() => break,
            Err(e) => return Err(format!("reading events: {e}")),
        }
        if stop::take_reload() {
            reload(policy_path, &g, &mut active, &working, &ksyms, act, out);
            relaxed = false;
            for dir in active.resolver.watch_dirs() {
                let _ = watcher.watch(&dir);
            }
            summary.resolutions += 1;
            next_refresh = Instant::now() + REFRESH_EVERY;
        }
        if stop::take_relax() {
            let now = names::utc(SystemTime::now());
            if !active.cut.userns {
                let _ = writeln!(
                    out,
                    "{now} speculor: SIGUSR1: this policy does not cut user namespace creation; \
                     nothing to relax"
                );
            } else if relaxed {
                let _ = writeln!(out, "{now} speculor: SIGUSR1: already relaxed");
            } else {
                match g.set_userns(Action::None) {
                    Ok(()) => {
                        relaxed = true;
                        let _ = writeln!(
                            out,
                            "{now} speculor: SIGUSR1: creating user namespaces is no longer cut. \
                             {} SIGUSR2 cuts creation again.",
                            inside_note(&active.cut)
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "{now} speculor: SIGUSR1 failed: {e}");
                    }
                }
            }
        }
        if stop::take_restore() {
            let now = names::utc(SystemTime::now());
            if !relaxed {
                let _ = writeln!(out, "{now} speculor: SIGUSR2: nothing to restore");
            } else {
                match g.set_userns(act) {
                    Ok(()) => {
                        relaxed = false;
                        let _ = writeln!(
                            out,
                            "{now} speculor: SIGUSR2: creating user namespaces is cut again"
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "{now} speculor: SIGUSR2 failed: {e}");
                    }
                }
            }
        }
        let _ = out.flush();
        let changed = watcher.wait(Duration::ZERO).unwrap_or(false);
        if changed || Instant::now() >= next_refresh {
            let res = active.resolver.resolve();
            summary.resolutions += 1;
            if res.rules != active.rules {
                g.set_allow_rules(&res.rules)
                    .map_err(|e| format!("cannot set allow rules: {e}"))?;
                let _ = writeln!(
                    out,
                    "{} rules re-resolved: {} allow rules ({} old keys kept while still running)",
                    names::utc(SystemTime::now()),
                    res.rules.len(),
                    res.retained.len()
                );
                warn_problems(&res.problems, out);
                active.rules = res.rules;
            }
            for dir in active.resolver.watch_dirs() {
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

/// A policy read and checked, not yet applied.
struct Pending {
    cut: Cut,
    kernel: Vec<KernelApproval>,
    resolver: Resolver,
}

fn prepare(policy_path: &Path) -> Result<Pending, String> {
    let policy = policy::load_policy(policy_path)?;
    let Some(cut) = policy.cut else {
        return Err(format!(
            "{}: no [cut] table, so nothing would be denied",
            policy_path.display()
        ));
    };
    Ok(Pending {
        cut,
        kernel: policy.kernel,
        resolver: Resolver::new(policy.allow)?,
    })
}

/// SIGHUP: reads the policy again and applies it. A file that does not
/// parse, or a write that fails, leaves the current policy in force.
fn reload(
    policy_path: &Path,
    g: &Guard,
    active: &mut Active,
    working: &[Hook],
    ksyms: &Ksyms,
    act: Action,
    out: &mut dyn Write,
) {
    let now = names::utc(SystemTime::now());
    let Pending {
        cut,
        kernel,
        mut resolver,
    } = match prepare(policy_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(
                out,
                "{now} speculor: reload refused, the current policy stays in force. {}",
                indent_rest(&e)
            );
            return;
        }
    };
    let res = resolver.resolve();
    if let Err(e) = apply(g, &cut, &kernel, &res.rules, ksyms, act, out) {
        let _ = writeln!(
            out,
            "{now} speculor: reload failed, restoring the current policy. {}",
            indent_rest(&e)
        );
        if let Err(e) = apply(
            g,
            &active.cut,
            &active.kernel,
            &active.rules,
            ksyms,
            act,
            out,
        ) {
            let _ = writeln!(out, "{now} speculor: restoring failed too: {e}");
        }
        return;
    }
    warn_unenforceable(&cut, working, out);
    warn_problems(&res.problems, out);
    let _ = writeln!(
        out,
        "{now} speculor: policy reloaded: {} allow rules",
        res.rules.len()
    );
    let _ = writeln!(out, "{}", controls(&cut));
    *active = Active {
        cut,
        kernel,
        rules: res.rules,
        resolver,
    };
}

/// A message whose first line continues the log line it starts on and
/// whose other lines (a parser's excerpt of the file) are indented under it.
fn indent_rest(msg: &str) -> String {
    let mut lines = msg.lines();
    let mut s = lines.next().unwrap_or_default().to_string();
    for l in lines {
        s += "\n    ";
        s += l;
    }
    s
}

fn warn_unenforceable(cut: &Cut, working: &[Hook], out: &mut dyn Write) {
    for (hook, what) in needs(cut) {
        if !working.contains(&hook) {
            let _ = writeln!(
                out,
                "warning: cannot enforce {what}: {} works at no tier on this kernel",
                hook.name()
            );
        }
    }
}

fn warn_problems(problems: &[(usize, String)], out: &mut dyn Write) {
    for (i, p) in problems {
        let _ = writeln!(
            out,
            "warning: allow rule {}: {p} (no rule: denied)",
            rule_no(*i)
        );
    }
}

fn rule_no(i: usize) -> String {
    if i == usize::MAX {
        "(all)".into()
    } else {
        (i + 1).to_string()
    }
}

/// How the operator steers the running process, for this policy.
fn controls(cut: &Cut) -> String {
    let pid = std::process::id();
    let mut s = format!("speculor: after editing the policy, reload it with: sudo kill -HUP {pid}");
    if cut.userns {
        s += &format!(
            "\nspeculor: creating user namespaces is cut. To allow it at once: \
             sudo kill -USR1 {pid} ({}); to cut it again: sudo kill -USR2 {pid}",
            if cut.userns_inside.is_empty() {
                "nothing stays cut inside them: this policy has no userns_inside".to_string()
            } else {
                "operations inside them stay cut".to_string()
            }
        );
    }
    s
}

fn inside_note(cut: &Cut) -> String {
    if cut.userns_inside.is_empty() {
        "Nothing is cut inside them (no userns_inside in the policy).".into()
    } else {
        format!(
            "Still cut inside them: {}.",
            cut.userns_inside
                .iter()
                .map(UsernsOp::describe)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Writes the whole of a policy to the guard: every family, user namespace
/// creation, the operations cut inside user namespaces, the module stages
/// and the allow rules. What the policy leaves out is set back to nothing,
/// so applying a new policy over an old one leaves no trace of the old.
fn apply(
    g: &Guard,
    cut: &Cut,
    kernel: &[KernelApproval],
    rules: &[AllowRule],
    ksyms: &Ksyms,
    act: Action,
    out: &mut dyn Write,
) -> Result<(), String> {
    let err = |what: &str, e: &dyn std::fmt::Display| format!("cannot set {what}: {e}");
    g.set_allow_rules(rules)
        .map_err(|e| err("allow rules", &e))?;
    let families = cut.socket_families.resolve();
    for f in 0..MAX_FAMILY {
        let a = if families.contains(&f) {
            act
        } else {
            Action::None
        };
        g.set_socket_family(f, a)
            .map_err(|e| err("socket families", &e))?;
    }
    g.set_userns(if cut.userns { act } else { Action::None })
        .map_err(|e| err("user namespaces", &e))?;
    let inside: Vec<(u32, Option<i32>)> = cut
        .userns_inside
        .iter()
        .map(|op| (op.family, op.protocol))
        .collect();
    g.set_userns_inside(&inside, act)
        .map_err(|e| err("operations inside user namespaces", &e))?;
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
    } else {
        g.disable_kmod_matrix()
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

/// The program behind an event, as a person reads it.
fn program(e: &GuardEvent) -> String {
    if e.hook.takes_allow_rules() {
        e.exe_path
            .as_ref()
            .map_or_else(|| format!("[{}]", e.comm), |p| p.display().to_string())
    } else {
        format!("[{}]", e.comm)
    }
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
        format!("{} {user} pid {}", program(e), e.tgid)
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
    if e.hook == Hook::SocketCreate && e.reason & REASON_USERNS != 0 {
        why.push("cut inside user namespaces");
    } else {
        if e.reason & REASON_RISKY != 0 {
            why.push("risky module");
        }
        if e.reason & REASON_UNTRUSTED != 0 {
            why.push("untrusted file");
        }
        if e.reason & REASON_BLOCKED != 0 {
            why.push("blocked by a shield");
        }
    }
    if e.hook == Hook::UsernsCreate && !e.allowed {
        why.push("creating user namespaces is cut");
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

/// For a denial an operator may need to undo, how to: `(dedup key, text)`.
fn hint(e: &GuardEvent, pid: u32) -> Option<(String, String)> {
    if !e.denied || e.origin.kthread {
        return None;
    }
    let prog = program(e);
    match e.hook {
        Hook::UsernsCreate => Some((
            format!("userns {prog}"),
            format!(
                "speculor: hint: {prog} needs a user namespace and creating them is cut. \
                 If this host relies on it, allow it (speculor learn proposes the rule) and \
                 reload with `sudo kill -HUP {pid}`, or stop cutting creation now with \
                 `sudo kill -USR1 {pid}`."
            ),
        )),
        Hook::SocketCreate if e.reason & REASON_USERNS != 0 => Some((
            format!("inside {prog} {} {}", e.family, e.protocol),
            format!(
                "speculor: hint: {prog} asked for {} inside a user namespace, where it is cut. \
                 If it is a container or tool this host relies on, allow it (speculor learn \
                 proposes the rule) and reload with `sudo kill -HUP {pid}`, or remove the \
                 operation from userns_inside.",
                names::socket_name(e.family as u32, Some(e.protocol))
            ),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Families;
    use speculor_bpf::guard::{Origin, Tier};

    fn cut() -> Cut {
        Cut {
            socket_families: Families::Rare,
            userns: true,
            userns_inside: vec![UsernsOp::NETFILTER],
            module_autoload: false,
            risky_modules: vec![],
            blocked_modules: vec!["algif_aead".into()],
            module_integrity: false,
            executor: true,
        }
    }

    fn denied(hook: Hook, family: i32, protocol: i32, reason: u8) -> GuardEvent {
        GuardEvent {
            kind: EventKind::Decision,
            hook,
            tier: Tier::T1b,
            action: Action::Deny as u8,
            denied: true,
            allowed: false,
            tgid: 4242,
            uid: 1000,
            family,
            sock_type: 3,
            protocol,
            exe_dev: 0,
            exe_ino: 0,
            exe_gen: 0,
            exe_stat_dev: 0,
            fs_magic: 0,
            cgroup_id: 0,
            euid: 1000,
            comm: "x".into(),
            module: String::new(),
            exe_path: Some("/usr/bin/bwrap".into()),
            origin: Origin::default(),
            stack: vec![],
            kclass: None,
            reason,
            path_flags: 0,
        }
    }

    #[test]
    fn a_cut_names_the_hooks_it_needs() {
        let hooks: Vec<Hook> = needs(&cut()).into_iter().map(|(h, _)| h).collect();
        assert_eq!(
            hooks,
            vec![
                Hook::SocketCreate,
                Hook::UsernsCreate,
                Hook::SocketCreate,
                Hook::KernelReadFile,
                Hook::BprmCheck
            ]
        );
    }

    #[test]
    fn denials_inside_user_namespaces_explain_themselves() {
        let users = HashMap::new();
        let ksyms = Ksyms::default();
        let e = denied(Hook::SocketCreate, 16, 12, REASON_USERNS);
        let line = describe(&e, &ksyms, &users);
        assert!(
            line.contains(
                "DENY  socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace"
            ),
            "{line}"
        );
        assert!(
            line.contains("[cut inside user namespaces, no allow rule]"),
            "{line}"
        );
        let (_, text) = hint(&e, 7).unwrap();
        assert!(
            text.contains("kill -HUP 7") && text.contains("userns_inside"),
            "{text}"
        );

        let e = denied(Hook::UsernsCreate, 0, 0, 0);
        let line = describe(&e, &ksyms, &users);
        assert!(
            line.contains("[creating user namespaces is cut, no allow rule]"),
            "{line}"
        );
        let (_, text) = hint(&e, 7).unwrap();
        assert!(
            text.contains("/usr/bin/bwrap") && text.contains("kill -USR1 7"),
            "{text}"
        );

        let family_cut = denied(Hook::SocketCreate, 38, 0, 0);
        assert!(
            hint(&family_cut, 7).is_none(),
            "no hint for an ordinary family cut"
        );
        assert!(describe(&family_cut, &ksyms, &users).contains("socket_create AF_ALG (38)"));
    }

    #[test]
    fn controls_say_what_relaxing_keeps() {
        let c = controls(&cut());
        assert!(c.contains("kill -USR1") && c.contains("operations inside them stay cut"));
        let no_inside = Cut {
            userns_inside: vec![],
            ..cut()
        };
        assert!(controls(&no_inside).contains("nothing stays cut inside them"));
        let open = Cut {
            userns: false,
            ..cut()
        };
        assert!(!controls(&open).contains("USR1"));
    }
}
