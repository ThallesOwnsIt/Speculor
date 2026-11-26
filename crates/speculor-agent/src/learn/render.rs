//! Learning output: candidate rules as TOML (for review, then policy) and a
//! text summary.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::path::Path;

use speculor_bpf::allowlist::Service;
use speculor_bpf::guard::{Hook, MAX_FAMILY};

use super::names::{self, family_name};
use super::{Candidate, EVERYDAY_FAMILIES, Learner, Session};
use crate::policy::{Cut, Families, KernelApproval, render_cut, render_kernel, render_spec};

fn who(c: &Candidate, users: &HashMap<u32, String>) -> String {
    let uid = |u: &u32| match users.get(u) {
        Some(name) => format!("uid {u} ({name})"),
        None => format!("uid {u}"),
    };
    let service = match &c.spec.service {
        Some(Service::Unit(u)) => Some(u.clone()),
        Some(Service::Cgroup(p)) => Some(p.display().to_string()),
        None => None,
    };
    match (&c.spec.exe, service, c.spec.euid) {
        (Some(exe), Some(s), _) => format!("{} in {s}", exe.display()),
        (Some(exe), None, Some(u)) => format!("{} for {}", exe.display(), uid(&u)),
        (None, Some(s), _) => format!("any program in {s}"),
        (None, None, Some(u)) => format!("any program of {}", uid(&u)),
        _ => "?".into(),
    }
}

fn hint(c: &Candidate, users: &HashMap<u32, String>) -> String {
    let comms: Vec<&str> = c.comms.iter().map(String::as_str).collect();
    let uids: Vec<String> = c
        .euids
        .iter()
        .map(|u| match users.get(u) {
            Some(n) => format!("{u} ({n})"),
            None => u.to_string(),
        })
        .collect();
    format!(
        "seen {}x, {} to {}; process name {}; uid {}",
        c.count,
        names::utc(c.first_seen),
        names::utc(c.last_seen),
        comms.join(", "),
        uids.join(", ")
    )
}

/// The candidates file. Strong candidates are `[[allow]]` tables; coarse
/// ones are commented out so that enabling them is a deliberate edit.
pub fn toml(learner: &Learner, session: &Session) -> String {
    let users = names::users();
    let candidates = learner.candidates();
    let mut s = String::new();
    let _ = writeln!(s, "# Speculor learned allow rules: CANDIDATES, NOT ACTIVE.");
    let _ = writeln!(s, "# Review every rule before enabling it.");
    let _ = writeln!(s, "#");
    let _ = writeln!(s, "# host {} · kernel {}", session.host, session.kernel);
    let _ = writeln!(
        s,
        "# observed {} to {} ({})",
        names::utc(session.started),
        names::utc(session.ended),
        names::span(
            session
                .ended
                .duration_since(session.started)
                .unwrap_or_default()
        )
    );
    let tiers: Vec<String> = session
        .tiers
        .iter()
        .map(|(h, t)| format!("{} {}", h.name(), t.label()))
        .collect();
    let _ = writeln!(s, "# hooks: {}", tiers.join(", "));
    for (hook, why) in &session.unverified {
        let _ = writeln!(
            s,
            "# WARNING: {} failed its self-test ({why}); its events may be missing",
            hook.name()
        );
    }
    let _ = writeln!(
        s,
        "# {} events, {} lost (ring buffer full){}",
        learner.events,
        session.dropped,
        if session.dropped > 0 {
            ": some uses may be missing"
        } else {
            ""
        }
    );
    let _ = writeln!(
        s,
        "# audited: socket families except unix, inet, inet6 and netlink; user\n\
         # namespaces; module autoload requests"
    );
    s.push_str(&cut_section(session));
    let mut current = None;
    for c in &candidates {
        let op = (c.spec.hook, c.spec.family, c.spec.module.clone());
        if current.as_ref() != Some(&op) {
            let _ = writeln!(
                s,
                "\n# ==== {}",
                super::Operation {
                    hook: op.0,
                    family: op.1,
                    module: op.2.clone(),
                }
                .describe()
            );
            current = Some(op);
        }
        let _ = writeln!(s, "\n# {}: {}", c.strength.label(), who(c, &users));
        let _ = writeln!(s, "# {}", hint(c, &users));
        for note in &c.notes {
            let _ = writeln!(s, "# note: {note}");
        }
        match render_spec(&c.spec) {
            Some(table) if c.strength.coarse() => {
                let _ = writeln!(
                    s,
                    "# Disabled because it is coarse. Uncomment only after review."
                );
                for line in table.lines() {
                    let _ = writeln!(s, "# {line}");
                }
            }
            Some(table) => s.push_str(&table),
            None => {
                let _ = writeln!(s, "# (path is not UTF-8 and cannot be written as a rule)");
            }
        }
    }
    let kernel = learner.kernel_requests();
    if !kernel.is_empty() {
        let _ = writeln!(
            s,
            "\n# ==== Requests by kernel threads (ADR 0005)\n\
             # Allow rules cannot name a kernel thread. These feed the request matrix:\n\
             # internal functions may be allowed per (function, module); handoff and\n\
             # unknown origins are never trusted as internal."
        );
        for k in &kernel {
            let _ = writeln!(
                s,
                "#   {}: {}, {}x, {} to {}",
                k.op.describe(),
                k.origin.describe(),
                k.count,
                names::utc(k.first_seen),
                names::utc(k.last_seen)
            );
            if !k.call_chain.is_empty() {
                let _ = writeln!(s, "#     through {}", k.call_chain.join(" <- "));
            }
        }
        // Internal kernel functions may be approved per (function, module).
        // Handoff and unknown origins never are: they could be acting for
        // an unprivileged user.
        for k in &kernel {
            let module = k.op.module.clone();
            match &k.origin {
                super::OriginClass::KernelInternal { function } => {
                    let _ = writeln!(
                        s,
                        "\n# {} requested by {function}, {}x",
                        module.as_deref().unwrap_or("?"),
                        k.count
                    );
                    s.push_str(&render_kernel(&KernelApproval {
                        function: function.clone(),
                        module,
                    }));
                }
                super::OriginClass::KernelHandoff { function } => {
                    let _ = writeln!(
                        s,
                        "\n# Not proposed: {function} works for user requests; approving it would\n\
                         # let any user reach {} through it.",
                        module.as_deref().unwrap_or("?")
                    );
                }
                _ => {}
            }
        }
    }
    let stages = learner.stage_observations();
    if !stages.is_empty() {
        let _ = writeln!(
            s,
            "\n# ==== Module loads and usermode-helper execs (ADR 0005 load and executor stages)"
        );
        for o in &stages {
            let _ = writeln!(
                s,
                "#   {}: {}x, {}{}",
                o.op.describe(),
                o.count,
                super::stage_verdict(o.reason),
                o.file_path
                    .as_ref()
                    .map(|p| format!(", file {}", p.display()))
                    .unwrap_or_default()
            );
        }
    }
    if candidates.is_empty() && kernel.is_empty() && stages.is_empty() {
        let _ = writeln!(s, "\n# Nothing audited was used during this session.");
    }
    s
}

/// The `[cut]` table a learned policy starts from: everything learning
/// audited, for the hooks that worked during the session.
fn cut_section(session: &Session) -> String {
    let has = |h: Hook| session.tiers.iter().any(|(x, _)| *x == h);
    let cut = Cut {
        socket_families: if has(Hook::SocketCreate) {
            Families::Rare
        } else {
            Families::None
        },
        userns: has(Hook::UsernsCreate),
        module_autoload: has(Hook::KernelModuleRequest),
        risky_modules: Vec::new(),
        blocked_modules: Vec::new(),
        module_integrity: has(Hook::KernelReadFile),
        executor: has(Hook::BprmCheck),
    };
    format!(
        "\n# ==== What `speculor enforce` denies unless an allow rule below matches.\n\
         # Rehearse first with `speculor enforce --observe`. risky_modules is a shield\n\
         # decision (P9): while it is empty, module requests by kernel threads are\n\
         # never denied, and unprivileged processes without a rule still are.\n{}",
        render_cut(&cut)
    )
}

/// Text summary for the terminal.
pub fn text(learner: &Learner, session: &Session, out: &Path) -> String {
    let users = names::users();
    let candidates = learner.candidates();
    let mut s = String::new();
    let span = names::span(
        session
            .ended
            .duration_since(session.started)
            .unwrap_or_default(),
    );
    let coarse = candidates.iter().filter(|c| c.strength.coarse()).count();
    let _ = writeln!(
        s,
        "Learned for {span}: {} events ({} lost), {} candidate rules ({coarse} coarse, written disabled).",
        learner.events,
        session.dropped,
        candidates.len()
    );
    for (hook, why) in &session.unverified {
        let _ = writeln!(s, "WARNING: {} failed its self-test: {why}", hook.name());
    }
    let mut by_op: BTreeMap<String, Vec<&Candidate>> = BTreeMap::new();
    for c in &candidates {
        let op = super::Operation {
            hook: c.spec.hook,
            family: c.spec.family,
            module: c.spec.module.clone(),
        };
        by_op.entry(op.describe()).or_default().push(c);
    }
    for (op, cs) in &by_op {
        let _ = writeln!(s, "\n{op}");
        for c in cs {
            let _ = writeln!(
                s,
                "  {:>6}x  {}  [{}]",
                c.count,
                who(c, &users),
                c.strength.label()
            );
            for note in &c.notes {
                let _ = writeln!(s, "           note: {note}");
            }
        }
    }

    let kernel = learner.kernel_requests();
    if !kernel.is_empty() {
        let _ = writeln!(
            s,
            "\nRequests by kernel threads (no allow rule can name them; ADR 0005)"
        );
        for k in &kernel {
            let _ = writeln!(
                s,
                "  {:>6}x  {}  [{}]",
                k.count,
                k.op.describe(),
                k.origin.describe()
            );
            if !k.call_chain.is_empty() {
                let _ = writeln!(s, "           through {}", k.call_chain.join(" <- "));
            }
        }
    }

    let stages = learner.stage_observations();
    if !stages.is_empty() {
        let _ = writeln!(s, "\nModule loads and usermode-helper execs (ADR 0005)");
        for o in &stages {
            let _ = writeln!(
                s,
                "  {:>6}x  {}  [{}]",
                o.count,
                o.op.describe(),
                super::stage_verdict(o.reason)
            );
        }
    }

    // What was audited but never used: candidates for cutting outright.
    let used_families: Vec<u32> = candidates
        .iter()
        .filter(|c| c.spec.hook == Hook::SocketCreate)
        .filter_map(|c| c.spec.family)
        .collect();
    let audited = (0..MAX_FAMILY)
        .filter(|f| !EVERYDAY_FAMILIES.contains(f))
        .count();
    let mut unused = Vec::new();
    if session.tiers.iter().any(|(h, _)| *h == Hook::SocketCreate) {
        let mut fams: Vec<u32> = used_families.clone();
        fams.sort_unstable();
        fams.dedup();
        let names: Vec<String> = fams.iter().map(|f| family_name(*f).to_string()).collect();
        let _ = writeln!(
            s,
            "\nSocket families: {} of {audited} audited were used{}{}.",
            fams.len(),
            if names.is_empty() { "" } else { ": " },
            names.join(", ")
        );
    }
    for hook in [Hook::UsernsCreate, Hook::KernelModuleRequest] {
        let loaded = session.tiers.iter().any(|(h, _)| *h == hook);
        let used = candidates.iter().any(|c| c.spec.hook == hook)
            || kernel.iter().any(|k| k.op.hook == hook);
        if loaded && !used {
            unused.push(hook.name());
        }
        if !loaded {
            let _ = writeln!(
                s,
                "{} was not audited: the hook does not work on this kernel.",
                hook.name()
            );
        }
    }
    if !unused.is_empty() {
        let _ = writeln!(s, "Never used while learning: {}.", unused.join(", "));
    }
    let _ = writeln!(
        s,
        "\nCandidates written to {}. Nothing is enforced; review every rule.",
        out.display()
    );
    s
}
