//! Learning output: candidate rules as TOML (for review, then policy) and a
//! text summary.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::path::Path;

use speculor_bpf::allowlist::Service;
use speculor_bpf::guard::{Hook, MAX_FAMILY};

use super::names::{self, family_name};
use super::{Candidate, EVERYDAY_FAMILIES, Learner, Operation, Session};
use crate::policy::{
    Cut, Families, KernelApproval, SocketOption, SocketProtocol, UsernsOp, default_userns_inside,
    render_cut, render_kernel, render_spec,
};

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
    let cut = learned_cut(learner, session);
    let mut s = String::new();
    let _ = writeln!(s, "# Speculor learned allow rules: CANDIDATES, NOT ACTIVE.");
    let _ = writeln!(s, "# Review every rule before enabling it.");
    let _ = writeln!(s, "#");
    let _ = writeln!(s, "# host {} · kernel {}", session.host, session.kernel);
    if session.sessions() > 1 {
        let _ = writeln!(
            s,
            "# observed in {} sessions over {} boots: {} in all, {} to {}",
            session.sessions(),
            session.boots(),
            names::span(session.observed()),
            names::utc(session.first_started()),
            names::utc(session.ended)
        );
    } else {
        let _ = writeln!(
            s,
            "# observed {} to {} ({})",
            names::utc(session.started),
            names::utc(session.ended),
            names::span(session.observed())
        );
    }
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
         # namespaces; inside them, {}; module autoload requests",
        super::audited_inside()
            .iter()
            .map(UsernsOp::describe)
            .collect::<Vec<_>>()
            .join(", ")
    );
    s.push_str(&cut_section(
        learner,
        session,
        &cut,
        &broken_inside(&candidates, &cut),
        &users,
    ));
    let mut current = None;
    for c in &candidates {
        let op = Operation::of_spec(&c.spec);
        if current.as_ref() != Some(&op) {
            let _ = writeln!(s, "\n# ==== {}", op.describe());
            current = Some(op);
        }
        let _ = writeln!(s, "\n# {}: {}", c.strength.label(), who(c, &users));
        let _ = writeln!(s, "# {}", hint(c, &users));
        for note in &c.notes {
            let _ = writeln!(s, "# note: {note}");
        }
        match render_spec(&c.spec) {
            Some(table) => match c.disabled_because(cut.userns) {
                Some(why) => {
                    for line in why.lines() {
                        let _ = writeln!(s, "# {line}");
                    }
                    for line in table.lines() {
                        let _ = writeln!(s, "# {line}");
                    }
                }
                None => s.push_str(&table),
            },
            None => {
                let _ = writeln!(s, "# (path is not UTF-8 and cannot be written as a rule)");
            }
        }
    }
    let kernel = learner.kernel_requests();
    if !kernel.is_empty() {
        let _ = writeln!(
            s,
            "\n# ==== Requests by kernel threads\n\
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
            "\n# ==== Module loads and usermode-helper execs (module autoload: load and executor stages)"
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
/// audited, for the hooks that worked during the session. User namespaces
/// follow the hybrid default: creating them is cut only if nothing created one
/// while learning and no process lived in one; the operations it names stay
/// cut inside them either way.
pub fn learned_cut(learner: &Learner, session: &Session) -> Cut {
    let has = |h: Hook| session.tiers.iter().any(|(x, _)| *x == h);
    Cut {
        socket_families: if has(Hook::SocketCreate) {
            Families::Rare
        } else {
            Families::None
        },
        userns: has(Hook::UsernsCreate)
            && !learner.userns_creation_seen()
            && session.existing_userns.as_ref().is_some_and(Vec::is_empty),
        userns_inside: {
            let mut v: Vec<UsernsOp> = default_userns_inside()
                .into_iter()
                .filter(|op| has(op.hook()))
                .collect();
            if has(Hook::FsContextParseParam) && !learner.overlay_in_userns_seen() {
                v.push(UsernsOp::overlay());
            }
            v
        },
        socket_protocols: if has(Hook::SocketCreate) {
            SocketProtocol::ALL.to_vec()
        } else {
            Vec::new()
        },
        tty_ldisc: has(Hook::FileIoctl),
        // Cut, with a rule for each program seen creating one, unless some
        // program holds a ring it was never seen creating.
        io_uring: has(Hook::IoUring)
            && session
                .uring_holders
                .as_ref()
                .is_some_and(|h| h.is_subset(&learner.uring_creators())),
        socket_options: if has(Hook::SocketSetsockopt) {
            SocketOption::ALL.to_vec()
        } else {
            Vec::new()
        },
        module_autoload: has(Hook::KernelModuleRequest),
        risky_modules: Vec::new(),
        blocked_modules: Vec::new(),
        module_integrity: has(Hook::KernelReadFile),
        executor: has(Hook::BprmCheck),
    }
}

/// Candidates for operations the learned policy cuts inside user
/// namespaces that are written disabled: as written, `enforce` denies these
/// programs. Operations it leaves open (overlay where one was mounted,
/// anything not cut by default) break nothing.
fn broken_inside<'a>(candidates: &'a [Candidate], cut: &Cut) -> Vec<&'a Candidate> {
    candidates
        .iter()
        .filter(|c| {
            let op = Operation::of_spec(&c.spec);
            op.in_userns
                && crate::policy::inside_cuts(&cut.userns_inside, &op)
                && c.disabled_because(cut.userns).is_some()
        })
        .collect()
}

const BANNER: &str = "##########################################################################";

/// The warning about programs `enforce` will deny as written, one line each.
fn broken_warning(broken: &[&Candidate], users: &HashMap<u32, String>) -> Vec<String> {
    let mut v = vec![
        BANNER.to_string(),
        "!!! WARNING: AS WRITTEN, `speculor enforce` WILL BREAK THESE PROGRAMS !!!".into(),
        BANNER.to_string(),
        "While learning, they used an operation that userns_inside cuts inside user".into(),
        "namespaces (by default: netfilter, IPsec and traffic control configuration).".into(),
        "They are usually containers that run their own firewall, VPN or traffic".into(),
        "shaping: rootless Docker or podman, LXD or Incus unprivileged containers,".into(),
        "Kubernetes pods with user namespaces.".into(),
        String::new(),
    ];
    for c in broken {
        v.push(format!(
            "  {}: {}, {}x",
            who(c, users),
            Operation::of_spec(&c.spec).describe(),
            c.count
        ));
    }
    v.extend(
        [
            "",
            "userns_inside keeps this cut for every other process, and the rules that",
            "would let these programs through are written DISABLED below (each says why).",
            "Decide for each one before enforcing:",
            "  1. Enable its rule (uncomment it): the program keeps working; the rule's",
            "     note says who else could then reach the operation through it.",
            "  2. Leave it disabled: the program is denied (a container's firewall or",
            "     network setup fails); nothing else changes.",
            "  3. Remove the operation from userns_inside: nothing breaks, and every",
            "     unprivileged user on this host can reach it again through a user",
            "     namespace (for nf_tables: the path of the most common exploits).",
            BANNER,
        ]
        .map(String::from),
    );
    v
}

/// Where user namespaces were seen in use: one line each.
fn userns_users(learner: &Learner, session: &Session, users: &HashMap<u32, String>) -> Vec<String> {
    let uid = |u: u32| match users.get(&u) {
        Some(n) => format!("uid {u} {n}"),
        None if u == u32::MAX => "uid ?".into(),
        None => format!("uid {u}"),
    };
    let mut v = Vec::new();
    if let Some(existing) = &session.existing_userns
        && !existing.is_empty()
    {
        v.push(
            "Living in a user namespace when the session started or ended (created before it;"
                .into(),
        );
        v.push("cutting creation would break them at their next restart or at boot):".into());
        for e in existing.iter().take(8) {
            let progs: Vec<String> = e
                .examples
                .iter()
                .map(|(_, p, u)| format!("{p} ({})", uid(*u)))
                .collect();
            v.push(format!(
                "  user:[{}]: {}; {} process{}",
                e.inode,
                progs.join(", "),
                e.processes,
                if e.processes == 1 { "" } else { "es" }
            ));
        }
        if existing.len() > 8 {
            v.push(format!("  ... and {} more namespaces", existing.len() - 8));
        }
    }
    let creators = learner.userns_creators();
    if !creators.is_empty() {
        v.push("Created during the session:".into());
        for (who, n) in creators.iter().take(8) {
            v.push(format!("  {who}: {n}x"));
        }
        if creators.len() > 8 {
            v.push(format!("  ... and {} more", creators.len() - 8));
        }
    }
    v
}

fn comment(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| {
            if l.is_empty() {
                "#\n".to_string()
            } else {
                format!("# {l}\n")
            }
        })
        .collect()
}

fn cut_section(
    learner: &Learner,
    session: &Session,
    cut: &Cut,
    broken: &[&Candidate],
    users: &HashMap<u32, String>,
) -> String {
    let mut s = String::from(
        "\n# ==== What `speculor enforce` denies unless an allow rule below matches.\n\
         # Rehearse first with `speculor enforce --observe`.\n\
         # module_autoload: an unprivileged program cannot make the kernel load a\n\
         # module (each request below says what it opens); root can, as always.\n\
         # socket_protocols: SCTP and DCCP stay cut even when their module is\n\
         # already loaded, which the family cut cannot see.\n\
         # risky_modules: modules a kernel thread may not load on a user's behalf.\n\
         # Empty by default: IPsec, dm-crypt and Wi-Fi load crypto modules that way.\n#\n",
    );
    if !broken.is_empty() {
        s += &comment(&broken_warning(broken, users));
        s += "#\n";
    }
    let span = names::span(session.observed());
    let userns_hook = session.tiers.iter().any(|(h, _)| *h == Hook::UsernsCreate);
    if cut.userns {
        let mut lines: Vec<String> = vec![
            BANNER.to_string(),
            "!!! WARNING: CREATING USER NAMESPACES WILL BE DENIED (userns = true) !!!".into(),
            BANNER.to_string(),
            format!(
                "Nothing created a user namespace while learning ({span}, {} session(s), {} boot(s)),",
                session.sessions(),
                session.boots()
            ),
            "and no process lived in one at the start or end of a session.".into(),
        ];
        if session.boots() > 1 {
            lines.push(
                "Programs that use one only during upgrades or from rare periodic jobs may".into(),
            );
            lines.push(
                "still be missing. Before enforcing, rehearse with `speculor enforce --observe`."
                    .into(),
            );
        } else {
            lines.push(
                "Programs that create one only at boot, during upgrades or from periodic".into(),
            );
            lines.push(
                "jobs were not seen. Before enforcing, learn across a reboot and an upgrade".into(),
            );
            lines.push(
                "(the speculor-learn service), or rehearse with `speculor enforce --observe`."
                    .into(),
            );
        }
        lines.extend(
            [
                "If something breaks while enforcing, its denial names the program. Then:",
                "  - stop cutting creation at once: sudo kill -USR1 <pid of speculor enforce>",
                "    (the operations in userns_inside stay cut);",
                "  - or allow that program below and reload: sudo kill -HUP <pid>.",
                BANNER,
            ]
            .map(String::from),
        );
        s += &comment(&lines);
    } else if !userns_hook {
        s += "# userns_create does not work on this kernel, so creating user namespaces\n\
              # cannot be cut here; userns_inside is the protection.\n";
    } else if session.existing_userns.is_none() {
        s += "# userns = false: whether processes live in user namespaces could not be\n\
              # checked (/proc was unreadable), so creating them stays open.\n";
    } else {
        s += "# userns = false: user namespaces are in use on this host, so creating them\n\
              # stays open; userns_inside cuts operations inside them instead.\n";
        s += &comment(&userns_users(learner, session, users));
    }
    if cut.io_uring {
        s += "#\n# io_uring = true: creating an io_uring is denied except to the programs with\n\
              # a rule below. A ring already open keeps working until its process restarts.\n";
    } else if !session.tiers.iter().any(|(h, _)| *h == Hook::IoUring) {
        s += "#\n# io_uring cannot be cut on this kernel.\n";
    } else if let Some(holders) = &session.uring_holders {
        s += "#\n# io_uring = false: these programs hold a ring they were not seen creating, so\n\
              # cutting creation could break them at their next restart:\n";
        for program in holders.difference(&learner.uring_creators()).take(8) {
            s += &format!("#   {program:?}\n");
        }
    } else {
        s += "#\n# io_uring = false: who holds an io_uring could not be checked in some session.\n";
    }
    if session
        .tiers
        .iter()
        .any(|(h, _)| *h == Hook::FsContextParseParam)
    {
        if cut.userns_inside.contains(&UsernsOp::overlay()) {
            s += "#\n# fs-overlay: nothing mounted an overlay inside a user namespace while learning,\n\
                  # so it is cut there. Rootless containers (podman, docker) mount one:\n\
                  # if this host gets them, allow their program or remove \"fs-overlay\".\n";
        } else {
            s += "#\n# fs-overlay left out: an overlay was mounted inside a user namespace while\n\
                  # learning (rootless containers); see the fs_context_parse_param rules below.\n";
        }
        let host_only = learner.host_only_mounts();
        if !host_only.is_empty() {
            s += "#\n# SUSPICIOUS: from inside a user namespace, these set up a mount of a filesystem\n\
                  # only the host can mount. It could never succeed there, so no rule is proposed:\n\
                  # a misbehaving tool, or an attempt to reach the filesystem's parser.\n";
            for (what, n) in host_only.iter().take(8) {
                s += &format!("#   {what}: {n}x\n");
            }
        }
    }
    if !cut.userns_inside.is_empty() {
        s += "#\n# userns_inside: cut for callers inside a user namespace, whatever created it.\n\
              # Unprivileged users reach these only through a user namespace; the rest of\n\
              # the system keeps them. More operations (e.g. netlink-route, 17/*) are your\n\
              # choice: they break more sandboxes and containers.\n";
    }
    s + &render_cut(cut)
}

/// Text summary for the terminal.
pub fn text(learner: &Learner, session: &Session, out: &Path) -> String {
    let users = names::users();
    let candidates = learner.candidates();
    let mut s = String::new();
    let span = if session.sessions() > 1 {
        format!(
            "{} over {} sessions and {} boots",
            names::span(session.observed()),
            session.sessions(),
            session.boots()
        )
    } else {
        names::span(session.observed())
    };
    let cut = learned_cut(learner, session);
    let disabled = candidates
        .iter()
        .filter(|c| c.disabled_because(cut.userns).is_some())
        .count();
    let _ = writeln!(
        s,
        "Learned for {span}: {} events ({} lost), {} candidate rules ({disabled} written disabled).",
        learner.events,
        session.dropped,
        candidates.len()
    );
    for (hook, why) in &session.unverified {
        let _ = writeln!(s, "WARNING: {} failed its self-test: {why}", hook.name());
    }
    let broken = broken_inside(&candidates, &cut);
    if !broken.is_empty() {
        let _ = writeln!(s);
        for line in broken_warning(&broken, &users) {
            let _ = writeln!(s, "{line}");
        }
        let _ = writeln!(s, "(The same warning is at the top of {}.)", out.display());
    }
    let mut by_op: BTreeMap<String, Vec<&Candidate>> = BTreeMap::new();
    for c in &candidates {
        by_op
            .entry(Operation::of_spec(&c.spec).describe())
            .or_default()
            .push(c);
    }
    for (op, cs) in &by_op {
        let _ = writeln!(s, "\n{op}");
        for c in cs {
            let _ = writeln!(
                s,
                "  {:>6}x  {}  [{}{}]",
                c.count,
                who(c, &users),
                c.strength.label(),
                if c.disabled_because(cut.userns).is_some() && !c.strength.coarse() {
                    ", written disabled"
                } else {
                    ""
                }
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
            "\nRequests by kernel threads (no allow rule can name them; approve them as kernel pairs)"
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
        let _ = writeln!(s, "\nModule loads and usermode-helper execs");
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
    for hook in [
        Hook::UsernsCreate,
        Hook::KernelModuleRequest,
        Hook::IoUring,
    ] {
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
    if session.tiers.iter().any(|(h, _)| *h == Hook::UsernsCreate) {
        if cut.userns {
            let _ = writeln!(
                s,
                "User namespaces: none created and none in use, so the policy CUTS creating them \
                 (userns = true).\nWARNING: programs that create one only at boot, during upgrades \
                 or from periodic jobs were not seen in {span}. Learn across a reboot and an \
                 upgrade, or rehearse with `speculor enforce --observe`, before enforcing."
            );
        } else if session.existing_userns.is_none() {
            let _ = writeln!(
                s,
                "User namespaces: could not check which processes live in one, so creating them \
                 stays OPEN (userns = false)."
            );
        } else {
            let _ = writeln!(
                s,
                "User namespaces: in use on this host, so creating them stays OPEN (userns = false)."
            );
            for line in userns_users(learner, session, &users) {
                let _ = writeln!(s, "  {line}");
            }
        }
    }
    if session.tiers.iter().any(|(h, _)| *h == Hook::IoUring) {
        let _ = writeln!(
            s,
            "io_uring: {}",
            if cut.io_uring {
                "the policy CUTS creating one (io_uring = true); each program seen creating one \
                 gets a candidate rule."
            } else {
                "creating one stays OPEN (io_uring = false); the policy's [cut] section says why."
            }
        );
    }
    if !cut.userns_inside.is_empty() {
        let _ = writeln!(
            s,
            "Cut inside user namespaces: {}.",
            cut.userns_inside
                .iter()
                .map(UsernsOp::describe)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(
        s,
        "\nCandidates written to {}. Nothing is enforced; review every rule.",
        out.display()
    );
    s
}
