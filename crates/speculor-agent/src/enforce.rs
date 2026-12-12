//! `speculor enforce` and `speculor daemon`: apply a policy.
//!
//! The daemon is the same loop with more around it: it learns in
//! the background (what the policy does not cut is audited and recorded,
//! denials never become candidates), answers `speculor status` and
//! `speculor ctl` on its control socket, writes structured entries to the
//! journal, and re-runs every hook's canary periodically; a hook that stops
//! proving itself makes it exit so systemd restarts it (the programs systemd
//! holds stay attached meanwhile). Without a policy file it only learns.
//!
//! It loads the guard at the best working tier per hook, proves each hook
//! with its canary self-test, applies the policy's `[cut]`, allow rules
//! and kernel approvals, and keeps the rules current
//! across upgrades and restarts. Every decision is reported as one line.
//!
//! Nothing is pinned: when the process exits, by any means, the programs
//! detach and the host is as it was. `--observe` turns every denial into an
//! audit, to rehearse a policy before enforcing it.
//!
//! While running: SIGHUP reloads the policy file (a file that
//! does not parse leaves the current policy in force); SIGUSR1 stops cutting
//! the creation of user namespaces at once, keeping the operations cut
//! inside them, so relaxing never leaves the host without that protection;
//! SIGUSR2 cuts creation again. A denial a person may need to undo is
//! followed, once per program, by a hint saying how.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;

use speculor_bpf::allowlist::{AllowSpec, Resolver, Service};
use speculor_bpf::guard::{
    Action, AggKey, AllowRule, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, KmodClass,
    KmodMatrix, LoadPolicy, MAX_FAMILY, REASON_BLOCKED, REASON_HOSTFS, REASON_RISKY,
    REASON_UNTRUSTED, REASON_USERNS, SelfTest, select_tiers,
};
use speculor_bpf::ksyms::Ksyms;
use speculor_bpf::watch::Watcher;

use crate::control::{self, Listener};
use crate::journal::{self, Log, Priority};
use crate::learn::{self, HANDOFF_FUNCTIONS, LearnSession, Operation, names, stop};
use crate::policy::{self, Cut, KernelApproval, ShieldSettings, UsernsOp};
use crate::shield::{self, Applies, KernelFacts, Mode, Runtime, Store, Stored};

/// How often rules are re-resolved without a directory change, so that
/// old executable keys are dropped once no process runs them.
const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// After a watched directory changes, rules that still do not resolve (a
/// unit whose cgroup exists but whose start systemd has not finished
/// recording) are retried this often, for `RETRY_FOR`.
const RETRY_EVERY: Duration = Duration::from_millis(200);
const RETRY_FOR: Duration = Duration::from_secs(5);

/// How often repeated decisions, counted in the kernel, are reported.
const REPEATS_EVERY: Duration = Duration::from_secs(10);

/// Hints are printed once per program and kind of denial, up to this many.
const MAX_HINTS: usize = 32;

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Report what would be denied, deny nothing.
    pub observe: bool,
    pub duration: Option<Duration>,
    /// Learn in the background while enforcing (the daemon).
    pub learn: Option<LearnOpts>,
    /// Answer `speculor status` and `speculor ctl` on this socket.
    pub control: Option<PathBuf>,
    /// Re-run every hook's canary this often.
    pub canary_every: Option<Duration>,
    pub log: journal::Format,
    /// A missing policy file, or one without `[cut]`, means learning only
    /// (the daemon) instead of an error.
    pub policy_optional: bool,
    /// Apply the shields imported into this store (the daemon).
    pub shields: Option<ShieldOpts>,
}

/// Where the daemon finds shields and the root of trust that vouches for
/// them.
#[derive(Debug, Clone)]
pub struct ShieldOpts {
    pub store: PathBuf,
    pub anchor: PathBuf,
}

/// Where background learning writes.
#[derive(Debug, Clone)]
pub struct LearnOpts {
    /// Candidate rules (TOML).
    pub out: PathBuf,
    /// The learning carried across restarts and reboots.
    pub state: Option<PathBuf>,
}

impl Options {
    fn learning(&self) -> bool {
        self.learn.is_some()
    }
}

/// Counts for the closing summary.
#[derive(Debug, Default)]
pub struct Summary {
    pub denied: u64,
    pub allowed_by_rule: u64,
    pub audited: u64,
    pub dropped: u64,
    pub resolutions: u64,
    /// systemd holds the programs (fd store): they stay attached after this
    /// process exits, until systemd starts the service again or stops it.
    pub held_by_systemd: bool,
    /// The periodic canary found a hook that stopped working, and systemd
    /// holds the programs: exit so it restarts the service.
    pub canary_failed: Option<String>,
    /// The policy needs another set of hooks, and systemd holds the
    /// programs: exit so it starts the service with the new set.
    pub restart: Option<String>,
}

/// Whether the file_ioctl hook should be attached. It costs something on
/// every ioctl of the host, so it is left out when a policy cuts and
/// neither it nor a shield in force cuts terminal line disciplines
/// (`tty_ldisc = false`). Learning only, it is attached: learning has to see
/// who sets line disciplines.
fn wants_ldisc_hook(present: bool, cut: &Cut, layers: &[(Cut, Action)]) -> bool {
    !present || cut.is_empty() || cut.tty_ldisc || layers.iter().any(|(c, _)| c.tty_ldisc)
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
    if !policy::inside_sockets(&cut.userns_inside).is_empty() {
        v.push((Hook::SocketCreate, "sockets inside user namespaces"));
    }
    let (host_only, fs_types) = policy::inside_fs(&cut.userns_inside);
    if host_only || !fs_types.is_empty() {
        v.push((Hook::FsContextParseParam, "mounts inside user namespaces"));
    }
    if cut.userns_inside.contains(&UsernsOp::Xtables) {
        v.push((
            Hook::SocketSetsockopt,
            "x_tables configuration inside user namespaces",
        ));
    }
    if !cut.socket_protocols.is_empty() {
        v.push((Hook::SocketCreate, "transport protocols (SCTP, DCCP)"));
    }
    if !cut.socket_options.is_empty() {
        v.push((Hook::SocketSetsockopt, "TCP upper-layer protocols (kTLS)"));
    }
    if cut.tty_ldisc {
        v.push((Hook::FileIoctl, "terminal line disciplines"));
    }
    if cut.io_uring {
        v.push((Hook::IoUring, "io_uring"));
    }
    if cut.userns_inside.contains(&UsernsOp::NetSched) {
        v.push((
            Hook::NetlinkSend,
            "traffic control configuration inside user namespaces",
        ));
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
    specs: Vec<AllowSpec>,
    resolver: Resolver,
    rules: Vec<AllowRule>,
    /// The policy file exists.
    present: bool,
    loaded: SystemTime,
    settings: ShieldSettings,
}

pub fn run(policy_path: &Path, opts: Options, out: &mut dyn Write) -> Result<Summary, String> {
    // Programs an earlier process handed to systemd, still attached: they
    // keep protecting until ours are attached and proven.
    let inherited = crate::sdnotify::inherited();
    if !learn::is_root() {
        return Err("enforcing needs root: it loads BPF programs".into());
    }
    let earlier = match opts.learn.as_ref().and_then(|l| l.state.as_deref()) {
        Some(p) => learn::state::load(p)?,
        None => None,
    };
    let Pending {
        cut,
        kernel,
        specs,
        mut resolver,
        present,
        settings,
    } = prepare(policy_path, opts.policy_optional)?;
    let mut log = Log::new(out, opts.log);
    let mut shields = opts.shields.as_ref().map(ShieldState::new);
    if let Some(sh) = &mut shields {
        sh.load();
        // No learning session yet: a clean history (enforce at once) waits for the first evaluation in the
        // loop, a few seconds later.
        let (said, _) = sh.evaluate((!opts.observe).then_some(&cut), &settings, &|_| None);
        for (_, line) in said {
            log.notice(&format!("speculor: {line}"));
        }
        let hints = sh.hint_specs();
        if !hints.is_empty() {
            resolver = Resolver::new([specs.clone(), hints].concat())?;
        }
    }
    let ksyms = Ksyms::load().unwrap_or_default();
    let watcher = Watcher::new().map_err(|e| format!("cannot watch directories: {e}"))?;

    let layers = shields
        .as_ref()
        .map(|s| s.layers(opts.observe))
        .unwrap_or_default();
    let ldisc_hook = wants_ldisc_hook(present, &cut, &layers);
    let hooks: Vec<Hook> = Hook::ALL
        .into_iter()
        .filter(|h| *h != Hook::FileIoctl || ldisc_hook)
        .collect();
    if !ldisc_hook {
        log.notice(
            "speculor: file_ioctl is not attached: the policy sets tty_ldisc = false, so ioctls \
             cost nothing extra",
        );
    }
    let selection = select_tiers(&hooks);
    let mut g = Guard::load(&selection.chosen).map_err(|e| format!("cannot load guard: {e}"))?;
    let mut working = Vec::new();
    let mut degraded = Vec::new();
    let mut canary = Vec::new();
    for (hook, tier) in g.plan() {
        let result = g.self_test(hook, CANARY_TIMEOUT);
        let ok = result == SelfTest::Fired;
        if ok {
            working.push(hook);
        } else {
            let msg = format!(
                "warning: {} at {} failed its self-test: {result:?}",
                hook.name(),
                tier.label()
            );
            log.warning(&msg);
            degraded.push(msg.trim_start_matches("warning: ").to_string());
        }
        canary.push(CanaryRecord {
            hook,
            tier,
            working: ok,
            last: Some(SystemTime::now()),
            result: if ok {
                "ok".into()
            } else {
                format!("{result:?}")
            },
        });
    }
    let _ = g.poll_events(Duration::ZERO);

    let act = if opts.observe {
        Action::Audit
    } else {
        Action::Deny
    };
    let res = resolver.resolve();
    warn_unenforceable(&cut, &working, &mut log);
    let layers = shields
        .as_ref()
        .map(|s| s.layers(opts.observe))
        .unwrap_or_default();
    apply(
        &g,
        &cut,
        act,
        &layers,
        &kernel,
        &res.rules,
        &ksyms,
        opts.learning(),
        &mut log,
    )?;
    warn_problems(&res.problems, &mut log);
    for dir in resolver.watch_dirs() {
        let _ = watcher.watch(&dir);
    }
    let active = Active {
        cut,
        kernel,
        specs,
        rules: res.rules,
        resolver,
        present,
        loaded: SystemTime::now(),
        settings,
    };
    g.set_aggregation(true)
        .map_err(|e| format!("cannot enable aggregation: {e}"))?;
    stop::install_control().map_err(|e| format!("cannot install signal handlers: {e}"))?;
    let control = match &opts.control {
        Some(p) => match Listener::bind(p) {
            Ok(l) => Some(l),
            Err(e) => {
                let msg = format!(
                    "warning: no control socket at {}: {e}; `speculor status` and `speculor ctl` \
                     will not reach this process (signals still work)",
                    p.display()
                );
                log.warning(&msg);
                degraded.push(msg.trim_start_matches("warning: ").to_string());
                None
            }
        },
        None => None,
    };
    let learning = opts.learn.as_ref().map(|l| {
        let unverified = canary
            .iter()
            .filter(|c: &&CanaryRecord| !c.working)
            .map(|c| (c.hook, c.result.clone()))
            .collect();
        LearnSession::begin(&l.out, l.state.as_deref(), earlier, g.plan(), unverified)
    });
    let ctl = Control::for_this_process();
    let mut agent = Agent {
        g,
        policy_path: policy_path.to_path_buf(),
        act,
        active,
        working,
        ksyms,
        users: names::users(),
        watcher,
        ctl,
        log,
        summary: Summary {
            resolutions: 1,
            ..Summary::default()
        },
        hinted: HashSet::new(),
        first: HashMap::new(),
        quiet: HashSet::new(),
        relaxed: false,
        learning,
        control,
        canary,
        next_canary: opts.canary_every.map(|d| Instant::now() + d),
        degraded,
        started: SystemTime::now(),
        me: std::process::id(),
        next_refresh: Instant::now() + REFRESH_EVERY,
        retry_until: None,
        shields,
        next_shields: Instant::now() + SHIELDS_EVERY,
        hooks_said: None,
        opts,
    };
    agent.announce();
    let status = agent.mode().to_string();
    agent.summary.held_by_systemd = handover(&agent.g, inherited, &status, &mut agent.log);
    agent.run_loop()?;
    Ok(agent.finish())
}

/// The last canary result of one attached hook.
#[derive(Debug, Clone)]
struct CanaryRecord {
    hook: Hook,
    tier: speculor_bpf::guard::Tier,
    /// Proved itself at start; only these are tested again.
    working: bool,
    last: Option<SystemTime>,
    result: String,
}

/// Fails the periodic canary of `hook` on purpose: debug builds only, for
/// the lab (`SPECULOR_TEST_CANARY_FAIL=<hook name>`); release builds never.
fn sabotaged(hook: Hook) -> bool {
    cfg!(debug_assertions)
        && std::env::var("SPECULOR_TEST_CANARY_FAIL").is_ok_and(|v| v == hook.name())
}

/// A decision as reported: its line and its journal fields.
type Reported = (String, Vec<(&'static str, String)>);

/// The running agent: the guard, the policy in force and everything around
/// it.
struct Agent<'a> {
    g: Guard,
    policy_path: PathBuf,
    opts: Options,
    act: Action,
    active: Active,
    working: Vec<Hook>,
    ksyms: Ksyms,
    users: HashMap<u32, String>,
    watcher: Watcher,
    ctl: Control,
    log: Log<'a>,
    summary: Summary,
    hinted: HashSet<String>,
    /// The first report of each kind of decision, for its repeats: its line
    /// and its fields.
    first: HashMap<AggKey, Reported>,
    /// Kinds of decisions not reported: this process's own (the canary) and
    /// what only learning audits.
    quiet: HashSet<AggKey>,
    /// SIGUSR1 (or `speculor ctl relax`) stopped cutting user namespace
    /// creation.
    relaxed: bool,
    learning: Option<LearnSession>,
    control: Option<Listener>,
    canary: Vec<CanaryRecord>,
    next_canary: Option<Instant>,
    degraded: Vec<String>,
    started: SystemTime,
    me: u32,
    next_refresh: Instant,
    retry_until: Option<Instant>,
    shields: Option<ShieldState>,
    next_shields: Instant,
    /// The file_ioctl hook the policy last needed, when that differed from
    /// what is attached and was said (once).
    hooks_said: Option<bool>,
}

/// How often shields are evaluated again (an audit time ending, an expiry).
const SHIELDS_EVERY: Duration = Duration::from_secs(5);

impl Agent<'_> {
    /// "learning only", "observing" or "enforcing".
    fn mode(&self) -> &'static str {
        if self.active.cut.is_empty() && self.learning.is_some() {
            "learning only"
        } else if self.opts.observe {
            "observing"
        } else {
            "enforcing"
        }
    }

    fn announce(&mut self) {
        let plan: Vec<String> = self
            .g
            .plan()
            .iter()
            .map(|(h, t)| format!("{} {}", h.name(), t.label()))
            .collect();
        let line = if !self.active.present {
            format!(
                "speculor: learning only: no policy at {} yet ({}). Review what is learned, write \
                 the policy and reload: {}",
                self.policy_path.display(),
                plan.join(", "),
                self.ctl.reload
            )
        } else {
            format!(
                "speculor: {} {} ({} allow rules; {}); Ctrl-C detaches everything",
                self.mode(),
                self.policy_path.display(),
                self.active.rules.len(),
                plan.join(", ")
            )
        };
        self.log.notice(&line);
        if let Some(l) = &self.learning {
            let line = format!(
                "speculor: learning in the background: candidates in {}{}",
                l.out().display(),
                l.state()
                    .map(|s| format!(", carried across restarts in {}", s.display()))
                    .unwrap_or_default()
            );
            self.log.info(&line);
        }
        if let Some(c) = &self.control {
            let line = format!(
                "speculor: control socket {}: `speculor status`, `speculor ctl reload|relax|restore|snapshot|canary`",
                c.path().display()
            );
            self.log.info(&line);
        }
        if let Some(every) = self.opts.canary_every {
            let line = format!(
                "speculor: every hook proves itself again every {}",
                names::span(every)
            );
            self.log.info(&line);
        }
        let text = controls(&self.active.cut, &self.ctl);
        self.log.info(&text);
    }

    fn run_loop(&mut self) -> Result<(), String> {
        let deadline = self.opts.duration.map(|d| Instant::now() + d);
        let mut next_repeats = Instant::now() + REPEATS_EVERY;
        while !stop::requested() && deadline.is_none_or(|d| Instant::now() < d) {
            match self.g.poll_events(Duration::from_millis(100)) {
                Ok(events) => self.on_events(&events),
                Err(_) if stop::requested() => break,
                Err(e) => return Err(format!("reading events: {e}")),
            }
            if Instant::now() >= next_repeats {
                self.repeats();
                next_repeats = Instant::now() + REPEATS_EVERY;
            }
            if stop::take_reload() {
                self.reload("SIGHUP");
            }
            if stop::take_relax() {
                self.relax("SIGUSR1");
            }
            if stop::take_restore() {
                self.restore("SIGUSR2");
            }
            let canary_now = self.serve_control();
            self.refresh()?;
            if Instant::now() >= self.next_shields {
                self.shield_tick();
                self.next_shields = Instant::now() + SHIELDS_EVERY;
            }
            if let Some(l) = &mut self.learning
                && l.due()
                && let Err(e) = l.snapshot(self.g.dropped().unwrap_or(0))
            {
                self.log
                    .warning(&format!("warning: cannot write what was learned: {e}"));
            }
            let failed = match canary_now {
                Some(r) => r.err(),
                None => self.canary_tick(),
            };
            if let Some(why) = failed
                && self.canary_failed(why)
            {
                break;
            }
            if self.hooks_changed() {
                break;
            }
        }
        Ok(())
    }

    /// Whether the hooks attached still match what the policy and the
    /// shields need. file_ioctl is attached only where line disciplines are
    /// cut, and changing that takes a new process. Returns whether to exit:
    /// under systemd, which starts speculor again with the new set while
    /// holding the programs, so nothing is left unguarded meanwhile.
    fn hooks_changed(&mut self) -> bool {
        let want = wants_ldisc_hook(self.active.present, &self.active.cut, &self.shield_layers());
        let have = self.g.plan().iter().any(|(h, _)| *h == Hook::FileIoctl);
        if want == have {
            self.hooks_said = None;
            return false;
        }
        let exit = self.summary.held_by_systemd;
        if !exit && self.hooks_said == Some(want) {
            return false;
        }
        self.hooks_said = Some(want);
        let what = if want {
            "terminal line disciplines are now cut (by the policy or a shield), so the file_ioctl \
             hook must be attached"
        } else {
            "terminal line disciplines are no longer cut by the policy or any shield, so the \
             file_ioctl hook and its cost on every ioctl can go"
        };
        let msg = format!(
            "{} speculor: {what}. {}",
            names::utc(SystemTime::now()),
            if exit {
                "Restarting so systemd starts speculor with the new set of hooks; the programs it \
                 holds stay attached meanwhile."
            } else {
                "Not under systemd: restart speculor to apply it."
            }
        );
        self.log.notice(&msg);
        if exit {
            self.summary.restart = Some(what.into());
        }
        exit
    }

    fn finish(mut self) -> Summary {
        if let Ok(events) = self.g.poll_events(Duration::from_millis(100)) {
            self.on_events(&events);
        }
        self.repeats();
        self.summary.dropped = self.g.dropped().unwrap_or(0);
        if let Some(l) = self.learning.take()
            && let Err(e) = l.finish(self.summary.dropped)
        {
            self.log
                .warning(&format!("warning: cannot write what was learned: {e}"));
        }
        drop(self.control.take());
        self.summary
    }

    fn on_events(&mut self, events: &[GuardEvent]) {
        for e in events.iter().filter(|e| e.kind == EventKind::Decision) {
            // This process's own operations: the periodic canary.
            if e.tgid == self.me {
                if let Some(k) = e.agg_key() {
                    self.quiet.insert(k);
                }
                continue;
            }
            if !e.denied
                && let Some(l) = &mut self.learning
            {
                l.record(e);
            }
            // The load and executor gates report every module load and
            // usermode-helper exec; one they let through with nothing against
            // it (a root-owned modprobe) is not a decision.
            if passed_gate(e) {
                if let Some(k) = e.agg_key() {
                    self.quiet.insert(k);
                }
                continue;
            }
            let covering = self
                .shields
                .as_ref()
                .map(|s| s.covering(e))
                .unwrap_or_default();
            // A shield in audit would have denied this: it counts against
            // its enforcing by itself.
            if !e.denied
                && !e.allowed
                && let Some(sh) = &mut self.shields
            {
                for (id, mode, _) in &covering {
                    if matches!(mode, Mode::Audit | Mode::Held) {
                        sh.runtime
                            .entry(id.clone())
                            .or_default()
                            .record_would_deny(program(e));
                        sh.dirty = true;
                    }
                }
            }
            // While learning, what neither the policy nor a shield cuts is
            // audited only to be seen: not a decision to report.
            if self.learning.is_some()
                && covering.is_empty()
                && !cut_covers(&self.active.cut, self.relaxed, e)
            {
                if let Some(k) = e.agg_key() {
                    self.quiet.insert(k);
                }
                continue;
            }
            if e.denied {
                self.summary.denied += 1;
            } else if e.allowed {
                self.summary.allowed_by_rule += 1;
            } else {
                self.summary.audited += 1;
            }
            let mut d = decision(e, &self.ksyms, &self.users);
            d.shields = covering
                .iter()
                .map(|(id, mode, hint)| match hint {
                    Some(h) => format!(
                        "shield {id} ({}), allowed by its hint for {h}",
                        mode.label()
                    ),
                    None => format!("shield {id} ({})", mode.label()),
                })
                .collect();
            let line = d.line();
            let mut fields = d.fields(e);
            if let Some((id, _, _)) = covering.first() {
                fields.push(("SPECULOR_SHIELD", id.clone()));
            }
            let priority = if e.denied {
                Priority::Warning
            } else {
                Priority::Info
            };
            self.log.entry(priority, &line, &fields);
            if let Some(k) = e.agg_key() {
                self.first.insert(k, (line, fields));
            }
            let shield_hint = covering
                .iter()
                .find(|(_, m, _)| *m == Mode::Enforce)
                .filter(|_| e.denied)
                .map(|(id, _, _)| {
                    let prog = program(e);
                    if e.hook == Hook::KernelReadFile {
                        // A module load is the host's, not a program's: no
                        // allow rule can let one program load it.
                        return (
                            format!("shield {id} module {}", e.module),
                            format!(
                                "speculor: hint: shield {id} blocks loading {} (asked for by {prog}). \
                                 What needs that module will not get it; if this host relies on it, \
                                 disable the shield here with [shields] disabled = [\"{id}\"] in the \
                                 policy, then reload with `{}`.",
                                e.module, self.ctl.reload
                            ),
                        );
                    }
                    (
                        format!("shield {id} {prog}"),
                        format!(
                            "speculor: hint: {prog} was denied by shield {id}. If this host relies on \
                             it, allow the program (speculor learn proposes the rule) or disable the \
                             shield here with [shields] disabled = [\"{id}\"] in the policy, then \
                             reload with `{}`.",
                            self.ctl.reload
                        ),
                    )
                });
            if let Some((key, text)) = shield_hint.or_else(|| hint(e, &self.ctl))
                && self.hinted.len() < MAX_HINTS
                && self.hinted.insert(key)
            {
                self.log.entry(
                    Priority::Notice,
                    &text,
                    &[("SPECULOR_EVENT", "hint".into())],
                );
            }
        }
    }

    /// Reports the decisions the kernel counted instead of reporting since
    /// the last call, one line per kind, and adds them to the summary and to
    /// what is learned.
    fn repeats(&mut self) {
        let Ok(repeats) = self.g.drain_aggregates() else {
            return;
        };
        if let Some(l) = &mut self.learning {
            l.add_repeats(&repeats);
        }
        let now = names::utc(SystemTime::now());
        for (key, n) in repeats {
            if self.quiet.contains(&key) {
                continue;
            }
            match self.first.get(&key) {
                Some((line, fields)) => {
                    let text = repeat_line(&now, n, REPEATS_EVERY, line);
                    let mut f = fields.clone();
                    f.retain(|(k, _)| *k != "SPECULOR_EVENT");
                    f.push(("SPECULOR_EVENT", "repeats".into()));
                    f.push(("SPECULOR_COUNT", n.to_string()));
                    self.log.entry(Priority::Info, &text, &f);
                    // The first line's verdict says how to count the repeats.
                    match line.split_whitespace().nth(1).unwrap_or("") {
                        "DENY" => self.summary.denied += n,
                        "ALLOW" => self.summary.allowed_by_rule += n,
                        _ => self.summary.audited += n,
                    }
                }
                None => self.log.info(&format!(
                    "{now} {n} more decisions whose first report was lost (ring buffer full)"
                )),
            }
        }
    }

    /// Reads the policy again and applies it. A file that does not parse, or
    /// a write that fails, leaves the current policy in force. Returns
    /// whether it took and what was said.
    fn reload(&mut self, via: &str) -> (bool, String) {
        let now = names::utc(SystemTime::now());
        let learning = self.opts.learning();
        let Pending {
            cut,
            kernel,
            specs,
            mut resolver,
            present,
            settings,
        } = match prepare(&self.policy_path, self.opts.policy_optional) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!(
                    "{now} speculor: reload refused, the current policy stays in force. {}",
                    indent_rest(&e)
                );
                self.log.warning(&msg);
                return (false, msg);
            }
        };
        let mut said = Vec::new();
        if let Some(sh) = &mut self.shields {
            sh.load();
            let allowed = [specs.clone(), sh.hint_specs()].concat();
            let learning_ref = self.learning.as_ref();
            (said, _) = sh.evaluate((!self.opts.observe).then_some(&cut), &settings, &|c| {
                history_for(learning_ref, &allowed, c)
            });
            let hints = sh.hint_specs();
            if !hints.is_empty() {
                match Resolver::new([specs.clone(), hints].concat()) {
                    Ok(r) => resolver = r,
                    Err(e) => self.log.warning(&format!(
                        "warning: the shields' allow hints were refused: {e}"
                    )),
                }
            }
        }
        for (_, line) in said {
            self.log.notice(&format!("speculor: {line}"));
        }
        let res = resolver.resolve();
        // Counts gathered under the old state are reported now, so the
        // first decision under the new one is reported, not counted as a
        // repeat of a line that meant something else (or was quiet).
        self.repeats();
        let layers = self.shield_layers();
        if let Err(e) = apply(
            &self.g,
            &cut,
            self.act,
            &layers,
            &kernel,
            &res.rules,
            &self.ksyms,
            learning,
            &mut self.log,
        ) {
            let msg = format!(
                "{now} speculor: reload failed, restoring the current policy. {}",
                indent_rest(&e)
            );
            self.log.warning(&msg);
            if let Err(e) = apply(
                &self.g,
                &self.active.cut,
                self.act,
                &layers,
                &self.active.kernel,
                &self.active.rules,
                &self.ksyms,
                learning,
                &mut self.log,
            ) {
                self.log
                    .warning(&format!("{now} speculor: restoring failed too: {e}"));
            }
            return (false, msg);
        }
        warn_unenforceable(&cut, &self.working, &mut self.log);
        warn_problems(&res.problems, &mut self.log);
        let msg = if present {
            format!(
                "{now} speculor: policy reloaded: {} allow rules",
                res.rules.len()
            )
        } else {
            format!(
                "{now} speculor: policy reloaded: no policy at {}: learning only",
                self.policy_path.display()
            )
        };
        self.log.entry(
            Priority::Notice,
            &msg,
            &[
                ("SPECULOR_EVENT", "reload".into()),
                ("SPECULOR_VIA", via.into()),
            ],
        );
        let text = controls(&cut, &self.ctl);
        self.log.info(&text);
        self.active = Active {
            cut,
            kernel,
            specs,
            rules: res.rules,
            resolver,
            present,
            loaded: SystemTime::now(),
            settings,
        };
        self.relaxed = false;
        for dir in self.active.resolver.watch_dirs() {
            let _ = self.watcher.watch(&dir);
        }
        self.summary.resolutions += 1;
        self.next_refresh = Instant::now() + REFRESH_EVERY;
        (true, msg)
    }

    /// Stops cutting user namespace creation at once; operations inside them
    /// stay cut. While learning, creation stays audited.
    fn relax(&mut self, via: &str) -> (bool, String) {
        let now = names::utc(SystemTime::now());
        let (ok, msg) = if !self.active.cut.userns {
            (
                false,
                format!(
                    "{now} speculor: {via}: this policy does not cut user namespace creation; \
                     nothing to relax"
                ),
            )
        } else if self.relaxed {
            (false, format!("{now} speculor: {via}: already relaxed"))
        } else {
            let open = if self.opts.learning() {
                Action::Audit
            } else {
                Action::None
            };
            match self.g.set_userns(open) {
                Ok(()) => {
                    self.relaxed = true;
                    (
                        true,
                        format!(
                            "{now} speculor: {via}: creating user namespaces is no longer cut. \
                             {} SIGUSR2 cuts creation again.",
                            inside_note(&self.active.cut)
                        ),
                    )
                }
                Err(e) => (false, format!("{now} speculor: {via} failed: {e}")),
            }
        };
        self.log.entry(
            Priority::Notice,
            &msg,
            &[
                ("SPECULOR_EVENT", "relax".into()),
                ("SPECULOR_VIA", via.into()),
            ],
        );
        (ok, msg)
    }

    fn restore(&mut self, via: &str) -> (bool, String) {
        let now = names::utc(SystemTime::now());
        let (ok, msg) = if !self.relaxed {
            (false, format!("{now} speculor: {via}: nothing to restore"))
        } else {
            match self.g.set_userns(self.act) {
                Ok(()) => {
                    self.relaxed = false;
                    (
                        true,
                        format!("{now} speculor: {via}: creating user namespaces is cut again"),
                    )
                }
                Err(e) => (false, format!("{now} speculor: {via} failed: {e}")),
            }
        };
        self.log.entry(
            Priority::Notice,
            &msg,
            &[
                ("SPECULOR_EVENT", "restore".into()),
                ("SPECULOR_VIA", via.into()),
            ],
        );
        (ok, msg)
    }

    fn shield_layers(&self) -> Vec<(Cut, Action)> {
        self.shields
            .as_ref()
            .map(|s| s.layers(self.opts.observe))
            .unwrap_or_default()
    }

    /// Evaluates the shields again; when one changes what it does (its
    /// audit time is over, it expired), the guard is written again.
    fn shield_tick(&mut self) {
        let Some(sh) = &mut self.shields else {
            return;
        };
        let before = sh.hint_specs();
        let allowed = [self.active.specs.clone(), before.clone()].concat();
        let learning_ref = self.learning.as_ref();
        let (said, changed) = sh.evaluate(
            (!self.opts.observe).then_some(&self.active.cut),
            &self.active.settings,
            &|c| history_for(learning_ref, &allowed, c),
        );
        let hints = sh.hint_specs();
        if let Some(e) = sh.save() {
            self.log
                .warning(&format!("warning: cannot record the shields' state: {e}"));
        }
        for (id, line) in said {
            self.log.entry(
                Priority::Notice,
                &format!("{} speculor: {line}", names::utc(SystemTime::now())),
                &[
                    ("SPECULOR_EVENT", "shield".into()),
                    ("SPECULOR_SHIELD", id.clone()),
                ],
            );
        }
        if !changed {
            return;
        }
        if hints != before {
            match Resolver::new([self.active.specs.clone(), hints].concat()) {
                Ok(r) => {
                    self.active.resolver = r;
                    let res = self.active.resolver.resolve();
                    warn_problems(&res.problems, &mut self.log);
                    self.active.rules = res.rules;
                    for dir in self.active.resolver.watch_dirs() {
                        let _ = self.watcher.watch(&dir);
                    }
                }
                Err(e) => self.log.warning(&format!(
                    "warning: the shields' allow hints were refused: {e}"
                )),
            }
        }
        self.repeats();
        let layers = self.shield_layers();
        let learning = self.opts.learning();
        if let Err(e) = apply(
            &self.g,
            &self.active.cut,
            self.act,
            &layers,
            &self.active.kernel,
            &self.active.rules,
            &self.ksyms,
            learning,
            &mut self.log,
        ) {
            self.log
                .warning(&format!("warning: cannot apply the shields: {e}"));
        }
        if self.relaxed {
            let open = if learning {
                Action::Audit
            } else {
                Action::None
            };
            let _ = self.g.set_userns(open);
        }
    }

    /// Keeps allow rules current: after a watched directory changes (a
    /// service started), and every [`REFRESH_EVERY`].
    fn refresh(&mut self) -> Result<(), String> {
        let changed = self.watcher.wait(Duration::ZERO).unwrap_or(false);
        if changed {
            self.retry_until = Some(Instant::now() + RETRY_FOR);
        }
        if !changed && Instant::now() < self.next_refresh {
            return Ok(());
        }
        let res = self.active.resolver.resolve();
        let unresolved = !res.problems.is_empty();
        self.summary.resolutions += 1;
        if res.rules != self.active.rules {
            self.g
                .set_allow_rules(&res.rules)
                .map_err(|e| format!("cannot set allow rules: {e}"))?;
            let line = format!(
                "{} rules re-resolved: {} allow rules ({} old keys kept while still running)",
                names::utc(SystemTime::now()),
                res.rules.len(),
                res.retained.len()
            );
            self.log.info(&line);
            warn_problems(&res.problems, &mut self.log);
            self.active.rules = res.rules;
        }
        for dir in self.active.resolver.watch_dirs() {
            let _ = self.watcher.watch(&dir);
        }
        self.next_refresh = match self.retry_until {
            Some(t) if unresolved && Instant::now() < t => Instant::now() + RETRY_EVERY,
            _ => Instant::now() + REFRESH_EVERY,
        };
        Ok(())
    }

    /// Answers the control socket. Returns the result of a canary run asked
    /// for there, if any, so the loop treats a failure like the periodic one.
    fn serve_control(&mut self) -> Option<Result<String, String>> {
        let requests = self.control.as_ref()?.pending();
        let mut canary = None;
        for req in requests {
            let reply = match req.command.clone() {
                Err(e) => control::reply(false, &e),
                Ok(cmd) => match cmd.as_str() {
                    "status" => serde_json::to_string(&self.status()).unwrap_or_default(),
                    "reload" => {
                        let (ok, msg) = self.reload("control socket");
                        control::reply(ok, &msg)
                    }
                    "relax" => {
                        let (ok, msg) = self.relax("control socket");
                        control::reply(ok, &msg)
                    }
                    "restore" => {
                        let (ok, msg) = self.restore("control socket");
                        control::reply(ok, &msg)
                    }
                    "snapshot" => {
                        let dropped = self.g.dropped().unwrap_or(0);
                        match &mut self.learning {
                            Some(l) => match l.snapshot(dropped) {
                                Ok(()) => {
                                    control::reply(true, &format!("wrote {}", l.out().display()))
                                }
                                Err(e) => control::reply(false, &e),
                            },
                            None => control::reply(false, "this process is not learning"),
                        }
                    }
                    _ => {
                        let r = self.canary_run();
                        let reply = match &r {
                            Ok(m) => control::reply(true, m),
                            Err(m) => control::reply(false, m),
                        };
                        canary = Some(r);
                        reply
                    }
                },
            };
            req.reply(&reply);
        }
        canary
    }

    /// Runs every working hook's canary again when it is time.
    fn canary_tick(&mut self) -> Option<String> {
        let next = self.next_canary?;
        if Instant::now() < next {
            return None;
        }
        self.next_canary = self.opts.canary_every.map(|d| Instant::now() + d);
        self.canary_run().err()
    }

    /// Every hook that proved itself at start proves itself again.
    fn canary_run(&mut self) -> Result<String, String> {
        let mut failed = Vec::new();
        let mut proved = 0;
        for rec in self.canary.iter_mut().filter(|r| r.working) {
            let mut result = self.g.self_test(rec.hook, CANARY_TIMEOUT);
            if sabotaged(rec.hook) {
                result = SelfTest::Silent;
            }
            rec.last = Some(SystemTime::now());
            match result {
                SelfTest::Fired => {
                    proved += 1;
                    rec.result = "ok".into();
                }
                SelfTest::TriggerFailed(why) => {
                    // The trigger did not reach the kernel: inconclusive.
                    rec.result = format!("inconclusive: {why}");
                }
                other => {
                    rec.result = format!("failed: {other:?}");
                    failed.push(format!(
                        "{} at {} ({other:?})",
                        rec.hook.name(),
                        rec.tier.label()
                    ));
                }
            }
        }
        if failed.is_empty() {
            Ok(format!("{proved} hooks proved themselves"))
        } else {
            Err(failed.join(", "))
        }
    }

    /// Returns whether to exit: only when systemd holds the programs
    /// and restarts the service; run by hand, exiting would leave the host
    /// unprotected, so the process stays up, degraded.
    fn canary_failed(&mut self, why: String) -> bool {
        let now = names::utc(SystemTime::now());
        let exit = self.summary.held_by_systemd;
        let msg = format!(
            "{now} speculor: CANARY FAILED: {why} stopped proving it works. {}",
            if exit {
                "Exiting so systemd restarts speculor, which tests every hook again; the programs \
                 systemd holds stay attached meanwhile."
            } else {
                "Not under systemd: staying up, degraded; restart speculor to test every hook again."
            }
        );
        self.log.entry(
            Priority::Crit,
            &msg,
            &[("SPECULOR_EVENT", "canary_failed".into())],
        );
        let _ = crate::sdnotify::notify(&format!("STATUS=degraded: canary failed: {why}"));
        self.degraded.push(format!("canary failed: {why}"));
        if exit {
            self.summary.canary_failed = Some(why);
        }
        exit
    }

    fn status(&self) -> Status {
        Status {
            version: env!("CARGO_PKG_VERSION"),
            pid: self.me,
            started: names::utc(self.started),
            mode: self.mode(),
            policy: self.policy_path.display().to_string(),
            policy_loaded: self.active.present.then(|| names::utc(self.active.loaded)),
            allow_rules: self.active.rules.len(),
            cuts: {
                let mut v: Vec<&'static str> = Vec::new();
                for (_, what) in needs(&self.active.cut) {
                    if !v.contains(&what) {
                        v.push(what);
                    }
                }
                v
            },
            user_namespace_creation: if !self.active.cut.userns {
                "open"
            } else if self.relaxed {
                "relaxed"
            } else if self.opts.observe {
                "audited"
            } else {
                "cut"
            },
            hooks: self
                .canary
                .iter()
                .map(|c| HookStatus {
                    hook: c.hook.name(),
                    tier: c.tier.label(),
                    working: c.working,
                    last_canary: c.last.map(names::utc),
                    canary: c.result.clone(),
                })
                .collect(),
            hooks_off: if self.g.plan().iter().any(|(h, _)| *h == Hook::FileIoctl)
                || wants_ldisc_hook(self.active.present, &self.active.cut, &self.shield_layers())
            {
                Vec::new()
            } else {
                vec![(
                    "file_ioctl",
                    "tty_ldisc = false: not attached, no cost on ioctls",
                )]
            },
            decisions: Counters {
                denied: self.summary.denied,
                allowed_by_rule: self.summary.allowed_by_rule,
                audited: self.summary.audited,
                lost: self.g.dropped().unwrap_or(0),
            },
            held_by_systemd: self.summary.held_by_systemd,
            learning: self.learning.as_ref().map(|l| LearningStatus {
                candidates: l.out().display().to_string(),
                state: l.state().map(|s| s.display().to_string()),
                observations: l.observations(),
                last_snapshot: l.last_snapshot().map(names::utc),
            }),
            degraded: {
                let mut d = self.degraded.clone();
                if let Some(sh) = &self.shields {
                    d.extend(sh.problem.clone());
                    d.extend(sh.notes.iter().filter(|n| n.starts_with("stale")).map(|n| {
                        format!(
                            "shield feed {n}: the shields in force stay, no new ones are accepted"
                        )
                    }));
                }
                d
            },
            shields: self.shields.as_ref().map(ShieldState::status),
        }
    }
}

/// What `speculor status` shows.
#[derive(Debug, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub pid: u32,
    pub started: String,
    pub mode: &'static str,
    pub policy: String,
    /// When the policy in force was read; `None`: no policy file.
    pub policy_loaded: Option<String>,
    pub allow_rules: usize,
    /// What the policy in force cuts, for people.
    pub cuts: Vec<&'static str>,
    pub user_namespace_creation: &'static str,
    pub hooks: Vec<HookStatus>,
    /// Hooks left out on purpose, with why.
    pub hooks_off: Vec<(&'static str, &'static str)>,
    pub decisions: Counters,
    pub held_by_systemd: bool,
    pub learning: Option<LearningStatus>,
    pub degraded: Vec<String>,
    pub shields: Option<ShieldsStatus>,
}

#[derive(Debug, Serialize)]
pub struct ShieldsStatus {
    pub feed_version: u64,
    pub trust_anchor: String,
    pub kernel: KernelFacts,
    pub problem: Option<String>,
    pub notes: Vec<String>,
    pub shields: Vec<ShieldStatus>,
    pub withdrawn: Vec<(String, Option<String>)>,
}

#[derive(Debug, Serialize)]
pub struct ShieldStatus {
    pub id: String,
    pub title: String,
    pub mode: &'static str,
    pub why: String,
    pub would_deny: u64,
    pub programs: Vec<String>,
    pub since: Option<String>,
    /// The module that turned the fallback cut on.
    pub fallback: Option<String>,
    /// "class" or "flaw".
    pub kind: &'static str,
    /// The host's policy already cuts all of it.
    pub covered: bool,
    /// Programs its hints allow here.
    pub hints: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct HookStatus {
    pub hook: &'static str,
    pub tier: &'static str,
    pub working: bool,
    pub last_canary: Option<String>,
    pub canary: String,
}

#[derive(Debug, Serialize)]
pub struct Counters {
    pub denied: u64,
    pub allowed_by_rule: u64,
    pub audited: u64,
    pub lost: u64,
}

#[derive(Debug, Serialize)]
pub struct LearningStatus {
    pub candidates: String,
    pub state: Option<String>,
    pub observations: usize,
    pub last_snapshot: Option<String>,
}

/// A module load or usermode-helper exec the gate let through with no
/// reason against it.
fn passed_gate(e: &GuardEvent) -> bool {
    matches!(e.hook, Hook::KernelReadFile | Hook::BprmCheck)
        && !e.denied
        && e.reason & (REASON_UNTRUSTED | REASON_BLOCKED) == 0
}

/// Whether the policy in force cuts (denies, or under --observe would deny)
/// the operation of `e`, as opposed to auditing it only for learning.
fn cut_covers(cut: &Cut, relaxed: bool, e: &GuardEvent) -> bool {
    let inside = e.reason & REASON_USERNS != 0;
    match e.hook {
        Hook::SocketCreate if inside => {
            let f = e.family as u32;
            policy::inside_sockets(&cut.userns_inside)
                .iter()
                .any(|&(cf, cp)| cf == f && (cp.is_none() || cp == Some(e.protocol)))
        }
        Hook::SocketCreate => {
            let f = e.family as u32;
            cut.socket_families.resolve().contains(&f)
                || policy::protocol_pairs(&cut.socket_protocols).contains(&(f, e.protocol))
        }
        Hook::UsernsCreate => cut.userns && !relaxed,
        Hook::SocketSetsockopt if inside => cut.userns_inside.contains(&UsernsOp::Xtables),
        Hook::SocketSetsockopt => !cut.socket_options.is_empty(),
        Hook::FsContextParseParam => policy::inside_cuts(&cut.userns_inside, &Operation::of(e)),
        Hook::NetlinkSend => cut.userns_inside.contains(&UsernsOp::NetSched),
        Hook::KernelModuleRequest => cut.module_autoload,
        Hook::KernelReadFile => {
            (e.reason & REASON_UNTRUSTED != 0 && cut.module_integrity)
                || (e.reason & REASON_BLOCKED != 0 && !cut.blocked_modules.is_empty())
        }
        Hook::BprmCheck => e.reason & REASON_UNTRUSTED != 0 && cut.executor,
        Hook::FileIoctl => cut.tty_ldisc,
        Hook::IoUring => cut.io_uring,
    }
}

/// Under systemd: hands this guard's programs to the service's descriptor
/// store, so they outlive this process (a crash, restart or upgrade) until
/// systemd starts the service again or stops it; then releases the
/// programs an earlier process handed over. Ours are stored under a name of
/// their own before the old ones go, so at every moment at least one set
/// is attached. Says READY=1. Returns whether systemd holds ours.
fn handover(
    g: &Guard,
    inherited: Vec<(String, std::os::fd::OwnedFd)>,
    status: &str,
    log: &mut Log,
) -> bool {
    use crate::sdnotify;
    let ours = format!("speculor-{}", std::process::id());
    let held = match sdnotify::store(&ours, &g.link_fds()) {
        Ok(stored) => stored,
        Err(e) => {
            log.warning(&format!(
                "warning: cannot hand the programs to systemd ({e}); they detach when this \
                 process exits"
            ));
            false
        }
    };
    let old: std::collections::BTreeSet<String> = inherited
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| name.starts_with("speculor-") && *name != ours)
        .collect();
    for name in &old {
        if let Err(e) = sdnotify::remove(name) {
            log.warning(&format!("warning: cannot release {name} from systemd: {e}"));
        }
    }
    let n = inherited.len();
    // Our copies of the old programs: they detach now, ours being attached
    // and proven.
    drop(inherited);
    if n > 0 {
        log.notice(&format!(
            "speculor: took over from the previous process: its {n} programs were released after \
             ours were attached and proven"
        ));
    }
    if held {
        log.info(
            "speculor: programs handed to systemd: they stay attached across a crash, restart or \
             upgrade of this service, and detach when it stops",
        );
    }
    let _ = sdnotify::notify(&format!("READY=1\nSTATUS={status}"));
    held
}

/// `<now> 37 more in 10s like: DENY  socket_create ...`: the first report,
/// without its time.
fn repeat_line(now: &str, n: u64, every: Duration, first: &str) -> String {
    let rest = first.split_once(' ').map_or(first, |(_, r)| r);
    format!("{now} {n} more in {}s like: {rest}", every.as_secs())
}

/// A policy read and checked, not yet applied.
struct Pending {
    cut: Cut,
    kernel: Vec<KernelApproval>,
    /// The policy's own allow rules (shields add theirs).
    specs: Vec<AllowSpec>,
    resolver: Resolver,
    /// The policy file exists (learning only otherwise).
    present: bool,
    settings: ShieldSettings,
}

fn prepare(policy_path: &Path, optional: bool) -> Result<Pending, String> {
    if optional && !policy_path.exists() {
        return Ok(Pending {
            cut: Cut::none(),
            kernel: Vec::new(),
            specs: Vec::new(),
            resolver: Resolver::new(Vec::new())?,
            present: false,
            settings: ShieldSettings::default(),
        });
    }
    let policy = policy::load_policy(policy_path)?;
    let cut = match policy.cut {
        Some(c) => c,
        None if optional => Cut::none(),
        None => {
            return Err(format!(
                "{}: no [cut] table, so nothing would be denied",
                policy_path.display()
            ));
        }
    };
    Ok(Pending {
        cut,
        kernel: policy.kernel,
        resolver: Resolver::new(policy.allow.clone())?,
        specs: policy.allow,
        present: true,
        settings: policy.shields,
    })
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

fn warn_unenforceable(cut: &Cut, working: &[Hook], log: &mut Log) {
    for (hook, what) in needs(cut) {
        if working.contains(&hook) {
            continue;
        }
        if hook == Hook::IoUring && speculor_bpf::guard::io_uring_closed_by_sysctl() {
            // The kernel refuses before any hook could: nothing to prove.
            log.info(
                "speculor: io_uring is already closed for everyone \
                 (kernel.io_uring_disabled = 2); restart speculor if you reopen it",
            );
        } else {
            log.warning(&format!(
                "warning: cannot enforce {what}: {} works at no tier on this kernel",
                hook.name()
            ));
        }
    }
}

fn warn_problems(problems: &[(usize, String)], log: &mut Log) {
    for (i, p) in problems {
        log.warning(&format!(
            "warning: allow rule {}: {p} (no rule: denied)",
            rule_no(*i)
        ));
    }
}

fn rule_no(i: usize) -> String {
    if i == usize::MAX {
        "(all)".into()
    } else {
        (i + 1).to_string()
    }
}

/// The commands that steer this process: through systemd when it runs as
/// the `speculor` service (its pid changes on every restart), by pid
/// otherwise.
#[derive(Debug, Clone)]
struct Control {
    reload: String,
    relax: String,
    restore: String,
}

impl Control {
    fn for_this_process() -> Self {
        // Running as the unit: this process's cgroup is the unit's.
        let in_unit = std::fs::read_to_string("/proc/self/cgroup")
            .unwrap_or_default()
            .lines()
            .any(|l| l.starts_with("0::") && l.ends_with("/speculor.service"));
        if in_unit {
            Self {
                reload: "sudo systemctl reload speculor".into(),
                relax: "sudo systemctl kill -s USR1 speculor".into(),
                restore: "sudo systemctl kill -s USR2 speculor".into(),
            }
        } else {
            Self::pid(std::process::id())
        }
    }

    fn pid(pid: u32) -> Self {
        Self {
            reload: format!("sudo kill -HUP {pid}"),
            relax: format!("sudo kill -USR1 {pid}"),
            restore: format!("sudo kill -USR2 {pid}"),
        }
    }
}

/// How the operator steers the running process, for this policy.
fn controls(cut: &Cut, ctl: &Control) -> String {
    let mut s = format!(
        "speculor: after editing the policy, reload it with: {}",
        ctl.reload
    );
    if cut.userns {
        s += &format!(
            "\nspeculor: creating user namespaces is cut. To allow it at once: \
             {} ({}); to cut it again: {}",
            ctl.relax,
            if cut.userns_inside.is_empty() {
                "nothing stays cut inside them: this policy has no userns_inside".to_string()
            } else {
                "operations inside them stay cut".to_string()
            },
            ctl.restore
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

/// How strong an action is: deny over audit over nothing.
fn rank(a: Action) -> u8 {
    match a {
        Action::None => 0,
        Action::Audit => 1,
        Action::Deny => 2,
    }
}

fn stronger(a: Action, b: Action) -> Action {
    if rank(b) > rank(a) { b } else { a }
}

/// Every operation of every source, once, with the strongest action any
/// source gives it.
fn combine<T: PartialEq>(sources: Vec<(Vec<T>, Action)>) -> Vec<(T, Action)> {
    let mut v: Vec<(T, Action)> = Vec::new();
    for (items, a) in sources {
        if a == Action::None {
            continue;
        }
        for it in items {
            match v.iter_mut().find(|(x, _)| *x == it) {
                Some(e) => e.1 = stronger(e.1, a),
                None => v.push((it, a)),
            }
        }
    }
    v
}

/// The strongest action among the layers whose cut matches.
fn strongest(layers: &[(&Cut, Action)], cuts: impl Fn(&Cut) -> bool) -> Action {
    layers
        .iter()
        .filter(|(c, _)| cuts(c))
        .fold(Action::None, |acc, (_, a)| stronger(acc, *a))
}

/// Writes the policy, the shields in force and learning to the guard. Each
/// layer is a cut with one action: the policy's (deny, or audit under
/// --observe) and each shield's (audit while it proves itself, deny once
/// enforced); an operation gets the strongest action of the layers that
/// cut it, and while `learning` what none cuts is audited, so it is seen.
/// The autoload matrix, module integrity and the executor gate are the
/// policy's alone. Everything is written every time, so nothing of an
/// earlier policy or shield set is left behind.
#[allow(clippy::too_many_arguments)]
fn apply(
    g: &Guard,
    cut: &Cut,
    act: Action,
    shields: &[(Cut, Action)],
    kernel: &[KernelApproval],
    rules: &[AllowRule],
    ksyms: &Ksyms,
    learning: bool,
    log: &mut Log,
) -> Result<(), String> {
    let err = |what: &str, e: &dyn std::fmt::Display| format!("cannot set {what}: {e}");
    let mut layers: Vec<(&Cut, Action)> = vec![(cut, act)];
    layers.extend(shields.iter().map(|(c, a)| (c, *a)));
    let watch = |b: bool| {
        if learning && b {
            Action::Audit
        } else {
            Action::None
        }
    };
    g.set_allow_rules(rules)
        .map_err(|e| err("allow rules", &e))?;
    for f in 0..MAX_FAMILY {
        let a = stronger(
            strongest(&layers, |c| c.socket_families.resolve().contains(&f)),
            watch(!learn::EVERYDAY_FAMILIES.contains(&f)),
        );
        g.set_socket_family(f, a)
            .map_err(|e| err("socket families", &e))?;
    }
    g.set_userns(stronger(strongest(&layers, |c| c.userns), watch(true)))
        .map_err(|e| err("user namespaces", &e))?;
    g.set_uring(stronger(strongest(&layers, |c| c.io_uring), watch(true)))
        .map_err(|e| err("io_uring", &e))?;
    // The operations learning watches inside user namespaces: the defaults
    // and overlay.
    let watched = learn::audited_inside();
    let from_layers = |f: &dyn Fn(&Cut) -> Vec<_>| -> Vec<(Vec<_>, Action)> {
        layers.iter().map(|(c, a)| (f(c), *a)).collect()
    };
    let mut inside = from_layers(&|c: &Cut| policy::inside_sockets(&c.userns_inside));
    inside.push((policy::inside_sockets(&watched), watch(true)));
    g.set_userns_inside(&combine(inside))
        .map_err(|e| err("operations inside user namespaces", &e))?;
    let mut sockopts: Vec<(Vec<(i32, i32)>, Action)> = layers
        .iter()
        .map(|(c, a)| (policy::inside_sockopts(&c.userns_inside), *a))
        .collect();
    sockopts.push((policy::inside_sockopts(&watched), watch(true)));
    g.set_userns_sockopt(&combine(sockopts))
        .map_err(|e| err("socket options inside user namespaces", &e))?;
    let mut options: Vec<(Vec<(i32, i32)>, Action)> = layers
        .iter()
        .map(|(c, a)| (policy::option_sockopts(&c.socket_options), *a))
        .collect();
    options.push((
        policy::option_sockopts(&policy::SocketOption::ALL),
        watch(true),
    ));
    g.set_sockopt_rules(&combine(options))
        .map_err(|e| err("socket options", &e))?;
    let mut protocols: Vec<(Vec<(u32, i32)>, Action)> = layers
        .iter()
        .map(|(c, a)| (policy::protocol_pairs(&c.socket_protocols), *a))
        .collect();
    protocols.push((
        policy::protocol_pairs(&policy::SocketProtocol::ALL),
        watch(true),
    ));
    g.set_socket_protocols(&combine(protocols))
        .map_err(|e| err("transport protocols", &e))?;
    if g.plan().iter().any(|(h, _)| *h == Hook::FileIoctl) {
        g.set_ldisc(stronger(strongest(&layers, |c| c.tty_ldisc), watch(true)))
            .map_err(|e| err("terminal line disciplines", &e))?;
    }
    if g.plan().iter().any(|(h, _)| *h == Hook::NetlinkSend) {
        g.set_netsched(stronger(
            strongest(&layers, |c| c.userns_inside.contains(&UsernsOp::NetSched)),
            watch(true),
        ))
        .map_err(|e| err("traffic control inside user namespaces", &e))?;
    }
    let host_only = stronger(
        strongest(&layers, |c| policy::inside_fs(&c.userns_inside).0),
        watch(true),
    );
    let mut types: Vec<(Vec<&str>, Action)> = layers
        .iter()
        .map(|(c, a)| (policy::inside_fs(&c.userns_inside).1, *a))
        .collect();
    types.push((policy::inside_fs(&watched).1, watch(true)));
    g.set_userns_fs(host_only, &combine(types))
        .map_err(|e| err("mounts inside user namespaces", &e))?;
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
                    log.warning(&format!(
                        "warning: kernel rule for {}: no such function in this kernel",
                        k.function
                    ));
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
        g.set_module_default(watch(true))
            .map_err(|e| err("module requests", &e))?;
    }
    let blocked = combine(
        layers
            .iter()
            .map(|(c, a)| (c.blocked_modules.iter().map(String::as_str).collect(), *a))
            .collect(),
    );
    g.set_blocked_modules(&blocked)
        .map_err(|e| err("blocked modules", &e))?;
    let on = |b: bool| if b { act } else { Action::None };
    g.set_load_policy(&LoadPolicy {
        integrity: stronger(on(cut.module_integrity), watch(true)),
        // The strongest block; each module carries its own action.
        blocked: blocked
            .iter()
            .fold(Action::None, |acc, (_, a)| stronger(acc, *a)),
        executor: stronger(on(cut.executor), watch(true)),
    })
    .map_err(|e| err("load and executor stages", &e))?;
    Ok(())
}

/// Whether an allow rule covers a learned observation (same operation and
/// identity), to tell what was used "outside the allow rules".
fn covers_observation(s: &AllowSpec, o: &learn::Observation) -> bool {
    s.hook == o.op.hook
        && s.family.is_none_or(|f| o.op.family == Some(f))
        && s.protocol.is_none_or(|p| o.op.protocol == Some(p))
        && s.module
            .as_deref()
            .is_none_or(|m| o.op.module.as_deref() == Some(m))
        && s.exe
            .as_ref()
            .is_none_or(|e| o.exe_path.as_ref() == Some(e))
        && s.euid.is_none_or(|u| u == o.euid)
        && match &s.service {
            None => true,
            Some(Service::Unit(u)) => o.cgroup_path.as_ref().is_some_and(|p| p.ends_with(u)),
            Some(Service::Cgroup(c)) => o.cgroup_path.as_ref() == Some(c),
        }
}

/// What learning saw of a cut: how long it learned and which programs
/// outside `allowed` used it.
fn history_for(
    learning: Option<&LearnSession>,
    allowed: &[AllowSpec],
    cut: &Cut,
) -> Option<shield::History> {
    let l = learning?;
    let mut users: Vec<String> = l
        .observation_list()
        .into_iter()
        .filter(|o| shield::uses(cut, &o.op))
        .filter(|o| !allowed.iter().any(|s| covers_observation(s, o)))
        .map(|o| {
            o.exe_path.as_ref().map_or_else(
                || format!("[{}]", o.comms.iter().next().cloned().unwrap_or_default()),
                |p| p.display().to_string(),
            )
        })
        .collect();
    users.sort();
    users.dedup();
    Some(shield::History {
        learned: l.observed(),
        users,
    })
}

/// A shield as the daemon holds it.
#[derive(Debug, Clone)]
struct Live {
    stored: Stored,
    applies: Applies,
    mode: Mode,
    why: String,
    /// The cut in force: the shield's, plus its fallback when needed.
    cut: Cut,
    /// The module that turned the fallback on.
    fallback: Option<String>,
    /// Allow rules from its hints on this host: (program, rule).
    hints: Vec<(String, AllowSpec)>,
    /// The host's policy already cuts all of it.
    covered: bool,
}

/// The daemon's shields: the store, what it loaded, and what each does.
#[derive(Debug)]
struct ShieldState {
    store: Store,
    anchor_path: PathBuf,
    anchor: Option<speculor_shield::envelope::Envelope>,
    facts: KernelFacts,
    live: Vec<Live>,
    withdrawn: Vec<(String, Option<String>)>,
    feed_version: u64,
    runtime: BTreeMap<String, Runtime>,
    notes: Vec<String>,
    /// Why the stored shields could not be read (the last good set stays).
    problem: Option<String>,
    dirty: bool,
    modules: shield::Modules,
}

impl ShieldState {
    fn new(opts: &ShieldOpts) -> Self {
        let store = Store::new(&opts.store);
        let runtime = store.runtime();
        Self {
            anchor: shield::load_anchor(&opts.anchor).ok(),
            anchor_path: opts.anchor.clone(),
            facts: KernelFacts::read(Path::new("/")),
            live: Vec::new(),
            withdrawn: Vec::new(),
            feed_version: 0,
            runtime,
            notes: Vec::new(),
            problem: None,
            dirty: false,
            modules: shield::Modules::read(Path::new("/")),
            store,
        }
    }

    /// Reads the store again. A store that fails its check leaves the last
    /// good set in force.
    fn load(&mut self) {
        // The anchor is read again too: a package that brings one, or an
        // operator who installs it, needs no restart. One that vanished
        // leaves the last one read in force.
        if let Ok(a) = shield::load_anchor(&self.anchor_path) {
            self.anchor = Some(a);
        }
        let Some(anchor) = &self.anchor else {
            return;
        };
        match self.store.load(anchor, speculor_shield::time::now()) {
            Ok(l) => {
                self.live = l
                    .shields
                    .into_iter()
                    .map(|stored| Live {
                        applies: stored.shield.applies_to(&self.facts),
                        cut: stored.shield.cut.clone(),
                        stored,
                        mode: Mode::Off,
                        why: String::new(),
                        fallback: None,
                        hints: Vec::new(),
                        covered: false,
                    })
                    .collect();
                for l in &mut self.live {
                    let rt = self.runtime.entry(l.stored.shield.id.clone()).or_default();
                    if rt.sha256 != l.stored.sha256 {
                        // A new version of the shield starts over.
                        *rt = Runtime {
                            sha256: l.stored.sha256.clone(),
                            ..Runtime::default()
                        };
                        self.dirty = true;
                    }
                    l.mode = rt.mode.unwrap_or(Mode::Off);
                }
                self.withdrawn = l.withdrawn;
                self.feed_version = l.feed_version;
                self.notes = l.notes;
                self.problem = None;
            }
            Err(e) => {
                self.problem = Some(format!(
                    "the stored shields failed their check ({e}); the last good set stays"
                ));
            }
        }
    }

    /// What each shield does now: its cut in force (the fallback joins when
    /// a module that defeats the narrow cut is in the kernel), its mode, and
    /// the allow rules its hints make here. Returns what changed, to report,
    /// and whether the guard must be written again.
    /// `policy`: the policy's cut when it denies (not observing), to say
    /// which shields it already covers.
    fn evaluate(
        &mut self,
        policy: Option<&Cut>,
        settings: &ShieldSettings,
        history: &dyn Fn(&Cut) -> Option<shield::History>,
    ) -> (Vec<(String, String)>, bool) {
        let now = speculor_shield::time::now();
        let root = Path::new("/");
        let mut said = Vec::new();
        let mut changed = false;
        for l in &mut self.live {
            let id = l.stored.shield.id.clone();
            let (cut, fallback) = shield::cut_in_force(&l.stored.shield, &self.modules, root);
            if fallback != l.fallback {
                said.push((
                    id.clone(),
                    match &fallback {
                        Some(m) => format!(
                            "shield {id}: {m} is already in the kernel, so its narrow cut cannot \
                             work here; its fallback cut joins it"
                        ),
                        None => format!("shield {id}: its fallback cut is no longer needed"),
                    },
                ));
                changed = true;
            }
            let rt = self.runtime.entry(id.clone()).or_default();
            let before = rt.first_active;
            let h = history(&cut);
            let (mode, why) =
                shield::evaluate(&l.stored.shield, &l.applies, settings, h.as_ref(), rt, now);
            if rt.first_active != before {
                self.dirty = true;
            }
            if rt.mode != Some(mode) {
                rt.mode = Some(mode);
                rt.since = Some(now);
                self.dirty = true;
                said.push((id.clone(), format!("shield {id}: {} ({why})", mode.label())));
                changed = true;
            }
            let hints = if mode == Mode::Off {
                Vec::new()
            } else {
                shield::hint_rules(&l.stored.shield, &cut, settings, root)
            };
            for (name, spec) in hints.iter().filter(|h| !l.hints.contains(h)) {
                said.push((
                    id.clone(),
                    format!(
                        "shield {id}: allowing {name} ({}{}) for {}, as the shield's allow hint \
                         says; to refuse it: [shields] refuse_hints = [\"{id}:{name}\"]",
                        spec.exe
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                        match (&spec.service, spec.euid) {
                            (Some(Service::Unit(u)), _) => format!(", {u}"),
                            (_, Some(uid)) => format!(", uid {uid}"),
                            _ => String::new(),
                        },
                        Operation::of_spec(spec).describe()
                    ),
                ));
            }
            if hints != l.hints {
                changed = true;
            }
            l.covered = mode != Mode::Off && policy.is_some_and(|p| shield::covered_by(p, &cut));
            l.mode = mode;
            l.why = why;
            l.cut = cut;
            l.fallback = fallback;
            l.hints = hints;
        }
        (said, changed)
    }

    /// The allow rules every shield in force makes from its hints.
    fn hint_specs(&self) -> Vec<AllowSpec> {
        self.live
            .iter()
            .flat_map(|l| l.hints.iter().map(|(_, s)| s.clone()))
            .collect()
    }

    fn layers(&self, observe: bool) -> Vec<(Cut, Action)> {
        self.live
            .iter()
            .filter_map(|l| match l.mode {
                Mode::Audit | Mode::Held => Some((l.cut.clone(), Action::Audit)),
                Mode::Enforce if observe => Some((l.cut.clone(), Action::Audit)),
                Mode::Enforce => Some((l.cut.clone(), Action::Deny)),
                Mode::Off => None,
            })
            .collect()
    }

    /// The shields in force whose cut covers `e`'s operation, and the hint
    /// that let it through, if one did.
    fn covering(&self, e: &GuardEvent) -> Vec<(String, Mode, Option<String>)> {
        self.live
            .iter()
            .filter(|l| l.mode != Mode::Off && cut_covers(&l.cut, false, e))
            .map(|l| {
                let hint = e
                    .allowed
                    .then(|| {
                        l.hints
                            .iter()
                            .find(|(_, s)| s.exe.is_some() && s.exe == e.exe_path)
                            .map(|(n, _)| n.clone())
                    })
                    .flatten();
                (l.stored.shield.id.clone(), l.mode, hint)
            })
            .collect()
    }

    fn save(&mut self) -> Option<String> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        self.store.save_runtime(&self.runtime).err()
    }

    fn status(&self) -> ShieldsStatus {
        ShieldsStatus {
            feed_version: self.feed_version,
            trust_anchor: match &self.anchor {
                Some(_) => self.anchor_path.display().to_string(),
                None => format!(
                    "none at {}: this build has no root of trust yet (the key ceremony is \
                     pending), so no shield applies",
                    self.anchor_path.display()
                ),
            },
            kernel: self.facts.clone(),
            problem: self.problem.clone(),
            notes: self.notes.clone(),
            shields: self
                .live
                .iter()
                .map(|l| {
                    let rt = self.runtime.get(&l.stored.shield.id);
                    ShieldStatus {
                        id: l.stored.shield.id.clone(),
                        title: l.stored.shield.title.clone(),
                        mode: l.mode.label(),
                        why: l.why.clone(),
                        would_deny: rt.map_or(0, |r| r.would_deny),
                        programs: rt
                            .map(|r| r.programs.iter().cloned().collect())
                            .unwrap_or_default(),
                        since: rt.and_then(|r| r.since).map(speculor_shield::time::format),
                        fallback: l.fallback.clone(),
                        kind: match l.stored.shield.kind {
                            shield::Kind::Class => "class",
                            shield::Kind::Flaw => "flaw",
                        },
                        covered: l.covered,
                        hints: l
                            .hints
                            .iter()
                            .map(|(n, s)| {
                                format!(
                                    "{n} ({})",
                                    s.exe
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default()
                                )
                            })
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect(),
                    }
                })
                .collect(),
            withdrawn: self.withdrawn.clone(),
        }
    }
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
    decision(e, ksyms, users).line()
}

/// A decision taken apart, for its line and its journal fields.
struct Decision {
    verdict: &'static str,
    op: String,
    file: String,
    who: String,
    why: Vec<&'static str>,
    /// Shields that cut the operation, with what each does.
    shields: Vec<String>,
}

impl Decision {
    fn reasons(&self) -> String {
        self.why
            .iter()
            .map(|w| (*w).to_string())
            .chain(self.shields.iter().cloned())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn line(&self) -> String {
        format!(
            "{} {} {}{}  {}  [{}]",
            names::utc(SystemTime::now()),
            self.verdict,
            self.op,
            self.file,
            self.who,
            self.reasons()
        )
    }

    /// Searchable fields: `journalctl SPECULOR_VERDICT=DENY SPECULOR_HOOK=...`.
    fn fields(&self, e: &GuardEvent) -> Vec<(&'static str, String)> {
        let mut f = vec![
            ("SPECULOR_EVENT", "decision".to_string()),
            ("SPECULOR_VERDICT", self.verdict.trim().to_string()),
            ("SPECULOR_HOOK", e.hook.name().to_string()),
            ("SPECULOR_OPERATION", self.op.clone()),
            ("SPECULOR_REASON", self.reasons()),
        ];
        if e.origin.kthread {
            f.push(("SPECULOR_PROGRAM", self.who.clone()));
        } else {
            f.push(("SPECULOR_PROGRAM", program(e)));
            f.push(("SPECULOR_UID", e.euid.to_string()));
            f.push(("SPECULOR_PID", e.tgid.to_string()));
        }
        f
    }
}

fn decision(e: &GuardEvent, ksyms: &Ksyms, users: &HashMap<u32, String>) -> Decision {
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
    if matches!(
        e.hook,
        Hook::SocketCreate | Hook::SocketSetsockopt | Hook::FsContextParseParam | Hook::NetlinkSend
    ) && e.reason & REASON_USERNS != 0
    {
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
    if e.hook == Hook::IoUring && !e.allowed {
        why.push("creating an io_uring is cut");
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
    let op = if e.hook == Hook::FsContextParseParam {
        format!(
            "mount {} inside a user namespace{}",
            policy::fs_name(&e.module),
            if e.reason & REASON_HOSTFS != 0 {
                " (only the host can mount it)"
            } else {
                ""
            }
        )
    } else if e.hook == Hook::NetlinkSend {
        format!(
            "netlink_send {} (traffic control) on a network owned by a user namespace",
            policy::tc_message_name(e.sock_type)
        )
    } else if e.hook == Hook::FileIoctl {
        format!(
            "file_ioctl TIOCSETD {} (a terminal's line discipline)",
            names::ldisc_name(e.family)
        )
    } else if e.hook == Hook::SocketSetsockopt && e.reason & REASON_USERNS != 0 {
        format!(
            "socket_setsockopt {} (x_tables) on a network owned by a user namespace",
            policy::sockopt_name(e.sock_type, e.protocol)
        )
    } else {
        Operation::of(e).describe()
    };
    Decision {
        verdict,
        op,
        file,
        who,
        why,
        shields: Vec::new(),
    }
}

/// For a denial an operator may need to undo, how to: `(dedup key, text)`.
/// Who uses a surface and what the kernel's fuzzer found in it, for hints:
/// what an operator weighs before allowing it.
fn surface_facts(s: Option<crate::posture::risk::SurfaceInfo>) -> String {
    let Some(s) = s else {
        return String::new();
    };
    let mut v = String::new();
    if let Some(u) = s.used_by {
        v += &format!(" Used by: {u}.");
    }
    if let Some((n, from)) = s.bugs.filter(|(n, _)| *n > 0) {
        v += &format!(" The kernel's fuzzer (syzbot) found {n} bugs in it since {from}.");
    }
    v
}

fn hint(e: &GuardEvent, ctl: &Control) -> Option<(String, String)> {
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
                 reload with `{}`, or stop cutting creation now with `{}`.",
                ctl.reload, ctl.relax
            ),
        )),
        Hook::IoUring => Some((
            format!("uring {prog}"),
            format!(
                "speculor: hint: {prog} tried to create an io_uring, which is cut.{} If this \
                 host relies on it, allow the program (speculor learn proposes the rule) and \
                 reload with `{}`, or set io_uring = false.",
                surface_facts(crate::posture::risk::surface("io_uring")),
                ctl.reload
            ),
        )),
        Hook::SocketCreate if e.reason & REASON_USERNS != 0 => Some((
            format!("inside {prog} {} {}", e.family, e.protocol),
            format!(
                "speculor: hint: {prog} asked for {} inside a user namespace, where it is cut. \
                 If it is a container or tool this host relies on, allow it (speculor learn \
                 proposes the rule) and reload with `{}`, or remove the operation from \
                 userns_inside.",
                names::socket_name(e.family as u32, Some(e.protocol)),
                ctl.reload
            ),
        )),
        Hook::FsContextParseParam if e.reason & REASON_HOSTFS != 0 => Some((
            format!("hostfs {prog} {}", e.module),
            format!(
                "speculor: hint: {prog} set up a mount of {} from inside a user namespace. Only \
                 the host can mount {}, so it could never succeed there: a misbehaving tool or an \
                 attempt to reach the filesystem's parser. Nothing to allow.",
                e.module, e.module
            ),
        )),
        Hook::FsContextParseParam => Some((
            format!("fs {prog} {}", e.module),
            format!(
                "speculor: hint: {prog} mounted {} inside a user namespace, where it is cut. If it \
                 is a container this host relies on (rootless podman or docker), allow it \
                 (speculor learn proposes the rule) and reload with `{}`, or remove \"fs-{}\" \
                 from userns_inside.",
                policy::fs_name(&e.module),
                ctl.reload,
                e.module
            ),
        )),
        Hook::NetlinkSend => Some((
            format!("tc {prog}"),
            format!(
                "speculor: hint: {prog} tried to change traffic control (qdiscs, filters) on a \
                 network owned by a user namespace, where it is cut. If it is a container or \
                 tool this host relies on, allow it (speculor learn proposes the rule) and reload \
                 with `{}`, or remove \"net-sched\" from userns_inside.",
                ctl.reload
            ),
        )),
        Hook::SocketSetsockopt if e.reason & REASON_USERNS == 0 => Some((
            format!("ulp {prog}"),
            format!(
                "speculor: hint: {prog} tried to attach a TCP upper-layer protocol (kTLS, ESP \
                 over TCP or SMC), which is cut. If this host relies on it (nginx or HAProxy \
                 with kTLS, NFS over TLS), allow it (speculor learn proposes the rule) and \
                 reload with `{}`, or remove \"tcp-ulp\" from socket_options.",
                ctl.reload
            ),
        )),
        Hook::KernelModuleRequest => {
            let s = crate::posture::risk::module_surface(&e.module);
            let boot = s.and_then(|s| s.module).map_or_else(
                || "list it in /etc/modules-load.d/".to_string(),
                |m| format!("echo {m} > /etc/modules-load.d/{m}.conf"),
            );
            Some((
                format!("kmod {prog} {}", e.module),
                format!(
                    "speculor: hint: {prog} asked the kernel to load a module ({}{}), which only \
                     privileged programs may do here.{} If this host relies on it, load the \
                     module at boot as root ({boot}) or allow the program (speculor learn \
                     proposes the rule), then reload with `{}`.",
                    e.module,
                    s.map(|s| format!(" for {}", s.title)).unwrap_or_default(),
                    surface_facts(s),
                    ctl.reload
                ),
            ))
        }
        Hook::SocketCreate => {
            let family = e.family as u32;
            let protocol = policy::is_inet(family).then_some(e.protocol);
            let s = crate::posture::risk::socket_surface(family, protocol);
            Some((
                format!("socket {prog} {family} {}", e.protocol),
                format!(
                    "speculor: hint: {prog} asked for {}{}, which is cut.{} If this host relies \
                     on it, allow the program (speculor learn proposes the rule) and reload with \
                     `{}`.",
                    names::socket_name(family, protocol),
                    s.map(|s| format!(" ({})", s.title)).unwrap_or_default(),
                    surface_facts(s),
                    ctl.reload
                ),
            ))
        }
        Hook::FileIoctl => Some((
            format!("ldisc {prog}"),
            format!(
                "speculor: hint: {prog} tried to set a terminal's line discipline ({}), which is \
                 cut: disciplines such as HDLC, GSM 07.10, SLIP and CAN are kernel code any user \
                 reaches on a terminal of their own. If this host relies on it (pppd, slattach, \
                 btattach, ldattach, gpsd), allow the program (speculor learn proposes the rule) \
                 and reload with `{}`, or set tty_ldisc = false.",
                names::ldisc_name(e.family),
                ctl.reload
            ),
        )),
        Hook::SocketSetsockopt => Some((
            format!("xtables {prog}"),
            format!(
                "speculor: hint: {prog} tried to configure x_tables (iptables, ebtables) on a \
                 network owned by a user namespace, where it is cut. If it is a container or tool \
                 this host relies on (rootless Docker or podman with iptables), allow it \
                 (speculor learn proposes the rule) and reload with `{}`, or remove \"xtables\" \
                 from userns_inside.",
                ctl.reload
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

    #[test]
    fn the_ioctl_hook_is_attached_only_where_line_disciplines_are_cut() {
        let mut c = cut();
        assert!(
            wants_ldisc_hook(false, &Cut::none(), &[]),
            "no policy: learning sees it"
        );
        assert!(
            wants_ldisc_hook(true, &Cut::none(), &[]),
            "a policy without [cut] only learns"
        );
        c.tty_ldisc = false;
        assert!(
            !wants_ldisc_hook(true, &c, &[]),
            "tty_ldisc = false: no cost on ioctls"
        );
        let mut shield = Cut::none();
        shield.tty_ldisc = true;
        assert!(
            wants_ldisc_hook(true, &c, &[(shield, Action::Audit)]),
            "a shield asks for it"
        );
        c.tty_ldisc = true;
        assert!(wants_ldisc_hook(true, &c, &[]));
    }

    fn cut() -> Cut {
        Cut {
            socket_families: Families::Rare,
            userns: true,
            userns_inside: vec![UsernsOp::NETFILTER],
            socket_protocols: vec![],
            socket_options: vec![],
            tty_ldisc: false,
            io_uring: false,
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
        let (_, text) = hint(&e, &Control::pid(7)).unwrap();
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
        let (_, text) = hint(&e, &Control::pid(7)).unwrap();
        assert!(
            text.contains("/usr/bin/bwrap") && text.contains("kill -USR1 7"),
            "{text}"
        );

        // A family cut: the hint says what the surface is, who uses it and
        // what the kernel's fuzzer found in it.
        let family_cut = denied(Hook::SocketCreate, 38, 0, 0);
        let (_, text) = hint(&family_cut, &Control::pid(7)).unwrap();
        assert!(
            text.contains("AF_ALG (38) (AF_ALG crypto sockets), which is cut")
                && text.contains("Used by: iwd")
                && text.contains("syzbot")
                && text.contains("kill -HUP 7"),
            "{text}"
        );
        assert!(describe(&family_cut, &ksyms, &users).contains("socket_create AF_ALG (38)"));
        // A transport cut inside an open family.
        let sctp = denied(Hook::SocketCreate, 2, 132, 0);
        assert!(
            describe(&sctp, &ksyms, &users).contains("socket_create AF_INET/IPPROTO_SCTP (2/132)")
        );
        let (_, text) = hint(&sctp, &Control::pid(7)).unwrap();
        assert!(
            text.contains("SCTP (over IPv4/IPv6)") && text.contains("telecom"),
            "{text}"
        );
        // A module request: what it opens, and how to load it at boot.
        let mut kmod = denied(Hook::KernelModuleRequest, 0, 0, 0);
        kmod.module = "net-pf-2-proto-132-type-1".into();
        let (_, text) = hint(&kmod, &Control::pid(7)).unwrap();
        assert!(
            text.contains("net-pf-2-proto-132-type-1 for SCTP (over IPv4/IPv6)")
                && text.contains("echo sctp > /etc/modules-load.d/sctp.conf"),
            "{text}"
        );
        assert!(
            describe(&kmod, &ksyms, &users)
                .contains("kernel_module_request net-pf-2-proto-132-type-1 for SCTP"),
            "{}",
            describe(&kmod, &ksyms, &users)
        );
    }

    #[test]
    fn x_tables_denials_name_the_option_and_the_way_back() {
        let e = denied(Hook::SocketSetsockopt, 2, 64, REASON_USERNS);
        let e = GuardEvent { sock_type: 0, ..e };
        let line = describe(&e, &Ksyms::default(), &HashMap::new());
        assert!(
            line.contains(
                "DENY  socket_setsockopt IPT_SO_SET_REPLACE (x_tables) on a network owned by a \
                 user namespace"
            ) && line.contains("[cut inside user namespaces, no allow rule]"),
            "{line}"
        );
        let (_, text) = hint(&e, &Control::pid(7)).unwrap();
        assert!(
            text.contains("kill -HUP 7") && text.contains("remove \"xtables\""),
            "{text}"
        );
    }

    #[test]
    fn a_trusted_helper_exec_is_not_a_decision() {
        let trusted = GuardEvent {
            denied: false,
            action: Action::Audit as u8,
            ..denied(Hook::BprmCheck, 0, 0, 0)
        };
        assert!(
            passed_gate(&trusted),
            "root-owned modprobe, nothing against it"
        );
        let untrusted = GuardEvent {
            reason: REASON_UNTRUSTED,
            ..trusted.clone()
        };
        assert!(
            !passed_gate(&untrusted),
            "an untrusted file is reported, audited or denied"
        );
        assert!(!passed_gate(&denied(
            Hook::BprmCheck,
            0,
            0,
            REASON_UNTRUSTED
        )));
        assert!(!passed_gate(&denied(Hook::SocketCreate, 38, 0, 0)));
    }

    #[test]
    fn tcp_ulp_denials_name_the_option_and_the_way_back() {
        let e = denied(Hook::SocketSetsockopt, 2, 31, 0);
        let e = GuardEvent { sock_type: 6, ..e };
        let line = describe(&e, &Ksyms::default(), &HashMap::new());
        assert!(
            line.contains("DENY  socket_setsockopt TCP_ULP (kTLS, ESP over TCP, SMC)")
                && line.contains("[no allow rule]"),
            "{line}"
        );
        let (key, text) = hint(&e, &Control::pid(7)).unwrap();
        assert!(key.starts_with("ulp "), "{key}");
        assert!(
            text.contains("kill -HUP 7") && text.contains("remove \"tcp-ulp\" from socket_options"),
            "{text}"
        );
    }

    #[test]
    fn mount_denials_say_whether_anything_could_be_allowed() {
        let users = HashMap::new();
        let ksyms = Ksyms::default();
        let ext4 = GuardEvent {
            module: "ext4".into(),
            ..denied(
                Hook::FsContextParseParam,
                0,
                0,
                REASON_USERNS | REASON_HOSTFS,
            )
        };
        let line = describe(&ext4, &ksyms, &users);
        assert!(
            line.contains("DENY  mount ext4 inside a user namespace (only the host can mount it)"),
            "{line}"
        );
        let (_, text) = hint(&ext4, &Control::pid(7)).unwrap();
        assert!(text.contains("Nothing to allow"), "{text}");
        let cgroup = GuardEvent {
            module: "cgroup".into(),
            ..denied(Hook::FsContextParseParam, 0, 0, REASON_USERNS)
        };
        assert!(
            describe(&cgroup, &ksyms, &users).contains("mount cgroup (v1) inside a user namespace")
        );
        let (_, text) = hint(&cgroup, &Control::pid(7)).unwrap();
        assert!(
            text.contains("remove \"fs-cgroup\"") && text.contains("kill -HUP 7"),
            "{text}"
        );
    }

    #[test]
    fn repeats_are_reported_against_the_first_line() {
        let first = "2026-11-29T20:00:00Z DENY  socket_create AF_ALG (38)  /x uid 1000 pid 7  [no allow rule]";
        assert_eq!(
            repeat_line("2026-11-29T20:00:10Z", 37, Duration::from_secs(10), first),
            "2026-11-29T20:00:10Z 37 more in 10s like: DENY  socket_create AF_ALG (38)  /x uid 1000 pid 7  [no allow rule]"
        );
    }

    #[test]
    fn controls_say_what_relaxing_keeps() {
        let c = controls(&cut(), &Control::pid(7));
        assert!(c.contains("kill -USR1") && c.contains("operations inside them stay cut"));
        let no_inside = Cut {
            userns_inside: vec![],
            ..cut()
        };
        assert!(controls(&no_inside, &Control::pid(7)).contains("nothing stays cut inside them"));
        let open = Cut {
            userns: false,
            ..cut()
        };
        assert!(!controls(&open, &Control::pid(7)).contains("USR1"));
    }
}
