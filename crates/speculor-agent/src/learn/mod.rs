//! Learning mode: audit every operation a shield could cut,
//! record who performs each one, and propose allow rules for review.
//!
//! Nothing is denied while learning, and nothing learned is enforced: the
//! output is a list of candidates that a person reviews before any of them
//! becomes policy. Rules are proposed in the strongest form the facts
//! support:
//!
//! 1. executable in a service (what + where);
//! 2. executable for one user (what + who);
//! 3. any program in a service, or any program of one user: coarse. These
//!    are written disabled (commented out), so enabling one is a deliberate
//!    choice.

pub mod names;
mod render;
pub mod state;
pub mod stop;
pub mod uring;
pub mod userns;

pub use render::{text, toml};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::{
    self, Action, AggKey, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, LoadPolicy,
    MAX_FAMILY, REASON_BLOCKED, REASON_HOSTFS, REASON_UNTRUSTED, REASON_USERNS, SelfTest, Tier,
};
use speculor_bpf::identity::{self, ExeKey, KeyError};
use speculor_bpf::ksyms::Ksyms;

/// Families every host uses (unix, inet, inet6, netlink). Auditing them
/// would flood the ring buffer, and no shield cuts them as a whole.
pub const EVERYDAY_FAMILIES: [u32; 4] = [1, 2, 10, 16];

/// How often the candidates file is rewritten during a session.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(60);

/// ` for <surface>` when the catalogue knows what a module or a module
/// request opens (`net-pf-2-proto-132-type-1` is SCTP), else nothing.
fn surface_for(module: &str) -> String {
    crate::posture::risk::module_surface(module)
        .map(|s| format!(" for {}", s.title))
        .unwrap_or_default()
}

/// An operation a shield could cut.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Operation {
    pub hook: Hook,
    pub family: Option<u32>,
    /// `socket_create` inside a user namespace: the protocol,
    /// which those cuts name.
    pub protocol: Option<i32>,
    pub module: Option<String>,
    /// Cut only because the caller is inside a user namespace.
    pub in_userns: bool,
}

impl Operation {
    pub fn of(e: &GuardEvent) -> Self {
        if e.hook == Hook::FsContextParseParam {
            return Self {
                hook: e.hook,
                family: None,
                protocol: None,
                module: Some(e.module.clone()),
                in_userns: true,
            };
        }
        if e.hook == Hook::IoUring {
            return Self {
                hook: e.hook,
                family: None,
                protocol: None,
                module: None,
                in_userns: false,
            };
        }
        if e.hook == Hook::FileIoctl {
            // One operation, whatever discipline was asked for.
            return Self {
                hook: e.hook,
                family: None,
                protocol: None,
                module: None,
                in_userns: false,
            };
        }
        if e.hook == Hook::NetlinkSend {
            // Every traffic control message is one operation.
            return Self {
                hook: e.hook,
                family: None,
                protocol: None,
                module: None,
                in_userns: true,
            };
        }
        if e.hook == Hook::SocketSetsockopt {
            // One operation per option name: TCP_ULP, cut for everyone, and
            // every x_tables option, cut inside user namespaces (one rule
            // covers them all).
            let ulp = (e.sock_type, e.protocol) == speculor_bpf::guard::TCP_ULP;
            return Self {
                hook: e.hook,
                family: None,
                protocol: None,
                module: Some(if ulp { "tcp-ulp" } else { "xtables" }.into()),
                in_userns: !ulp,
            };
        }
        let in_userns = e.hook == Hook::SocketCreate && e.reason & REASON_USERNS != 0;
        // IPv4 and IPv6 sockets reach the program only for a transport cut.
        let inet = e.hook == Hook::SocketCreate && crate::policy::is_inet(e.family as u32);
        Self {
            hook: e.hook,
            family: (e.hook == Hook::SocketCreate).then_some(e.family as u32),
            protocol: (in_userns || inet).then_some(e.protocol),
            // The module requested or loaded, or the file a usermode helper
            // executes.
            module: (e.hook != Hook::SocketCreate && e.hook != Hook::UsernsCreate)
                .then(|| e.module.clone()),
            in_userns,
        }
    }

    /// The operation an allow rule covers. Learning proposes a protocol for
    /// sockets cut inside user namespaces (netlink) and for transports cut
    /// for everyone (IPv4, IPv6); socket_setsockopt rules are about user
    /// namespaces unless they name `tcp-ulp`.
    pub fn of_spec(spec: &AllowSpec) -> Self {
        Self {
            hook: spec.hook,
            family: spec.family,
            protocol: spec.protocol,
            module: spec.module.clone(),
            in_userns: (spec.protocol.is_some()
                && !spec.family.is_some_and(crate::policy::is_inet))
                || spec.hook == Hook::FsContextParseParam
                || spec.hook == Hook::NetlinkSend
                || (spec.hook == Hook::SocketSetsockopt
                    && spec.module.as_deref() != Some("tcp-ulp")),
        }
    }

    pub fn describe(&self) -> String {
        match (self.hook, self.family, &self.module) {
            (Hook::SocketCreate, Some(f), _) if self.in_userns => format!(
                "socket_create {} inside a user namespace",
                names::socket_name(f, self.protocol)
            ),
            (Hook::SocketCreate, Some(f), _) => {
                format!("socket_create {}", names::socket_name(f, self.protocol))
            }
            (Hook::KernelModuleRequest, _, Some(m)) => {
                format!("kernel_module_request {m}{}", surface_for(m))
            }
            (Hook::KernelReadFile, _, Some(m)) => format!("module load {m}{}", surface_for(m)),
            (Hook::BprmCheck, _, Some(f)) => format!("usermode-helper exec {f}"),
            (Hook::FsContextParseParam, _, Some(t)) => format!(
                "mount {} inside a user namespace",
                crate::policy::fs_name(t)
            ),
            (Hook::FileIoctl, _, _) => "file_ioctl TIOCSETD (a terminal's line discipline)".into(),
            (Hook::IoUring, _, _) => "io_uring_setup (creating an io_uring)".into(),
            (Hook::NetlinkSend, _, _) => {
                "netlink_send traffic control configuration on a network owned by a user namespace"
                    .into()
            }
            (Hook::SocketSetsockopt, _, Some(o)) if o == "tcp-ulp" => {
                "socket_setsockopt TCP_ULP (kTLS, ESP over TCP, SMC)".into()
            }
            (Hook::SocketSetsockopt, _, _) => {
                "socket_setsockopt x_tables configuration on a network owned by a user namespace"
                    .into()
            }
            (hook, _, _) => hook.name().to_string(),
        }
    }
}

/// The raw identity the kernel reported; observations are kept apart by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RawWho {
    exe_dev: u32,
    exe_ino: u64,
    exe_gen: u32,
    exe_stat_dev: u32,
    fs_magic: u64,
    cgroup_id: u64,
    euid: u32,
    kthread: bool,
    cap_sys_module: bool,
    kfunc: u64,
}

#[cfg(test)]
impl RawWho {
    /// A user process's identity, for tests.
    fn of_parts(cgroup_id: u64) -> Self {
        Self {
            exe_dev: 0,
            exe_ino: 42,
            exe_gen: 7,
            exe_stat_dev: 0,
            fs_magic: 0xEF53,
            cgroup_id,
            euid: 0,
            kthread: false,
            cap_sys_module: false,
            kfunc: 0,
        }
    }
}

impl RawWho {
    fn of(e: &GuardEvent) -> Self {
        Self {
            exe_dev: e.exe_dev,
            exe_ino: e.exe_ino,
            exe_gen: e.exe_gen,
            exe_stat_dev: e.exe_stat_dev,
            fs_magic: e.fs_magic,
            cgroup_id: e.cgroup_id,
            euid: e.euid,
            kthread: e.origin.kthread,
            cap_sys_module: e.origin.cap_sys_module,
            kfunc: e.origin.kfunc,
        }
    }
}

/// Kernel functions that run work a user's request set in motion: a kernel
/// thread running one of them may act for an unprivileged user (a
/// handoff). Until the handoff is correlated, such requests are
/// treated like unattributed ones, never as trusted internal work.
pub const HANDOFF_FUNCTIONS: &[&str] = &[
    // Crypto template probes: an unprivileged AF_ALG bind can start one.
    "cryptomgr_probe",
];

/// Origin of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OriginClass {
    /// A user process, in its own context: the identity is exact.
    User {
        /// Holds `CAP_SYS_MODULE` in the initial user namespace.
        privileged: bool,
    },
    /// A kernel thread running a known kernel-internal function.
    KernelInternal { function: String },
    /// A kernel thread running work a user request may have started.
    KernelHandoff { function: String },
    /// A kernel thread whose function is unknown.
    KernelUnknown,
}

impl OriginClass {
    fn of(kthread: bool, cap_sys_module: bool, function: Option<&str>) -> Self {
        match (kthread, function) {
            (false, _) => OriginClass::User {
                privileged: cap_sys_module,
            },
            (true, Some(f)) if HANDOFF_FUNCTIONS.contains(&f) => OriginClass::KernelHandoff {
                function: f.to_string(),
            },
            (true, Some(f)) => OriginClass::KernelInternal {
                function: f.to_string(),
            },
            (true, None) => OriginClass::KernelUnknown,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            OriginClass::User { privileged: true } => {
                "user process holding CAP_SYS_MODULE (could load modules itself)".into()
            }
            OriginClass::User { privileged: false } => "unprivileged user process".into(),
            OriginClass::KernelInternal { function } => format!("kernel thread running {function}"),
            OriginClass::KernelHandoff { function } => format!(
                "kernel thread running {function}, on behalf of a request that may come from \
                 an unprivileged user (not yet correlated)"
            ),
            OriginClass::KernelUnknown => "kernel thread, function unknown".into(),
        }
    }
}

/// Functions larger than this are implausible: an address that far past
/// the nearest symbol lies in code kallsyms does not list (BPF trampolines
/// and programs) and is dropped rather than misnamed.
const MAX_FUNCTION_OFFSET: u64 = 0x10000;

/// The kernel callers behind a module request, plumbing removed: the frames
/// after `__request_module` (or all of them when it is absent), without the
/// BPF and LSM frames and without addresses no symbol plausibly covers.
fn call_chain(stack: &[u64], ksyms: &Ksyms) -> Vec<String> {
    let named: Vec<String> = stack
        .iter()
        .filter_map(|a| match ksyms.resolve(*a) {
            Some((_, off)) if off <= MAX_FUNCTION_OFFSET => Some(ksyms.describe(*a)),
            _ => None,
        })
        .collect();
    let after = named
        .iter()
        .position(|n| n.starts_with("__request_module"))
        .map_or(0, |i| i + 1);
    named[after..]
        .iter()
        .filter(|n| !(n.starts_with("bpf_") || n.starts_with("security_")))
        .take(6)
        .cloned()
        .collect()
}

/// One operation performed by one identity, possibly many times.
#[derive(Debug, Clone)]
pub struct Observation {
    pub op: Operation,
    pub key: Option<ExeKey>,
    pub fs_magic: u64,
    pub cgroup_id: u64,
    pub euid: u32,
    pub count: u64,
    /// Process names seen (at most a few). Any process can set its name, so
    /// this is a hint for the reviewer, never part of a rule.
    pub comms: BTreeSet<String>,
    /// The executable's path; checked against the key when there is one.
    pub exe_path: Option<PathBuf>,
    pub cgroup_path: Option<PathBuf>,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub origin: OriginClass,
    /// Kernel callers behind the first module request seen (names when
    /// running as root, raw addresses otherwise).
    pub call_chain: Vec<String>,
    /// `REASON_*` bits seen (load and executor stages: untrusted, blocked).
    pub reason: u8,
    /// The loaded or executed file's path (load and executor stages).
    pub file_path: Option<PathBuf>,
    /// Raw facts behind `origin` and `call_chain`, named again by
    /// [`Learner::finish`] once modules loaded during the session are in
    /// kallsyms.
    kfunc: u64,
    kthread: bool,
    stack: Vec<u64>,
}

/// Aggregates audit events into observations.
#[derive(Debug, Default)]
pub struct Learner {
    obs: HashMap<(Operation, RawWho), Observation>,
    /// Observations of earlier sessions (`learn --state`), already named.
    prior: Vec<Observation>,
    cgroups: HashMap<u64, PathBuf>,
    cgroup_misses: HashSet<u64>,
    ksyms: Ksyms,
    pub events: u64,
    /// The observation each aggregation key's first report went to.
    by_agg: HashMap<AggKey, (Operation, RawWho)>,
}

impl Learner {
    /// A learner holding what earlier sessions recorded (the learning state),
    /// to propose rules from it without watching anything.
    pub fn with_prior(observations: Vec<Observation>) -> Self {
        let mut l = Self::new();
        l.prior = observations;
        l
    }

    pub fn new() -> Self {
        Self {
            cgroups: names::cgroup_tree(),
            ksyms: Ksyms::load().unwrap_or_default(),
            ..Self::default()
        }
    }

    /// Kernel symbols the learner names functions with.
    pub fn with_ksyms(mut self, ksyms: Ksyms) -> Self {
        self.ksyms = ksyms;
        self
    }

    /// Records one event. Paths are read now, while the process most likely
    /// still exists.
    pub fn record(&mut self, e: &GuardEvent, now: SystemTime) {
        if e.kind != EventKind::Decision {
            return;
        }
        // Another speculor proving the hook (`posture --verify`, a second
        // process) is not a use of io_uring by this host.
        if e.hook == Hook::IoUring && e.comm == "speculor" {
            return;
        }
        self.events += 1;
        if !self.cgroups.contains_key(&e.cgroup_id) && !self.cgroup_misses.contains(&e.cgroup_id) {
            self.cgroups = names::cgroup_tree();
            if !self.cgroups.contains_key(&e.cgroup_id) {
                self.cgroup_misses.insert(e.cgroup_id);
            }
        }
        let cgroup_path = self.cgroups.get(&e.cgroup_id).cloned();
        let key = e.exe_key();
        let function = (e.origin.kfunc != 0)
            .then(|| self.ksyms.name(e.origin.kfunc))
            .flatten();
        let origin = OriginClass::of(e.origin.kthread, e.origin.cap_sys_module, function);
        let chain = call_chain(&e.stack, &self.ksyms);
        if let Some(k) = e.agg_key() {
            self.by_agg.insert(k, (Operation::of(e), RawWho::of(e)));
        }
        let o = self
            .obs
            .entry((Operation::of(e), RawWho::of(e)))
            .or_insert_with(|| Observation {
                origin,
                call_chain: chain,
                kfunc: e.origin.kfunc,
                kthread: e.origin.kthread,
                stack: e.stack.clone(),
                reason: 0,
                file_path: None,
                op: Operation::of(e),
                key,
                fs_magic: e.fs_magic,
                cgroup_id: e.cgroup_id,
                euid: e.euid,
                count: 0,
                comms: BTreeSet::new(),
                exe_path: None,
                cgroup_path: None,
                first_seen: now,
                last_seen: now,
            });
        o.count += 1;
        o.last_seen = now;
        o.reason |= e.reason;
        if matches!(e.hook, Hook::KernelReadFile | Hook::BprmCheck) && o.file_path.is_none() {
            // The event's path is the loaded or executed file here, not the
            // process's executable.
            o.file_path = e.exe_path.clone();
        }
        if o.comms.len() < 4 {
            o.comms.insert(e.comm.clone());
        }
        if o.exe_path.is_none() {
            let from_kernel = if e.hook.takes_allow_rules() {
                kernel_path(e, key)
            } else {
                None
            };
            o.exe_path = from_kernel.or_else(|| names::proc_exe(e.tgid, key));
        }
        if o.cgroup_path.is_none() {
            o.cgroup_path = cgroup_path;
        }
    }

    /// Adds repeats the kernel counted instead of reporting (aggregation) to
    /// the observations their first reports went to.
    pub fn add_repeats(&mut self, repeats: &[(AggKey, u64)], now: SystemTime) {
        for (k, n) in repeats {
            if let Some(key) = self.by_agg.get(k)
                && let Some(o) = self.obs.get_mut(key)
            {
                o.count += n;
                o.last_seen = now;
                self.events += n;
            }
        }
    }

    /// Last resort for executables whose process exited before its path was
    /// read: search the usual directories for their keys.
    pub fn finish(&mut self) {
        // Modules loaded during the session (often the very ones requested)
        // were not in kallsyms when the session started.
        if let Ok(k) = Ksyms::load()
            && k.usable()
        {
            self.ksyms = k;
        }
        for o in self.obs.values_mut() {
            let function = (o.kfunc != 0).then(|| self.ksyms.name(o.kfunc)).flatten();
            let privileged = matches!(o.origin, OriginClass::User { privileged: true });
            o.origin = OriginClass::of(o.kthread, privileged, function);
            o.call_chain = call_chain(&o.stack, &self.ksyms);
        }
        let wanted: Vec<ExeKey> = self
            .obs
            .values()
            .filter(|o| o.exe_path.is_none())
            .filter_map(|o| o.key)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if wanted.is_empty() {
            return;
        }
        let found = names::find_executables(&wanted);
        for o in self.obs.values_mut() {
            if o.exe_path.is_none()
                && let Some(p) = o.key.and_then(|k| found.get(&k))
            {
                o.exe_path = Some(p.clone());
            }
        }
    }

    /// Observations, by operation and then most frequent first.
    pub fn observations(&self) -> Vec<&Observation> {
        let mut v: Vec<&Observation> = self.prior.iter().chain(self.obs.values()).collect();
        v.sort_by(|a, b| a.op.cmp(&b.op).then(b.count.cmp(&a.count)));
        v
    }

    /// Whether an overlay was mounted inside a user namespace (rootless
    /// containers): learning then leaves overlay open.
    pub fn overlay_in_userns_seen(&self) -> bool {
        self.observations().iter().any(|o| {
            o.op.hook == Hook::FsContextParseParam && o.op.module.as_deref() == Some("overlay")
        })
    }

    /// Mounts of filesystems only the host can mount, set up from inside a
    /// user namespace: they could never succeed, so no rule is proposed;
    /// a misbehaving tool or an exploit attempt. `(what, count)`.
    pub fn host_only_mounts(&self) -> Vec<(String, u64)> {
        let users = names::users();
        let mut v: Vec<(String, u64)> = self
            .observations()
            .into_iter()
            .filter(|o| o.op.hook == Hook::FsContextParseParam && o.reason & REASON_HOSTFS != 0)
            .map(|o| {
                let prog = o.exe_path.as_ref().map_or_else(
                    || format!("[{}]", o.comms.iter().next().map_or("?", String::as_str)),
                    |p| p.display().to_string(),
                );
                let who = match users.get(&o.euid) {
                    Some(n) => format!("uid {} {n}", o.euid),
                    None => format!("uid {}", o.euid),
                };
                (
                    format!(
                        "{prog} ({who}) configured {}",
                        o.op.module.as_deref().unwrap_or("?")
                    ),
                    o.count,
                )
            })
            .collect();
        v.sort();
        v
    }

    /// Whether anything created a user namespace during the session. The
    /// default cuts creation only where nothing did.
    pub fn userns_creation_seen(&self) -> bool {
        self.prior
            .iter()
            .chain(self.obs.values())
            .any(|o| o.op.hook == Hook::UsernsCreate)
    }

    /// The programs seen creating an io_uring.
    pub fn uring_creators(&self) -> BTreeSet<String> {
        self.prior
            .iter()
            .chain(self.obs.values())
            .filter(|o| o.op.hook == Hook::IoUring)
            .filter_map(|o| o.exe_path.as_ref())
            .map(|p| p.display().to_string())
            .collect()
    }

    /// Programs that created user namespaces, most frequent first:
    /// `(what, count)` for the report.
    pub fn userns_creators(&self) -> Vec<(String, u64)> {
        let users = names::users();
        let mut by: HashMap<String, u64> = HashMap::new();
        for o in self
            .prior
            .iter()
            .chain(self.obs.values())
            .filter(|o| o.op.hook == Hook::UsernsCreate)
        {
            let prog = o.exe_path.as_ref().map_or_else(
                || format!("[{}]", o.comms.iter().next().map_or("?", String::as_str)),
                |p| p.display().to_string(),
            );
            let who = match users.get(&o.euid) {
                Some(n) => format!("{prog} (uid {} {n})", o.euid),
                None => format!("{prog} (uid {})", o.euid),
            };
            *by.entry(who).or_default() += o.count;
        }
        let mut v: Vec<(String, u64)> = by.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    }

    /// Candidate rules covering every observation.
    pub fn candidates(&self) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = Vec::new();
        for o in self.observations().into_iter().filter(|o| {
            matches!(o.origin, OriginClass::User { .. })
                && o.op.hook.takes_allow_rules()
                // A filesystem only the host can mount: no rule could make
                // that mount succeed from a user namespace.
                && !(o.op.hook == Hook::FsContextParseParam && o.reason & REASON_HOSTFS != 0)
        }) {
            let (exe, exe_note) = exe_for(o);
            let (service, service_note) = service_for(o.cgroup_path.as_deref());
            let (strength, spec) = match (exe, service) {
                (Some(exe), Some(service)) => (
                    Strength::ExeService,
                    spec(o, Some(exe), Some(service), None),
                ),
                (Some(exe), None) => (Strength::ExeUser, spec(o, Some(exe), None, Some(o.euid))),
                (None, Some(service)) => (Strength::Service, spec(o, None, Some(service), None)),
                (None, None) => (Strength::User, spec(o, None, None, Some(o.euid))),
            };
            let c = match out.iter_mut().find(|c| c.spec == spec) {
                Some(c) => c,
                None => {
                    out.push(Candidate {
                        spec,
                        strength,
                        count: 0,
                        comms: BTreeSet::new(),
                        euids: BTreeSet::new(),
                        notes: Vec::new(),
                        first_seen: o.first_seen,
                        last_seen: o.last_seen,
                    });
                    out.last_mut().expect("just pushed")
                }
            };
            c.count += o.count;
            c.comms.extend(o.comms.iter().cloned());
            c.euids.insert(o.euid);
            c.first_seen = c.first_seen.min(o.first_seen);
            c.last_seen = c.last_seen.max(o.last_seen);
            let kmod = o.op.hook == Hook::KernelModuleRequest;
            let privilege_note =
                (kmod && o.origin == OriginClass::User { privileged: true }).then(|| {
                    "requester holds CAP_SYS_MODULE: it could load the module itself, so autoload \
                 gives it nothing"
                        .to_string()
                });
            let chain_note = (kmod && !o.call_chain.is_empty())
                .then(|| format!("requested through {}", o.call_chain.join(" <- ")));
            for note in [exe_note, service_note, privilege_note, chain_note]
                .into_iter()
                .flatten()
            {
                if !c.notes.contains(&note) {
                    c.notes.push(note);
                }
            }
        }
        out.sort_by(|a, b| {
            (
                &a.spec.hook,
                a.spec.family,
                a.spec.protocol,
                &a.spec.module,
                a.strength,
                std::cmp::Reverse(a.count),
            )
                .cmp(&(
                    &b.spec.hook,
                    b.spec.family,
                    b.spec.protocol,
                    &b.spec.module,
                    b.strength,
                    std::cmp::Reverse(b.count),
                ))
        });
        out
    }
}

/// How the load or executor stage judged a file.
pub fn stage_verdict(reason: u8) -> &'static str {
    match (reason & REASON_UNTRUSTED != 0, reason & REASON_BLOCKED != 0) {
        (false, false) => "trusted",
        (true, false) => "UNTRUSTED file (integrity gate)",
        (false, true) => "blocked by a shield",
        (true, true) => "UNTRUSTED and blocked",
    }
}

/// A module request made by a kernel thread. Allow rules cannot
/// express these; they feed the module autoload request matrix.
#[derive(Debug, Clone)]
pub struct KernelRequest {
    pub op: Operation,
    pub origin: OriginClass,
    pub count: u64,
    pub call_chain: Vec<String>,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
}

impl Learner {
    /// Operations performed by kernel threads, grouped by origin.
    pub fn kernel_requests(&self) -> Vec<KernelRequest> {
        let mut out: Vec<KernelRequest> = Vec::new();
        for o in self.observations().into_iter().filter(|o| {
            !matches!(o.origin, OriginClass::User { .. }) && o.op.hook == Hook::KernelModuleRequest
        }) {
            match out
                .iter_mut()
                .find(|k| k.op == o.op && k.origin == o.origin)
            {
                Some(k) => {
                    k.count += o.count;
                    k.first_seen = k.first_seen.min(o.first_seen);
                    k.last_seen = k.last_seen.max(o.last_seen);
                }
                None => out.push(KernelRequest {
                    op: o.op.clone(),
                    origin: o.origin.clone(),
                    count: o.count,
                    call_chain: o.call_chain.clone(),
                    first_seen: o.first_seen,
                    last_seen: o.last_seen,
                }),
            }
        }
        out.sort_by(|a, b| (&a.origin, &a.op).cmp(&(&b.origin, &b.op)));
        out
    }
}

impl Learner {
    /// Module loads and usermode-helper execs (the load and executor
    /// stages of module autoload), for review.
    pub fn stage_observations(&self) -> Vec<&Observation> {
        self.observations()
            .into_iter()
            .filter(|o| matches!(o.op.hook, Hook::KernelReadFile | Hook::BprmCheck))
            .collect()
    }
}

/// The path the kernel reported, if the file there is still the one with
/// `key`. Without a key (filesystem not eligible) the path is only shown,
/// never opened.
fn kernel_path(e: &GuardEvent, key: Option<ExeKey>) -> Option<PathBuf> {
    let path = e.exe_path.as_ref()?;
    match key {
        Some(k) => (identity::key_of(path).ok()? == k).then(|| path.clone()),
        None => Some(path.clone()),
    }
}

fn spec(
    o: &Observation,
    exe: Option<PathBuf>,
    service: Option<Service>,
    euid: Option<u32>,
) -> AllowSpec {
    AllowSpec {
        hook: o.op.hook,
        family: o.op.family,
        protocol: o.op.protocol,
        module: o.op.module.clone(),
        exe,
        service,
        euid,
    }
}

/// The executable a rule may name, or why it cannot.
fn exe_for(o: &Observation) -> (Option<PathBuf>, Option<String>) {
    match (o.key, &o.exe_path) {
        (Some(key), Some(path)) => match identity::resolve_trusted(path) {
            Ok(k) if k == key => (Some(path.clone()), None),
            Ok(_) => (
                Some(path.clone()),
                Some(format!(
                    "{} changed after it was observed (upgraded?); the rule follows the path",
                    path.display()
                )),
            ),
            Err(KeyError::Untrusted(why)) => (
                None,
                Some(format!("{} cannot be named: {why}", path.display())),
            ),
            Err(e) => (None, Some(format!("{}: {e}", path.display()))),
        },
        (Some(key), None) => (
            None,
            Some(format!(
                "executable ({key}) not found: its process exited before its path was read"
            )),
        ),
        (None, None) if o.fs_magic == 0 => (
            None,
            Some(
                "no executable: a kernel thread made this request; an allow rule cannot \
                 name it, so decide in the shield whether kernel threads are exempt"
                    .into(),
            ),
        ),
        (None, path) => (
            None,
            Some(format!(
                "{} is on {}, where executables cannot be identified",
                path.as_ref()
                    .map_or_else(|| "the executable".to_string(), |p| p.display().to_string()),
                identity::fs_name(o.fs_magic)
            )),
        ),
    }
}

/// The service a rule may name, or why there is none.
fn service_for(cgroup: Option<&Path>) -> (Option<Service>, Option<String>) {
    let Some(dir) = cgroup else {
        return (None, None);
    };
    let root = Path::new(identity::CGROUP_ROOT);
    if dir == root || dir.starts_with(root.join("user.slice")) {
        return (None, None);
    }
    if let Err(e) = identity::trusted_cgroup_id(dir) {
        return (None, Some(format!("cgroup not usable: {e}")));
    }
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.ends_with(".scope") {
        return (
            None,
            Some(format!("{name} is a transient scope, not a stable service")),
        );
    }
    if name.ends_with(".service") && identity::unit_cgroup(&name).is_ok_and(|p| p == dir) {
        return (Some(Service::Unit(name)), None);
    }
    (
        Some(Service::Cgroup(dir.to_path_buf())),
        Some(format!(
            "{} is not a running systemd unit; the rule is pinned to the cgroup path",
            dir.display()
        )),
    )
}

/// How narrow a candidate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// This executable in this service.
    ExeService,
    /// This executable for this user: reopens the operation for that user
    /// through that program.
    ExeUser,
    /// Any program in this service.
    Service,
    /// Any program of this user.
    User,
}

impl Strength {
    pub fn coarse(self) -> bool {
        matches!(self, Strength::Service | Strength::User)
    }

    pub fn label(self) -> &'static str {
        match self {
            Strength::ExeService => "executable in service",
            Strength::ExeUser => "executable for user",
            Strength::Service => "COARSE: any program in service",
            Strength::User => "COARSE: any program of user",
        }
    }
}

/// A proposed allow rule and what supports it.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub spec: AllowSpec,
    pub strength: Strength,
    pub count: u64,
    pub comms: BTreeSet<String>,
    pub euids: BTreeSet<u32>,
    pub notes: Vec<String>,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
}

impl Candidate {
    /// Why the candidate is written disabled (commented out), if it is.
    /// `creation_cut`: the learned policy cuts creating user namespaces.
    pub fn disabled_because(&self, creation_cut: bool) -> Option<&'static str> {
        if self.strength.coarse() {
            return Some("Disabled because it is coarse. Uncomment only after review.");
        }
        if self.spec.hook == Hook::UsernsCreate && !creation_cut {
            return Some(
                "Disabled: creating user namespaces stays open on this host (userns = false),\n\
                 so this rule changes nothing. To cut creation and allow only this program,\n\
                 set userns = true and uncomment it. An executable-and-user rule reopens\n\
                 creation for that user through that program.",
            );
        }
        if Operation::of_spec(&self.spec).in_userns && self.strength == Strength::ExeUser {
            // The user this rule names can start the program and
            // inject code into it (LD_PRELOAD, ptrace), and would then reach
            // the operation the cut exists to keep from that same user.
            return Some(
                "Disabled: this cut exists to keep unprivileged users away from the operation,\n\
                 and the user this rule names can start the program and inject code into it.\n\
                 Prefer running the program as a service (an executable-and-service rule).\n\
                 Uncomment only after review.",
            );
        }
        None
    }
}

/// Facts about a session, for the report header.
#[derive(Debug, Clone)]
pub struct Session {
    pub host: String,
    pub kernel: String,
    pub started: SystemTime,
    pub ended: SystemTime,
    pub tiers: Vec<(Hook, Tier)>,
    /// Hooks whose canary self-test failed after loading: their events may
    /// be missing.
    pub unverified: Vec<(Hook, String)>,
    pub dropped: u64,
    /// User namespaces processes lived in at the start or the end of the
    /// session (created before it, or still running). `None`: could not be
    /// checked, so they may exist.
    pub existing_userns: Option<Vec<userns::ExistingUserns>>,
    /// Programs that held an io_uring at the start or the end of a session.
    /// `None`: some session could not check.
    pub uring_holders: Option<BTreeSet<String>>,
    /// This boot (`/proc/sys/kernel/random/boot_id`).
    pub boot_id: String,
    /// Earlier sessions merged into this one (`learn --state`).
    pub history: Vec<state::SessionRecord>,
}

impl Session {
    /// Sessions in the report, this one included.
    pub fn sessions(&self) -> usize {
        self.history.len() + 1
    }

    /// Distinct boots the sessions ran in.
    pub fn boots(&self) -> usize {
        let mut ids: Vec<&str> = self.history.iter().map(|h| h.boot_id.as_str()).collect();
        ids.push(&self.boot_id);
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    }

    /// Time actually observed, over every session.
    pub fn observed(&self) -> Duration {
        let earlier: u64 = self
            .history
            .iter()
            .map(|h| h.ended.saturating_sub(h.started))
            .sum();
        Duration::from_secs(earlier) + self.ended.duration_since(self.started).unwrap_or_default()
    }

    /// When the first session started.
    pub fn first_started(&self) -> SystemTime {
        self.history
            .iter()
            .map(|h| std::time::UNIX_EPOCH + Duration::from_secs(h.started))
            .min()
            .map_or(self.started, |t| t.min(self.started))
    }
}

/// What learning audits inside user namespaces: the defaults, and overlay,
/// which the learned policy cuts only where nobody mounted one.
pub fn audited_inside() -> Vec<crate::policy::UsernsOp> {
    let mut v = crate::policy::default_userns_inside();
    v.push(crate::policy::UsernsOp::overlay());
    v
}

/// Every entry of `ops` with [`Action::Audit`].
fn audit<T>(ops: Vec<T>) -> Vec<(T, Action)> {
    ops.into_iter().map(|o| (o, Action::Audit)).collect()
}

/// Sets every operation a shield could cut to audit: the rare families,
/// TCP upper-layer protocols, and inside user namespaces the operations the
/// default cuts there.
pub fn audit_everything(g: &Guard) -> Result<(), String> {
    for (hook, _) in g.plan() {
        let set = match hook {
            Hook::SocketCreate => (0..MAX_FAMILY)
                .filter(|f| !EVERYDAY_FAMILIES.contains(f))
                .try_for_each(|f| g.set_socket_family(f, Action::Audit))
                .and_then(|()| {
                    g.set_userns_inside(&audit(crate::policy::inside_sockets(
                        &crate::policy::default_userns_inside(),
                    )))
                })
                .and_then(|()| {
                    g.set_socket_protocols(&audit(crate::policy::protocol_pairs(
                        &crate::policy::SocketProtocol::ALL,
                    )))
                }),
            Hook::SocketSetsockopt => g
                .set_userns_sockopt(&audit(crate::policy::inside_sockopts(
                    &crate::policy::default_userns_inside(),
                )))
                .and_then(|()| {
                    g.set_sockopt_rules(&audit(crate::policy::option_sockopts(
                        &crate::policy::SocketOption::ALL,
                    )))
                }),
            Hook::FsContextParseParam => {
                let audited = audited_inside();
                let (host_only, types) = crate::policy::inside_fs(&audited);
                let types: Vec<(&str, Action)> =
                    types.into_iter().map(|t| (t, Action::Audit)).collect();
                g.set_userns_fs(
                    if host_only {
                        Action::Audit
                    } else {
                        Action::None
                    },
                    &types,
                )
            }
            Hook::UsernsCreate => g.set_userns(Action::Audit),
            Hook::IoUring => g.set_uring(Action::Audit),
            Hook::NetlinkSend => g.set_netsched(Action::Audit),
            Hook::FileIoctl => g.set_ldisc(Action::Audit),
            Hook::KernelModuleRequest => g.set_module_default(Action::Audit),
            Hook::KernelReadFile | Hook::BprmCheck => g.set_load_policy(&LoadPolicy::AUDIT),
        };
        set.map_err(|e| format!("cannot set {} to audit: {e}", hook.name()))?;
    }
    Ok(())
}

/// One learning session over a guard that is already auditing: what
/// `learn` runs alone and the daemon runs beside enforcement. It
/// continues the learning recorded in `state` and writes the candidates
/// and the state every [`SNAPSHOT_EVERY`].
pub struct LearnSession {
    learner: Learner,
    session: Session,
    out: PathBuf,
    state: Option<PathBuf>,
    prior_dropped: u64,
    prior_existing: Option<Option<Vec<userns::ExistingUserns>>>,
    userns_at_start: Option<Vec<userns::ExistingUserns>>,
    prior_holders: Option<Option<BTreeSet<String>>>,
    holders_at_start: Option<BTreeSet<String>>,
    next_snapshot: Instant,
    last_snapshot: Option<SystemTime>,
}

impl std::fmt::Debug for LearnSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LearnSession")
            .field("out", &self.out)
            .field("state", &self.state)
            .field("observations", &self.observations())
            .finish_non_exhaustive()
    }
}

impl LearnSession {
    /// `earlier`: what `state::load(state)` read, checked before the guard
    /// was loaded.
    pub fn begin(
        out: &Path,
        state: Option<&Path>,
        earlier: Option<state::Earlier>,
        tiers: Vec<(Hook, Tier)>,
        unverified: Vec<(Hook, String)>,
    ) -> Self {
        // Containers and sandboxes started before the session create no user
        // namespace while it runs; look for the ones they live in.
        let userns_at_start = userns::scan(Path::new("/proc"));
        // Likewise for the rings services already hold.
        let holders_at_start = uring::scan(Path::new("/proc"));
        let session = Session {
            boot_id: read_trimmed("/proc/sys/kernel/random/boot_id"),
            history: earlier
                .as_ref()
                .map(|e| e.sessions.clone())
                .unwrap_or_default(),
            host: read_trimmed("/proc/sys/kernel/hostname"),
            kernel: read_trimmed("/proc/sys/kernel/osrelease"),
            started: SystemTime::now(),
            ended: SystemTime::now(),
            tiers,
            unverified,
            dropped: 0,
            existing_userns: state::combine_userns(
                earlier.as_ref().map(|e| &e.existing_userns),
                userns_at_start.clone(),
            ),
            uring_holders: state::combine_holders(
                earlier.as_ref().map(|e| &e.uring_holders),
                holders_at_start.clone(),
            ),
        };
        let mut learner = Learner::new();
        let (prior_dropped, prior_existing, prior_holders) = match earlier {
            Some(e) => {
                learner.prior = e.observations;
                learner.events = e.events;
                (e.dropped, Some(e.existing_userns), Some(e.uring_holders))
            }
            None => (0, None, None),
        };
        Self {
            learner,
            session,
            out: out.to_path_buf(),
            state: state.map(Path::to_path_buf),
            prior_dropped,
            prior_existing,
            userns_at_start,
            prior_holders,
            holders_at_start,
            next_snapshot: Instant::now() + SNAPSHOT_EVERY,
            last_snapshot: None,
        }
    }

    pub fn record(&mut self, e: &GuardEvent) {
        self.learner.record(e, SystemTime::now());
    }

    /// Decisions the kernel counted instead of reporting.
    pub fn add_repeats(&mut self, repeats: &[(guard::AggKey, u64)]) {
        self.learner.add_repeats(repeats, SystemTime::now());
    }

    /// Whether a snapshot is due.
    pub fn due(&self) -> bool {
        Instant::now() >= self.next_snapshot
    }

    /// Writes the candidates and the state now. `dropped`: events the
    /// guard lost so far.
    pub fn snapshot(&mut self, dropped: u64) -> Result<(), String> {
        self.session.ended = SystemTime::now();
        self.session.dropped = self.prior_dropped + dropped;
        self.save()?;
        self.next_snapshot = Instant::now() + SNAPSHOT_EVERY;
        self.last_snapshot = Some(SystemTime::now());
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        write_private(&self.out, &toml(&self.learner, &self.session))?;
        match &self.state {
            Some(p) => write_private(p, &state::save(&self.learner, &self.session)?),
            None => Ok(()),
        }
    }

    /// Observations so far (this session's and the earlier ones').
    pub fn observations(&self) -> usize {
        self.learner.observations().len()
    }

    /// The observations themselves.
    pub fn observation_list(&self) -> Vec<&Observation> {
        self.learner.observations()
    }

    /// How long learning has watched, all sessions together.
    pub fn observed(&self) -> Duration {
        self.session.observed()
    }

    pub fn out(&self) -> &Path {
        &self.out
    }

    pub fn state(&self) -> Option<&Path> {
        self.state.as_deref()
    }

    pub fn last_snapshot(&self) -> Option<SystemTime> {
        self.last_snapshot
    }

    /// Ends the session: the user namespaces seen at the end join those
    /// seen at the start, and the result is written one last time.
    pub fn finish(mut self, dropped: u64) -> Result<(Learner, Session), String> {
        self.session.ended = SystemTime::now();
        self.session.dropped = self.prior_dropped + dropped;
        let this_session = match (
            self.userns_at_start.take(),
            userns::scan(Path::new("/proc")),
        ) {
            (Some(a), Some(b)) => Some(userns::merge(a, b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        self.session.existing_userns =
            state::combine_userns(self.prior_existing.as_ref(), this_session);
        let holders = match (
            self.holders_at_start.take(),
            uring::scan(Path::new("/proc")),
        ) {
            (Some(mut a), Some(b)) => {
                a.extend(b);
                Some(a)
            }
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        self.session.uring_holders = state::combine_holders(self.prior_holders.as_ref(), holders);
        self.learner.finish();
        self.save()?;
        Ok((self.learner, self.session))
    }
}

/// Runs a learning session for `duration` (`None`: until Ctrl-C or
/// SIGTERM) and writes candidates to `out`, also every minute along the
/// way. With `state`, the session continues the earlier ones recorded
/// there and records itself, so learning spans restarts and reboots.
/// `started` is called once auditing is in effect, with the hooks and tiers
/// in use.
pub fn run(
    duration: Option<Duration>,
    out: &Path,
    state_path: Option<&Path>,
    started: impl FnOnce(&[(Hook, Tier)]),
) -> Result<(Learner, Session), String> {
    if !is_root() {
        return Err("learning needs root: it loads BPF programs".into());
    }
    let earlier = match state_path {
        Some(p) => state::load(p)?,
        None => None,
    };
    let selection = guard::select_tiers(&Hook::ALL);
    if selection.chosen.is_empty() {
        let why: Vec<String> = selection
            .probes
            .iter()
            .map(|(h, t, o)| format!("{} {}: {}", h.name(), t.label(), o.summary()))
            .collect();
        return Err(format!("no hook works on this kernel: {}", why.join("; ")));
    }
    let mut g = Guard::load(&selection.chosen).map_err(|e| format!("cannot load guard: {e}"))?;
    // Self-test before auditing: the canary triggers would otherwise be
    // recorded as the agent's own activity.
    let mut unverified = Vec::new();
    for (hook, _) in g.plan() {
        match g.self_test(hook, CANARY_TIMEOUT) {
            SelfTest::Fired => {}
            other => unverified.push((hook, format!("{other:?}"))),
        }
    }
    let _ = g.poll_events(Duration::ZERO);
    audit_everything(&g)?;
    g.set_aggregation(true)
        .map_err(|e| format!("cannot enable aggregation: {e}"))?;
    stop::install().map_err(|e| format!("cannot install signal handlers: {e}"))?;
    started(&g.plan());
    let mut learning = LearnSession::begin(out, state_path, earlier, g.plan(), unverified);
    let deadline = duration.map(|d| Instant::now() + d);
    while deadline.is_none_or(|d| Instant::now() < d) && !stop::requested() {
        match g.poll_events(Duration::from_millis(250)) {
            Ok(events) => {
                for e in &events {
                    learning.record(e);
                }
            }
            Err(_) if stop::requested() => break,
            Err(e) => return Err(format!("reading events: {e}")),
        }
        if learning.due() {
            if let Ok(repeats) = g.drain_aggregates() {
                learning.add_repeats(&repeats);
            }
            learning.snapshot(g.dropped().unwrap_or(0))?;
        }
    }
    // Events still queued when the session ends.
    if let Ok(events) = g.poll_events(Duration::from_millis(100)) {
        for e in &events {
            learning.record(e);
        }
    }
    if let Ok(repeats) = g.drain_aggregates() {
        learning.add_repeats(&repeats);
    }
    let dropped = g.dropped().unwrap_or(0);
    drop(g);
    learning.finish(dropped)
}

pub fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|ids| ids.split_whitespace().nth(1).map(str::to_string))
        })
        .is_some_and(|euid| euid == "0")
}

fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Writes `text` to `path` atomically, readable by the owner only: the file
/// names programs, services and users of this host.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests;
