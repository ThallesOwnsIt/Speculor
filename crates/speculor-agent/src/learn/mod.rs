//! Learning mode (D14, ADR 0004): audit every operation a shield could cut,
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
pub mod stop;

pub use render::{text, toml};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::{
    self, Action, CANARY_TIMEOUT, EventKind, Guard, GuardEvent, Hook, MAX_FAMILY, SelfTest, Tier,
};
use speculor_bpf::identity::{self, ExeKey, KeyError};

/// Families every host uses (unix, inet, inet6, netlink). Auditing them
/// would flood the ring buffer, and no shield cuts them as a whole.
pub const EVERYDAY_FAMILIES: [u32; 4] = [1, 2, 10, 16];

/// How often the candidates file is rewritten during a session.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(60);

/// An operation a shield could cut.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Operation {
    pub hook: Hook,
    pub family: Option<u32>,
    pub module: Option<String>,
}

impl Operation {
    fn of(e: &GuardEvent) -> Self {
        Self {
            hook: e.hook,
            family: (e.hook == Hook::SocketCreate).then_some(e.family as u32),
            module: (e.hook == Hook::KernelModuleRequest).then(|| e.module.clone()),
        }
    }

    pub fn describe(&self) -> String {
        match (self.hook, self.family, &self.module) {
            (Hook::SocketCreate, Some(f), _) => {
                format!("socket_create {} ({f})", names::family_name(f))
            }
            (Hook::KernelModuleRequest, _, Some(m)) => format!("kernel_module_request {m}"),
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
        }
    }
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
}

/// Aggregates audit events into observations.
#[derive(Debug, Default)]
pub struct Learner {
    obs: HashMap<(Operation, RawWho), Observation>,
    cgroups: HashMap<u64, PathBuf>,
    cgroup_misses: HashSet<u64>,
    pub events: u64,
}

impl Learner {
    pub fn new() -> Self {
        Self {
            cgroups: names::cgroup_tree(),
            ..Self::default()
        }
    }

    /// Records one event. Paths are read now, while the process most likely
    /// still exists.
    pub fn record(&mut self, e: &GuardEvent, now: SystemTime) {
        if e.kind != EventKind::Decision {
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
        let o = self
            .obs
            .entry((Operation::of(e), RawWho::of(e)))
            .or_insert_with(|| Observation {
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
        if o.comms.len() < 4 {
            o.comms.insert(e.comm.clone());
        }
        if o.exe_path.is_none() {
            o.exe_path = kernel_path(e, key).or_else(|| names::proc_exe(e.tgid, key));
        }
        if o.cgroup_path.is_none() {
            o.cgroup_path = cgroup_path;
        }
    }

    /// Last resort for executables whose process exited before its path was
    /// read: search the usual directories for their keys.
    pub fn finish(&mut self) {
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
        let mut v: Vec<&Observation> = self.obs.values().collect();
        v.sort_by(|a, b| a.op.cmp(&b.op).then(b.count.cmp(&a.count)));
        v
    }

    /// Candidate rules covering every observation.
    pub fn candidates(&self) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = Vec::new();
        for o in self.observations() {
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
            for note in [exe_note, service_note].into_iter().flatten() {
                if !c.notes.contains(&note) {
                    c.notes.push(note);
                }
            }
        }
        out.sort_by(|a, b| {
            (
                &a.spec.hook,
                a.spec.family,
                &a.spec.module,
                a.strength,
                std::cmp::Reverse(a.count),
            )
                .cmp(&(
                    &b.spec.hook,
                    b.spec.family,
                    &b.spec.module,
                    b.strength,
                    std::cmp::Reverse(b.count),
                ))
        });
        out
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
                Some(format!(
                    "{} cannot be named: {why} (ADR 0004)",
                    path.display()
                )),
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
                "{} is on {}, where executables cannot be identified (ADR 0004)",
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
    /// through that program (ADR 0004).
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
}

/// Sets every operation a shield could cut to audit.
pub fn audit_everything(g: &Guard) -> Result<(), String> {
    for (hook, _) in g.plan() {
        let set = match hook {
            Hook::SocketCreate => (0..MAX_FAMILY)
                .filter(|f| !EVERYDAY_FAMILIES.contains(f))
                .try_for_each(|f| g.set_socket_family(f, Action::Audit)),
            Hook::UsernsCreate => g.set_userns(Action::Audit),
            Hook::KernelModuleRequest => g.set_module_default(Action::Audit),
        };
        set.map_err(|e| format!("cannot set {} to audit: {e}", hook.name()))?;
    }
    Ok(())
}

/// Runs a learning session for `duration` (or until Ctrl-C / SIGTERM) and
/// writes candidates to `out`, also every minute along the way. `started`
/// is called once auditing is in effect, with the hooks and tiers in use.
pub fn run(
    duration: Duration,
    out: &Path,
    started: impl FnOnce(&[(Hook, Tier)]),
) -> Result<(Learner, Session), String> {
    if !is_root() {
        return Err("learning needs root: it loads BPF programs".into());
    }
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
    stop::install().map_err(|e| format!("cannot install signal handlers: {e}"))?;
    started(&g.plan());

    let mut session = Session {
        host: read_trimmed("/proc/sys/kernel/hostname"),
        kernel: read_trimmed("/proc/sys/kernel/osrelease"),
        started: SystemTime::now(),
        ended: SystemTime::now(),
        tiers: g.plan(),
        unverified,
        dropped: 0,
    };
    let mut learner = Learner::new();
    let deadline = Instant::now() + duration;
    let mut next_snapshot = Instant::now() + SNAPSHOT_EVERY;
    while Instant::now() < deadline && !stop::requested() {
        match g.poll_events(Duration::from_millis(250)) {
            Ok(events) => {
                let now = SystemTime::now();
                for e in &events {
                    learner.record(e, now);
                }
            }
            Err(_) if stop::requested() => break,
            Err(e) => return Err(format!("reading events: {e}")),
        }
        if Instant::now() >= next_snapshot {
            session.ended = SystemTime::now();
            session.dropped = g.dropped().unwrap_or(0);
            write_private(out, &toml(&learner, &session))?;
            next_snapshot += SNAPSHOT_EVERY;
        }
    }
    // Events still queued when the session ends.
    if let Ok(events) = g.poll_events(Duration::from_millis(100)) {
        let now = SystemTime::now();
        for e in &events {
            learner.record(e, now);
        }
    }
    session.ended = SystemTime::now();
    session.dropped = g.dropped().unwrap_or(0);
    drop(g);
    learner.finish();
    write_private(out, &toml(&learner, &session))?;
    Ok((learner, session))
}

fn is_root() -> bool {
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
