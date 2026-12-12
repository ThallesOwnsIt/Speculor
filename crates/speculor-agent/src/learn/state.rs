//! Learning across restarts and reboots (`speculor learn --state FILE`).
//!
//! The state file keeps what earlier sessions observed, so that a learning
//! service started early at every boot accumulates one profile: programs
//! that use something only at boot, after an upgrade or from a periodic job
//! show up once the sessions cover those moments. Facts that change across
//! reboots are not kept: cgroup ids (rules use the cgroup path) and kernel
//! addresses (KASLR; function names are kept instead).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use speculor_bpf::identity::ExeKey;

use super::userns::{self, ExistingUserns};
use super::{Learner, Observation, Operation, OriginClass, Session};

/// Bumped when the format changes incompatibly.
const VERSION: u32 = 1;

/// One earlier session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Seconds since the epoch.
    pub started: u64,
    pub ended: u64,
    pub kernel: String,
    pub boot_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StateFile {
    version: u32,
    host: String,
    sessions: Vec<SessionRecord>,
    /// `None`: some session could not check for existing user namespaces.
    existing_userns: Option<Vec<UsernsRecord>>,
    /// `None`: some session could not check who held an io_uring, or an
    /// earlier version recorded it.
    uring_holders: Option<BTreeSet<String>>,
    events: u64,
    dropped: u64,
    observations: Vec<ObsRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsernsRecord {
    inode: u64,
    processes: usize,
    examples: Vec<(u32, String, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum OriginRecord {
    User { privileged: bool },
    KernelInternal { function: String },
    KernelHandoff { function: String },
    KernelUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObsRecord {
    hook: String,
    family: Option<u32>,
    protocol: Option<i32>,
    module: Option<String>,
    in_userns: bool,
    /// Executable key: stat device, inode, generation.
    key: Option<(u64, u64, u32)>,
    fs_magic: u64,
    /// The last one seen; ids change across reboots and are never matched.
    cgroup_id: u64,
    euid: u32,
    count: u64,
    comms: Vec<String>,
    exe_path: Option<String>,
    cgroup_path: Option<String>,
    first_seen: u64,
    last_seen: u64,
    origin: OriginRecord,
    call_chain: Vec<String>,
    reason: u8,
    file_path: Option<String>,
    kthread: bool,
}

/// What earlier sessions recorded.
#[derive(Debug)]
pub struct Earlier {
    pub sessions: Vec<SessionRecord>,
    pub observations: Vec<Observation>,
    pub existing_userns: Option<Vec<ExistingUserns>>,
    pub uring_holders: Option<BTreeSet<String>>,
    pub events: u64,
    pub dropped: u64,
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn time(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(s)
}

fn path_string(p: &Option<PathBuf>) -> Option<String> {
    p.as_ref().map(|p| p.to_string_lossy().into_owned())
}

impl From<&OriginClass> for OriginRecord {
    fn from(o: &OriginClass) -> Self {
        match o {
            OriginClass::User { privileged } => OriginRecord::User {
                privileged: *privileged,
            },
            OriginClass::KernelInternal { function } => OriginRecord::KernelInternal {
                function: function.clone(),
            },
            OriginClass::KernelHandoff { function } => OriginRecord::KernelHandoff {
                function: function.clone(),
            },
            OriginClass::KernelUnknown => OriginRecord::KernelUnknown,
        }
    }
}

impl From<OriginRecord> for OriginClass {
    fn from(o: OriginRecord) -> Self {
        match o {
            OriginRecord::User { privileged } => OriginClass::User { privileged },
            OriginRecord::KernelInternal { function } => OriginClass::KernelInternal { function },
            OriginRecord::KernelHandoff { function } => OriginClass::KernelHandoff { function },
            OriginRecord::KernelUnknown => OriginClass::KernelUnknown,
        }
    }
}

impl ObsRecord {
    fn of(o: &Observation) -> Self {
        Self {
            hook: o.op.hook.name().to_string(),
            family: o.op.family,
            protocol: o.op.protocol,
            module: o.op.module.clone(),
            in_userns: o.op.in_userns,
            key: o.key.map(|k| (k.dev, k.ino, k.generation)),
            fs_magic: o.fs_magic,
            cgroup_id: o.cgroup_id,
            euid: o.euid,
            count: o.count,
            comms: o.comms.iter().cloned().collect(),
            exe_path: path_string(&o.exe_path),
            cgroup_path: path_string(&o.cgroup_path),
            first_seen: secs(o.first_seen),
            last_seen: secs(o.last_seen),
            origin: (&o.origin).into(),
            call_chain: o.call_chain.clone(),
            reason: o.reason,
            file_path: path_string(&o.file_path),
            kthread: o.kthread,
        }
    }

    /// What makes two records the same observation across sessions: never
    /// a cgroup id or a kernel address.
    fn merge_key(&self) -> String {
        let exe = match (&self.key, &self.exe_path) {
            (Some(k), _) => format!("{k:?}"),
            (None, p) => format!("{p:?}"),
        };
        format!(
            "{}|{:?}|{:?}|{:?}|{}|{exe}|{}|{:?}|{}|{:?}|{}",
            self.hook,
            self.family,
            self.protocol,
            self.module,
            self.in_userns,
            self.fs_magic,
            self.cgroup_path,
            self.euid,
            self.origin,
            self.kthread
        )
    }

    fn absorb(&mut self, other: ObsRecord) {
        self.count += other.count;
        self.first_seen = self.first_seen.min(other.first_seen);
        if other.last_seen >= self.last_seen {
            self.last_seen = other.last_seen;
            self.cgroup_id = other.cgroup_id;
        }
        for c in other.comms {
            if self.comms.len() < 4 && !self.comms.contains(&c) {
                self.comms.push(c);
            }
        }
        self.exe_path = self.exe_path.take().or(other.exe_path);
        self.file_path = self.file_path.take().or(other.file_path);
        if self.call_chain.is_empty() {
            self.call_chain = other.call_chain;
        }
        self.reason |= other.reason;
    }

    fn into_observation(self) -> Option<Observation> {
        Some(Observation {
            op: Operation {
                hook: crate::policy::hook_by_name(&self.hook)?,
                family: self.family,
                protocol: self.protocol,
                module: self.module,
                in_userns: self.in_userns,
            },
            key: self.key.map(|(dev, ino, generation)| ExeKey {
                dev,
                ino,
                generation,
            }),
            fs_magic: self.fs_magic,
            cgroup_id: self.cgroup_id,
            euid: self.euid,
            count: self.count,
            comms: self.comms.into_iter().collect::<BTreeSet<_>>(),
            exe_path: self.exe_path.map(PathBuf::from),
            cgroup_path: self.cgroup_path.map(PathBuf::from),
            first_seen: time(self.first_seen),
            last_seen: time(self.last_seen),
            origin: self.origin.into(),
            call_chain: self.call_chain,
            reason: self.reason,
            file_path: self.file_path.map(PathBuf::from),
            // An earlier boot's addresses mean nothing now; the names above
            // are what is kept.
            kfunc: 0,
            kthread: self.kthread,
            stack: Vec::new(),
        })
    }
}

/// Reads the state file; `None` if there is none yet.
pub fn load(path: &Path) -> Result<Option<Earlier>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let file: StateFile =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if file.version != VERSION {
        return Err(format!(
            "{}: state format {} (this speculor reads {VERSION}); move the file away to start over",
            path.display(),
            file.version
        ));
    }
    Ok(Some(Earlier {
        sessions: file.sessions,
        observations: file
            .observations
            .into_iter()
            .filter_map(ObsRecord::into_observation)
            .collect(),
        existing_userns: file.existing_userns.map(|v| {
            v.into_iter()
                .map(|r| ExistingUserns {
                    inode: r.inode,
                    processes: r.processes,
                    examples: r.examples,
                })
                .collect()
        }),
        uring_holders: file.uring_holders,
        events: file.events,
        dropped: file.dropped,
    }))
}

/// The state after this session: earlier sessions plus this one, every
/// observation merged.
pub fn save(learner: &Learner, session: &Session) -> Result<String, String> {
    let mut merged: HashMap<String, ObsRecord> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for o in learner.observations() {
        let r = ObsRecord::of(o);
        let k = r.merge_key();
        match merged.get_mut(&k) {
            Some(existing) => existing.absorb(r),
            None => {
                order.push(k.clone());
                merged.insert(k, r);
            }
        }
    }
    let mut sessions = session.history.clone();
    sessions.push(SessionRecord {
        started: secs(session.started),
        ended: secs(session.ended),
        kernel: session.kernel.clone(),
        boot_id: session.boot_id.clone(),
    });
    let file = StateFile {
        version: VERSION,
        host: session.host.clone(),
        sessions,
        existing_userns: session.existing_userns.as_ref().map(|v| {
            v.iter()
                .map(|e| UsernsRecord {
                    inode: e.inode,
                    processes: e.processes,
                    examples: e.examples.clone(),
                })
                .collect()
        }),
        uring_holders: session.uring_holders.clone(),
        events: learner.events,
        dropped: session.dropped,
        observations: order
            .into_iter()
            .filter_map(|k| merged.remove(&k))
            .collect(),
    };
    serde_json::to_string_pretty(&file).map_err(|e| format!("cannot encode the state: {e}"))
}

/// Existing user namespaces over every session: unknown as soon as one
/// session could not check (it may have missed some).
pub fn combine_userns(
    earlier: Option<&Option<Vec<ExistingUserns>>>,
    now: Option<Vec<ExistingUserns>>,
) -> Option<Vec<ExistingUserns>> {
    match (earlier, now) {
        (None, now) => now,
        (Some(None), _) | (Some(Some(_)), None) => None,
        (Some(Some(e)), Some(n)) => Some(userns::merge(e.clone(), n)),
    }
}

/// Programs holding an io_uring over every session, unknown as soon as one
/// session could not check, as for user namespaces.
pub fn combine_holders(
    earlier: Option<&Option<BTreeSet<String>>>,
    now: Option<BTreeSet<String>>,
) -> Option<BTreeSet<String>> {
    match (earlier, now) {
        (None, now) => now,
        (Some(None), _) | (Some(Some(_)), None) => None,
        (Some(Some(e)), Some(mut n)) => {
            n.extend(e.iter().cloned());
            Some(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use speculor_bpf::guard::Hook;

    fn obs(cgroup_id: u64, count: u64, at: u64) -> Observation {
        Observation {
            op: Operation {
                hook: Hook::SocketCreate,
                family: Some(17),
                protocol: None,
                module: None,
                in_userns: false,
            },
            key: Some(ExeKey {
                dev: 0x10301,
                ino: 42,
                generation: 7,
            }),
            fs_magic: 0xEF53,
            cgroup_id,
            euid: 0,
            count,
            comms: ["dockerd".to_string()].into(),
            exe_path: Some("/usr/bin/dockerd".into()),
            cgroup_path: Some("/sys/fs/cgroup/system.slice/docker.service".into()),
            first_seen: time(at),
            last_seen: time(at + 10),
            origin: OriginClass::User { privileged: true },
            call_chain: vec![],
            reason: 0,
            file_path: None,
            kfunc: 0xffff_ffff_8100_0000,
            kthread: false,
            stack: vec![0xffff_ffff_8100_0010],
        }
    }

    fn session(boot: &str, started: u64, history: Vec<SessionRecord>) -> Session {
        Session {
            host: "vps".into(),
            kernel: "6.8.0".into(),
            started: time(started),
            ended: time(started + 3600),
            tiers: vec![(Hook::SocketCreate, speculor_bpf::guard::Tier::T1b)],
            unverified: vec![],
            dropped: 0,
            existing_userns: Some(vec![]),
            uring_holders: Some(BTreeSet::new()),
            boot_id: boot.into(),
            history,
        }
    }

    #[test]
    fn sessions_on_two_boots_merge_into_one_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        assert!(load(&path).unwrap().is_none(), "no state yet");

        // Boot 1.
        let mut first = Learner::default();
        first.obs.insert(
            (obs(100, 0, 0).op, super::super::RawWho::of_parts(100)),
            obs(100, 7, 1000),
        );
        first.events = 7;
        let s1 = session("boot-a", 1000, vec![]);
        std::fs::write(&path, save(&first, &s1).unwrap()).unwrap();

        // Boot 2: the same dockerd in the same unit, with a new cgroup id.
        let earlier = load(&path).unwrap().unwrap();
        assert_eq!(earlier.observations.len(), 1);
        assert_eq!(earlier.observations[0].kfunc, 0, "addresses are not kept");
        assert!(earlier.observations[0].stack.is_empty());
        let mut second = Learner {
            prior: earlier.observations,
            events: earlier.events,
            ..Learner::default()
        };
        second.obs.insert(
            (obs(200, 0, 0).op, super::super::RawWho::of_parts(200)),
            obs(200, 3, 90_000),
        );
        second.events += 3;
        let s2 = session("boot-b", 90_000, earlier.sessions);
        assert_eq!((s2.sessions(), s2.boots()), (2, 2));
        assert_eq!(s2.observed(), Duration::from_secs(7200));
        assert_eq!(s2.first_started(), time(1000));
        std::fs::write(&path, save(&second, &s2).unwrap()).unwrap();

        let after = load(&path).unwrap().unwrap();
        assert_eq!(after.sessions.len(), 2);
        assert_eq!(after.events, 10);
        assert_eq!(after.observations.len(), 1, "one dockerd, not one per boot");
        let o = &after.observations[0];
        assert_eq!(o.count, 10);
        assert_eq!(o.first_seen, time(1000));
        assert_eq!(o.last_seen, time(90_010));
        assert_eq!(o.cgroup_id, 200, "the latest id, for display only");
        // The candidate rule names the unit, so it is the same across boots.
        let l = Learner {
            prior: after.observations,
            ..Learner::default()
        };
        assert_eq!(l.candidates().len(), 1);
    }

    #[test]
    fn unknown_formats_are_refused_not_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(
            &path,
            r#"{"version":99,"host":"h","sessions":[],"existing_userns":[],"events":0,"dropped":0,"observations":[]}"#,
        )
        .unwrap();
        assert!(load(&path).unwrap_err().contains("move the file away"));
    }

    #[test]
    fn one_unchecked_session_makes_existing_namespaces_unknown() {
        let one = vec![ExistingUserns {
            inode: 1,
            processes: 1,
            examples: vec![],
        }];
        assert_eq!(combine_userns(None, Some(one.clone())), Some(one.clone()));
        assert_eq!(combine_userns(Some(&None), Some(one.clone())), None);
        assert_eq!(combine_userns(Some(&Some(one.clone())), None), None);
        assert_eq!(
            combine_userns(Some(&Some(one.clone())), Some(vec![])),
            Some(one)
        );
    }
}
