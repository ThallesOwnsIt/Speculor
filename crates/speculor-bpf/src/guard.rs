//! The guard engine (ADR 0003).
//!
//! BPF programs on `socket_create`, `userns_create` and
//! `kernel_module_request`, each attachable at T1 (BPF-LSM) or T1b
//! (`fmod_ret` on the kernel's `security_*` function). On top of loading and
//! rules, the engine implements the rule "attaching proves nothing": every
//! hook is confirmed with a canary self-test before it counts, and
//! [`select_tiers`] picks the strongest tier that passes it on this host.

use std::io;
use std::mem::MaybeUninit;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use libbpf_rs::btf::{Btf, BtfKind, BtfType};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, RingBuffer, RingBufferBuilder};

use crate::identity;
use crate::skel::guard::{GuardSkel, GuardSkelBuilder};

pub const AF_INET: u32 = 2;
pub const AF_ALG: u32 = 38;
/// Removed from Linux in 3.5. Asking for a socket of this family makes the
/// kernel request the module `net-pf-19`, which never exists: a harmless way
/// to exercise `kernel_module_request`.
pub const AF_ECONET: i32 = 19;
/// Address families at or above this value are never filtered (map size).
pub const MAX_FAMILY: u32 = 64;
/// Kernel `MODULE_NAME_LEN`; requested names are at most this minus one.
pub const MODULE_NAME_LEN: usize = 56;
/// How long a self-test waits for its canary event.
pub const CANARY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Size of `struct guard_event` in `guard.bpf.c`.
const EVENT_SIZE: usize = 144;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hook {
    SocketCreate,
    UsernsCreate,
    KernelModuleRequest,
}

impl Hook {
    pub const ALL: [Hook; 3] = [
        Hook::SocketCreate,
        Hook::UsernsCreate,
        Hook::KernelModuleRequest,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Hook::SocketCreate => "socket_create",
            Hook::UsernsCreate => "userns_create",
            Hook::KernelModuleRequest => "kernel_module_request",
        }
    }

    fn code(self) -> u8 {
        match self {
            Hook::SocketCreate => 1,
            Hook::UsernsCreate => 2,
            Hook::KernelModuleRequest => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Hook::ALL.into_iter().find(|h| h.code() == code)
    }

    /// Kernel function the program attaches to at `tier`.
    pub fn attach_target(self, tier: Tier) -> &'static str {
        match (self, tier) {
            (Hook::SocketCreate, Tier::T1) => "bpf_lsm_socket_create",
            (Hook::SocketCreate, Tier::T1b) => "security_socket_create",
            (Hook::UsernsCreate, Tier::T1) => "bpf_lsm_userns_create",
            (Hook::UsernsCreate, Tier::T1b) => "security_create_user_ns",
            (Hook::KernelModuleRequest, Tier::T1) => "bpf_lsm_kernel_module_request",
            (Hook::KernelModuleRequest, Tier::T1b) => "security_kernel_module_request",
        }
    }

    /// ELF section of the program, e.g. `lsm/socket_create`.
    pub fn section(self, tier: Tier) -> String {
        match tier {
            Tier::T1 => format!("lsm/{}", self.name()),
            Tier::T1b => format!("fmod_ret/{}", self.attach_target(Tier::T1b)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    T1,
    T1b,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::T1 => "T1",
            Tier::T1b => "T1b",
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Tier::T1),
            2 => Some(Tier::T1b),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    None = 0,
    Audit = 1,
    Deny = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// A rule matched (audit or deny).
    Decision,
    /// A canary report for the armed process; never affects a verdict.
    Canary,
}

/// One report from the kernel side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardEvent {
    pub kind: EventKind,
    pub hook: Hook,
    pub tier: Tier,
    pub action: u8,
    pub denied: bool,
    pub tgid: u32,
    pub uid: u32,
    /// `socket_create` only.
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    /// Device of the executable's superblock, kernel encoding. Not a safe
    /// identity on btrfs; use [`GuardEvent::exe_key`] (ADR 0004).
    pub exe_dev: u32,
    pub exe_ino: u64,
    /// Inode generation of the executable.
    pub exe_gen: u32,
    /// Device `stat(2)` reports for the executable, kernel encoding; the
    /// btrfs subvolume device on btrfs. 0 when unknown.
    pub exe_stat_dev: u32,
    /// Filesystem magic of the executable's superblock.
    pub fs_magic: u64,
    /// cgroup v2 id of the process.
    pub cgroup_id: u64,
    /// Effective uid of the process.
    pub euid: u32,
    /// Process name, for display only: any process can set it.
    pub comm: String,
    /// `kernel_module_request` only: the requested module name.
    pub module: String,
}

impl GuardEvent {
    /// The executable key of ADR 0004, or `None` when the executable is on a
    /// filesystem that is not eligible or its subvolume could not be resolved.
    pub fn exe_key(&self) -> Option<identity::ExeKey> {
        if !identity::eligible_fs(self.fs_magic) || self.exe_stat_dev == 0 {
            return None;
        }
        Some(identity::ExeKey {
            dev: kernel_dev_to_user(self.exe_stat_dev),
            ino: self.exe_ino,
            generation: self.exe_gen,
        })
    }

    /// Decodes `struct guard_event` (see `guard.bpf.c`) without unsafe casts.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < EVENT_SIZE {
            return None;
        }
        let u32_at =
            |o: usize| u32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let i32_at =
            |o: usize| i32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[o..o + 8]);
            u64::from_ne_bytes(b)
        };
        let mut ino = [0u8; 8];
        ino.copy_from_slice(&data[0..8]);
        let kind = match data[20] {
            1 => EventKind::Decision,
            2 => EventKind::Canary,
            _ => return None,
        };
        Some(Self {
            kind,
            hook: Hook::from_code(data[21])?,
            tier: Tier::from_code(data[22])?,
            action: data[23],
            denied: data[24] != 0,
            exe_ino: u64::from_ne_bytes(ino),
            exe_dev: u32_at(8),
            tgid: u32_at(12),
            uid: u32_at(16),
            family: i32_at(28),
            sock_type: i32_at(32),
            protocol: i32_at(36),
            comm: c_string(&data[40..56]),
            module: c_string(&data[56..112]),
            cgroup_id: u64_at(112),
            fs_magic: u64_at(120),
            exe_gen: u32_at(128),
            exe_stat_dev: u32_at(132),
            euid: u32_at(136),
        })
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Converts a kernel-internal `dev_t` (major << 20 | minor) to the encoding
/// `stat(2)` reports in `st_dev`.
pub fn kernel_dev_to_user(dev: u32) -> u64 {
    let major = u64::from(dev >> 20);
    let minor = u64::from(dev & 0xfffff);
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// Map key for a module name: zero-padded, as the BPF side reads it. Names
/// are matched exactly as the kernel requests them (`net-pf-38`, `tcp_vegas`).
pub fn module_key(name: &str) -> io::Result<[u8; MODULE_NAME_LEN]> {
    if name.is_empty() || name.len() >= MODULE_NAME_LEN || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "module name {name:?} must be 1..{} bytes without NUL",
                MODULE_NAME_LEN - 1
            ),
        ));
    }
    let mut key = [0u8; MODULE_NAME_LEN];
    key[..name.len()].copy_from_slice(name.as_bytes());
    Ok(key)
}

/// At most one tier per hook.
fn validate_plan(plan: &[(Hook, Tier)]) -> io::Result<()> {
    for (i, (hook, _)) in plan.iter().enumerate() {
        if plan[..i].iter().any(|(h, _)| h == hook) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hook {} appears twice in the plan", hook.name()),
            ));
        }
    }
    Ok(())
}

/// Whether the kernel has the function `hook` attaches to at `tier`.
pub fn hook_in_kernel(btf: &Btf<'_>, hook: Hook, tier: Tier) -> bool {
    btf.type_by_name::<BtfType<'_>>(hook.attach_target(tier))
        .is_some_and(|t| t.kind() == BtfKind::Func)
}

/// Result of a canary self-test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfTest {
    /// The hook reported the canary: it really runs.
    Fired,
    /// The trigger reached the kernel but the hook never reported.
    Silent,
    /// The trigger itself failed before it could reach the hook.
    TriggerFailed(String),
    /// No program is attached for this hook.
    NotAttached,
    Error(String),
}

/// Loaded and attached guard programs. Dropping it detaches everything;
/// nothing is pinned.
pub struct Guard {
    // Field order is drop order: ring buffer, links, then the BPF object.
    ringbuf: RingBuffer<'static>,
    events: mpsc::Receiver<GuardEvent>,
    pending: Vec<GuardEvent>,
    links: Vec<(Hook, Tier, Link)>,
    skel: GuardSkel<'static>,
    target_tgid: u32,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("plan", &self.plan())
            .field("target_tgid", &self.target_tgid)
            .finish_non_exhaustive()
    }
}

impl Guard {
    /// Loads only the programs in `plan` (one tier per hook) and attaches
    /// them. Every rule starts at [`Action::None`], so loading alone changes
    /// no verdict. Call [`Guard::self_test`] before trusting a hook.
    pub fn load(plan: &[(Hook, Tier)]) -> libbpf_rs::Result<Self> {
        validate_plan(plan)?;
        let tier_of = |hook: Hook| plan.iter().find(|(h, _)| *h == hook).map(|(_, t)| *t);

        // The skeleton borrows its object storage for its whole life. A guard
        // lives as long as the agent, so leaking this small box is the simple,
        // safe way to give it a 'static home.
        let storage: &'static mut MaybeUninit<OpenObject> =
            Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = GuardSkelBuilder::default().open(storage)?;
        {
            let p = &mut open.progs;
            let s = tier_of(Hook::SocketCreate);
            p.t1_socket_create.set_autoload(s == Some(Tier::T1));
            p.t1b_socket_create.set_autoload(s == Some(Tier::T1b));
            let u = tier_of(Hook::UsernsCreate);
            p.t1_userns_create.set_autoload(u == Some(Tier::T1));
            p.t1b_userns_create.set_autoload(u == Some(Tier::T1b));
            let k = tier_of(Hook::KernelModuleRequest);
            p.t1_kernel_module_request.set_autoload(k == Some(Tier::T1));
            p.t1b_kernel_module_request
                .set_autoload(k == Some(Tier::T1b));
        }
        let skel = open.load()?;

        let mut links = Vec::with_capacity(plan.len());
        for &(hook, tier) in plan {
            let p = &skel.progs;
            let link = match (hook, tier) {
                (Hook::SocketCreate, Tier::T1) => p.t1_socket_create.attach_lsm(),
                (Hook::SocketCreate, Tier::T1b) => p.t1b_socket_create.attach_trace(),
                (Hook::UsernsCreate, Tier::T1) => p.t1_userns_create.attach_lsm(),
                (Hook::UsernsCreate, Tier::T1b) => p.t1b_userns_create.attach_trace(),
                (Hook::KernelModuleRequest, Tier::T1) => p.t1_kernel_module_request.attach_lsm(),
                (Hook::KernelModuleRequest, Tier::T1b) => {
                    p.t1b_kernel_module_request.attach_trace()
                }
            }?;
            links.push((hook, tier, link));
        }

        let (tx, events) = mpsc::channel();
        let mut builder = RingBufferBuilder::new();
        builder.add(&skel.maps.guard_events, move |data: &[u8]| {
            if let Some(event) = GuardEvent::parse(data) {
                let _ = tx.send(event);
            }
            0
        })?;
        let ringbuf = builder.build()?;

        Ok(Self {
            ringbuf,
            events,
            pending: Vec::new(),
            links,
            skel,
            target_tgid: 0,
        })
    }

    /// Hooks and tiers currently attached.
    pub fn plan(&self) -> Vec<(Hook, Tier)> {
        self.links.iter().map(|(h, t, _)| (*h, *t)).collect()
    }

    fn write_scope(&self, target_tgid: u32, canary_tgid: u32) -> libbpf_rs::Result<()> {
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&target_tgid.to_ne_bytes());
        value[4..].copy_from_slice(&canary_tgid.to_ne_bytes());
        self.skel
            .maps
            .guard_scope
            .update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)
    }

    /// Makes every hook report a canary event for `tgid` and its direct
    /// children, whatever the policy. [`Guard::poll_events`] returns them.
    /// Verdicts are never affected.
    pub fn arm_canary(&self, tgid: u32) -> libbpf_rs::Result<()> {
        self.write_scope(self.target_tgid, tgid)
    }

    pub fn disarm_canary(&self) -> libbpf_rs::Result<()> {
        self.write_scope(self.target_tgid, 0)
    }

    /// Limits every rule to one process and its direct children (0 = all).
    pub fn set_target_tgid(&mut self, tgid: u32) -> libbpf_rs::Result<()> {
        self.write_scope(tgid, 0)?;
        self.target_tgid = tgid;
        Ok(())
    }

    pub fn set_socket_family(&self, family: u32, action: Action) -> libbpf_rs::Result<()> {
        if family >= MAX_FAMILY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("address family {family} is out of range (max {MAX_FAMILY})"),
            )
            .into());
        }
        self.skel
            .maps
            .socket_rules
            .update(&family.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    pub fn set_userns(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .userns_rule
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    /// Rule for one module name, matched exactly as requested.
    /// [`Action::None`] removes the rule.
    pub fn set_module(&self, name: &str, action: Action) -> libbpf_rs::Result<()> {
        let key = module_key(name)?;
        let map = &self.skel.maps.kmod_rules;
        match action {
            Action::None => match map.delete(&key) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
            _ => map.update(&key, &[action as u8], MapFlags::ANY),
        }
    }

    /// Action for module names without an exact rule.
    pub fn set_module_default(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .kmod_default
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    /// Waits up to `timeout` and returns every event received, including any
    /// set aside during self-tests.
    pub fn poll_events(&mut self, timeout: Duration) -> libbpf_rs::Result<Vec<GuardEvent>> {
        self.ringbuf.poll(timeout)?;
        let mut out = std::mem::take(&mut self.pending);
        out.extend(self.events.try_iter());
        Ok(out)
    }

    /// Events lost because the ring buffer was full.
    pub fn dropped(&self) -> libbpf_rs::Result<u64> {
        let value = self
            .skel
            .maps
            .guard_dropped
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
            .unwrap_or_default();
        let mut bytes = [0u8; 8];
        let n = value.len().min(8);
        bytes[..n].copy_from_slice(&value[..n]);
        Ok(u64::from_ne_bytes(bytes))
    }

    /// Proves that `hook` really runs: arms the canary for this process,
    /// performs a harmless operation that passes through the hook, and waits
    /// for the canary report. Rules and verdicts are not affected.
    pub fn self_test(&mut self, hook: Hook, timeout: Duration) -> SelfTest {
        if !self.links.iter().any(|(h, _, _)| *h == hook) {
            return SelfTest::NotAttached;
        }
        if let Err(e) = self.write_scope(self.target_tgid, std::process::id()) {
            return SelfTest::Error(format!("cannot arm canary: {e:#}"));
        }
        let trigger = canary_trigger(hook);
        let fired = self.wait_for_canary(hook, timeout);
        let disarm = self.write_scope(self.target_tgid, 0);

        match (fired, trigger, disarm) {
            (_, _, Err(e)) => SelfTest::Error(format!("cannot disarm canary: {e:#}")),
            (true, _, _) => SelfTest::Fired,
            (false, Err(reason), _) => SelfTest::TriggerFailed(reason),
            (false, Ok(()), _) => SelfTest::Silent,
        }
    }

    fn wait_for_canary(&mut self, hook: Hook, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let _ = self
                .ringbuf
                .poll((deadline - now).min(Duration::from_millis(50)));
            let mut found = false;
            for event in self.events.try_iter() {
                match event.kind {
                    EventKind::Canary => found |= event.hook == hook,
                    EventKind::Decision => self.pending.push(event),
                }
            }
            if found {
                return true;
            }
        }
    }
}

/// A harmless operation in this process (or a direct child) that passes
/// through `hook`.
fn canary_trigger(hook: Hook) -> Result<(), String> {
    match hook {
        Hook::SocketCreate => std::net::UdpSocket::bind(("127.0.0.1", 0))
            .map(drop)
            .map_err(|e| format!("cannot create a UDP socket: {e}")),
        Hook::KernelModuleRequest => {
            // The kernel requests `net-pf-19` before failing with
            // EAFNOSUPPORT; modprobe finds nothing and nothing is loaded.
            match socket2::Socket::new(socket2::Domain::from(AF_ECONET), socket2::Type::DGRAM, None)
            {
                Err(_) => Ok(()),
                Ok(_) => {
                    Err("an AF_ECONET socket was created; cannot exercise module requests".into())
                }
            }
        }
        Hook::UsernsCreate => {
            // Runs in a child: a new user namespace changes nothing for this
            // process or anyone else, and the child exits immediately.
            match Command::new("unshare")
                .args(["--user", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
            {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => Err(format!(
                    "`unshare --user true` failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => Err(format!("cannot run `unshare`: {e}")),
            }
        }
    }
}

/// Outcome of trying one hook at one tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The attach target does not exist in this kernel.
    NotInKernel,
    LoadFailed(String),
    /// Loaded and attached, but the canary never arrived.
    Silent,
    /// The canary trigger failed before reaching the hook; inconclusive.
    TriggerFailed(String),
    Works,
}

impl ProbeOutcome {
    pub fn summary(&self) -> String {
        match self {
            ProbeOutcome::NotInKernel => "not in this kernel".into(),
            ProbeOutcome::LoadFailed(e) => format!("load or attach failed: {e}"),
            ProbeOutcome::Silent => "attached but never fired".into(),
            ProbeOutcome::TriggerFailed(r) => format!("inconclusive: {r}"),
            ProbeOutcome::Works => "works".into(),
        }
    }
}

/// Loads `hook` alone at `tier` and runs its self-test.
pub fn probe(hook: Hook, tier: Tier, btf: Option<&Btf<'_>>) -> ProbeOutcome {
    if btf.is_some_and(|btf| !hook_in_kernel(btf, hook, tier)) {
        return ProbeOutcome::NotInKernel;
    }
    let mut guard = match Guard::load(&[(hook, tier)]) {
        Ok(g) => g,
        Err(e) => return ProbeOutcome::LoadFailed(format!("{e:#}")),
    };
    match guard.self_test(hook, CANARY_TIMEOUT) {
        SelfTest::Fired => ProbeOutcome::Works,
        SelfTest::Silent => ProbeOutcome::Silent,
        SelfTest::TriggerFailed(r) => ProbeOutcome::TriggerFailed(r),
        SelfTest::NotAttached => ProbeOutcome::LoadFailed("program not attached".into()),
        SelfTest::Error(e) => ProbeOutcome::LoadFailed(e),
    }
}

/// Tier chosen per hook, with every probe that led to the choice.
#[derive(Debug, Clone)]
pub struct Selection {
    pub chosen: Vec<(Hook, Tier)>,
    pub probes: Vec<(Hook, Tier, ProbeOutcome)>,
}

impl Selection {
    pub fn tier_of(&self, hook: Hook) -> Option<Tier> {
        self.chosen
            .iter()
            .find(|(h, _)| *h == hook)
            .map(|(_, t)| *t)
    }
}

/// For each hook, the strongest tier that loads, attaches and passes the
/// canary self-test on this host: T1 first, T1b as the fallback. Each
/// candidate is loaded alone, so one failing program cannot hide another.
pub fn select_tiers(hooks: &[Hook]) -> Selection {
    let btf = Btf::from_vmlinux().ok();
    let mut selection = Selection {
        chosen: Vec::new(),
        probes: Vec::new(),
    };
    for &hook in hooks {
        for tier in [Tier::T1, Tier::T1b] {
            let outcome = probe(hook, tier, btf.as_ref());
            let works = outcome == ProbeOutcome::Works;
            selection.probes.push((hook, tier, outcome));
            if works {
                selection.chosen.push((hook, tier));
                break;
            }
        }
    }
    selection
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: u8, hook: u8, tier: u8) -> Vec<u8> {
        let mut d = vec![0u8; EVENT_SIZE];
        d[0..8].copy_from_slice(&123_456u64.to_ne_bytes());
        d[8..12].copy_from_slice(&((8u32 << 20) | 1).to_ne_bytes());
        d[12..16].copy_from_slice(&4242u32.to_ne_bytes());
        d[16..20].copy_from_slice(&1000u32.to_ne_bytes());
        d[20] = kind;
        d[21] = hook;
        d[22] = tier;
        d[23] = Action::Deny as u8;
        d[24] = 1;
        d[28..32].copy_from_slice(&38i32.to_ne_bytes());
        d[32..36].copy_from_slice(&5i32.to_ne_bytes());
        d[40..44].copy_from_slice(b"lab\0");
        d[56..65].copy_from_slice(b"tcp_vegas");
        d
    }

    #[test]
    fn parses_decision_events() {
        let e = GuardEvent::parse(&sample(1, 1, 2)).unwrap();
        assert_eq!(e.kind, EventKind::Decision);
        assert_eq!(e.hook, Hook::SocketCreate);
        assert_eq!(e.tier, Tier::T1b);
        assert!(e.denied);
        assert_eq!((e.tgid, e.uid, e.family, e.sock_type), (4242, 1000, 38, 5));
        assert_eq!(e.exe_ino, 123_456);
        assert_eq!(e.comm, "lab");
        assert_eq!(e.module, "tcp_vegas");
    }

    #[test]
    fn parses_canary_events_for_every_hook() {
        for (code, hook) in [
            (1, Hook::SocketCreate),
            (2, Hook::UsernsCreate),
            (3, Hook::KernelModuleRequest),
        ] {
            let e = GuardEvent::parse(&sample(2, code, 1)).unwrap();
            assert_eq!(e.kind, EventKind::Canary);
            assert_eq!(e.hook, hook);
            assert_eq!(e.tier, Tier::T1);
        }
    }

    #[test]
    fn rejects_short_or_unknown_events() {
        assert_eq!(GuardEvent::parse(&[0u8; EVENT_SIZE - 1]), None);
        assert_eq!(GuardEvent::parse(&sample(9, 1, 1)), None);
        assert_eq!(GuardEvent::parse(&sample(1, 9, 1)), None);
        assert_eq!(GuardEvent::parse(&sample(1, 1, 9)), None);
    }

    #[test]
    fn module_keys_are_zero_padded_and_bounded() {
        let key = module_key("net-pf-38").unwrap();
        assert_eq!(&key[..9], b"net-pf-38");
        assert!(key[9..].iter().all(|&b| b == 0));
        assert!(module_key("").is_err());
        assert!(module_key(&"x".repeat(MODULE_NAME_LEN)).is_err());
        assert!(module_key(&"x".repeat(MODULE_NAME_LEN - 1)).is_ok());
        assert!(module_key("a\0b").is_err());
    }

    #[test]
    fn plans_allow_one_tier_per_hook() {
        assert!(
            validate_plan(&[
                (Hook::SocketCreate, Tier::T1),
                (Hook::UsernsCreate, Tier::T1b)
            ])
            .is_ok()
        );
        assert!(
            validate_plan(&[
                (Hook::SocketCreate, Tier::T1),
                (Hook::SocketCreate, Tier::T1b)
            ])
            .is_err()
        );
    }

    #[test]
    fn attach_targets_and_sections() {
        assert_eq!(
            Hook::UsernsCreate.attach_target(Tier::T1b),
            "security_create_user_ns"
        );
        assert_eq!(
            Hook::KernelModuleRequest.section(Tier::T1),
            "lsm/kernel_module_request"
        );
        assert_eq!(
            Hook::KernelModuleRequest.section(Tier::T1b),
            "fmod_ret/security_kernel_module_request"
        );
    }

    #[test]
    fn converts_kernel_dev_to_stat_encoding() {
        assert_eq!(kernel_dev_to_user((8 << 20) | 1), 0x801);
        assert_eq!(kernel_dev_to_user((259 << 20) | 2), 0x10302);
        assert_eq!(kernel_dev_to_user(0x123), 0x10_0023);
    }
}
