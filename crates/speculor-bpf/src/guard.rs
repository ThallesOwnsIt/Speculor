//! The guard engine.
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
const EVENT_SIZE: usize = 624;
/// Kernel frames kept for `kernel_module_request` events (`STACK_FRAMES`).
pub const STACK_FRAMES: usize = 16;
/// Path names in an event (`PATH_COMPONENTS`, `PATH_NAME_LEN`).
const PATH_COMPONENTS: usize = 10;
const PATH_NAME_LEN: usize = 32;
const PATH_COMPLETE: u8 = 1;
const PATH_TOO_DEEP: u8 = 2;
const PATH_NAME_CUT: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hook {
    SocketCreate,
    UsernsCreate,
    KernelModuleRequest,
    /// Module loads (`READING_MODULE`): integrity gate and shield blocks
    /// (load stage).
    KernelReadFile,
    /// Execs started by the kernel's usermode helper (executor stage).
    BprmCheck,
    /// Socket options: x_tables configuration in a network namespace owned
    /// by a user namespace.
    SocketSetsockopt,
    /// Mount parameters, for a mount set up from a user namespace.
    FsContextParseParam,
    /// Netlink messages: traffic control configuration on a network owned by
    /// a user namespace.
    NetlinkSend,
    /// ioctls: setting a terminal's line discipline (TIOCSETD), for
    /// everyone. Also attached to the 32-bit ioctl hook where the kernel has
    /// one.
    FileIoctl,
    /// Creating an io_uring (`io_uring_setup`), for everyone. Kernels before
    /// 6.15 have no hook for it: the ring's anonymous inode is refused.
    IoUring,
}

impl Hook {
    pub const ALL: [Hook; 10] = [
        Hook::SocketCreate,
        Hook::UsernsCreate,
        Hook::KernelModuleRequest,
        Hook::KernelReadFile,
        Hook::BprmCheck,
        Hook::SocketSetsockopt,
        Hook::FsContextParseParam,
        Hook::NetlinkSend,
        Hook::FileIoctl,
        Hook::IoUring,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Hook::SocketCreate => "socket_create",
            Hook::UsernsCreate => "userns_create",
            Hook::KernelModuleRequest => "kernel_module_request",
            Hook::KernelReadFile => "kernel_read_file",
            Hook::BprmCheck => "bprm_check_security",
            Hook::SocketSetsockopt => "socket_setsockopt",
            Hook::FsContextParseParam => "fs_context_parse_param",
            Hook::NetlinkSend => "netlink_send",
            Hook::FileIoctl => "file_ioctl",
            Hook::IoUring => "io_uring",
        }
    }

    /// Hooks that take allow rules.
    pub fn takes_allow_rules(self) -> bool {
        matches!(
            self,
            Hook::SocketCreate
                | Hook::UsernsCreate
                | Hook::KernelModuleRequest
                | Hook::SocketSetsockopt
                | Hook::FsContextParseParam
                | Hook::NetlinkSend
                | Hook::FileIoctl
                | Hook::IoUring
        )
    }

    fn code(self) -> u8 {
        match self {
            Hook::SocketCreate => 1,
            Hook::UsernsCreate => 2,
            Hook::KernelModuleRequest => 3,
            Hook::KernelReadFile => 4,
            Hook::BprmCheck => 5,
            Hook::SocketSetsockopt => 6,
            Hook::FsContextParseParam => 7,
            Hook::NetlinkSend => 8,
            Hook::FileIoctl => 9,
            Hook::IoUring => 10,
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
            (Hook::KernelReadFile, Tier::T1) => "bpf_lsm_kernel_read_file",
            (Hook::KernelReadFile, Tier::T1b) => "security_kernel_read_file",
            (Hook::BprmCheck, Tier::T1) => "bpf_lsm_bprm_check_security",
            (Hook::BprmCheck, Tier::T1b) => "security_bprm_check",
            (Hook::SocketSetsockopt, Tier::T1) => "bpf_lsm_socket_setsockopt",
            (Hook::SocketSetsockopt, Tier::T1b) => "security_socket_setsockopt",
            (Hook::FsContextParseParam, Tier::T1) => "bpf_lsm_fs_context_parse_param",
            (Hook::FsContextParseParam, Tier::T1b) => "security_fs_context_parse_param",
            (Hook::NetlinkSend, Tier::T1) => "bpf_lsm_netlink_send",
            (Hook::NetlinkSend, Tier::T1b) => "security_netlink_send",
            (Hook::FileIoctl, Tier::T1) => "bpf_lsm_file_ioctl",
            (Hook::FileIoctl, Tier::T1b) => "security_file_ioctl",
            (Hook::IoUring, Tier::T1) => "bpf_lsm_uring_allowed",
            (Hook::IoUring, Tier::T1b) => "security_uring_allowed",
        }
    }

    /// The function used where the kernel lacks [`Hook::attach_target`]:
    /// before 6.15 an io_uring is refused at the anonymous inode made for it.
    pub fn fallback_target(self, tier: Tier) -> Option<&'static str> {
        match (self, tier) {
            (Hook::IoUring, Tier::T1) => Some("bpf_lsm_inode_init_security_anon"),
            (Hook::IoUring, Tier::T1b) => Some("security_inode_init_security_anon"),
            _ => None,
        }
    }

    /// ELF section of the program, e.g. `lsm/socket_create`.
    pub fn section(self, tier: Tier) -> String {
        let target = self.attach_target(tier);
        match tier {
            Tier::T1 => format!("lsm/{}", target.strip_prefix("bpf_lsm_").unwrap_or(target)),
            Tier::T1b => format!("fmod_ret/{target}"),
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
    /// An allow rule let the operation through.
    pub allowed: bool,
    pub tgid: u32,
    pub uid: u32,
    /// `socket_create`: the address family, type and protocol asked for.
    /// `socket_setsockopt`: the socket's family, and the option's level in
    /// `sock_type` and name in `protocol`.
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    /// Device of the executable's superblock, kernel encoding. Not a safe
    /// identity on btrfs; use [`GuardEvent::exe_key`].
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
    /// `kernel_module_request`: the requested module name.
    /// `fs_context_parse_param`: the filesystem type.
    pub module: String,
    /// Executable path the kernel saw (decision events only), relative to
    /// the caller's mount namespace. `None` when it was too deep or a name
    /// too long to report in full. For display and for proposing rules:
    /// check it against [`GuardEvent::exe_key`] before trusting it, and
    /// never match on it.
    pub exe_path: Option<std::path::PathBuf>,
    /// Origin facts, decision events only.
    pub origin: Origin,
    /// Kernel return addresses that reached the hook, innermost first
    /// (`kernel_module_request` only). Resolve with [`crate::ksyms`].
    pub stack: Vec<u64>,
    /// Request-matrix origin class, when the matrix decided.
    pub kclass: Option<KmodClass>,
    /// Why the decision was taken (`REASON_*` bits).
    pub reason: u8,
    /// Raw path-walk flags (`PATH_*` in `guard.bpf.c`), for diagnostics.
    pub path_flags: u8,
}

/// The module is in the risky class (request matrix).
pub const REASON_RISKY: u8 = 1;
/// The file failed the integrity check (load stage, executor stage).
pub const REASON_UNTRUSTED: u8 = 2;
/// An active shield blocks the module (load stage).
pub const REASON_BLOCKED: u8 = 4;
/// `socket_create`, `socket_setsockopt`, `fs_context_parse_param`: cut
/// only because of a user namespace other than the initial one (the
/// socket's network, the mount's context).
pub const REASON_USERNS: u8 = 8;
/// `fs_context_parse_param`: the filesystem is one only the host can mount
/// (no `FS_USERNS_MOUNT`), so the mount could never succeed from there.
pub const REASON_HOSTFS: u8 = 16;

/// In [`Guard::set_userns_inside`]: every protocol of the family
/// (`USERNS_ANY_PROTOCOL` in `guard.bpf.c`).
pub const USERNS_ANY_PROTOCOL: i32 = -1;
/// Entries the `userns_inside` map holds.
pub const USERNS_INSIDE_MAX: usize = 64;
/// Entries the `socket_protocols` map holds.
pub const SOCKET_PROTOCOLS_MAX: usize = 32;
/// Entries the `userns_sockopt` map holds.
pub const USERNS_SOCKOPT_MAX: usize = 32;
/// Entries the `userns_fs` map holds.
pub const USERNS_FS_MAX: usize = 32;
/// Entries the `sockopt_rules` map holds.
pub const SOCKOPT_RULES_MAX: usize = 16;
/// `SOL_TCP` and `TCP_ULP`: attaching a TCP upper-layer protocol (kTLS,
/// ESP over TCP, SMC).
pub const TCP_ULP: (i32, i32) = (6, 31);
/// The names a `socket_setsockopt` allow rule can give its option: what the
/// program names `TCP_ULP` and the x_tables options (`guard.bpf.c`).
pub const SOCKOPT_NAMES: [&str; 2] = ["tcp-ulp", "xtables"];

/// Origin classes of the request matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KmodClass {
    UserPrivileged,
    UserUnprivileged,
    KernelInternal,
    KernelHandoff,
    KernelUnknown,
}

impl KmodClass {
    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => KmodClass::UserPrivileged,
            2 => KmodClass::UserUnprivileged,
            3 => KmodClass::KernelInternal,
            4 => KmodClass::KernelHandoff,
            5 => KmodClass::KernelUnknown,
            _ => return None,
        })
    }
}

/// The request matrix: the action for each unauthorized request,
/// by origin, as `[other module, risky module]`. Authorized requests (an
/// allow rule for a user; an approved pair for a kernel function) always
/// pass and are recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmodMatrix {
    pub user_privileged: [Action; 2],
    pub user_unprivileged: [Action; 2],
    pub kernel_internal: [Action; 2],
    pub kernel_handoff: [Action; 2],
    pub kernel_unknown: [Action; 2],
}

impl KmodMatrix {
    /// The module autoload request matrix, enforcing.
    pub const ENFORCE: Self = Self {
        user_privileged: [Action::Audit, Action::Audit],
        user_unprivileged: [Action::Deny, Action::Deny],
        kernel_internal: [Action::Audit, Action::Deny],
        kernel_handoff: [Action::Audit, Action::Deny],
        kernel_unknown: [Action::Audit, Action::Deny],
    };

    /// The same cells, every denial turned into an audit.
    pub fn observe(self) -> Self {
        let soften =
            |cell: [Action; 2]| cell.map(|a| if a == Action::Deny { Action::Audit } else { a });
        Self {
            user_privileged: soften(self.user_privileged),
            user_unprivileged: soften(self.user_unprivileged),
            kernel_internal: soften(self.kernel_internal),
            kernel_handoff: soften(self.kernel_handoff),
            kernel_unknown: soften(self.kernel_unknown),
        }
    }

    /// `struct kmod_matrix` bytes, enabled.
    fn encode(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = 1;
        let cells = [
            self.user_privileged,
            self.user_unprivileged,
            self.kernel_internal,
            self.kernel_handoff,
            self.kernel_unknown,
        ];
        for (i, cell) in cells.iter().enumerate() {
            b[1 + 2 * i] = cell[0] as u8;
            b[2 + 2 * i] = cell[1] as u8;
        }
        b
    }
}

/// Load and executor stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadPolicy {
    /// Module file outside the trusted tree, or writable by others.
    pub integrity: Action,
    /// Module named by an active shield.
    pub blocked: Action,
    /// Usermode-helper exec of a file not owned by root, or writable by
    /// others.
    pub executor: Action,
}

impl LoadPolicy {
    pub const OFF: Self = Self {
        integrity: Action::None,
        blocked: Action::None,
        executor: Action::None,
    };
    pub const ENFORCE: Self = Self {
        integrity: Action::Deny,
        blocked: Action::Deny,
        executor: Action::Deny,
    };
    pub const AUDIT: Self = Self {
        integrity: Action::Audit,
        blocked: Action::Audit,
        executor: Action::Audit,
    };
}

/// A risky-module pattern: an exact name, or a prefix ending in `*`.
fn risky_key(pattern: &str) -> io::Result<Vec<u8>> {
    let (name, prefix) = match pattern.strip_suffix('*') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    if name.is_empty() && !prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty module pattern",
        ));
    }
    let key = module_key_allow_empty(name)?;
    // Exact names match their terminating NUL too.
    let bits = if prefix {
        name.len() * 8
    } else {
        (name.len() + 1) * 8
    };
    let mut v = Vec::with_capacity(4 + MODULE_NAME_LEN);
    v.extend_from_slice(&(bits as u32).to_ne_bytes());
    v.extend_from_slice(&key);
    Ok(v)
}

fn module_key_allow_empty(name: &str) -> io::Result<[u8; MODULE_NAME_LEN]> {
    if name.is_empty() {
        Ok([0u8; MODULE_NAME_LEN])
    } else {
        module_key(name)
    }
}

/// Who is behind an operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// A kernel thread made the request, not a user process.
    pub kthread: bool,
    /// The kernel thread is a workqueue worker.
    pub wq_worker: bool,
    /// The credentials belong to the initial user namespace.
    pub init_userns: bool,
    /// `CAP_SYS_MODULE` is effective in the initial user namespace: the
    /// caller could load a module itself. Meaningless for kernel threads,
    /// which always hold every capability.
    pub cap_sys_module: bool,
    pub cap_effective: u64,
    /// Kernel threads: the work function a worker runs, or the thread
    /// function. 0 when unknown.
    pub kfunc: u64,
}

impl Origin {
    /// A user process that could load modules directly (not a kernel thread).
    pub fn privileged_user(&self) -> bool {
        !self.kthread && self.cap_sys_module
    }
}

impl GuardEvent {
    /// The executable's identity key, or `None` when the executable is on a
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
            allowed: data[25] != 0,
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
            exe_path: exe_path(data[144], data[145], &data[152..472]),
            origin: Origin {
                kthread: data[472] & 1 != 0,
                wq_worker: data[472] & 2 != 0,
                init_userns: data[472] & 4 != 0,
                cap_sys_module: data[472] & 8 != 0,
                cap_effective: u64_at(480),
                kfunc: u64_at(488),
            },
            stack: (0..usize::from(data[473]).min(STACK_FRAMES))
                .map(|i| u64_at(496 + i * 8))
                .take_while(|&a| a != 0)
                .collect(),
            kclass: KmodClass::from_code(data[474]),
            reason: data[475],
            path_flags: data[145],
        })
    }
}

/// Size of `struct agg_key` in `guard.bpf.c`.
const AGG_KEY_SIZE: usize = 104;

/// The aggregation key of a decision (`struct agg_key`): operation,
/// identity and verdict. Equal decisions after the first are counted in the
/// kernel instead of reported; see [`Guard::drain_aggregates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AggKey([u8; AGG_KEY_SIZE]);

impl GuardEvent {
    /// The key the kernel counts repeats of this decision under, for the
    /// hooks that aggregate. `None` for canaries and the other hooks.
    pub fn agg_key(&self) -> Option<AggKey> {
        if self.kind != EventKind::Decision
            || !matches!(
                self.hook,
                Hook::SocketCreate
                    | Hook::UsernsCreate
                    | Hook::SocketSetsockopt
                    | Hook::FsContextParseParam
                    | Hook::NetlinkSend
                    | Hook::FileIoctl
                    | Hook::IoUring
            )
        {
            return None;
        }
        let mut k = [0u8; AGG_KEY_SIZE];
        k[0] = self.hook.code();
        k[1] = self.action;
        k[2] = u8::from(self.allowed);
        k[3] = self.reason;
        k[4..8].copy_from_slice(&self.euid.to_ne_bytes());
        k[8..12].copy_from_slice(&self.family.to_ne_bytes());
        k[12..16].copy_from_slice(&self.sock_type.to_ne_bytes());
        k[16..20].copy_from_slice(&self.protocol.to_ne_bytes());
        k[20..24].copy_from_slice(&self.exe_stat_dev.to_ne_bytes());
        k[24..32].copy_from_slice(&self.exe_ino.to_ne_bytes());
        k[32..36].copy_from_slice(&self.exe_gen.to_ne_bytes());
        k[40..48].copy_from_slice(&self.cgroup_id.to_ne_bytes());
        let name = self.module.as_bytes();
        let n = name.len().min(MODULE_NAME_LEN - 1);
        k[48..48 + n].copy_from_slice(&name[..n]);
        Some(AggKey(k))
    }
}

/// Joins path names reported leaf first.
fn exe_path(depth: u8, flags: u8, names: &[u8]) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let depth = usize::from(depth);
    if flags & PATH_COMPLETE == 0
        || flags & (PATH_TOO_DEEP | PATH_NAME_CUT) != 0
        || depth == 0
        || depth > PATH_COMPONENTS
    {
        return None;
    }
    let mut path = Vec::new();
    for i in (0..depth).rev() {
        let raw = &names[i * PATH_NAME_LEN..(i + 1) * PATH_NAME_LEN];
        let name = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
        if name.is_empty() || name.contains(&b'/') {
            return None;
        }
        path.push(b'/');
        path.extend_from_slice(name);
    }
    Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&path)))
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

/// Inverse of [`kernel_dev_to_user`]: `st_dev` back to the kernel's
/// `major << 20 | minor`, which is how the BPF side compares devices.
pub fn user_dev_to_kernel(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    ((major << 20) | (minor & 0xfffff)) as u32
}

/// Operations the allowlist can hold (`ALLOW_OPS` in `guard.bpf.c`).
pub const ALLOW_OPS: usize = 256;
/// Allow rules per operation (`ALLOW_PER_OP` in `guard.bpf.c`).
pub const ALLOW_PER_OP: usize = 8;
/// Sizes of `struct allow_key`, `struct allow_id` and `struct allow_set`.
const ALLOW_KEY_SIZE: usize = 72;
const ALLOW_ID_SIZE: usize = 32;
const ALLOW_SET_SIZE: usize = 8 + ALLOW_PER_OP * ALLOW_ID_SIZE;

/// An allow rule: lets an operation through for callers that
/// match every fact the rule sets. A rule must name a service (`cgroup_id`)
/// or a user (`euid`); the executable alone is never enough, because anyone
/// can launch it and inject code into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    pub hook: Hook,
    /// `socket_create`: the address family allowed. Required there.
    pub family: Option<u32>,
    /// `socket_create`: the protocol allowed; `None` = any protocol of the
    /// family.
    pub protocol: Option<i32>,
    /// `kernel_module_request`: the module name allowed; `fs_context_parse_param`:
    /// the filesystem type; `socket_setsockopt`: the option ([`SOCKOPT_NAMES`]).
    /// `None` = any.
    pub module: Option<String>,
    pub exe: Option<identity::ExeKey>,
    pub cgroup_id: Option<u64>,
    pub euid: Option<u32>,
}

impl AllowRule {
    /// Checks the rule: never the executable alone, and what the hook needs.
    pub fn validate(&self) -> Result<(), String> {
        if !self.hook.takes_allow_rules() {
            return Err(format!(
                "{} takes no allow rules; it has its own policy",
                self.hook.name()
            ));
        }
        if self.cgroup_id.is_none() && self.euid.is_none() {
            return Err(
                "an allow rule needs a service (cgroup) or a user (euid): the executable alone \
                 can be launched and injected by anyone"
                    .into(),
            );
        }
        match self.hook {
            Hook::SocketCreate => match self.family {
                Some(f) if f < MAX_FAMILY => {}
                Some(f) => return Err(format!("address family {f} is out of range")),
                None => return Err("a socket_create rule needs an address family".into()),
            },
            Hook::UsernsCreate if self.family.is_some() => {
                return Err("userns_create rules take no address family".into());
            }
            Hook::KernelModuleRequest if self.family.is_some() => {
                return Err("kernel_module_request rules take no address family".into());
            }
            Hook::FsContextParseParam if self.family.is_some() => {
                return Err("fs_context_parse_param rules take no address family".into());
            }
            Hook::SocketSetsockopt if self.family.is_some() => {
                return Err(
                    "socket_setsockopt rules take no address family: they name the option, \
                     \"tcp-ulp\" or \"xtables\", or none for both"
                        .into(),
                );
            }
            Hook::NetlinkSend if self.family.is_some() => {
                return Err("netlink_send rules take no address family".into());
            }
            Hook::FileIoctl if self.family.is_some() => {
                return Err("file_ioctl rules take no address family".into());
            }
            Hook::IoUring if self.family.is_some() => {
                return Err("io_uring rules take no address family".into());
            }
            Hook::SocketSetsockopt => {
                if let Some(o) = &self.module
                    && !SOCKOPT_NAMES.contains(&o.as_str())
                {
                    return Err(format!(
                        "socket_setsockopt rules name the option \"tcp-ulp\" or \"xtables\", \
                         not {o:?}"
                    ));
                }
            }
            _ => {}
        }
        if self.module.is_some()
            && !matches!(
                self.hook,
                Hook::KernelModuleRequest | Hook::FsContextParseParam | Hook::SocketSetsockopt
            )
        {
            return Err("only kernel_module_request rules take a module name, \
                 fs_context_parse_param rules a filesystem type and socket_setsockopt rules \
                 an option"
                .into());
        }
        if self.protocol.is_some() && self.hook != Hook::SocketCreate {
            return Err("only socket_create rules take a protocol".into());
        }
        if let Some(m) = &self.module {
            module_key(m).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// `struct allow_key`: the operation the rule allows. A socket rule
    /// without a protocol, or a module rule without a name, covers every
    /// protocol of the family or every module.
    fn op_key(&self) -> [u8; ALLOW_KEY_SIZE] {
        let mut b = [0u8; ALLOW_KEY_SIZE];
        b[0] = self.hook.code();
        if let Some(p) = self.protocol {
            b[1] = 1;
            b[8..12].copy_from_slice(&p.to_ne_bytes());
        }
        b[4..8].copy_from_slice(&self.family.unwrap_or(0).to_ne_bytes());
        if let Some(m) = &self.module {
            b[16..16 + m.len()].copy_from_slice(m.as_bytes());
        }
        b
    }

    /// `struct allow_id`: who the rule lets through.
    fn id_bytes(&self) -> [u8; ALLOW_ID_SIZE] {
        let mut b = [0u8; ALLOW_ID_SIZE];
        let mut matches = 0u8;
        if let Some(exe) = self.exe {
            matches |= 1;
            b[4..8].copy_from_slice(&user_dev_to_kernel(exe.dev).to_ne_bytes());
            b[8..16].copy_from_slice(&exe.ino.to_ne_bytes());
            b[16..20].copy_from_slice(&exe.generation.to_ne_bytes());
        }
        if let Some(uid) = self.euid {
            matches |= 4;
            b[20..24].copy_from_slice(&uid.to_ne_bytes());
        }
        if let Some(cg) = self.cgroup_id {
            matches |= 2;
            b[24..32].copy_from_slice(&cg.to_ne_bytes());
        }
        b[0] = matches;
        b
    }
}

/// Groups rules by operation into `struct allow_set` values.
fn allow_sets(
    rules: &[AllowRule],
) -> Result<std::collections::BTreeMap<[u8; ALLOW_KEY_SIZE], Vec<u8>>, String> {
    let mut sets: std::collections::BTreeMap<[u8; ALLOW_KEY_SIZE], Vec<[u8; ALLOW_ID_SIZE]>> =
        std::collections::BTreeMap::new();
    for (i, rule) in rules.iter().enumerate() {
        rule.validate()
            .map_err(|e| format!("allow rule {i}: {e}"))?;
        let ids = sets.entry(rule.op_key()).or_default();
        let id = rule.id_bytes();
        if !ids.contains(&id) {
            ids.push(id);
        }
        if ids.len() > ALLOW_PER_OP {
            return Err(format!(
                "more than {ALLOW_PER_OP} allow rules for one operation (rule {i})"
            ));
        }
    }
    if sets.len() > ALLOW_OPS {
        return Err(format!(
            "allow rules cover more than {ALLOW_OPS} operations"
        ));
    }
    Ok(sets
        .into_iter()
        .map(|(key, ids)| {
            let mut v = vec![0u8; ALLOW_SET_SIZE];
            v[0..4].copy_from_slice(&(ids.len() as u32).to_ne_bytes());
            for (j, id) in ids.iter().enumerate() {
                v[8 + j * ALLOW_ID_SIZE..8 + (j + 1) * ALLOW_ID_SIZE].copy_from_slice(id);
            }
            (key, v)
        })
        .collect())
}

/// `struct userns_op`: family, then protocol (`USERNS_ANY_PROTOCOL` = any).
fn userns_op_key(family: u32, protocol: Option<i32>) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[..4].copy_from_slice(&family.to_ne_bytes());
    k[4..].copy_from_slice(&protocol.unwrap_or(USERNS_ANY_PROTOCOL).to_ne_bytes());
    k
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

/// Makes a set-like hash map (value 1) hold exactly `keys`.
fn replace_set<M: MapCore>(map: &M, keys: Vec<Vec<u8>>) -> libbpf_rs::Result<()> {
    let stale: Vec<Vec<u8>> = map.keys().filter(|k| !keys.contains(k)).collect();
    for k in &keys {
        map.update(k, &[1], MapFlags::ANY)?;
    }
    for k in stale {
        map.delete(&k)?;
    }
    Ok(())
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

/// The guard's BPF programs, by the names the kernel knows them under.
const GUARD_PROGRAMS: [&str; 24] = [
    "t1_socket_create",
    "t1b_socket_create",
    "t1_userns_create",
    "t1b_userns_create",
    "t1_kernel_module_request",
    "t1b_kernel_module_request",
    "t1_kernel_read_file",
    "t1b_kernel_read_file",
    "t1_bprm_check",
    "t1b_bprm_check",
    "t1_socket_setsockopt",
    "t1b_socket_setsockopt",
    "t1_fs_param",
    "t1b_fs_param",
    "t1_netlink_send",
    "t1b_netlink_send",
    "t1_file_ioctl",
    "t1b_file_ioctl",
    "t1_file_ioctl_compat",
    "t1b_file_ioctl_compat",
    "t1_uring_allowed",
    "t1b_uring_allowed",
    "t1_uring_file",
    "t1b_uring_file",
];

/// Whether a program the kernel lists is one of the guard's (the kernel
/// keeps 15 bytes of a name).
fn is_guard_program(name: &std::ffi::OsStr) -> bool {
    let n = name.to_string_lossy();
    GUARD_PROGRAMS.iter().any(|g| n == g[..g.len().min(15)])
}

/// Guard programs still in the kernel. After the last descriptor of a link
/// closes, the kernel detaches it a moment later, from deferred work; until
/// then the link can no longer be opened by id, but its program can: the
/// link drops its program only after taking it off the hook. So a program
/// gone means a hook free.
pub fn guard_programs_loaded() -> usize {
    libbpf_rs::query::ProgInfoIter::default()
        .filter(|p| is_guard_program(&p.name))
        .count()
}

/// Whether the kernel has the function `hook` attaches to at `tier`.
pub fn hook_in_kernel(btf: &Btf<'_>, hook: Hook, tier: Tier) -> bool {
    kernel_target(btf, hook, tier).is_some()
}

/// The function `hook` attaches to at `tier` on this kernel: the attach
/// target or, where it is missing, the fallback.
pub fn kernel_target(btf: &Btf<'_>, hook: Hook, tier: Tier) -> Option<&'static str> {
    let target = hook.attach_target(tier);
    if has_function(btf, target) {
        return Some(target);
    }
    // Only io_uring has a fallback, and it fires only where the ring's inode
    // goes through the LSMs.
    hook.fallback_target(tier)
        .filter(|f| kernel_at_least(URING_INODE_LABELLED) && has_function(btf, f))
}

/// io_uring has asked the LSMs to label its ring's anonymous inode since 5.16
/// ("io_uring: convert io_uring to the secure anon inode interface"). Before,
/// the fallback would attach and never fire.
const URING_INODE_LABELLED: (u32, u32) = (5, 16);

/// `(major, minor)` of a kernel release such as `6.8.0-1073-azure`.
fn release_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Whether the running kernel is at least `version`. Assumed where its
/// release cannot be read: the self-test still decides.
fn kernel_at_least(version: (u32, u32)) -> bool {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .and_then(|r| release_version(&r))
        .is_none_or(|k| k >= version)
}

fn has_function(btf: &Btf<'_>, name: &str) -> bool {
    btf.type_by_name::<BtfType<'_>>(name)
        .is_some_and(|t| t.kind() == BtfKind::Func)
}

/// Whether `io_uring` attaches to the hook of 6.15 at `tier`; without it, to
/// the fallback. Assumed where the kernel's BTF cannot be read.
fn uring_allowed_in_kernel(tier: Tier) -> bool {
    Btf::from_vmlinux()
        .ok()
        .is_none_or(|btf| has_function(&btf, Hook::IoUring.attach_target(tier)))
}

/// `kernel.io_uring_disabled` (6.6+) at 2: nobody can create an io_uring, and
/// the kernel refuses before it asks any security hook.
pub fn io_uring_closed_by_sysctl() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled").is_ok_and(|s| s.trim() == "2")
}

/// The 32-bit ioctl hook `file_ioctl` also attaches to at `tier`.
pub fn compat_ioctl_target(tier: Tier) -> &'static str {
    match tier {
        Tier::T1 => "bpf_lsm_file_ioctl_compat",
        Tier::T1b => "security_file_ioctl_compat",
    }
}

/// Whether the kernel has a separate hook for 32-bit ioctls (6.8 and
/// later; before, they went through `file_ioctl` too).
fn compat_ioctl_in_kernel(tier: Tier) -> bool {
    Btf::from_vmlinux().ok().is_some_and(|btf| {
        btf.type_by_name::<BtfType<'_>>(compat_ioctl_target(tier))
            .is_some_and(|t| t.kind() == BtfKind::Func)
    })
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
        let compat_tier;
        let uring_by_file;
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
            let r = tier_of(Hook::KernelReadFile);
            p.t1_kernel_read_file.set_autoload(r == Some(Tier::T1));
            p.t1b_kernel_read_file.set_autoload(r == Some(Tier::T1b));
            let b = tier_of(Hook::BprmCheck);
            p.t1_bprm_check.set_autoload(b == Some(Tier::T1));
            p.t1b_bprm_check.set_autoload(b == Some(Tier::T1b));
            let o = tier_of(Hook::SocketSetsockopt);
            p.t1_socket_setsockopt.set_autoload(o == Some(Tier::T1));
            p.t1b_socket_setsockopt.set_autoload(o == Some(Tier::T1b));
            let f = tier_of(Hook::FsContextParseParam);
            p.t1_fs_param.set_autoload(f == Some(Tier::T1));
            p.t1b_fs_param.set_autoload(f == Some(Tier::T1b));
            let n = tier_of(Hook::NetlinkSend);
            p.t1_netlink_send.set_autoload(n == Some(Tier::T1));
            p.t1b_netlink_send.set_autoload(n == Some(Tier::T1b));
            let i = tier_of(Hook::FileIoctl);
            p.t1_file_ioctl.set_autoload(i == Some(Tier::T1));
            p.t1b_file_ioctl.set_autoload(i == Some(Tier::T1b));
            let compat = i.filter(|t| compat_ioctl_in_kernel(*t));
            p.t1_file_ioctl_compat
                .set_autoload(compat == Some(Tier::T1));
            p.t1b_file_ioctl_compat
                .set_autoload(compat == Some(Tier::T1b));
            compat_tier = compat;
            let u = tier_of(Hook::IoUring);
            // Without the hook of 6.15, the ring's anonymous inode.
            uring_by_file = u.is_some_and(|t| !uring_allowed_in_kernel(t));
            let main = u.filter(|_| !uring_by_file);
            let file = u.filter(|_| uring_by_file);
            p.t1_uring_allowed.set_autoload(main == Some(Tier::T1));
            p.t1b_uring_allowed.set_autoload(main == Some(Tier::T1b));
            p.t1_uring_file.set_autoload(file == Some(Tier::T1));
            p.t1b_uring_file.set_autoload(file == Some(Tier::T1b));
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
                (Hook::KernelReadFile, Tier::T1) => p.t1_kernel_read_file.attach_lsm(),
                (Hook::KernelReadFile, Tier::T1b) => p.t1b_kernel_read_file.attach_trace(),
                (Hook::BprmCheck, Tier::T1) => p.t1_bprm_check.attach_lsm(),
                (Hook::BprmCheck, Tier::T1b) => p.t1b_bprm_check.attach_trace(),
                (Hook::SocketSetsockopt, Tier::T1) => p.t1_socket_setsockopt.attach_lsm(),
                (Hook::SocketSetsockopt, Tier::T1b) => p.t1b_socket_setsockopt.attach_trace(),
                (Hook::FsContextParseParam, Tier::T1) => p.t1_fs_param.attach_lsm(),
                (Hook::FsContextParseParam, Tier::T1b) => p.t1b_fs_param.attach_trace(),
                (Hook::NetlinkSend, Tier::T1) => p.t1_netlink_send.attach_lsm(),
                (Hook::NetlinkSend, Tier::T1b) => p.t1b_netlink_send.attach_trace(),
                (Hook::FileIoctl, Tier::T1) => p.t1_file_ioctl.attach_lsm(),
                (Hook::FileIoctl, Tier::T1b) => p.t1b_file_ioctl.attach_trace(),
                (Hook::IoUring, Tier::T1) if uring_by_file => p.t1_uring_file.attach_lsm(),
                (Hook::IoUring, Tier::T1) => p.t1_uring_allowed.attach_lsm(),
                (Hook::IoUring, Tier::T1b) if uring_by_file => p.t1b_uring_file.attach_trace(),
                (Hook::IoUring, Tier::T1b) => p.t1b_uring_allowed.attach_trace(),
            }?;
            links.push((hook, tier, link));
            // The same program on the 32-bit ioctl hook, or a 32-bit
            // process would get past it.
            if hook == Hook::FileIoctl && compat_tier == Some(tier) {
                let compat = match tier {
                    Tier::T1 => p.t1_file_ioctl_compat.attach_lsm(),
                    Tier::T1b => p.t1b_file_ioctl_compat.attach_trace(),
                }?;
                links.push((hook, tier, compat));
            }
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

    /// The attached programs' links. Whoever holds a copy of one keeps that
    /// program attached after this guard is dropped (the systemd fd store
    /// does, across restarts).
    pub fn link_fds(&self) -> Vec<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        self.links.iter().map(|(_, _, l)| l.as_fd()).collect()
    }

    /// Hooks and tiers currently attached (a hook on two kernel functions
    /// counts once).
    pub fn plan(&self) -> Vec<(Hook, Tier)> {
        let mut v: Vec<(Hook, Tier)> = Vec::with_capacity(self.links.len());
        for (h, t, _) in &self.links {
            if !v.contains(&(*h, *t)) {
                v.push((*h, *t));
            }
        }
        v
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

    /// Creating an io_uring.
    pub fn set_uring(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .uring_rule
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    pub fn set_userns(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .userns_rule
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    /// Replaces the mount cuts for mounts set up from a user namespace other
    /// than the initial one: `host_only` cuts every filesystem
    /// only the host can mount (no `FS_USERNS_MOUNT`); `types` names more,
    /// as the kernel calls them (`cgroup` is v1, `overlay`, `fuse`), each
    /// with its action. [`Action::None`] cuts nothing.
    pub fn set_userns_fs(
        &self,
        host_only: Action,
        types: &[(&str, Action)],
    ) -> libbpf_rs::Result<()> {
        let types: Vec<&(&str, Action)> =
            types.iter().filter(|(_, a)| *a != Action::None).collect();
        if types.len() > USERNS_FS_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("more than {USERNS_FS_MAX} filesystem types inside user namespaces"),
            )
            .into());
        }
        let wanted: Vec<(Vec<u8>, Action)> = types
            .iter()
            .map(|(t, a)| module_key(t).map(|k| (k.to_vec(), *a)))
            .collect::<io::Result<_>>()?;
        let map = &self.skel.maps.userns_fs;
        let stale: Vec<Vec<u8>> = map
            .keys()
            .filter(|k| !wanted.iter().any(|(w, _)| w == k))
            .collect();
        for (k, a) in &wanted {
            map.update(k, &[*a as u8], MapFlags::ANY)?;
        }
        for k in stale {
            map.delete(&k)?;
        }
        let mut cfg = [0u8; 8];
        cfg[0] = host_only as u8;
        self.skel
            .maps
            .fs_cfg
            .update(&0u32.to_ne_bytes(), &cfg, MapFlags::ANY)
    }

    /// Replaces the socket options, `(level, option name)`, cut on sockets of
    /// a network namespace owned by a user namespace other than the initial
    /// one. An empty list, or [`Action::None`], cuts nothing.
    pub fn set_userns_sockopt(&self, opts: &[((i32, i32), Action)]) -> libbpf_rs::Result<()> {
        if opts.len() > USERNS_SOCKOPT_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("more than {USERNS_SOCKOPT_MAX} socket options inside user namespaces"),
            )
            .into());
        }
        replace_sockopts(&self.skel.maps.userns_sockopt, opts)
    }

    /// Cuts traffic control configuration (rtnetlink qdisc, class, filter,
    /// action and chain changes) on networks owned by a user namespace, or
    /// stops cutting it ([`Action::None`]).
    /// Cuts setting a terminal's line discipline (TIOCSETD) for everyone,
    /// or stops cutting it ([`Action::None`]).
    pub fn set_ldisc(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .ldisc_cut
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    pub fn set_netsched(&self, action: Action) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .netsched_cut
            .update(&0u32.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    /// Replaces the socket options cut for everyone, as `(level, optname)`:
    /// today only `(SOL_TCP, TCP_ULP)` reaches the program (the hook lets
    /// every other TCP option through before any lookup). An empty list, or
    /// [`Action::None`], cuts nothing.
    pub fn set_sockopt_rules(&self, opts: &[((i32, i32), Action)]) -> libbpf_rs::Result<()> {
        if opts.len() > SOCKOPT_RULES_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("more than {SOCKOPT_RULES_MAX} socket options cut for everyone"),
            )
            .into());
        }
        replace_sockopts(&self.skel.maps.sockopt_rules, opts)
    }

    /// Replaces the socket operations cut for callers inside a user
    /// namespace: `(family, protocol)`, `None` for every protocol
    /// of the family, each with its action ([`Action::None`] entries are left
    /// out). Callers in the initial user namespace are not affected.
    pub fn set_userns_inside(&self, ops: &[((u32, Option<i32>), Action)]) -> libbpf_rs::Result<()> {
        let ops: Vec<((u32, Option<i32>), Action)> = ops
            .iter()
            .copied()
            .filter(|(_, a)| *a != Action::None)
            .collect();
        if ops.len() > USERNS_INSIDE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("more than {USERNS_INSIDE_MAX} operations inside user namespaces"),
            )
            .into());
        }
        let mut wanted = Vec::with_capacity(ops.len());
        for &((family, protocol), action) in &ops {
            if family >= MAX_FAMILY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("address family {family} is out of range (max {MAX_FAMILY})"),
                )
                .into());
            }
            wanted.push((userns_op_key(family, protocol).to_vec(), action));
        }
        let map = &self.skel.maps.userns_inside;
        // Entries are added before their family is flagged and removed after
        // it is cleared: a flagged family always has its entries.
        let families: Vec<u32> = ops.iter().map(|((f, _), _)| *f).collect();
        let stale: Vec<Vec<u8>> = map
            .keys()
            .filter(|k| !wanted.iter().any(|(w, _)| w == k))
            .collect();
        for (k, a) in &wanted {
            map.update(k, &[*a as u8], MapFlags::ANY)?;
        }
        for f in 0..MAX_FAMILY {
            let on = u8::from(families.contains(&f));
            self.skel
                .maps
                .userns_families
                .update(&f.to_ne_bytes(), &[on], MapFlags::ANY)?;
        }
        for k in stale {
            map.delete(&k)?;
        }
        Ok(())
    }

    /// Replaces the transport protocols cut for everyone, as `(family,
    /// protocol)` with the protocol an IPv4 or IPv6 socket gets (a
    /// `SOCK_SEQPACKET` socket with protocol 0 is SCTP). [`Action::None`]
    /// entries are left out; an empty list cuts nothing.
    pub fn set_socket_protocols(&self, ops: &[((u32, i32), Action)]) -> libbpf_rs::Result<()> {
        let ops: Vec<((u32, i32), Action)> = ops
            .iter()
            .copied()
            .filter(|(_, a)| *a != Action::None)
            .collect();
        if ops.len() > SOCKET_PROTOCOLS_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("more than {SOCKET_PROTOCOLS_MAX} transport protocols cut"),
            )
            .into());
        }
        let mut wanted = Vec::with_capacity(ops.len());
        for &((family, protocol), action) in &ops {
            if family >= MAX_FAMILY || protocol < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("bad transport protocol {family}/{protocol}"),
                )
                .into());
            }
            wanted.push((userns_op_key(family, Some(protocol)).to_vec(), action));
        }
        let map = &self.skel.maps.socket_protocols;
        // Entries are added before their family is flagged and removed after
        // it is cleared: a flagged family always has its entries.
        let families: Vec<u32> = ops.iter().map(|((f, _), _)| *f).collect();
        let stale: Vec<Vec<u8>> = map
            .keys()
            .filter(|k| !wanted.iter().any(|(w, _)| w == k))
            .collect();
        for (k, a) in &wanted {
            map.update(k, &[*a as u8], MapFlags::ANY)?;
        }
        for f in 0..MAX_FAMILY {
            let on = u8::from(families.contains(&f));
            self.skel
                .maps
                .protocol_families
                .update(&f.to_ne_bytes(), &[on], MapFlags::ANY)?;
        }
        for k in stale {
            map.delete(&k)?;
        }
        Ok(())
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

    /// Replaces the whole allowlist. Every rule is validated first; nothing
    /// is written if one is invalid. Each operation's rules are replaced in
    /// one map update, so a check sees either the old or the new set for
    /// that operation; across operations the switch is not atomic.
    pub fn set_allow_rules(&self, rules: &[AllowRule]) -> libbpf_rs::Result<()> {
        let sets = allow_sets(rules).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let map = &self.skel.maps.allow_rules;
        let stale: Vec<Vec<u8>> = map
            .keys()
            .filter(|k| !sets.keys().any(|n| n.as_slice() == k.as_slice()))
            .collect();
        for (key, value) in &sets {
            map.update(key, value, MapFlags::ANY)?;
        }
        for key in stale {
            map.delete(&key)?;
        }
        Ok(())
    }

    /// Enables the request matrix for `kernel_module_request`.
    /// Per-name module rules and the module default stop applying.
    pub fn set_kmod_matrix(&self, matrix: &KmodMatrix) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .kmod_matrix
            .update(&0u32.to_ne_bytes(), &matrix.encode(), MapFlags::ANY)
    }

    /// Turns the request matrix off again.
    pub fn disable_kmod_matrix(&self) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .kmod_matrix
            .update(&0u32.to_ne_bytes(), &[0u8; 16], MapFlags::ANY)
    }

    /// Replaces the risky-module class: exact names (`net-pf-38`) and
    /// prefixes (`nft-*`), as the kernel requests them.
    pub fn set_risky_modules(&self, patterns: &[&str]) -> libbpf_rs::Result<()> {
        let keys = patterns
            .iter()
            .map(|p| risky_key(p))
            .collect::<io::Result<Vec<_>>>()?;
        let map = &self.skel.maps.kmod_risky;
        let stale: Vec<Vec<u8>> = map.keys().filter(|k| !keys.contains(k)).collect();
        for k in &keys {
            map.update(k, &[1], MapFlags::ANY)?;
        }
        for k in stale {
            map.delete(&k)?;
        }
        Ok(())
    }

    /// Kernel functions (addresses from kallsyms) that serve user requests:
    /// their requests are never trusted as internal (origin H).
    pub fn set_handoff_functions(&self, addrs: &[u64]) -> libbpf_rs::Result<()> {
        replace_set(
            &self.skel.maps.kmod_handoff,
            addrs.iter().map(|a| a.to_ne_bytes().to_vec()).collect(),
        )
    }

    /// Approved (kernel function, module) pairs; `None` approves any module
    /// for that function.
    pub fn set_kernel_approvals(&self, pairs: &[(u64, Option<&str>)]) -> libbpf_rs::Result<()> {
        let mut keys = Vec::with_capacity(pairs.len());
        for (addr, module) in pairs {
            let mut k = addr.to_ne_bytes().to_vec();
            k.extend_from_slice(&module_key_allow_empty(module.unwrap_or(""))?);
            keys.push(k);
        }
        replace_set(&self.skel.maps.kmod_kernel_ok, keys)
    }

    /// Load and executor stages.
    pub fn set_load_policy(&self, policy: &LoadPolicy) -> libbpf_rs::Result<()> {
        let mut b = [0u8; 8];
        b[0] = policy.integrity as u8;
        b[1] = policy.blocked as u8;
        b[2] = policy.executor as u8;
        self.skel
            .maps
            .load_cfg
            .update(&0u32.to_ne_bytes(), &b, MapFlags::ANY)
    }

    /// Modules blocked at load, by module name (`-` and `_` are the same),
    /// each with its action ([`Action::None`] entries are left out). The
    /// load stage must be on ([`LoadPolicy::blocked`] not
    /// [`Action::None`]) for any of them to count.
    pub fn set_blocked_modules(&self, modules: &[(&str, Action)]) -> libbpf_rs::Result<()> {
        let wanted = modules
            .iter()
            .filter(|(_, a)| *a != Action::None)
            .map(|(n, a)| module_key(&n.replace('-', "_")).map(|k| (k.to_vec(), *a)))
            .collect::<io::Result<Vec<_>>>()?;
        let map = &self.skel.maps.blocked_modules;
        let stale: Vec<Vec<u8>> = map
            .keys()
            .filter(|k| !wanted.iter().any(|(w, _)| w == k))
            .collect();
        for (k, a) in &wanted {
            map.update(k, &[*a as u8], MapFlags::ANY)?;
        }
        for k in stale {
            map.delete(&k)?;
        }
        Ok(())
    }

    /// Counts repeated decisions in the kernel instead of reporting each
    /// (socket_create, userns_create, socket_setsockopt,
    /// fs_context_parse_param): the first of each kind since the last
    /// [`Guard::drain_aggregates`] is reported, the rest counted. Off by
    /// default, so labs see one event per operation.
    pub fn set_aggregation(&self, on: bool) -> libbpf_rs::Result<()> {
        self.skel
            .maps
            .agg_on
            .update(&0u32.to_ne_bytes(), &[u8::from(on)], MapFlags::ANY)
    }

    /// Empties the aggregation map and returns how many times each decision
    /// repeated since it was reported (only those that did). The next
    /// occurrence of each is reported again.
    pub fn drain_aggregates(&self) -> libbpf_rs::Result<Vec<(AggKey, u64)>> {
        let map = &self.skel.maps.agg;
        let mut out = Vec::new();
        for key in map.keys().collect::<Vec<_>>() {
            let count = map
                .lookup(&key, MapFlags::ANY)?
                .map(|v| {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&v[..8]);
                    u64::from_ne_bytes(b)
                })
                .unwrap_or(0);
            match map.delete(&key) {
                Ok(()) => {}
                // Evicted by the LRU meanwhile.
                Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            if count > 0
                && let Ok(k) = <[u8; AGG_KEY_SIZE]>::try_from(key.as_slice())
            {
                out.push((AggKey(k), count));
            }
        }
        Ok(out)
    }

    /// Waits up to `timeout` and returns every event received, including any
    /// set aside during self-tests. A signal that cuts the wait short (an
    /// operator's control signal, Ctrl-C) is not an error: the events so far
    /// are returned and the caller checks its flags.
    pub fn poll_events(&mut self, timeout: Duration) -> libbpf_rs::Result<Vec<GuardEvent>> {
        match self.ringbuf.poll(timeout) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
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
        Hook::FsContextParseParam => fsconfig_without_mount(),
        // setsockopt(SOL_IP, IP_TTL): an IP-level option, which is what the
        // program looks at, and harmless.
        Hook::SocketSetsockopt => std::net::UdpSocket::bind(("127.0.0.1", 0))
            .and_then(|s| s.set_ttl(64))
            .map_err(|e| format!("cannot set IP_TTL on a UDP socket: {e}")),
        Hook::NetlinkSend => netlink_noop(),
        Hook::FileIoctl => tiocsetd_n_tty(),
        Hook::IoUring => io_uring_setup_once(),
        Hook::KernelModuleRequest => fsopen_missing_filesystem(),
        Hook::KernelReadFile => finit_module_not_a_module(),
        Hook::BprmCheck => {
            // A child that execs `true`: the hook sees the exec before the
            // child becomes `true`.
            match Command::new("true")
                .env_remove("NOTIFY_SOCKET")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(_) => Ok(()),
                Err(e) => Err(format!("cannot run `true`: {e}")),
            }
        }
        Hook::UsernsCreate => {
            // Runs in a child: a new user namespace changes nothing for this
            // process or anyone else, and the child exits immediately.
            match Command::new("unshare")
                .env_remove("NOTIFY_SOCKET")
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

/// Asks for a filesystem type that does not exist: the kernel requests the
/// module `fs-speculorcanary` before failing; modprobe finds nothing and
/// nothing is loaded. Unlike a socket of a removed family, no socket rule
/// can stop it first, so the test still works while another Speculor (an
/// earlier process being replaced, or learning beside enforcing) cuts rare
/// families; a request by root is privileged in the matrix and never cut.
#[allow(unsafe_code)]
fn fsopen_missing_filesystem() -> Result<(), String> {
    // SAFETY: fsopen takes a C string and flags; the result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_fsopen, c"speculorcanary".as_ptr(), 0) };
    if fd >= 0 {
        // SAFETY: fd is ours and closed once.
        unsafe { libc::close(fd as libc::c_int) };
        return Err(
            "a filesystem called speculorcanary exists; cannot exercise module requests".into(),
        );
    }
    Ok(())
}

/// Sets N_TTY, the line discipline every terminal starts with, on a new
/// pseudo-terminal: it changes nothing, and the hook sees TIOCSETD first.
#[allow(unsafe_code)]
fn tiocsetd_n_tty() -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: plain syscalls on a descriptor this function owns.
    unsafe {
        let fd = libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(format!(
                "cannot open /dev/ptmx: {}",
                io::Error::last_os_error()
            ));
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let n_tty: libc::c_int = 0;
        if libc::ioctl(fd.as_raw_fd(), libc::TIOCSETD, &raw const n_tty) != 0 {
            return Err(format!(
                "TIOCSETD N_TTY on a pseudo-terminal failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Sends an NLMSG_NOOP on a NETLINK_ROUTE socket: the kernel ignores it.
#[allow(unsafe_code)]
fn netlink_noop() -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: plain syscalls on a descriptor this function owns.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(format!(
                "cannot open a NETLINK_ROUTE socket: {}",
                io::Error::last_os_error()
            ));
        }
        let fd = OwnedFd::from_raw_fd(fd);
        // struct nlmsghdr: length 16, type NLMSG_NOOP, flags NLM_F_REQUEST.
        let mut msg = [0u8; 16];
        msg[0..4].copy_from_slice(&16u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&1u16.to_ne_bytes());
        msg[6..8].copy_from_slice(&1u16.to_ne_bytes());
        let mut dst: libc::sockaddr_nl = std::mem::zeroed();
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&raw const dst).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        if sent < 0 {
            return Err(format!(
                "cannot send on a NETLINK_ROUTE socket: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Opens a tmpfs mount context and sets one parameter, then closes it
/// without creating anything: the parameter passes through the hook and
/// nothing is mounted. Needs CAP_SYS_ADMIN (the agent runs as root).
#[allow(unsafe_code)]
fn fsconfig_without_mount() -> Result<(), String> {
    const FSCONFIG_SET_STRING: libc::c_long = 1;
    // SAFETY: fsopen takes a C string and flags; the result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 0) };
    if fd < 0 {
        return Err(format!(
            "fsopen(tmpfs): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fd is the context just opened; key and value are C strings.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fd,
            FSCONFIG_SET_STRING,
            c"size".as_ptr(),
            c"1M".as_ptr(),
            0,
        )
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: fd is ours and closed once.
    unsafe { libc::close(fd as libc::c_int) };
    if rc != 0 {
        return Err(format!("fsconfig(tmpfs, size): {err}"));
    }
    Ok(())
}

/// Asks the kernel to load a small file that is not a module: the
/// load-stage hook runs, then the kernel refuses the file. Nothing is
/// loaded. (An empty file is refused before the hook runs.) Needs
/// `CAP_SYS_MODULE` and fails before the hook if module loading is disabled.
#[allow(unsafe_code)]
fn finit_module_not_a_module() -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let dir = std::env::temp_dir();
    let path = dir.join(format!("speculor-canary-{}.ko", std::process::id()));
    std::fs::write(&path, b"speculor canary: not a kernel module\n")
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let file =
        std::fs::File::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let params = c"";
    // SAFETY: the descriptor is open and `params` is a valid C string; the
    // call reads them and writes nothing of ours.
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), params.as_ptr(), 0) };
    let err = std::io::Error::last_os_error();
    let _ = std::fs::remove_file(&path);
    match (rc, err.raw_os_error()) {
        (0, _) => Err("the kernel accepted a file that is not a module".into()),
        (_, Some(libc::EPERM)) if !is_capable() => Err("needs CAP_SYS_MODULE".into()),
        _ => Ok(()),
    }
}

fn is_capable() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1 << 16) != 0)
}

/// Creates an io_uring of one entry and closes it. A refusal the canary did
/// not see came before the hook ran (the sysctl, an LSM earlier in the list):
/// inconclusive, not silent.
#[allow(unsafe_code)]
fn io_uring_setup_once() -> Result<(), String> {
    // `struct io_uring_params`, 120 bytes; all zero asks for the defaults.
    let mut params = [0u64; 15];
    // SAFETY: the kernel reads and writes within `params`, which has the size
    // of the struct.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
    if fd >= 0 {
        // SAFETY: fd is ours and closed once.
        unsafe { libc::close(fd as libc::c_int) };
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if io_uring_closed_by_sysctl() {
        return Err("kernel.io_uring_disabled = 2: no io_uring can be created".into());
    }
    Err(format!("io_uring_setup failed: {err}"))
}

/// Outcome of trying one hook at one tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The attach target does not exist in this kernel.
    NotInKernel,
    /// T1 not tried: the BPF LSM is not in the kernel's active LSM list, so
    /// its programs would attach and never run.
    LsmInactive,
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
            ProbeOutcome::LsmInactive => "skipped: bpf is not an active LSM".into(),
            ProbeOutcome::LoadFailed(e) => format!("load or attach failed: {e}"),
            ProbeOutcome::Silent => "attached but never fired".into(),
            ProbeOutcome::TriggerFailed(r) => format!("inconclusive: {r}"),
            ProbeOutcome::Works => "works".into(),
        }
    }
}

/// The kernel's active LSMs, in order.
const ACTIVE_LSMS: &str = "/sys/kernel/security/lsm";

/// Whether `bpf` is in the active LSM list; `None` if the list could not be
/// read (securityfs not mounted), in which case T1 is probed anyway.
fn bpf_lsm_active(list: Option<&str>) -> Option<bool> {
    list.map(|l| l.trim().split(',').any(|lsm| lsm == "bpf"))
}

/// Writes `opts` (`(level, optname)` and its action) to a socket-option map,
/// removing whatever else it held. [`Action::None`] entries are left out.
fn replace_sockopts(map: &impl MapCore, opts: &[((i32, i32), Action)]) -> libbpf_rs::Result<()> {
    let wanted: Vec<(Vec<u8>, Action)> = opts
        .iter()
        .filter(|(_, a)| *a != Action::None)
        .map(|((level, name), a)| {
            let mut k = level.to_ne_bytes().to_vec();
            k.extend_from_slice(&name.to_ne_bytes());
            (k, *a)
        })
        .collect();
    let stale: Vec<Vec<u8>> = map
        .keys()
        .filter(|k| !wanted.iter().any(|(w, _)| w == k))
        .collect();
    for (k, a) in &wanted {
        map.update(k, &[*a as u8], MapFlags::ANY)?;
    }
    for k in stale {
        map.delete(&k)?;
    }
    Ok(())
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
    let bpf_lsm = bpf_lsm_active(std::fs::read_to_string(ACTIVE_LSMS).ok().as_deref());
    let mut selection = Selection {
        chosen: Vec::new(),
        probes: Vec::new(),
    };
    for &hook in hooks {
        for tier in [Tier::T1, Tier::T1b] {
            // Probing a T1 that cannot fire costs the canary's whole timeout,
            // per hook, at every start.
            let outcome = if tier == Tier::T1 && bpf_lsm == Some(false) {
                ProbeOutcome::LsmInactive
            } else {
                probe(hook, tier, btf.as_ref())
            };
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

    #[test]
    fn bpf_lsm_in_the_active_list() {
        assert_eq!(
            bpf_lsm_active(Some("lockdown,capability,landlock,yama,apparmor\n")),
            Some(false)
        );
        assert_eq!(
            bpf_lsm_active(Some("capability,landlock,lockdown,yama,bpf")),
            Some(true)
        );
        assert_eq!(bpf_lsm_active(Some("bpfx,capability")), Some(false));
        assert_eq!(bpf_lsm_active(None), None);
    }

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

    /// Writes path names leaf first, as the BPF side does.
    fn with_path(mut d: Vec<u8>, names_leaf_first: &[&str], flags: u8) -> Vec<u8> {
        d[144] = names_leaf_first.len() as u8;
        d[145] = flags;
        for (i, n) in names_leaf_first.iter().enumerate() {
            let o = 152 + i * PATH_NAME_LEN;
            d[o..o + n.len()].copy_from_slice(n.as_bytes());
        }
        d
    }

    #[test]
    fn risky_patterns_encode_exact_names_and_prefixes() {
        let exact = risky_key("net-pf-38").unwrap();
        assert_eq!(
            u32::from_ne_bytes(exact[0..4].try_into().unwrap()),
            10 * 8,
            "name + NUL"
        );
        assert_eq!(&exact[4..13], b"net-pf-38");
        let prefix = risky_key("nft-*").unwrap();
        assert_eq!(u32::from_ne_bytes(prefix[0..4].try_into().unwrap()), 4 * 8);
        assert_eq!(&prefix[4..8], b"nft-");
        assert!(prefix[8..].iter().all(|&b| b == 0));
        assert!(risky_key("").is_err());
        assert!(risky_key(&"x".repeat(MODULE_NAME_LEN)).is_err());
    }

    #[test]
    fn matrix_cells_follow_adr_0005() {
        let m = KmodMatrix::ENFORCE;
        assert_eq!(m.user_unprivileged, [Action::Deny, Action::Deny]);
        assert_eq!(
            m.user_privileged,
            [Action::Audit, Action::Audit],
            "no amplification"
        );
        for k in [m.kernel_internal, m.kernel_handoff, m.kernel_unknown] {
            assert_eq!(
                k,
                [Action::Audit, Action::Deny],
                "risky denied, other audited"
            );
        }
        let b = m.encode();
        assert_eq!(b[0], 1, "enabled");
        assert_eq!(&b[1..11], &[1, 1, 2, 2, 1, 2, 1, 2, 1, 2]);
        let o = m.observe();
        assert!(
            [o.user_unprivileged, o.kernel_handoff, o.kernel_unknown]
                .iter()
                .flatten()
                .all(|a| *a != Action::Deny)
        );
    }

    #[test]
    fn stage_hooks_take_no_allow_rules() {
        for hook in [Hook::KernelReadFile, Hook::BprmCheck] {
            let r = AllowRule {
                euid: Some(0),
                ..rule(hook)
            };
            assert!(
                r.validate().unwrap_err().contains("has its own policy"),
                "{hook:?}"
            );
        }
    }

    #[test]
    fn parses_matrix_class_and_reason() {
        let mut d = sample(1, 3, 2);
        d[474] = 4;
        d[475] = REASON_RISKY;
        let e = GuardEvent::parse(&d).unwrap();
        assert_eq!(e.kclass, Some(KmodClass::KernelHandoff));
        assert_eq!(e.reason, REASON_RISKY);
        d[474] = 9;
        assert_eq!(GuardEvent::parse(&d).unwrap().kclass, None);
    }

    #[test]
    fn parses_origin_facts_and_stack() {
        let mut d = sample(1, 3, 2);
        d[472] = 1 | 2 | 4 | 8;
        d[473] = 2;
        d[480..488].copy_from_slice(&(1u64 << 16).to_ne_bytes());
        d[488..496].copy_from_slice(&0xffff_ffff_8100_0000u64.to_ne_bytes());
        d[496..504].copy_from_slice(&0xffff_ffff_8110_0000u64.to_ne_bytes());
        d[504..512].copy_from_slice(&0xffff_ffff_8120_0000u64.to_ne_bytes());
        let e = GuardEvent::parse(&d).unwrap();
        assert!(e.origin.kthread && e.origin.wq_worker && e.origin.init_userns);
        assert!(e.origin.cap_sys_module);
        assert!(
            !e.origin.privileged_user(),
            "kernel threads are not privileged users"
        );
        assert_eq!(e.origin.kfunc, 0xffff_ffff_8100_0000);
        assert_eq!(e.stack, vec![0xffff_ffff_8110_0000, 0xffff_ffff_8120_0000]);
        let plain = GuardEvent::parse(&sample(1, 1, 2)).unwrap();
        assert_eq!(plain.origin, Origin::default());
        assert!(plain.stack.is_empty());
    }

    #[test]
    fn joins_kernel_path_names() {
        let d = with_path(
            sample(1, 1, 2),
            &["iwd", "iwd", "lib", "usr"],
            PATH_COMPLETE,
        );
        let e = GuardEvent::parse(&d).unwrap();
        assert_eq!(
            e.exe_path.as_deref(),
            Some(std::path::Path::new("/usr/lib/iwd/iwd"))
        );
        for flags in [
            0,
            PATH_COMPLETE | PATH_TOO_DEEP,
            PATH_COMPLETE | PATH_NAME_CUT,
        ] {
            let d = with_path(sample(1, 1, 2), &["x", "usr"], flags);
            assert_eq!(
                GuardEvent::parse(&d).unwrap().exe_path,
                None,
                "flags {flags}"
            );
        }
        let empty = with_path(sample(1, 1, 2), &[], PATH_COMPLETE);
        assert_eq!(GuardEvent::parse(&empty).unwrap().exe_path, None);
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
    fn guard_programs_are_known_by_their_kernel_names() {
        use std::ffi::OsStr;
        assert!(is_guard_program(OsStr::new("t1_socket_creat")));
        assert!(
            is_guard_program(OsStr::new("t1b_kernel_modu")),
            "cut at 15 bytes"
        );
        assert!(is_guard_program(OsStr::new("t1_fs_param")));
        assert!(!is_guard_program(OsStr::new("t1b_somebody_el")));
        assert!(!is_guard_program(OsStr::new("restrict_fs")));
    }

    #[test]
    fn rejects_short_or_unknown_events() {
        assert_eq!(GuardEvent::parse(&[0u8; EVENT_SIZE - 1]), None);
        assert_eq!(GuardEvent::parse(&sample(9, 1, 1)), None);
        assert_eq!(GuardEvent::parse(&sample(1, 11, 1)), None);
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
        assert_eq!(Hook::IoUring.section(Tier::T1), "lsm/uring_allowed");
        assert_eq!(
            Hook::IoUring.fallback_target(Tier::T1b),
            Some("security_inode_init_security_anon")
        );
        assert_eq!(Hook::SocketCreate.fallback_target(Tier::T1b), None);
        // Every other hook's program section is named after the hook.
        for hook in Hook::ALL.into_iter().filter(|h| *h != Hook::IoUring) {
            assert_eq!(hook.section(Tier::T1), format!("lsm/{}", hook.name()));
        }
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
    fn reads_kernel_release_versions() {
        assert_eq!(release_version("6.8.0-1073-azure\n"), Some((6, 8)));
        assert_eq!(release_version("7.0.0-1020-azure"), Some((7, 0)));
        assert_eq!(release_version("5.15.0-91-generic"), Some((5, 15)));
        assert_eq!(release_version("6.1"), Some((6, 1)));
        assert_eq!(release_version("6-rc1"), None);
        assert_eq!(release_version(""), None);
    }

    #[test]
    fn converts_kernel_dev_to_stat_encoding() {
        assert_eq!(kernel_dev_to_user((8 << 20) | 1), 0x801);
        assert_eq!(kernel_dev_to_user((259 << 20) | 2), 0x10302);
        assert_eq!(kernel_dev_to_user(0x123), 0x10_0023);
    }

    #[test]
    fn device_encodings_round_trip() {
        for kernel in [
            (8u32 << 20) | 1,
            (259 << 20) | 2,
            0x123,
            65,
            (4095 << 20) | 0xfffff,
        ] {
            assert_eq!(
                user_dev_to_kernel(kernel_dev_to_user(kernel)),
                kernel,
                "{kernel:#x}"
            );
        }
    }

    fn rule(hook: Hook) -> AllowRule {
        AllowRule {
            hook,
            family: None,
            protocol: None,
            module: None,
            exe: None,
            cgroup_id: None,
            euid: None,
        }
    }

    #[test]
    fn executable_alone_is_never_enough() {
        let exe = identity::ExeKey {
            dev: 0x10301,
            ino: 7,
            generation: 9,
        };
        let only_exe = AllowRule {
            family: Some(AF_ALG),
            exe: Some(exe),
            ..rule(Hook::SocketCreate)
        };
        assert!(
            only_exe
                .validate()
                .unwrap_err()
                .contains("launched and injected by anyone")
        );
        let with_user = AllowRule {
            euid: Some(1000),
            ..only_exe.clone()
        };
        assert!(with_user.validate().is_ok());
        let with_service = AllowRule {
            cgroup_id: Some(42),
            ..only_exe
        };
        assert!(with_service.validate().is_ok());
    }

    #[test]
    fn hook_specific_fields_are_checked() {
        let socket_without_family = AllowRule {
            euid: Some(0),
            ..rule(Hook::SocketCreate)
        };
        assert!(socket_without_family.validate().is_err());
        let userns_with_family = AllowRule {
            euid: Some(0),
            family: Some(AF_ALG),
            ..rule(Hook::UsernsCreate)
        };
        assert!(userns_with_family.validate().is_err());
        let module_on_socket = AllowRule {
            euid: Some(0),
            family: Some(AF_ALG),
            module: Some("tcp_vegas".into()),
            ..rule(Hook::SocketCreate)
        };
        assert!(module_on_socket.validate().is_err());
        let kmod = AllowRule {
            euid: Some(0),
            module: Some("tcp_vegas".into()),
            ..rule(Hook::KernelModuleRequest)
        };
        assert!(kmod.validate().is_ok());
        let protocol_on_userns = AllowRule {
            euid: Some(0),
            protocol: Some(12),
            ..rule(Hook::UsernsCreate)
        };
        assert!(protocol_on_userns.validate().is_err());
        let socket_protocol = AllowRule {
            euid: Some(0),
            family: Some(16),
            protocol: Some(12),
            ..rule(Hook::SocketCreate)
        };
        assert!(socket_protocol.validate().is_ok());
        let xtables = AllowRule {
            euid: Some(1000),
            ..rule(Hook::SocketSetsockopt)
        };
        assert!(xtables.validate().is_ok());
        let xtables_with_family = AllowRule {
            family: Some(2),
            ..xtables.clone()
        };
        assert!(xtables_with_family.validate().is_err());
        assert_eq!(Hook::from_code(6), Some(Hook::SocketSetsockopt));
        assert_eq!(xtables.op_key()[0], 6);
    }

    #[test]
    fn encodes_allow_rules_like_the_bpf_structs() {
        let r = AllowRule {
            hook: Hook::KernelModuleRequest,
            family: None,
            protocol: None,
            module: Some("tcp_vegas".into()),
            exe: Some(identity::ExeKey {
                dev: 0x10301,
                ino: 0x1122_3344,
                generation: 9,
            }),
            cgroup_id: Some(0xabcd),
            euid: Some(65534),
        };
        let k = r.op_key();
        assert_eq!(k.len(), 72, "sizeof(struct allow_key)");
        assert_eq!(k[0], 3, "hook code");
        assert!(k[1..16].iter().all(|&x| x == 0), "no protocol, family 0");
        assert_eq!(&k[16..25], b"tcp_vegas");
        assert!(k[25..].iter().all(|&x| x == 0));
        let netfilter = AllowRule {
            family: Some(16),
            protocol: Some(12),
            ..rule(Hook::SocketCreate)
        }
        .op_key();
        assert_eq!(
            (netfilter[0], netfilter[1]),
            (1, 1),
            "socket_create, has_protocol"
        );
        assert_eq!(&netfilter[4..8], &16u32.to_ne_bytes());
        assert_eq!(&netfilter[8..12], &12i32.to_ne_bytes());
        assert!(netfilter[12..].iter().all(|&x| x == 0));
        let any_protocol = AllowRule {
            family: Some(16),
            ..rule(Hook::SocketCreate)
        }
        .op_key();
        assert_eq!(any_protocol[1], 0, "covers every protocol");
        assert!(any_protocol[8..12].iter().all(|&x| x == 0));
        assert_eq!(&userns_op_key(16, Some(12))[4..], &12i32.to_ne_bytes());
        assert_eq!(&userns_op_key(17, None)[4..], &(-1i32).to_ne_bytes());
        let b = r.id_bytes();
        assert_eq!(b[0], 1 | 2 | 4, "exe, cgroup and euid all required");
        let u32_at = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
        assert_eq!(u32_at(4), (259 << 20) | 1);
        assert_eq!(
            u64::from_ne_bytes(b[8..16].try_into().unwrap()),
            0x1122_3344
        );
        assert_eq!(u32_at(16), 9);
        assert_eq!(u32_at(20), 65534);
        assert_eq!(u64::from_ne_bytes(b[24..32].try_into().unwrap()), 0xabcd);
    }

    #[test]
    fn groups_rules_by_operation() {
        let user = |uid| AllowRule {
            euid: Some(uid),
            family: Some(AF_ALG),
            ..rule(Hook::SocketCreate)
        };
        let sets = allow_sets(&[user(1), user(2), user(1)]).unwrap();
        assert_eq!(sets.len(), 1);
        let v = sets.values().next().unwrap();
        assert_eq!(v.len(), ALLOW_SET_SIZE);
        assert_eq!(
            u32::from_ne_bytes(v[0..4].try_into().unwrap()),
            2,
            "duplicates merged"
        );
        let too_many: Vec<_> = (0..=ALLOW_PER_OP as u32).map(user).collect();
        assert!(allow_sets(&too_many).unwrap_err().contains("more than"));
        let any_module = AllowRule {
            euid: Some(0),
            ..rule(Hook::KernelModuleRequest)
        };
        let one_module = AllowRule {
            module: Some("tcp_vegas".into()),
            ..any_module.clone()
        };
        assert_eq!(allow_sets(&[any_module, one_module]).unwrap().len(), 2);
        let any_protocol = user(1);
        let one_protocol = AllowRule {
            protocol: Some(0),
            ..user(1)
        };
        assert_eq!(
            allow_sets(&[any_protocol, one_protocol]).unwrap().len(),
            2,
            "protocol 0 is a protocol, not 'any'"
        );
    }

    #[test]
    fn aggregation_keys_mirror_the_bpf_struct() {
        let mut d = sample(1, 7, 2);
        d[56..112].fill(0);
        d[56..60].copy_from_slice(b"ext4");
        d[475] = REASON_USERNS | REASON_HOSTFS;
        let e = GuardEvent::parse(&d).unwrap();
        let k = e.agg_key().unwrap().0;
        assert_eq!(k.len(), 104, "sizeof(struct agg_key)");
        assert_eq!(k[0], 7, "hook code");
        assert_eq!(k[1], Action::Deny as u8);
        assert_eq!(k[3], REASON_USERNS | REASON_HOSTFS);
        assert_eq!(&k[24..32], &e.exe_ino.to_ne_bytes());
        assert_eq!(&k[48..52], b"ext4");
        assert!(k[52..].iter().all(|&b| b == 0));
        let canary = GuardEvent::parse(&sample(2, 7, 2)).unwrap();
        assert!(canary.agg_key().is_none(), "canaries are never aggregated");
        let kmod = GuardEvent::parse(&sample(1, 3, 2)).unwrap();
        assert!(
            kmod.agg_key().is_none(),
            "module requests are always reported"
        );
    }

    #[test]
    fn parses_the_allowed_flag() {
        let mut d = sample(1, 1, 1);
        d[24] = 0;
        d[25] = 1;
        let e = GuardEvent::parse(&d).unwrap();
        assert!(e.allowed);
        assert!(!e.denied);
    }
}
