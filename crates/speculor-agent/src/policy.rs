//! Policy files: allow rules as people write and review them (TOML).
//!
//! ```toml
//! [[allow]]
//! hook = "socket_create"
//! family = 38                  # AF_ALG
//! exe = "/usr/lib/iwd/iwd"
//! unit = "iwd.service"
//! ```
//!
//! Fields: `hook` (required), `family` and optionally `protocol`
//! (socket_create), `module` (kernel_module_request), `fs`
//! (fs_context_parse_param, the filesystem type), `exe`, one of `unit` or
//! `cgroup`, and `euid`. A rule needs `unit`, `cgroup` or `euid`; `exe`
//! never stands alone. Unknown fields are errors, so a typo
//! cannot silently widen or narrow a rule.
//!
//! What gets cut, i.e. denied unless an allow rule matches, is in `[cut]`;
//! nothing is cut without it. Approved kernel-thread requests
//! are `[[kernel]]` tables:
//!
//! ```toml
//! [cut]
//! socket_families = "rare"     # all but unix, inet, inet6, netlink; or [38, 19]
//! userns = true                # creating user namespaces
//! userns_inside = ["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched",
//!                  "fs-host-only", "fs-cgroup"]
//!                              # cut inside user namespaces
//! socket_protocols = ["sctp", "dccp"]  # transports cut for everyone (IPv4, IPv6)
//! tty_ldisc = true             # setting a terminal's line discipline (TIOCSETD)
//! io_uring = true              # creating an io_uring (io_uring_setup)
//! socket_options = ["tcp-ulp"] # cut for everyone: TCP upper-layer protocols,
//!                              # kTLS above all
//! module_autoload = true       # the module autoload request matrix
//! risky_modules = ["net-pf-38", "algif-*"]
//! blocked_modules = []         # refused at load, whoever asks
//! module_integrity = true      # module files: root-owned, under /lib/modules
//! executor = true              # usermode helper: root-owned files only
//!
//! [[kernel]]
//! function = "some_kernel_function"
//! module = "crypto-xyz"        # omit for any module
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;
use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::{Hook, MAX_FAMILY, MODULE_NAME_LEN, USERNS_INSIDE_MAX};

use crate::learn::names::{self, AF_NETLINK};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    allow: Vec<AllowEntry>,
    cut: Option<CutEntry>,
    #[serde(default)]
    kernel: Vec<KernelEntry>,
    shields: Option<ShieldsEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShieldsEntry {
    /// "auto" (the default) or "audit".
    mode: Option<String>,
    #[serde(default)]
    disabled: Vec<String>,
    #[serde(default)]
    enforce: Vec<String>,
    #[serde(default)]
    refuse_hints: Vec<String>,
}

/// A shield's `[cut]`: the policy's vocabulary minus what is a host's own
/// hardening (the autoload matrix, module integrity, the executor gate),
/// and socket families only by number.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShieldCutEntry {
    #[serde(default)]
    socket_families: Vec<u32>,
    #[serde(default)]
    userns: bool,
    #[serde(default)]
    userns_inside: Vec<String>,
    #[serde(default)]
    socket_protocols: Vec<String>,
    #[serde(default)]
    socket_options: Vec<String>,
    #[serde(default)]
    tty_ldisc: bool,
    #[serde(default)]
    io_uring: bool,
    #[serde(default)]
    blocked_modules: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CutEntry {
    #[serde(default)]
    socket_families: Option<FamiliesEntry>,
    #[serde(default)]
    userns: bool,
    #[serde(default)]
    userns_inside: Vec<String>,
    #[serde(default)]
    socket_protocols: Vec<String>,
    #[serde(default)]
    socket_options: Vec<String>,
    #[serde(default)]
    tty_ldisc: bool,
    #[serde(default)]
    io_uring: bool,
    #[serde(default)]
    module_autoload: bool,
    #[serde(default)]
    risky_modules: Vec<String>,
    #[serde(default)]
    blocked_modules: Vec<String>,
    #[serde(default)]
    module_integrity: bool,
    #[serde(default)]
    executor: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FamiliesEntry {
    Named(String),
    List(Vec<u32>),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelEntry {
    function: String,
    module: Option<String>,
}

/// Socket families a policy cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Families {
    None,
    /// Every family except unix, inet, inet6 and netlink.
    Rare,
    List(Vec<u32>),
}

impl Families {
    /// The families this cuts.
    pub fn resolve(&self) -> Vec<u32> {
        match self {
            Families::None => Vec::new(),
            Families::Rare => (0..MAX_FAMILY)
                .filter(|f| !crate::learn::EVERYDAY_FAMILIES.contains(f))
                .collect(),
            Families::List(l) => l.clone(),
        }
    }
}

/// An operation cut where a user namespace other than the initial one
/// gives an unprivileged user capabilities: networks it owns,
/// mounts set up from it. Written `netlink-netfilter`, `16/12`, `17/*`
/// (every protocol), `xtables`, `fs-host-only` or `fs-<type>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsernsOp {
    /// Creating a socket of this family and protocol (`None`: any).
    Socket { family: u32, protocol: Option<i32> },
    /// Configuring the legacy netfilter tables over setsockopt: iptables,
    /// ip6tables, arptables and ebtables (x_tables).
    Xtables,
    /// The parameters of every filesystem only the host can mount (no
    /// `FS_USERNS_MOUNT`): the mount could never succeed from a user
    /// namespace, but the parameters reach the filesystem's parser first.
    FsHostOnly,
    /// Mounting this filesystem type, as the kernel names it (`cgroup` is
    /// cgroup v1, `overlay`, `fuse`).
    Fs(String),
    /// Changing traffic control over rtnetlink: qdiscs, classes, filters,
    /// actions, chains. Addresses, routes and links stay open.
    NetSched,
}

/// Kernel filesystem type names: short, without spaces or slashes.
fn valid_fs_type(t: &str) -> bool {
    !t.is_empty()
        && t.len() < 32
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// The x_tables configuration options, `(level, option name)`: the
/// setsockopt twin of NETLINK_NETFILTER. In `include/uapi/linux/netfilter*`.
pub const XTABLES_SOCKOPTS: [(i32, i32, &str); 8] = [
    (0, 64, "IPT_SO_SET_REPLACE"),
    (0, 65, "IPT_SO_SET_ADD_COUNTERS"),
    (0, 96, "ARPT_SO_SET_REPLACE"),
    (0, 97, "ARPT_SO_SET_ADD_COUNTERS"),
    (0, 128, "EBT_SO_SET_ENTRIES"),
    (0, 129, "EBT_SO_SET_COUNTERS"),
    (41, 64, "IP6T_SO_SET_REPLACE"),
    (41, 65, "IP6T_SO_SET_ADD_COUNTERS"),
];

/// A transport protocol cut for everyone, over IPv4 and IPv6: the family
/// stays open. Its module may already be loaded (at boot, or by root), and
/// then the family cut cannot see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketProtocol {
    /// SCTP: telecom signalling (Diameter, SIGTRAN), some cluster software.
    Sctp,
    /// DCCP: practically unused; gone from recent kernels.
    Dccp,
}

impl SocketProtocol {
    pub const ALL: [Self; 2] = [Self::Sctp, Self::Dccp];

    pub fn parse(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == s)
            .ok_or_else(|| format!("cut.socket_protocols: {s:?} is not \"sctp\" or \"dccp\""))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sctp => "sctp",
            Self::Dccp => "dccp",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Sctp => "SCTP over IPv4 and IPv6",
            Self::Dccp => "DCCP over IPv4 and IPv6",
        }
    }

    /// `(family, protocol)` pairs: AF_INET and AF_INET6.
    pub fn pairs(self) -> Vec<(u32, i32)> {
        let p = match self {
            Self::Sctp => 132,
            Self::Dccp => 33,
        };
        vec![(2, p), (10, p)]
    }
}

/// Every `(family, protocol)` the protocols cut.
pub fn protocol_pairs(protocols: &[SocketProtocol]) -> Vec<(u32, i32)> {
    protocols.iter().flat_map(|p| p.pairs()).collect()
}

/// IPv4 or IPv6: the families whose sockets are named with their transport
/// protocol (cuts inside user namespaces name netlink protocols only).
pub fn is_inet(family: u32) -> bool {
    family == 2 || family == 10
}

/// A socket option cut for everyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketOption {
    /// `setsockopt(SOL_TCP, TCP_ULP, ...)`: attaching a TCP upper-layer
    /// protocol, kTLS above all (also ESP over TCP and SMC). Any user can.
    TcpUlp,
}

impl SocketOption {
    pub const ALL: [Self; 1] = [Self::TcpUlp];

    pub fn parse(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|o| o.name() == s)
            .ok_or_else(|| format!("cut.socket_options: {s:?} is not \"tcp-ulp\""))
    }

    /// The policy name, also what allow rules give as `option`.
    pub fn name(self) -> &'static str {
        match self {
            Self::TcpUlp => "tcp-ulp",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::TcpUlp => "TCP_ULP (kTLS, ESP over TCP, SMC)",
        }
    }

    /// `(level, optname)` pairs.
    pub fn sockopts(self) -> Vec<(i32, i32)> {
        match self {
            Self::TcpUlp => vec![speculor_bpf::guard::TCP_ULP],
        }
    }
}

/// Every `(level, optname)` the options cut.
pub fn option_sockopts(options: &[SocketOption]) -> Vec<(i32, i32)> {
    options.iter().flat_map(|o| o.sockopts()).collect()
}

impl UsernsOp {
    /// nf_tables configuration (`NETLINK_NETFILTER`).
    pub const NETFILTER: Self = Self::Socket {
        family: AF_NETLINK,
        protocol: Some(12),
    };

    /// IPsec configuration (`NETLINK_XFRM`): security associations and
    /// policies. PF_KEY, the other channel, is a rare family.
    pub const XFRM: Self = Self::Socket {
        family: AF_NETLINK,
        protocol: Some(6),
    };

    /// cgroup v1 (`cgroup2` is v2).
    pub fn cgroup_v1() -> Self {
        Self::Fs("cgroup".into())
    }

    pub fn overlay() -> Self {
        Self::Fs("overlay".into())
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "cut.userns_inside: {s:?} is not \"netlink-<protocol>\", \"<family>/<protocol>\" \
                 (protocol may be *), \"xtables\", \"net-sched\", \"fs-host-only\" or \"fs-<type>\""
            )
        };
        match s {
            "xtables" => return Ok(Self::Xtables),
            "net-sched" => return Ok(Self::NetSched),
            "fs-host-only" => return Ok(Self::FsHostOnly),
            _ => {}
        }
        if let Some(t) = s.strip_prefix("fs-") {
            return if valid_fs_type(t) {
                Ok(Self::Fs(t.to_string()))
            } else {
                Err(bad())
            };
        }
        let (family, protocol) = if let Some(name) = s.strip_prefix("netlink-") {
            (
                AF_NETLINK,
                Some(names::netlink_protocol_by_name(name).ok_or_else(bad)?),
            )
        } else {
            let (f, p) = s.split_once('/').ok_or_else(bad)?;
            (
                f.trim().parse().map_err(|_| bad())?,
                match p.trim() {
                    "*" => None,
                    p => Some(p.parse().map_err(|_| bad())?),
                },
            )
        };
        if family >= MAX_FAMILY {
            return Err(format!(
                "cut.userns_inside: socket family {family} is out of range"
            ));
        }
        Ok(Self::Socket { family, protocol })
    }

    /// The policy spelling: a name when there is one.
    pub fn name(&self) -> String {
        match *self {
            Self::Xtables => "xtables".into(),
            Self::NetSched => "net-sched".into(),
            Self::FsHostOnly => "fs-host-only".into(),
            Self::Fs(ref t) => format!("fs-{t}"),
            Self::Socket {
                family: AF_NETLINK,
                protocol: Some(p),
            } if names::netlink_protocol_name(p).is_some() => format!(
                "netlink-{}",
                names::netlink_protocol_name(p)
                    .unwrap_or_default()
                    .trim_start_matches("NETLINK_")
                    .to_ascii_lowercase()
                    .replace('_', "-")
            ),
            Self::Socket {
                family,
                protocol: Some(p),
            } => format!("{family}/{p}"),
            Self::Socket {
                family,
                protocol: None,
            } => format!("{family}/*"),
        }
    }

    /// For people: `AF_NETLINK/NETLINK_NETFILTER (16/12)`.
    pub fn describe(&self) -> String {
        match *self {
            Self::Socket { family, protocol } => names::socket_name(family, protocol),
            Self::Xtables => {
                "x_tables configuration (iptables, ip6tables, arptables, ebtables)".into()
            }
            Self::NetSched => {
                "traffic control configuration (qdiscs, classes, filters, actions)".into()
            }
            Self::FsHostOnly => {
                "mounting filesystems only the host can mount (ext4, xfs, 9p...)".into()
            }
            Self::Fs(ref t) => format!("mounting {}", fs_name(t)),
        }
    }

    /// The hook that cuts it.
    pub fn hook(&self) -> Hook {
        match self {
            Self::Socket { .. } => Hook::SocketCreate,
            Self::Xtables => Hook::SocketSetsockopt,
            Self::FsHostOnly | Self::Fs(_) => Hook::FsContextParseParam,
            Self::NetSched => Hook::NetlinkSend,
        }
    }
}

/// The name of an rtnetlink message type the traffic control cut covers;
/// 0 is how the program reports a batch longer than it walks.
pub fn tc_message_name(t: i32) -> String {
    match t {
        0 => "a batch of more than 64 messages".into(),
        36 => "RTM_NEWQDISC".into(),
        37 => "RTM_DELQDISC".into(),
        40 => "RTM_NEWTCLASS".into(),
        41 => "RTM_DELTCLASS".into(),
        44 => "RTM_NEWTFILTER".into(),
        45 => "RTM_DELTFILTER".into(),
        48 => "RTM_NEWACTION".into(),
        49 => "RTM_DELACTION".into(),
        100 => "RTM_NEWCHAIN".into(),
        101 => "RTM_DELCHAIN".into(),
        t => format!("message type {t}"),
    }
}

/// The name of a socket option the x_tables cut covers, for people:
/// `IPT_SO_SET_REPLACE`.
pub fn sockopt_name(level: i32, optname: i32) -> String {
    if (level, optname) == speculor_bpf::guard::TCP_ULP {
        return "TCP_ULP".into();
    }
    XTABLES_SOCKOPTS
        .iter()
        .find(|(l, n, _)| *l == level && *n == optname)
        .map_or_else(
            || format!("level {level} option {optname}"),
            |(_, _, name)| (*name).to_string(),
        )
}

/// A filesystem type for people: `cgroup` is cgroup v1.
pub fn fs_name(t: &str) -> String {
    match t {
        "cgroup" => "cgroup (v1)".into(),
        t => t.to_string(),
    }
}

/// The socket operations among `ops`, as the guard takes them.
pub fn inside_sockets(ops: &[UsernsOp]) -> Vec<(u32, Option<i32>)> {
    ops.iter()
        .filter_map(|op| match *op {
            UsernsOp::Socket { family, protocol } => Some((family, protocol)),
            _ => None,
        })
        .collect()
}

/// Filesystems a user namespace may mount (`FS_USERNS_MOUNT`): the
/// `fs-host-only` cut never touches them.
pub const USERNS_MOUNTABLE: [&str; 11] = [
    "proc",
    "sysfs",
    "tmpfs",
    "ramfs",
    "devpts",
    "mqueue",
    "cgroup",
    "cgroup2",
    "fuse",
    "overlay",
    "binfmt_misc",
];

/// Whether `ops` cut `op`, an operation inside user namespaces that
/// learning saw.
pub fn inside_cuts(ops: &[UsernsOp], op: &crate::learn::Operation) -> bool {
    match op.hook {
        Hook::NetlinkSend => ops.contains(&UsernsOp::NetSched),
        Hook::SocketSetsockopt => ops.contains(&UsernsOp::Xtables),
        Hook::SocketCreate => op.family.is_some_and(|f| {
            inside_sockets(ops)
                .iter()
                .any(|&(cf, cp)| cf == f && (cp.is_none() || cp == op.protocol))
        }),
        Hook::FsContextParseParam => op.module.as_deref().is_some_and(|t| {
            let (host_only, types) = inside_fs(ops);
            types.contains(&t) || (host_only && !USERNS_MOUNTABLE.contains(&t))
        }),
        _ => false,
    }
}

/// The mount cuts among `ops`, as the guard takes them: whether every
/// filesystem only the host can mount is cut, and the types cut by name.
pub fn inside_fs(ops: &[UsernsOp]) -> (bool, Vec<&str>) {
    let types = ops
        .iter()
        .filter_map(|op| match op {
            UsernsOp::Fs(t) => Some(t.as_str()),
            _ => None,
        })
        .collect();
    (ops.contains(&UsernsOp::FsHostOnly), types)
}

/// The socket options among `ops`, `(level, name)`, as the guard takes them.
pub fn inside_sockopts(ops: &[UsernsOp]) -> Vec<(i32, i32)> {
    if ops.contains(&UsernsOp::Xtables) {
        XTABLES_SOCKOPTS.iter().map(|(l, n, _)| (*l, *n)).collect()
    } else {
        Vec::new()
    }
}

/// The operations cut inside user namespaces by default:
/// netfilter configuration over both of its channels (netlink and
/// setsockopt), IPsec and traffic control configuration,
/// filesystems only the host can mount, and cgroup v1: clearly
/// dangerous, and rarely or never legitimate there. Learning adds overlay where no overlay was
/// mounted inside a user namespace; the rest is the operator's choice.
pub fn default_userns_inside() -> Vec<UsernsOp> {
    vec![
        UsernsOp::NETFILTER,
        UsernsOp::XFRM,
        UsernsOp::Xtables,
        UsernsOp::NetSched,
        UsernsOp::FsHostOnly,
        UsernsOp::cgroup_v1(),
    ]
}

/// What a policy denies unless an allow rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub socket_families: Families,
    /// Creating user namespaces.
    pub userns: bool,
    /// Socket operations denied to callers inside a user namespace.
    pub userns_inside: Vec<UsernsOp>,
    /// Transport protocols denied to everyone (the family stays open).
    pub socket_protocols: Vec<SocketProtocol>,
    /// Socket options denied to everyone.
    pub socket_options: Vec<SocketOption>,
    /// Setting a terminal's line discipline (TIOCSETD), denied to everyone:
    /// whatever discipline is asked for, since the kernel reads the number
    /// after the check.
    pub tty_ldisc: bool,
    /// Creating an io_uring, denied to everyone. A ring already open keeps
    /// working.
    pub io_uring: bool,
    /// The request matrix for module autoload.
    pub module_autoload: bool,
    pub risky_modules: Vec<String>,
    pub blocked_modules: Vec<String>,
    pub module_integrity: bool,
    pub executor: bool,
}

impl Cut {
    /// Cuts nothing: the daemon learning without a policy.
    pub fn none() -> Self {
        Self {
            socket_families: Families::None,
            userns: false,
            userns_inside: Vec::new(),
            socket_protocols: Vec::new(),
            socket_options: Vec::new(),
            tty_ldisc: false,
            io_uring: false,
            module_autoload: false,
            risky_modules: Vec::new(),
            blocked_modules: Vec::new(),
            module_integrity: false,
            executor: false,
        }
    }

    /// Whether it cuts nothing at all.
    pub fn is_empty(&self) -> bool {
        self.socket_families.resolve().is_empty()
            && !self.userns
            && self.userns_inside.is_empty()
            && self.socket_protocols.is_empty()
            && self.socket_options.is_empty()
            && !self.tty_ldisc
            && !self.io_uring
            && !self.module_autoload
            && self.blocked_modules.is_empty()
            && !self.module_integrity
            && !self.executor
    }
}

/// An approved (kernel function, module) pair; `None` = any module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelApproval {
    pub function: String,
    pub module: Option<String>,
}

/// A whole policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub allow: Vec<AllowSpec>,
    pub cut: Option<Cut>,
    pub kernel: Vec<KernelApproval>,
    pub shields: ShieldSettings,
}

/// What the operator decides about shields on this host (`[shields]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShieldSettings {
    /// Shields never enforce by themselves: they stay in audit until listed
    /// in `enforce`.
    pub audit_only: bool,
    /// Shields never applied here, whatever the feed says.
    pub disabled: Vec<String>,
    /// Shields enforced here even if they would deny something (after the
    /// operator reviewed what).
    pub enforce: Vec<String>,
    /// Allow hints not to turn into rules here: `"<shield>:<program>"`, or
    /// `"<shield>:*"` for all of a shield's.
    pub refuse_hints: Vec<String>,
}

fn shield_settings(e: Option<ShieldsEntry>) -> Result<ShieldSettings, String> {
    let Some(e) = e else {
        return Ok(ShieldSettings::default());
    };
    let audit_only = match e.mode.as_deref() {
        None | Some("auto") => false,
        Some("audit") => true,
        Some(m) => {
            return Err(format!(
                "shields: mode must be \"auto\" or \"audit\", not {m:?}"
            ));
        }
    };
    if let Some(id) = e.disabled.iter().find(|id| e.enforce.contains(id)) {
        return Err(format!("shields: {id} is both disabled and enforced"));
    }
    if let Some(bad) = e.refuse_hints.iter().find(|h| !h.contains(':')) {
        return Err(format!(
            "shields: refuse_hints takes \"<shield>:<program>\" or \"<shield>:*\", not {bad:?}"
        ));
    }
    Ok(ShieldSettings {
        audit_only,
        disabled: e.disabled,
        enforce: e.enforce,
        refuse_hints: e.refuse_hints,
    })
}

/// A shield's `[cut]` table, checked: the policy's vocabulary, nothing
/// more.
pub fn parse_shield_cut(table: toml::Table) -> Result<Cut, String> {
    let c: ShieldCutEntry = toml::Value::Table(table)
        .try_into()
        .map_err(|e| format!("cut: {e}"))?;
    cut_from(CutEntry {
        socket_families: Some(FamiliesEntry::List(c.socket_families)),
        userns: c.userns,
        userns_inside: c.userns_inside,
        socket_protocols: c.socket_protocols,
        socket_options: c.socket_options,
        tty_ldisc: c.tty_ldisc,
        io_uring: c.io_uring,
        module_autoload: false,
        risky_modules: Vec::new(),
        blocked_modules: c.blocked_modules,
        module_integrity: false,
        executor: false,
    })
}

fn check_module_pattern(p: &str, what: &str) -> Result<(), String> {
    let name = p.strip_suffix('*').unwrap_or(p);
    if (name.is_empty() && !p.ends_with('*'))
        || name.len() >= MODULE_NAME_LEN
        || name.contains('\0')
    {
        return Err(format!("{what}: bad module name {p:?}"));
    }
    Ok(())
}

/// A `[cut]` table, checked.
fn cut_from(c: CutEntry) -> Result<Cut, String> {
    let socket_families = match c.socket_families {
        None => Families::None,
        Some(FamiliesEntry::Named(n)) if n == "rare" => Families::Rare,
        Some(FamiliesEntry::Named(n)) if n == "none" => Families::None,
        Some(FamiliesEntry::Named(n)) => {
            return Err(format!(
                "cut: socket_families must be \"rare\", \"none\" or a list, not {n:?}"
            ));
        }
        Some(FamiliesEntry::List(l)) => {
            if let Some(f) = l.iter().find(|f| **f >= MAX_FAMILY) {
                return Err(format!("cut: socket family {f} is out of range"));
            }
            Families::List(l)
        }
    };
    for p in &c.risky_modules {
        check_module_pattern(p, "cut.risky_modules")?;
    }
    for p in &c.blocked_modules {
        if p.ends_with('*') {
            return Err(format!(
                "cut.blocked_modules: {p:?}: blocks take exact names"
            ));
        }
        check_module_pattern(p, "cut.blocked_modules")?;
    }
    let mut userns_inside = Vec::new();
    for s in &c.userns_inside {
        let op = UsernsOp::parse(s)?;
        if !userns_inside.contains(&op) {
            userns_inside.push(op);
        }
    }
    if userns_inside.len() > USERNS_INSIDE_MAX {
        return Err(format!(
            "cut.userns_inside: more than {USERNS_INSIDE_MAX} operations"
        ));
    }
    let mut socket_options = Vec::new();
    for s in &c.socket_options {
        let o = SocketOption::parse(s)?;
        if !socket_options.contains(&o) {
            socket_options.push(o);
        }
    }
    let mut socket_protocols = Vec::new();
    for s in &c.socket_protocols {
        let p = SocketProtocol::parse(s)?;
        if !socket_protocols.contains(&p) {
            socket_protocols.push(p);
        }
    }
    Ok(Cut {
        socket_families,
        userns: c.userns,
        userns_inside,
        socket_protocols,
        socket_options,
        tty_ldisc: c.tty_ldisc,
        io_uring: c.io_uring,
        module_autoload: c.module_autoload,
        risky_modules: c.risky_modules,
        blocked_modules: c.blocked_modules,
        module_integrity: c.module_integrity,
        executor: c.executor,
    })
}

/// Parses and validates a whole policy.
pub fn parse_policy(text: &str) -> Result<Policy, String> {
    let file: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let allow = allow_specs(file.allow)?;
    let cut = file.cut.map(cut_from).transpose()?;
    let shields = shield_settings(file.shields)?;
    let kernel = file
        .kernel
        .into_iter()
        .enumerate()
        .map(|(i, k)| {
            if k.function.is_empty() {
                return Err(format!("kernel rule {}: empty function", i + 1));
            }
            if let Some(m) = &k.module {
                check_module_pattern(m, &format!("kernel rule {}", i + 1))?;
            }
            Ok(KernelApproval {
                function: k.function,
                module: k.module,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(Policy {
        allow,
        cut,
        kernel,
        shields,
    })
}

pub fn load_policy(path: &Path) -> Result<Policy, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_policy(&text).map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowEntry {
    hook: String,
    family: Option<u32>,
    protocol: Option<i32>,
    module: Option<String>,
    /// fs_context_parse_param: the filesystem type.
    fs: Option<String>,
    /// socket_setsockopt: the option, "tcp-ulp" or "xtables".
    option: Option<String>,
    exe: Option<PathBuf>,
    unit: Option<String>,
    cgroup: Option<PathBuf>,
    euid: Option<u32>,
}

/// Hook by its policy name (`socket_create`, ...).
pub fn hook_by_name(name: &str) -> Option<Hook> {
    Hook::ALL.into_iter().find(|h| h.name() == name)
}

/// Parses and validates a policy's allow rules. Errors name the rule
/// (1-based).
pub fn parse(text: &str) -> Result<Vec<AllowSpec>, String> {
    parse_policy(text).map(|p| p.allow)
}

fn allow_specs(entries: Vec<AllowEntry>) -> Result<Vec<AllowSpec>, String> {
    entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let n = i + 1;
            let hook = hook_by_name(&e.hook)
                .ok_or_else(|| format!("rule {n}: unknown hook {:?}", e.hook))?;
            let service = match (e.unit, e.cgroup) {
                (Some(_), Some(_)) => {
                    return Err(format!("rule {n}: give either unit or cgroup, not both"));
                }
                (Some(u), None) => Some(Service::Unit(u)),
                (None, Some(c)) => Some(Service::Cgroup(c)),
                (None, None) => None,
            };
            if let Some(exe) = &e.exe
                && !exe.is_absolute()
            {
                return Err(format!("rule {n}: exe must be an absolute path"));
            }
            let fs = match (hook, e.option) {
                (Hook::SocketSetsockopt, Some(o)) => {
                    if e.fs.is_some() || e.module.is_some() {
                        return Err(format!(
                            "rule {n}: socket_setsockopt rules take option, not module or fs"
                        ));
                    }
                    if !speculor_bpf::guard::SOCKOPT_NAMES.contains(&o.as_str()) {
                        return Err(format!(
                            "rule {n}: option must be \"tcp-ulp\" or \"xtables\", not {o:?}"
                        ));
                    }
                    Some(o)
                }
                (_, Some(_)) => {
                    return Err(format!(
                        "rule {n}: only socket_setsockopt rules take option"
                    ));
                }
                (_, None) => e.fs,
            };
            let module = match (hook, e.module, fs) {
                (_, Some(_), Some(_)) => {
                    return Err(format!("rule {n}: give either module or fs, not both"));
                }
                (Hook::SocketSetsockopt, None, option) => option,
                (Hook::FsContextParseParam, Some(_), None) => {
                    return Err(format!(
                        "rule {n}: fs_context_parse_param rules name a filesystem with fs, \
                         not module"
                    ));
                }
                (Hook::FsContextParseParam, None, fs) => match fs {
                    Some(t) if !valid_fs_type(&t) => {
                        return Err(format!("rule {n}: bad filesystem type {t:?}"));
                    }
                    fs => fs,
                },
                (_, _, Some(_)) => {
                    return Err(format!(
                        "rule {n}: only fs_context_parse_param rules take fs"
                    ));
                }
                (_, module, None) => module,
            };
            let spec = AllowSpec {
                hook,
                family: e.family,
                protocol: e.protocol,
                module,
                exe: e.exe,
                service,
                euid: e.euid,
            };
            spec.validate().map_err(|err| format!("rule {n}: {err}"))?;
            Ok(spec)
        })
        .collect()
}

pub fn load(path: &Path) -> Result<Vec<AllowSpec>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// TOML basic string, escaped.
pub fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A `[cut]` table.
pub fn render_cut(cut: &Cut) -> String {
    let list = |v: &[String]| v.iter().map(|m| toml_str(m)).collect::<Vec<_>>().join(", ");
    let families = match &cut.socket_families {
        Families::None => toml_str("none"),
        Families::Rare => toml_str("rare"),
        Families::List(l) => format!(
            "[{}]",
            l.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        ),
    };
    let inside: Vec<String> = cut.userns_inside.iter().map(UsernsOp::name).collect();
    let options: Vec<String> = cut
        .socket_options
        .iter()
        .map(|o| o.name().to_string())
        .collect();
    let protocols: Vec<String> = cut
        .socket_protocols
        .iter()
        .map(|p| p.name().to_string())
        .collect();
    format!(
        "[cut]\nsocket_families = {families}\nuserns = {}\nuserns_inside = [{}]\n\
         socket_protocols = [{}]\nsocket_options = [{}]\ntty_ldisc = {}\nio_uring = {}\n\
         module_autoload = {}\nrisky_modules = [{}]\nblocked_modules = [{}]\n\
         module_integrity = {}\nexecutor = {}\n",
        cut.userns,
        list(&inside),
        list(&protocols),
        list(&options),
        cut.tty_ldisc,
        cut.io_uring,
        cut.module_autoload,
        list(&cut.risky_modules),
        list(&cut.blocked_modules),
        cut.module_integrity,
        cut.executor
    )
}

/// A `[[kernel]]` table.
pub fn render_kernel(k: &KernelApproval) -> String {
    let mut s = format!("[[kernel]]\nfunction = {}\n", toml_str(&k.function));
    if let Some(m) = &k.module {
        s += &format!("module = {}\n", toml_str(m));
    }
    s
}

/// One `[[allow]]` table for `spec`. Paths that are not valid UTF-8 cannot
/// be written as TOML strings; they yield `None`.
pub fn render_spec(spec: &AllowSpec) -> Option<String> {
    let mut s = String::from("[[allow]]\n");
    s += &format!("hook = {}\n", toml_str(spec.hook.name()));
    if let Some(f) = spec.family {
        s += &format!("family = {f}\n");
    }
    if let Some(p) = spec.protocol {
        s += &format!("protocol = {p}\n");
    }
    match (&spec.module, spec.hook) {
        (Some(t), Hook::FsContextParseParam) => s += &format!("fs = {}\n", toml_str(t)),
        (Some(o), Hook::SocketSetsockopt) => s += &format!("option = {}\n", toml_str(o)),
        (Some(m), _) => s += &format!("module = {}\n", toml_str(m)),
        (None, _) => {}
    }
    if let Some(exe) = &spec.exe {
        s += &format!("exe = {}\n", toml_str(exe.to_str()?));
    }
    match &spec.service {
        Some(Service::Unit(u)) => s += &format!("unit = {}\n", toml_str(u)),
        Some(Service::Cgroup(c)) => s += &format!("cgroup = {}\n", toml_str(c.to_str()?)),
        None => {}
    }
    if let Some(uid) = spec.euid {
        s += &format!("euid = {uid}\n");
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_policy() {
        let specs = parse(
            r#"
            [[allow]]
            hook = "socket_create"
            family = 38
            exe = "/usr/lib/iwd/iwd"
            unit = "iwd.service"

            [[allow]]
            hook = "userns_create"
            exe = "/usr/bin/podman"
            euid = 1000

            [[allow]]
            hook = "kernel_module_request"
            module = "tcp_bbr"
            cgroup = "/sys/fs/cgroup/system.slice/x.service"
            "#,
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].service, Some(Service::Unit("iwd.service".into())));
        assert_eq!(specs[1].euid, Some(1000));
        assert_eq!(specs[2].module.as_deref(), Some("tcp_bbr"));
    }

    #[test]
    fn empty_policy_is_valid() {
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn rejects_what_alone_typos_and_ambiguity() {
        let exe_only = "[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/usr/bin/x\"\n";
        assert!(
            parse(exe_only)
                .unwrap_err()
                .contains("launched and injected by anyone")
        );
        let typo = "[[allow]]\nhook = \"socket_create\"\nfamily = 38\neuid = 0\nexee = \"/x\"\n";
        assert!(parse(typo).is_err());
        let both = "[[allow]]\nhook = \"userns_create\"\nunit = \"a.service\"\ncgroup = \"/sys/fs/cgroup/a\"\n";
        assert!(parse(both).unwrap_err().contains("not both"));
        let hook = "[[allow]]\nhook = \"socket\"\neuid = 0\n";
        assert!(parse(hook).unwrap_err().contains("unknown hook"));
        let relative = "[[allow]]\nhook = \"userns_create\"\nexe = \"bin/x\"\neuid = 0\n";
        assert!(parse(relative).unwrap_err().contains("absolute"));
    }

    #[test]
    fn parses_cut_and_kernel_approvals() {
        let p = parse_policy(
            r#"
            [cut]
            socket_families = "rare"
            userns = true
            module_autoload = true
            risky_modules = ["net-pf-38", "nft-*"]
            blocked_modules = ["algif_aead"]
            module_integrity = true
            executor = true

            [[kernel]]
            function = "some_driver_work"
            module = "crypto-ccm"

            [[kernel]]
            function = "other_work"
            "#,
        )
        .unwrap();
        let cut = p.cut.unwrap();
        assert_eq!(cut.socket_families, Families::Rare);
        assert_eq!(cut.socket_families.resolve().len(), 60);
        assert!(cut.userns && cut.module_autoload && cut.module_integrity && cut.executor);
        assert_eq!(p.kernel.len(), 2);
        assert_eq!(p.kernel[1].module, None);
    }

    #[test]
    fn nothing_is_cut_without_a_cut_table() {
        let p = parse_policy("[[allow]]\nhook = \"userns_create\"\neuid = 0\n").unwrap();
        assert!(p.cut.is_none());
        let empty = parse_policy("[cut]\n").unwrap().cut.unwrap();
        assert_eq!(empty.socket_families, Families::None);
        assert!(!empty.userns && !empty.module_autoload && !empty.executor);
    }

    #[test]
    fn rejects_bad_cuts() {
        for bad in [
            "[cut]\nsocket_families = \"most\"\n",
            "[cut]\nsocket_families = [64]\n",
            "[cut]\nblocked_modules = [\"algif-*\"]\n",
            "[cut]\nrisky_modules = [\"\"]\n",
            "[cut]\nuserns = true\nuser_ns = true\n",
            "[[kernel]]\nfunction = \"\"\n",
            "[cut]\nuserns_inside = [\"netlink-nope\"]\n",
            "[cut]\nuserns_inside = [\"64/1\"]\n",
            "[cut]\nuserns_inside = [\"16\"]\n",
            "[cut]\nuserns_inside = [\"16/x\"]\n",
            "[[allow]]\nhook = \"userns_create\"\nprotocol = 12\neuid = 0\n",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_operations_cut_inside_user_namespaces() {
        let cut = parse_policy(
            "[cut]\nuserns = false\n\
             userns_inside = [\"netlink-netfilter\", \"16/0\", \"17/*\", \"16/12\"]\n",
        )
        .unwrap()
        .cut
        .unwrap();
        assert!(!cut.userns);
        assert_eq!(
            cut.userns_inside,
            vec![
                UsernsOp::NETFILTER,
                UsernsOp::Socket {
                    family: 16,
                    protocol: Some(0)
                },
                UsernsOp::Socket {
                    family: 17,
                    protocol: None
                },
            ],
            "duplicates merged, names and numbers agree"
        );
        let names: Vec<String> = cut.userns_inside.iter().map(UsernsOp::name).collect();
        assert_eq!(names, ["netlink-netfilter", "netlink-route", "17/*"]);
        assert_eq!(
            UsernsOp::NETFILTER.describe(),
            "AF_NETLINK/NETLINK_NETFILTER (16/12)"
        );
        assert_eq!(
            default_userns_inside(),
            vec![
                UsernsOp::NETFILTER,
                UsernsOp::XFRM,
                UsernsOp::Xtables,
                UsernsOp::NetSched,
                UsernsOp::FsHostOnly,
                UsernsOp::cgroup_v1()
            ],
            "netfilter over both channels, IPsec, traffic control, host-only filesystems, \
             cgroup v1"
        );
        assert_eq!(UsernsOp::XFRM.name(), "netlink-xfrm");
        let fs = parse_policy(
            "[cut]\nuserns_inside = [\"fs-host-only\", \"fs-cgroup\", \"fs-overlay\"]\n",
        )
        .unwrap()
        .cut
        .unwrap();
        assert_eq!(
            inside_fs(&fs.userns_inside),
            (true, vec!["cgroup", "overlay"])
        );
        let names: Vec<String> = fs.userns_inside.iter().map(UsernsOp::name).collect();
        assert_eq!(names, ["fs-host-only", "fs-cgroup", "fs-overlay"]);
        assert_eq!(UsernsOp::cgroup_v1().describe(), "mounting cgroup (v1)");
        assert_eq!(UsernsOp::FsHostOnly.hook(), Hook::FsContextParseParam);
        for bad in ["fs-", "fs-a/b", "fs-has space"] {
            assert!(UsernsOp::parse(bad).is_err(), "{bad}");
        }
        let x = parse_policy("[cut]\nuserns_inside = [\"xtables\"]\n")
            .unwrap()
            .cut
            .unwrap();
        assert_eq!(x.userns_inside, vec![UsernsOp::Xtables]);
        assert_eq!(UsernsOp::Xtables.name(), "xtables");
        assert_eq!(inside_sockets(&x.userns_inside), vec![]);
        assert_eq!(inside_sockopts(&x.userns_inside).len(), 8);
        assert!(inside_sockopts(&x.userns_inside).contains(&(0, 64)));
        assert!(inside_sockopts(&x.userns_inside).contains(&(41, 64)));
        assert_eq!(sockopt_name(0, 128), "EBT_SO_SET_ENTRIES");
        assert_eq!(sockopt_name(0, 1), "level 0 option 1");
        assert!(
            parse_policy("[cut]\n")
                .unwrap()
                .cut
                .unwrap()
                .userns_inside
                .is_empty(),
            "nothing is cut inside user namespaces unless the policy says so"
        );
    }

    #[test]
    fn mount_rules_name_the_filesystem_with_fs() {
        let specs = parse(
            "[[allow]]\nhook = \"fs_context_parse_param\"\nfs = \"overlay\"\n\
             exe = \"/usr/bin/podman\"\nunit = \"podman.service\"\n",
        )
        .unwrap();
        assert_eq!(specs[0].module.as_deref(), Some("overlay"));
        let text = render_spec(&specs[0]).unwrap();
        assert!(
            text.contains("fs = \"overlay\"") && !text.contains("module"),
            "{text}"
        );
        assert_eq!(parse(&text).unwrap(), specs);
        for bad in [
            "[[allow]]\nhook = \"fs_context_parse_param\"\nmodule = \"overlay\"\neuid = 0\n",
            "[[allow]]\nhook = \"kernel_module_request\"\nfs = \"overlay\"\neuid = 0\n",
            "[[allow]]\nhook = \"fs_context_parse_param\"\nfs = \"a b\"\neuid = 0\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn socket_rules_may_name_a_protocol() {
        let specs = parse(
            "[[allow]]\nhook = \"socket_create\"\nfamily = 16\nprotocol = 12\n\
             exe = \"/usr/bin/netavark\"\neuid = 1000\n",
        )
        .unwrap();
        assert_eq!(specs[0].protocol, Some(12));
        assert_eq!(parse(&render_spec(&specs[0]).unwrap()).unwrap(), specs);
    }

    #[test]
    fn inside_cuts_says_which_seen_operations_a_cut_denies() {
        use crate::learn::Operation;
        let op = |hook, family, protocol, module: Option<&str>| Operation {
            hook,
            family,
            protocol,
            module: module.map(str::to_string),
            in_userns: true,
        };
        let defaults = default_userns_inside();
        assert!(inside_cuts(
            &defaults,
            &op(Hook::SocketCreate, Some(16), Some(12), None)
        ));
        assert!(inside_cuts(
            &defaults,
            &op(Hook::SocketCreate, Some(16), Some(6), None)
        ));
        assert!(!inside_cuts(
            &defaults,
            &op(Hook::SocketCreate, Some(16), Some(0), None)
        ));
        assert!(inside_cuts(
            &defaults,
            &op(Hook::SocketSetsockopt, None, None, Some("xtables"))
        ));
        assert!(inside_cuts(
            &defaults,
            &op(Hook::NetlinkSend, None, None, None)
        ));
        assert!(!inside_cuts(
            &[UsernsOp::NETFILTER],
            &op(Hook::NetlinkSend, None, None, None)
        ));
        let fs = |t| op(Hook::FsContextParseParam, None, None, Some(t));
        assert!(inside_cuts(&defaults, &fs("ext4")), "host-only");
        assert!(inside_cuts(&defaults, &fs("cgroup")), "cgroup v1 by name");
        assert!(
            !inside_cuts(&defaults, &fs("overlay")),
            "overlay left open where a rootless container mounted one"
        );
        let all = [defaults.clone(), vec![UsernsOp::overlay()]].concat();
        assert!(inside_cuts(&all, &fs("overlay")));
        assert!(UsernsOp::parse("net-sched").unwrap() == UsernsOp::NetSched);
        assert_eq!(UsernsOp::NetSched.name(), "net-sched");
        assert_eq!(tc_message_name(36), "RTM_NEWQDISC");
        assert_eq!(tc_message_name(0), "a batch of more than 64 messages");
    }

    #[test]
    fn transport_protocols_cut_for_everyone_and_their_rules() {
        let pol = parse_policy(
            "[cut]\nsocket_protocols = [\"sctp\", \"dccp\", \"sctp\"]\n\
             [[allow]]\nhook = \"socket_create\"\nfamily = 2\nprotocol = 132\n\
             exe = \"/usr/bin/x\"\neuid = 0\n",
        )
        .unwrap();
        let cut = pol.cut.unwrap();
        assert_eq!(
            cut.socket_protocols,
            vec![SocketProtocol::Sctp, SocketProtocol::Dccp]
        );
        assert_eq!(
            protocol_pairs(&cut.socket_protocols),
            vec![(2, 132), (10, 132), (2, 33), (10, 33)]
        );
        assert!(!cut.is_empty());
        assert_eq!(pol.allow[0].protocol, Some(132));
        let err = parse_policy("[cut]\nsocket_protocols = [\"tcp\"]\n").unwrap_err();
        assert!(err.contains("not \"sctp\" or \"dccp\""), "{err}");
        assert!(is_inet(2) && is_inet(10) && !is_inet(16));
    }

    #[test]
    fn socket_options_and_option_rules() {
        let p = parse_policy(
            "[cut]\nsocket_options = [\"tcp-ulp\", \"tcp-ulp\"]\n\
             [[allow]]\nhook = \"socket_setsockopt\"\noption = \"tcp-ulp\"\n\
             exe = \"/usr/sbin/nginx\"\nunit = \"nginx.service\"\n",
        )
        .unwrap();
        let cut = p.cut.unwrap();
        assert_eq!(
            cut.socket_options,
            vec![SocketOption::TcpUlp],
            "duplicates merged"
        );
        assert_eq!(option_sockopts(&cut.socket_options), vec![(6, 31)]);
        assert_eq!(p.allow[0].module.as_deref(), Some("tcp-ulp"));
        assert_eq!(parse(&render_spec(&p.allow[0]).unwrap()).unwrap(), p.allow);
        assert_eq!(sockopt_name(6, 31), "TCP_ULP");
        for (bad, why) in [
            ("[cut]\nsocket_options = [\"tls\"]\n", "not \"tcp-ulp\""),
            (
                "[[allow]]\nhook = \"socket_setsockopt\"\noption = \"tls\"\neuid = 0\n",
                "option must be",
            ),
            (
                "[[allow]]\nhook = \"socket_create\"\nfamily = 38\noption = \"tcp-ulp\"\neuid = 0\n",
                "only socket_setsockopt rules take option",
            ),
        ] {
            let err = parse_policy(bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    #[test]
    fn rendered_cut_and_kernel_parse_back() {
        let cut = Cut {
            socket_families: Families::List(vec![38, 19]),
            userns: true,
            userns_inside: vec![
                UsernsOp::NETFILTER,
                UsernsOp::Socket {
                    family: 17,
                    protocol: None,
                },
            ],
            socket_protocols: vec![SocketProtocol::Sctp, SocketProtocol::Dccp],
            tty_ldisc: true,
            io_uring: true,
            socket_options: vec![SocketOption::TcpUlp],
            module_autoload: true,
            risky_modules: vec!["net-pf-38".into(), "crypto-*".into()],
            blocked_modules: vec!["algif_aead".into()],
            module_integrity: false,
            executor: true,
        };
        let k = KernelApproval {
            function: "f".into(),
            module: Some("crypto-ccm".into()),
        };
        let p = parse_policy(&format!("{}\n{}", render_cut(&cut), render_kernel(&k))).unwrap();
        assert_eq!(p.cut, Some(cut));
        assert_eq!(p.kernel, vec![k]);
    }

    #[test]
    fn rendered_specs_parse_back() {
        let specs = vec![
            AllowSpec {
                hook: Hook::SocketCreate,
                family: Some(38),
                protocol: None,
                module: None,
                exe: Some("/opt/we\"ird\\path".into()),
                service: Some(Service::Unit("iwd.service".into())),
                euid: None,
            },
            AllowSpec {
                hook: Hook::KernelModuleRequest,
                family: None,
                protocol: None,
                module: Some("net-pf-38".into()),
                exe: None,
                service: Some(Service::Cgroup("/sys/fs/cgroup/a b".into())),
                euid: Some(0),
            },
        ];
        let text: String = specs
            .iter()
            .map(|s| render_spec(s).unwrap() + "\n")
            .collect();
        assert_eq!(parse(&text).unwrap(), specs);
    }
}
