//! Shields on the host: their format, which kernels they
//! are for, their lifecycle, and the store a verified bundle is imported
//! into.
//!
//! Two kinds. A class shield, the default, is a signed update of the
//! baseline cuts (a surface the risk model points at), for every kernel
//! unless restricted, with no tie to a flaw. A flaw shield, the exception,
//! answers one flaw the baseline does not cover with a cut in the policy's
//! vocabulary, for the kernels its `[applies]` names (from distribution
//! trackers), until the running kernel is fixed or it expires. On a host it arrives in audit;
//! after its audit time it enforces by itself if nothing outside the allow
//! rules would have been denied, otherwise it is held in audit and says
//! what it would break. The operator can disable a shield, enforce a held
//! one, or keep all of them in audit (`[shields]` in the policy).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::Hook;
use speculor_shield::envelope::Envelope;
use speculor_shield::trust::{self, State};

use crate::learn::Operation;
use crate::policy::{self, Cut, Families, ShieldSettings, SocketOption, UsernsOp};

/// Where imported shields live.
pub const DEFAULT_STORE: &str = "/var/lib/speculor/shields";
/// The root of trust the package installs (until the key ceremony, none).
pub const DEFAULT_ANCHOR: &str = "/usr/share/speculor/root.json";

/// Programs remembered per shield as what it would have denied.
const MAX_PROGRAMS: usize = 16;

// ---- the format -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A signed update of the baseline cuts; no flaw behind it.
    Class,
    /// The answer to one flaw the baseline does not cover (after triage).
    Flaw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Exploited in the wild.
    Exploited,
    /// A public proof of concept exists.
    PublicPoc,
    Disclosed,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShieldFile {
    id: String,
    kind: Kind,
    title: String,
    /// Class shields: why this cut (the risk model's evidence).
    #[serde(default)]
    rationale: Option<String>,
    #[serde(default)]
    threat: Vec<String>,
    #[serde(default)]
    advisory: Option<String>,
    #[serde(default)]
    severity: Option<Severity>,
    /// A backstop: the shield stops applying then, fixed or not.
    expires: String,
    applies: AppliesEntry,
    cut: toml::Table,
    /// More cut where the narrow cut cannot work: when one of
    /// `when_loaded` is already in the kernel.
    #[serde(default)]
    fallback: Option<toml::Table>,
    #[serde(default)]
    allow_hint: Vec<Hint>,
    #[serde(default)]
    rollout: Rollout,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppliesEntry {
    /// Every kernel (class shields).
    #[serde(default)]
    all: bool,
    #[serde(default)]
    kernel: Vec<KernelLine>,
}

/// One kernel line a shield is for: a distribution release and its first
/// fixed kernel package, or upstream with the first fixed release of each
/// stable branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelLine {
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub release: Option<String>,
    /// The distribution's kernel source package, as its tracker names it
    /// (`linux`, `linux-aws`, `linux-hwe-6.8`); `linux` when absent.
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub upstream: bool,
    /// Upstream: the first version with the flaw.
    #[serde(default)]
    pub introduced: Option<String>,
    pub fixed: Fixed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Fixed {
    One(String),
    Many(Vec<String>),
}

impl Fixed {
    fn list(&self) -> Vec<&str> {
        match self {
            Fixed::One(v) => vec![v.as_str()],
            Fixed::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// A program known to use what a shield cuts. Where it exists on a host it
/// is allowed for the shield's cut (in doubt, to the allowlist),
/// visibly, and the operator can refuse it (`[shields] refuse_hints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hint {
    pub name: String,
    /// Where distributions install it.
    pub exe: Vec<PathBuf>,
    /// The service it runs as; or `euid` for a command run by that user.
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub euid: Option<u32>,
    /// The `[cut]` entries it is for (`tty_ldisc`, `socket_protocols`...);
    /// empty: every one. A shield that cuts several things says which one
    /// each program needs, so a program is allowed nothing more.
    #[serde(default)]
    pub cuts: Vec<String>,
}

/// The `[cut]` entries an allow hint can name.
pub const HINT_CUTS: [&str; 7] = [
    "socket_families",
    "userns",
    "userns_inside",
    "socket_options",
    "socket_protocols",
    "tty_ldisc",
    "io_uring",
];

/// Whether `cut` has something under `key`.
fn cut_has(cut: &Cut, key: &str) -> bool {
    match key {
        "socket_families" => !cut.socket_families.resolve().is_empty(),
        "userns" => cut.userns,
        "userns_inside" => !cut.userns_inside.is_empty(),
        "socket_options" => !cut.socket_options.is_empty(),
        "socket_protocols" => !cut.socket_protocols.is_empty(),
        "tty_ldisc" => cut.tty_ldisc,
        "io_uring" => cut.io_uring,
        _ => false,
    }
}

/// The fallback cut and what triggers it.
#[derive(Debug, Clone, PartialEq)]
pub struct Fallback {
    pub when_loaded: Vec<String>,
    pub cut: Cut,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollout {
    #[serde(default = "default_audit_hours")]
    audit_hours: f64,
}

fn default_audit_hours() -> f64 {
    72.0
}

impl Default for Rollout {
    fn default() -> Self {
        Self {
            audit_hours: default_audit_hours(),
        }
    }
}

/// A shield, parsed and checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Shield {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub rationale: Option<String>,
    pub threat: Vec<String>,
    pub advisory: Option<String>,
    pub severity: Option<Severity>,
    /// Unix seconds.
    pub expires: u64,
    /// For every kernel (`[applies] all = true`).
    pub all_kernels: bool,
    pub kernel: Vec<KernelLine>,
    pub cut: Cut,
    pub fallback: Option<Fallback>,
    pub allow_hint: Vec<Hint>,
    pub audit_secs: u64,
}

pub fn parse(text: &str) -> Result<Shield, String> {
    let f: ShieldFile = toml::from_str(text).map_err(|e| e.to_string())?;
    if !speculor_shield::metadata::valid_name(&f.id) {
        return Err(format!("id {:?}: letters, digits, . _ -", f.id));
    }
    if f.title.trim().is_empty() {
        return Err(format!("{}: no title", f.id));
    }
    let expires = speculor_shield::time::parse(&f.expires)
        .ok_or_else(|| format!("{}: bad expires {:?}", f.id, f.expires))?;
    match (f.kind, f.applies.all, f.applies.kernel.is_empty()) {
        (_, true, false) => {
            return Err(format!(
                "{}: [applies] is all = true or a kernel list, not both",
                f.id
            ));
        }
        (_, false, true) => return Err(format!("{}: [applies] names no kernel", f.id)),
        (Kind::Flaw, true, _) => {
            return Err(format!(
                "{}: a flaw shield names the kernels the flaw affects, not all = true",
                f.id
            ));
        }
        _ => {}
    }
    match f.kind {
        Kind::Flaw if f.threat.is_empty() || f.severity.is_none() => {
            return Err(format!(
                "{}: a flaw shield names its threat and severity",
                f.id
            ));
        }
        Kind::Class if f.rationale.as_deref().is_none_or(|r| r.trim().is_empty()) => {
            return Err(format!(
                "{}: a class shield says why (rationale: the risk model's evidence)",
                f.id
            ));
        }
        _ => {}
    }
    for l in &f.applies.kernel {
        let ok = match (&l.distro, &l.release, l.upstream) {
            (Some(d), Some(r), false) => {
                !d.is_empty() && !r.is_empty() && matches!(&l.fixed, Fixed::One(v) if !v.is_empty())
            }
            (None, None, true) if l.package.is_none() => {
                !l.fixed.list().is_empty()
                    && l.fixed
                        .list()
                        .iter()
                        .all(|v| upstream_version(v).len() >= 2)
                    && l.introduced
                        .as_deref()
                        .is_none_or(|v| upstream_version(v).len() >= 2)
            }
            _ => false,
        };
        if !ok {
            return Err(format!(
                "{}: each [applies] kernel is {{ distro, release, fixed = \"<package>\" }} or \
                 {{ upstream = true, fixed = [\"<x.y.z>\", ...] }}",
                f.id
            ));
        }
    }
    let cut = policy::parse_shield_cut(f.cut).map_err(|e| format!("{}: {e}", f.id))?;
    if cut.is_empty() {
        return Err(format!("{}: its [cut] cuts nothing", f.id));
    }
    if !f.rollout.audit_hours.is_finite() || f.rollout.audit_hours < 0.0 {
        return Err(format!("{}: bad audit_hours", f.id));
    }
    let fallback = match f.fallback {
        None => None,
        Some(mut t) => {
            let when: Vec<String> = match t.remove("when_loaded") {
                Some(v) => v
                    .try_into()
                    .map_err(|e| format!("{}: [fallback] when_loaded: {e}", f.id))?,
                None => Vec::new(),
            };
            if when.is_empty() {
                return Err(format!(
                    "{}: [fallback] needs when_loaded = [\"<module>\"]",
                    f.id
                ));
            }
            let cut =
                policy::parse_shield_cut(t).map_err(|e| format!("{}: [fallback] {e}", f.id))?;
            if cut.is_empty() {
                return Err(format!("{}: [fallback] cuts nothing", f.id));
            }
            Some(Fallback {
                when_loaded: when,
                cut,
            })
        }
    };
    for h in &f.allow_hint {
        for c in &h.cuts {
            if !HINT_CUTS.contains(&c.as_str()) {
                return Err(format!(
                    "{}: allow hint {}: cuts names [cut] entries ({}), not {c:?}",
                    f.id,
                    h.name,
                    HINT_CUTS.join(", ")
                ));
            }
            if !cut_has(&cut, c) && !fallback.as_ref().is_some_and(|fb| cut_has(&fb.cut, c)) {
                return Err(format!(
                    "{}: allow hint {}: this shield cuts nothing under {c}",
                    f.id, h.name
                ));
            }
        }
        if !speculor_shield::metadata::valid_name(&h.name)
            || h.exe.is_empty()
            || h.exe.iter().any(|p| !p.is_absolute())
            || (h.unit.is_none() && h.euid.is_none())
        {
            return Err(format!(
                "{}: an [[allow_hint]] needs a name, absolute exe paths, and a unit or an euid \
                 (never the executable alone: anyone could launch it and inject code)",
                f.id
            ));
        }
    }
    Ok(Shield {
        id: f.id,
        kind: f.kind,
        title: f.title,
        rationale: f.rationale,
        threat: f.threat,
        advisory: f.advisory,
        severity: f.severity,
        expires,
        all_kernels: f.applies.all,
        kernel: f.applies.kernel,
        cut,
        fallback,
        allow_hint: f.allow_hint,
        audit_secs: (f.rollout.audit_hours * 3600.0) as u64,
    })
}

// ---- the cut in force: narrow, plus the fallback where needed -------------------

/// Modules in the running kernel: loaded now (`/proc/modules`) or built in.
#[derive(Debug, Clone, Default)]
pub struct Modules {
    builtin: BTreeSet<String>,
}

fn module_name(n: &str) -> String {
    n.replace('-', "_")
}

impl Modules {
    pub fn read(root: &Path) -> Self {
        let release =
            std::fs::read_to_string(root.join("proc/sys/kernel/osrelease")).unwrap_or_default();
        let builtin = ["lib", "usr/lib"]
            .iter()
            .find_map(|d| {
                std::fs::read_to_string(
                    root.join(format!("{d}/modules/{}/modules.builtin", release.trim())),
                )
                .ok()
            })
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.rsplit('/').next())
            .map(|f| module_name(f.trim_end_matches(".ko")))
            .collect();
        Self { builtin }
    }

    pub fn present(&self, root: &Path, name: &str) -> bool {
        let n = module_name(name);
        self.builtin.contains(&n)
            || std::fs::read_to_string(root.join("proc/modules"))
                .unwrap_or_default()
                .lines()
                .any(|l| l.split_whitespace().next() == Some(n.as_str()))
    }
}

/// Both cuts in one (the shield vocabulary's fields).
pub fn union(a: &Cut, b: &Cut) -> Cut {
    let mut families = a.socket_families.resolve();
    for f in b.socket_families.resolve() {
        if !families.contains(&f) {
            families.push(f);
        }
    }
    let mut c = a.clone();
    c.socket_families = if families.is_empty() {
        Families::None
    } else {
        Families::List(families)
    };
    c.userns |= b.userns;
    for o in &b.userns_inside {
        if !c.userns_inside.contains(o) {
            c.userns_inside.push(o.clone());
        }
    }
    for o in &b.socket_options {
        if !c.socket_options.contains(o) {
            c.socket_options.push(*o);
        }
    }
    for p in &b.socket_protocols {
        if !c.socket_protocols.contains(p) {
            c.socket_protocols.push(*p);
        }
    }
    c.tty_ldisc |= b.tty_ldisc;
    c.io_uring |= b.io_uring;
    for m in &b.blocked_modules {
        if !c.blocked_modules.contains(m) {
            c.blocked_modules.push(m.clone());
        }
    }
    c
}

/// The cut in force for a shield: its own, plus its fallback when a module
/// that defeats the narrow cut is already in the kernel. Returns which.
pub fn cut_in_force(s: &Shield, mods: &Modules, root: &Path) -> (Cut, Option<String>) {
    if let Some(fb) = &s.fallback
        && let Some(m) = fb.when_loaded.iter().find(|m| mods.present(root, m))
    {
        return (union(&s.cut, &fb.cut), Some(m.clone()));
    }
    (s.cut.clone(), None)
}

/// Whether a learned operation is one `cut` cuts.
pub fn uses(cut: &Cut, op: &Operation) -> bool {
    match op.hook {
        Hook::SocketCreate if op.in_userns => policy::inside_cuts(&cut.userns_inside, op),
        Hook::SocketCreate => op.family.is_some_and(|f| {
            cut.socket_families.resolve().contains(&f)
                || op.protocol.is_some_and(|p| {
                    policy::protocol_pairs(&cut.socket_protocols).contains(&(f, p))
                })
        }),
        Hook::UsernsCreate => cut.userns,
        Hook::SocketSetsockopt if op.in_userns => cut.userns_inside.contains(&UsernsOp::Xtables),
        Hook::SocketSetsockopt => {
            op.module.as_deref() == Some("tcp-ulp")
                && cut.socket_options.contains(&SocketOption::TcpUlp)
        }
        Hook::FsContextParseParam | Hook::NetlinkSend => {
            policy::inside_cuts(&cut.userns_inside, op)
        }
        Hook::KernelModuleRequest | Hook::KernelReadFile => op.module.as_deref().is_some_and(|m| {
            cut.blocked_modules
                .iter()
                .any(|b| module_name(b) == module_name(m))
        }),
        Hook::BprmCheck => false,
        Hook::FileIoctl => cut.tty_ldisc,
        Hook::IoUring => cut.io_uring,
    }
}

/// An allowlistable operation: hook, family, protocol, option or module.
type HintOp = (Hook, Option<u32>, Option<i32>, Option<String>);

/// The allow rules a shield's hints make on this host for its cut in force:
/// one per allowlistable operation and per hinted executable that exists.
pub fn hint_rules(
    s: &Shield,
    cut: &Cut,
    settings: &ShieldSettings,
    root: &Path,
) -> Vec<(String, AllowSpec)> {
    let refused = |name: &str| {
        settings
            .refuse_hints
            .iter()
            .any(|r| *r == format!("{}:{name}", s.id) || *r == format!("{}:*", s.id))
    };
    // Each operation with the [cut] entry it comes from.
    let mut ops: Vec<(&str, HintOp)> = Vec::new();
    for f in cut.socket_families.resolve() {
        ops.push(("socket_families", (Hook::SocketCreate, Some(f), None, None)));
    }
    if cut.userns {
        ops.push(("userns", (Hook::UsernsCreate, None, None, None)));
    }
    for (f, p) in policy::inside_sockets(&cut.userns_inside) {
        ops.push((
            "userns_inside",
            (
                Hook::SocketCreate,
                Some(f),
                Some(p.unwrap_or(-1)).filter(|p| *p >= 0),
                None,
            ),
        ));
    }
    if cut.userns_inside.contains(&UsernsOp::Xtables) {
        ops.push((
            "userns_inside",
            (Hook::SocketSetsockopt, None, None, Some("xtables".into())),
        ));
    }
    if !cut.socket_options.is_empty() {
        ops.push((
            "socket_options",
            (Hook::SocketSetsockopt, None, None, Some("tcp-ulp".into())),
        ));
    }
    for (f, p) in policy::protocol_pairs(&cut.socket_protocols) {
        ops.push((
            "socket_protocols",
            (Hook::SocketCreate, Some(f), Some(p), None),
        ));
    }
    if cut.tty_ldisc {
        ops.push(("tty_ldisc", (Hook::FileIoctl, None, None, None)));
    }
    if cut.io_uring {
        ops.push(("io_uring", (Hook::IoUring, None, None, None)));
    }
    if cut.userns_inside.contains(&UsernsOp::NetSched) {
        ops.push(("userns_inside", (Hook::NetlinkSend, None, None, None)));
    }
    let mut v = Vec::new();
    for h in s.allow_hint.iter().filter(|h| !refused(&h.name)) {
        // One rule per file: /sbin, /usr/sbin and /usr/bin are often one
        // directory.
        let mut seen = BTreeSet::new();
        for exe in h.exe.iter().filter(|p| {
            std::fs::canonicalize(root.join(p.strip_prefix("/").unwrap_or(p)))
                .is_ok_and(|real| seen.insert(real))
        }) {
            for (_, (hook, family, protocol, module)) in ops
                .iter()
                .filter(|(key, _)| h.cuts.is_empty() || h.cuts.iter().any(|c| c == key))
            {
                let spec = AllowSpec {
                    hook: *hook,
                    family: *family,
                    protocol: *protocol,
                    module: module.clone(),
                    exe: Some(exe.clone()),
                    service: h.unit.clone().map(Service::Unit),
                    euid: h.euid,
                };
                if spec.validate().is_ok() {
                    v.push((h.name.clone(), spec));
                }
            }
        }
    }
    v
}

/// What learning saw of a shield's cut: how long it learned, and the
/// programs outside the allow rules that used the cut.
#[derive(Debug, Clone, Default)]
pub struct History {
    pub learned: std::time::Duration,
    pub users: Vec<String>,
}

/// Learning needed to call a host's history clean (a shield then enforces
/// at once instead of waiting for its audit).
pub const CLEAN_HISTORY: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);

// ---- which kernels ------------------------------------------------------------

/// What decides whether a shield is for this host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KernelFacts {
    /// `ID` in os-release.
    pub distro: String,
    /// `VERSION_ID` in os-release.
    pub release: String,
    /// The running kernel's package version (dpkg; else Ubuntu's
    /// /proc/version_signature or Debian's /proc/version).
    pub package: Option<String>,
    /// The kernel's source package as the distribution's tracker names it
    /// (dpkg's Source, `-signed` taken out): `linux`, `linux-aws`...
    pub source: Option<String>,
    /// The upstream version it is based on, `x.y.z`.
    pub upstream: Option<String>,
}

impl KernelFacts {
    /// Read under `root` (`/` on a host).
    pub fn read(root: &Path) -> Self {
        let read = |p: &str| std::fs::read_to_string(root.join(p)).ok();
        let os = read("etc/os-release")
            .or_else(|| read("usr/lib/os-release"))
            .unwrap_or_default();
        let field = |k: &str| {
            os.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .map(|v| v.trim().trim_matches('"').to_string())
                .unwrap_or_default()
        };
        let mut f = Self {
            distro: field("ID"),
            release: field("VERSION_ID"),
            package: None,
            source: None,
            upstream: None,
        };
        // The package that installed the running kernel, in dpkg's database.
        let release_name = read("proc/sys/kernel/osrelease").unwrap_or_default();
        if let Some(db) = read("var/lib/dpkg/status")
            && let Some((source, version)) = dpkg_kernel(&db, release_name.trim())
        {
            f.source = Some(source);
            f.package = Some(version);
        }
        // "Ubuntu 6.8.0-151.161-generic 6.8.12"
        if let Some(sig) = read("proc/version_signature") {
            let mut words = sig.split_whitespace().skip(1);
            if let (Some(pkg), Some(up)) = (words.next(), words.next()) {
                let pkg = match pkg.rsplit_once('-') {
                    Some((p, flavour)) if flavour.chars().all(|c| c.is_ascii_alphabetic()) => p,
                    _ => pkg,
                };
                f.package.get_or_insert_with(|| pkg.to_string());
                f.upstream = Some(up.to_string());
            }
        }
        // "... #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"
        if f.package.is_none()
            && let Some(v) = read("proc/version")
            && let Some(rest) = v.split("Debian ").nth(1)
            && let Some(pkg) = rest.split([' ', ')']).next()
            && pkg.starts_with(|c: char| c.is_ascii_digit())
        {
            f.package = Some(pkg.to_string());
            f.upstream = pkg.split('-').next().map(str::to_string);
        }
        if f.upstream.is_none() {
            let rel = read("proc/sys/kernel/osrelease").unwrap_or_default();
            let v: String = rel
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if !v.is_empty() {
                f.upstream = Some(v.trim_end_matches('.').to_string());
            }
        }
        f
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "is", content = "why")]
pub enum Applies {
    /// The running kernel has the flaw.
    Affected(String),
    /// The running kernel does not: fixed, or older than the flaw.
    NotAffected(String),
    /// No line of the shield names this host's kernel.
    NotHere,
}

impl Shield {
    /// Whether this host's kernel is one the shield is for.
    pub fn applies_to(&self, f: &KernelFacts) -> Applies {
        if self.all_kernels {
            return Applies::Affected("for every kernel".into());
        }
        applies(&self.kernel, f)
    }
}

/// Whether `policy` already cuts everything `shield` cuts (the shield then
/// adds nothing here).
pub fn covered_by(policy: &Cut, shield: &Cut) -> bool {
    let fam = policy.socket_families.resolve();
    let inside = policy::inside_sockets(&policy.userns_inside);
    let (host_only, types) = policy::inside_fs(&policy.userns_inside);
    shield
        .socket_families
        .resolve()
        .iter()
        .all(|f| fam.contains(f))
        && (!shield.userns || policy.userns)
        && shield.userns_inside.iter().all(|op| {
            policy.userns_inside.contains(op)
                || match op {
                    UsernsOp::Socket { family, protocol } => inside
                        .iter()
                        .any(|(f, p)| f == family && (p.is_none() || p == protocol)),
                    UsernsOp::Fs(t) => {
                        types.contains(&t.as_str())
                            || (host_only && !policy::USERNS_MOUNTABLE.contains(&t.as_str()))
                    }
                    _ => false,
                }
        })
        && shield
            .socket_options
            .iter()
            .all(|o| policy.socket_options.contains(o))
        && (!shield.tty_ldisc || policy.tty_ldisc)
        && (!shield.io_uring || policy.io_uring)
        && shield.socket_protocols.iter().all(|p| {
            policy.socket_protocols.contains(p) || p.pairs().iter().all(|(f, _)| fam.contains(f))
        })
        && shield.blocked_modules.iter().all(|m| {
            policy
                .blocked_modules
                .iter()
                .any(|b| module_name(b) == module_name(m))
        })
}

/// The running kernel's binary package in dpkg's status database
/// (`linux-image-<release>`, or its `-unsigned-` form): its source package
/// as the trackers name it, and its version.
fn dpkg_kernel(db: &str, release: &str) -> Option<(String, String)> {
    let names = [
        format!("linux-image-{release}"),
        format!("linux-image-unsigned-{release}"),
    ];
    for stanza in db.split("\n\n") {
        let get = |k: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .map(|v| v.trim().to_string())
        };
        let Some(pkg) = get("Package:") else {
            continue;
        };
        if !names.contains(&pkg) || !get("Status:").is_some_and(|s| s.ends_with(" installed")) {
            continue;
        }
        let version = get("Version:")?;
        let source = get("Source:")
            .map(|s| s.split_whitespace().next().unwrap_or_default().to_string())
            .unwrap_or_else(|| pkg.clone());
        // linux-signed → linux; linux-signed-hwe-6.8 → linux-hwe-6.8; Debian's
        // linux-signed-amd64 → linux.
        let source = match source.strip_prefix("linux-signed") {
            Some("") => "linux".to_string(),
            Some(rest) => {
                let rest = rest.trim_start_matches('-');
                if [
                    "amd64", "arm64", "i386", "armhf", "ppc64el", "s390x", "riscv64",
                ]
                .contains(&rest)
                {
                    "linux".to_string()
                } else {
                    format!("linux-{rest}")
                }
            }
            None => source,
        };
        return Some((source, version));
    }
    None
}

/// A line for this distribution release and kernel package decides;
/// otherwise the upstream line; otherwise the shield is not for this host.
/// `fixed = "0"`: that release was never affected; `fixed = "none"`: it has
/// no fix (out of support).
pub fn applies(lines: &[KernelLine], f: &KernelFacts) -> Applies {
    let source = f.source.as_deref().unwrap_or("linux");
    for l in lines {
        if l.distro.as_deref() == Some(&f.distro)
            && l.release.as_deref() == Some(&f.release)
            && l.package.as_deref().unwrap_or("linux") == source
        {
            let fixed = l.fixed.list()[0];
            if fixed == "none" {
                return Applies::Affected(format!(
                    "{} {} {source}: no fixed kernel (out of support)",
                    f.distro, f.release
                ));
            }
            if fixed == "0" {
                return Applies::NotAffected(format!(
                    "{} {} {source} was never affected",
                    f.distro, f.release
                ));
            }
            return match &f.package {
                None => Applies::Affected(format!(
                    "{} {}: the kernel package version is unknown, so it counts as affected",
                    f.distro, f.release
                )),
                Some(p) if dpkg_cmp(p, fixed) == Ordering::Less => {
                    Applies::Affected(format!("kernel {p} is older than {fixed}, the fix"))
                }
                Some(p) => Applies::NotAffected(format!("kernel {p} has the fix ({fixed})")),
            };
        }
    }
    if let Some(l) = lines.iter().find(|l| l.upstream) {
        return match &f.upstream {
            Some(v) => upstream_applies(v, l.introduced.as_deref(), &l.fixed.list()),
            None => Applies::Affected(
                "the upstream version is unknown, so it counts as affected".into(),
            ),
        };
    }
    Applies::NotHere
}

fn upstream_version(v: &str) -> Vec<u64> {
    v.split('.').map_while(|p| p.parse().ok()).collect()
}

/// A fix lands in each stable branch separately: a version is fixed when
/// its own branch's fix is in it, or when it is newer than every branch
/// that has one (the fix went in before that branch began).
fn upstream_applies(v: &str, introduced: Option<&str>, fixed: &[&str]) -> Applies {
    let ver = upstream_version(v);
    if let Some(i) = introduced
        && ver < upstream_version(i)
    {
        return Applies::NotAffected(format!("{v} is older than {i}, which brought the flaw"));
    }
    let branch = |x: &[u64]| (x.first().copied(), x.get(1).copied());
    let mut newest = None;
    for f in fixed {
        let fv = upstream_version(f);
        if branch(&fv) == branch(&ver) {
            return if ver < fv {
                Applies::Affected(format!("{v} is older than {f}, the fix in its branch"))
            } else {
                Applies::NotAffected(format!("{v} has the fix ({f})"))
            };
        }
        newest = newest.max(Some(branch(&fv)));
    }
    match newest {
        Some(n) if branch(&ver) > n => {
            Applies::NotAffected(format!("{v} is newer than every branch fixed"))
        }
        _ => Applies::Affected(format!("{v}: no fix in its branch")),
    }
}

/// Debian's version order (`dpkg --compare-versions`): epoch, upstream
/// version, revision; `~` sorts before anything, even the end.
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((u, r)) => (epoch, u, r),
            None => (epoch, rest, ""),
        }
    }
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua, ub))
        .then_with(|| verrevcmp(ra, rb))
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    fn order(c: Option<u8>) -> i32 {
        match c {
            None => 0,
            Some(c) if c.is_ascii_digit() => 0,
            Some(c) if c.is_ascii_alphabetic() => i32::from(c),
            Some(b'~') => -1,
            Some(c) => i32::from(c) + 256,
        }
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let at = |s: &[u8], k: usize| s.get(k).copied();
    while i < a.len() || j < b.len() {
        while at(a, i).is_some_and(|c| !c.is_ascii_digit())
            || at(b, j).is_some_and(|c| !c.is_ascii_digit())
        {
            let (ac, bc) = (order(at(a, i)), order(at(b, j)));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while at(a, i) == Some(b'0') {
            i += 1;
        }
        while at(b, j) == Some(b'0') {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while at(a, i).is_some_and(|c| c.is_ascii_digit())
            && at(b, j).is_some_and(|c| c.is_ascii_digit())
        {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if at(a, i).is_some_and(|c| c.is_ascii_digit()) {
            return Ordering::Greater;
        }
        if at(b, j).is_some_and(|c| c.is_ascii_digit()) {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

// ---- the lifecycle -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Proving itself: what it would deny is reported, nothing is denied.
    Audit,
    Enforce,
    /// Its audit time is over and it would have denied something outside
    /// the allow rules: it stays in audit until the operator decides.
    Held,
    /// Not applied: expired, disabled here, not for this kernel, or the
    /// kernel is fixed.
    Off,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Audit => "audit",
            Mode::Enforce => "enforcing",
            Mode::Held => "held in audit",
            Mode::Off => "off",
        }
    }
}

/// What a host remembers of a shield.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    /// The shield file this record is about; a new version starts over.
    pub sha256: String,
    /// When it first applied here (its audit time counts from then).
    pub first_active: Option<u64>,
    /// Operations it would have denied while in audit, outside the allow
    /// rules.
    pub would_deny: u64,
    pub programs: BTreeSet<String>,
    pub mode: Option<Mode>,
    pub since: Option<u64>,
}

impl Runtime {
    pub fn record_would_deny(&mut self, program: String) {
        self.would_deny += 1;
        if self.programs.len() < MAX_PROGRAMS {
            self.programs.insert(program);
        }
    }
}

/// What a shield does here now, and why.
pub fn evaluate(
    s: &Shield,
    applies: &Applies,
    settings: &ShieldSettings,
    history: Option<&History>,
    rt: &mut Runtime,
    now: u64,
) -> (Mode, String) {
    if now >= s.expires {
        return (Mode::Off, "expired".into());
    }
    if settings.disabled.contains(&s.id) {
        return (
            Mode::Off,
            "disabled in this host's policy ([shields] disabled)".into(),
        );
    }
    match applies {
        Applies::NotHere => return (Mode::Off, "not for this host's kernel".into()),
        Applies::NotAffected(why) => return (Mode::Off, format!("retired: {why}")),
        Applies::Affected(_) => {}
    }
    let first = *rt.first_active.get_or_insert(now);
    if settings.enforce.contains(&s.id) {
        return (
            Mode::Enforce,
            "enforced by this host's policy ([shields] enforce)".into(),
        );
    }
    if settings.audit_only {
        return (
            Mode::Audit,
            "audit only on this host ([shields] mode = \"audit\")".into(),
        );
    }
    if rt.mode == Some(Mode::Enforce) {
        return (Mode::Enforce, "enforcing".into());
    }
    // A host whose learning saw nothing outside the allow rules use what
    // the shield cuts has nothing for an audit to find.
    if rt.would_deny == 0
        && rt.mode != Some(Mode::Held)
        && let Some(h) = history
        && h.learned >= CLEAN_HISTORY
        && h.users.is_empty()
    {
        return (
            Mode::Enforce,
            format!(
                "enforcing at once: in {} of learning nothing outside the allow rules used what \
                 it cuts",
                crate::learn::names::span(h.learned)
            ),
        );
    }
    let until = first.saturating_add(s.audit_secs);
    if now < until {
        return (
            Mode::Audit,
            format!("in audit until {}", speculor_shield::time::format(until)),
        );
    }
    if rt.would_deny == 0 {
        (
            Mode::Enforce,
            "enforcing: nothing outside the allow rules would have been denied while it was in audit"
                .into(),
        )
    } else {
        (
            Mode::Held,
            format!(
                "held in audit: it would have denied {} operation(s) by {}; review them, allow what \
                 this host relies on, then enforce it with [shields] enforce = [\"{}\"]",
                rt.would_deny,
                rt.programs.iter().cloned().collect::<Vec<_>>().join(", "),
                s.id
            ),
        )
    }
}

// ---- the store ---------------------------------------------------------------

/// A shield from the stored bundle.
#[derive(Debug, Clone)]
pub struct Stored {
    pub sha256: String,
    pub shield: Shield,
}

#[derive(Debug, Clone, Default)]
pub struct Loaded {
    pub feed_version: u64,
    pub shields: Vec<Stored>,
    /// Withdrawn shields and why.
    pub withdrawn: Vec<(String, Option<String>)>,
    /// What held but could not be checked, and what is stale.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Imported {
    pub feed_version: u64,
    pub active: Vec<String>,
    pub withdrawn: Vec<String>,
    pub notes: Vec<String>,
}

/// The host's copy of the last bundle accepted, with what it remembers.
#[derive(Debug, Clone)]
pub struct Store {
    pub dir: PathBuf,
}

pub fn load_anchor(path: &Path) -> Result<Envelope, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn bundle(&self) -> PathBuf {
        self.dir.join("bundle")
    }

    fn trust_path(&self) -> PathBuf {
        self.dir.join("trust.json")
    }

    fn runtime_path(&self) -> PathBuf {
        self.dir.join("runtime.json")
    }

    pub fn trust(&self) -> Result<State, String> {
        match std::fs::read(self.trust_path()) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| format!("{}: {e}", self.trust_path().display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(format!("{}: {e}", self.trust_path().display())),
        }
    }

    pub fn runtime(&self) -> BTreeMap<String, Runtime> {
        std::fs::read(self.runtime_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save_runtime(&self, rt: &BTreeMap<String, Runtime>) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        write_private(
            &self.runtime_path(),
            &serde_json::to_vec_pretty(rt).map_err(|e| e.to_string())?,
        )
    }

    /// Verifies the bundle in `src` against `anchor` and what this host
    /// accepted before, checks every active shield parses, and makes it the
    /// stored bundle. Nothing changes if anything fails.
    pub fn import(&self, anchor: &Envelope, src: &Path, now: u64) -> Result<Imported, String> {
        let state = self.trust()?;
        let (v, new_state) = trust::verify(anchor, &state, src, now).map_err(|e| e.to_string())?;
        let mut active = Vec::new();
        for e in v.active() {
            let bytes = v.shield(e).map_err(|e| e.to_string())?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("shield {}: not UTF-8", e.name))?;
            let s = parse(&text).map_err(|err| format!("shield {}: {err}", e.name))?;
            if s.id != e.name {
                return Err(format!("shield {}: its id says {}", e.name, s.id));
            }
            active.push((e.name.clone(), text));
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let fresh = self.dir.join("bundle.new");
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(fresh.join("shields")).map_err(|e| e.to_string())?;
        for name in ["timestamp.json", "feed.json"] {
            std::fs::copy(src.join(name), fresh.join(name)).map_err(|e| format!("{name}: {e}"))?;
        }
        for (name, text) in &active {
            std::fs::write(fresh.join("shields").join(name), text).map_err(|e| e.to_string())?;
        }
        let old = self.dir.join("bundle.old");
        let _ = std::fs::remove_dir_all(&old);
        if self.bundle().exists() {
            std::fs::rename(self.bundle(), &old).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&fresh, self.bundle()).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(&old);
        write_private(
            &self.trust_path(),
            &serde_json::to_vec_pretty(&new_state).map_err(|e| e.to_string())?,
        )?;
        Ok(Imported {
            feed_version: v.feed.version,
            active: active.into_iter().map(|(n, _)| n).collect(),
            withdrawn: v.withdrawn().map(|e| e.name.clone()).collect(),
            notes: v.notes,
        })
    }

    /// The stored bundle's shields, checked again; what expired since it
    /// was imported is noted, not refused.
    pub fn load(&self, anchor: &Envelope, now: u64) -> Result<Loaded, String> {
        if !self.bundle().join("feed.json").exists() {
            return Ok(Loaded::default());
        }
        let state = self.trust()?;
        let (v, _) =
            trust::verify_stored(anchor, &state, &self.bundle(), now).map_err(|e| e.to_string())?;
        let mut shields = Vec::new();
        for e in v.active() {
            let bytes = v.shield(e).map_err(|e| e.to_string())?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("shield {}: not UTF-8", e.name))?;
            shields.push(Stored {
                sha256: e.sha256.clone(),
                shield: parse(&text).map_err(|err| format!("shield {}: {err}", e.name))?,
            });
        }
        Ok(Loaded {
            feed_version: v.feed.version,
            shields,
            withdrawn: v
                .withdrawn()
                .map(|e| (e.name.clone(), e.reason.clone()))
                .collect(),
            notes: v.notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COPY_FAIL: &str = r#"
id = "SPEC-2026-0001"
kind = "flaw"
title = "AF_ALG page-cache write (Copy Fail)"
threat = ["CVE-2026-31431"]
severity = "exploited"
expires = "2027-06-01T00:00:00Z"

[applies]
kernel = [
  { distro = "ubuntu", release = "24.04", fixed = "6.8.0-152.162" },
  { upstream = true, introduced = "4.14", fixed = ["6.12.58", "6.17.8"] },
]

[cut]
blocked_modules = ["algif_aead"]

[fallback]
when_loaded = ["algif_aead"]
socket_families = [38]

[[allow_hint]]
name = "iwd"
unit = "iwd.service"
exe = ["/usr/lib/iwd/iwd", "/usr/libexec/iwd"]

[[allow_hint]]
name = "cryptsetup"
euid = 0
exe = ["/usr/sbin/cryptsetup"]
"#;

    #[test]
    fn parses_a_shield_and_refuses_what_it_must_not_carry() {
        let s = parse(COPY_FAIL).unwrap();
        assert_eq!(s.id, "SPEC-2026-0001");
        assert_eq!(s.cut.blocked_modules, vec!["algif_aead".to_string()]);
        assert!(
            s.cut.socket_families.resolve().is_empty(),
            "the narrow cut alone"
        );
        let fb = s.fallback.as_ref().unwrap();
        assert_eq!(fb.when_loaded, vec!["algif_aead".to_string()]);
        assert_eq!(fb.cut.socket_families.resolve(), vec![38]);
        assert_eq!(s.allow_hint.len(), 2);
        assert_eq!(s.audit_secs, 72 * 3600);
        for (bad, why) in [
            (
                COPY_FAIL.replace("socket_families = [38]", "socket_families = \"rare\""),
                "socket_families",
            ),
            (
                COPY_FAIL.replace("socket_families = [38]", "executor = true"),
                "executor",
            ),
            (
                COPY_FAIL.replace("blocked_modules = [\"algif_aead\"]", ""),
                "cuts nothing",
            ),
            (
                COPY_FAIL.replace("when_loaded = [\"algif_aead\"]\n", ""),
                "when_loaded",
            ),
            (COPY_FAIL.replace("euid = 0\n", ""), "unit or an euid"),
            (
                COPY_FAIL.replace("fixed = \"6.8.0-152.162\"", "fixed = [\"a\", \"b\"]"),
                "[applies]",
            ),
            (
                COPY_FAIL.replace("id = \"SPEC-2026-0001\"", "id = \"../x\""),
                "id",
            ),
        ] {
            let err = parse(&bad).unwrap_err();
            assert!(err.contains(why), "{why}: {err}");
        }
    }

    #[test]
    fn class_and_flaw_shields_carry_what_their_kind_needs() {
        let class = r#"
id = "SPEC-C-0001"
kind = "class"
title = "Traffic control configuration inside user namespaces"
rationale = "net/sched: 21 flaws exploited since 2024 (kernelCTF), 23 fuzzing bugs in 3 years"
expires = "2027-06-01T00:00:00Z"
[applies]
all = true
[cut]
userns_inside = ["net-sched"]
"#;
        let s = parse(class).unwrap();
        assert_eq!(s.kind, Kind::Class);
        assert_eq!(
            s.applies_to(&KernelFacts::default()),
            Applies::Affected("for every kernel".into())
        );
        for (bad, why) in [
            (class.replace("rationale = ", "#"), "rationale"),
            (
                class.replace(
                    "all = true",
                    "all = true\nkernel = [ { upstream = true, fixed = [\"6.1.1\"] } ]",
                ),
                "not both",
            ),
            (class.replace("all = true", ""), "names no kernel"),
            (
                class.replace(
                    "kind = \"class\"",
                    "kind = \"flaw\"\nthreat = [\"CVE-1\"]\nseverity = \"disclosed\"",
                ),
                "not all = true",
            ),
            (
                COPY_FAIL.replace("threat = [\"CVE-2026-31431\"]\n", ""),
                "threat and severity",
            ),
            (COPY_FAIL.replace("kind = \"flaw\"\n", ""), "kind"),
        ] {
            let err = parse(&bad).unwrap_err();
            assert!(err.contains(why), "{why}: {err}");
        }
    }

    #[test]
    fn a_hint_is_for_the_cuts_it_names_only() {
        let text = r#"
id = "c2"
kind = "class"
title = "t"
rationale = "r"
expires = "2027-11-30T00:00:00Z"
[applies]
all = true
[cut]
socket_protocols = ["sctp", "dccp"]
tty_ldisc = true
[[allow_hint]]
name = "ldattach"
euid = 0
exe = ["/usr/sbin/ldattach"]
cuts = ["tty_ldisc"]
"#;
        let s = parse(text).unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/sbin")).unwrap();
        std::fs::write(root.path().join("usr/sbin/ldattach"), "").unwrap();
        let rules = hint_rules(&s, &s.cut, &ShieldSettings::default(), root.path());
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].1.hook, Hook::FileIoctl);
        // Without `cuts`, every operation of the shield (as before).
        let all = parse(&text.replace("cuts = [\"tty_ldisc\"]\n", "")).unwrap();
        assert_eq!(
            hint_rules(&all, &all.cut, &ShieldSettings::default(), root.path()).len(),
            5
        );
        for (bad, why) in [
            (
                text.replace("cuts = [\"tty_ldisc\"]", "cuts = [\"ldisc\"]"),
                "names [cut] entries",
            ),
            (
                text.replace("cuts = [\"tty_ldisc\"]", "cuts = [\"socket_options\"]"),
                "cuts nothing under socket_options",
            ),
        ] {
            let err = parse(&bad).unwrap_err();
            assert!(err.contains(why), "{why}: {err}");
        }
    }

    #[test]
    fn transport_cuts_are_used_covered_and_hinted() {
        let mut shield = Cut::none();
        shield.socket_protocols = vec![policy::SocketProtocol::Sctp];
        let op = Operation {
            hook: Hook::SocketCreate,
            family: Some(10),
            protocol: Some(132),
            module: None,
            in_userns: false,
        };
        assert!(uses(&shield, &op));
        assert!(!uses(&Cut::none(), &op));
        let mut pol = Cut::none();
        assert!(!covered_by(&pol, &shield));
        pol.socket_protocols = vec![policy::SocketProtocol::Sctp, policy::SocketProtocol::Dccp];
        assert!(covered_by(&pol, &shield));
    }

    #[test]
    fn a_policy_that_already_cuts_covers_the_shield() {
        let s = parse(COPY_FAIL).unwrap();
        let both = union(&s.cut, &s.fallback.as_ref().unwrap().cut);
        let mut policy = Cut::none();
        assert!(!covered_by(&policy, &both));
        policy.socket_families = Families::Rare;
        assert!(
            !covered_by(&policy, &both),
            "AF_ALG cut, but not the module block"
        );
        policy.blocked_modules = vec!["algif-aead".into()];
        assert!(covered_by(&policy, &both));
        let net_sched = parse(
            r#"
id = "c"
kind = "class"
title = "t"
rationale = "r"
expires = "2027-06-01T00:00:00Z"
[applies]
all = true
[cut]
userns_inside = ["net-sched", "fs-ext4"]
"#,
        )
        .unwrap();
        let mut p = Cut::none();
        p.userns_inside = crate::policy::default_userns_inside();
        assert!(
            covered_by(&p, &net_sched.cut),
            "net-sched and host-only filesystems are defaults"
        );
        p.userns_inside.retain(|o| *o != UsernsOp::NetSched);
        assert!(
            !covered_by(&p, &net_sched.cut),
            "an older policy, from before net-sched"
        );
    }

    #[test]
    fn debian_version_order() {
        use Ordering::*;
        for (a, b, want) in [
            ("6.8.0-151.161", "6.8.0-152.162", Less),
            ("6.8.0-152.162", "6.8.0-152.162", Equal),
            ("6.8.0-160.1", "6.8.0-152.162", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1:0.9", "2.0", Greater),
            ("6.1.119-1", "6.1.119-1+deb12u1", Less),
            ("6.1.10-1", "6.1.9-1", Greater),
            ("1.0a", "1.0", Greater),
        ] {
            assert_eq!(dpkg_cmp(a, b), want, "{a} vs {b}");
        }
    }

    fn facts(distro: &str, release: &str, package: Option<&str>, upstream: &str) -> KernelFacts {
        KernelFacts {
            distro: distro.into(),
            release: release.into(),
            package: package.map(str::to_string),
            source: None,
            upstream: Some(upstream.into()),
        }
    }

    #[test]
    fn each_kernel_package_has_its_own_line() {
        let s = parse(&COPY_FAIL.replace(
            "  { distro = \"ubuntu\", release = \"24.04\", fixed = \"6.8.0-152.162\" },",
            "  { distro = \"ubuntu\", release = \"24.04\", fixed = \"6.8.0-117.117\" },\n  \
             { distro = \"ubuntu\", release = \"24.04\", package = \"linux-aws\", fixed = \"6.8.0-1055.58\" },\n  \
             { distro = \"ubuntu\", release = \"26.04\", fixed = \"0\" },\n  \
             { distro = \"ubuntu\", release = \"18.04\", package = \"linux-azure\", fixed = \"none\" },",
        ))
        .unwrap();
        let mut aws = facts("ubuntu", "24.04", Some("6.8.0-1024.26"), "6.8.12");
        aws.source = Some("linux-aws".into());
        assert!(
            matches!(applies(&s.kernel, &aws), Applies::Affected(_)),
            "aws numbers its own kernels"
        );
        let generic = facts("ubuntu", "24.04", Some("6.8.0-151.161"), "6.8.12");
        assert!(
            matches!(applies(&s.kernel, &generic), Applies::NotAffected(_)),
            "the VPS kernel"
        );
        assert!(matches!(
            applies(
                &s.kernel,
                &facts("ubuntu", "26.04", Some("7.0.0-13.13"), "7.0.0")
            ),
            Applies::NotAffected(_)
        ));
        let mut old = facts("ubuntu", "18.04", Some("4.15.0-1.1"), "4.15.0");
        old.source = Some("linux-azure".into());
        assert!(
            matches!(applies(&s.kernel, &old), Applies::Affected(w) if w.contains("no fixed kernel"))
        );
    }

    #[test]
    fn the_kernel_package_comes_from_dpkg() {
        let db = "Package: linux-image-6.8.0-151-generic\nStatus: install ok installed\nSource: linux-signed (6.8.0-151.161)\nVersion: 6.8.0-151.161\n\n\
                  Package: linux-image-6.8.0-1024-aws\nStatus: deinstall ok config-files\nSource: linux-signed-aws\nVersion: 6.8.0-1024.26\n";
        assert_eq!(
            dpkg_kernel(db, "6.8.0-151-generic"),
            Some(("linux".into(), "6.8.0-151.161".into()))
        );
        assert_eq!(dpkg_kernel(db, "6.8.0-1024-aws"), None, "not installed");
        let hwe = "Package: linux-image-6.8.0-51-generic\nStatus: install ok installed\nSource: linux-signed-hwe-6.8\nVersion: 6.8.0-51.52~22.04.1\n";
        assert_eq!(
            dpkg_kernel(hwe, "6.8.0-51-generic").unwrap().0,
            "linux-hwe-6.8"
        );
        let debian = "Package: linux-image-6.1.0-28-amd64\nStatus: install ok installed\nSource: linux-signed-amd64 (6.1.119+1)\nVersion: 6.1.119-1\n";
        assert_eq!(
            dpkg_kernel(debian, "6.1.0-28-amd64"),
            Some(("linux".into(), "6.1.119-1".into()))
        );
    }

    #[test]
    fn which_kernels_a_shield_is_for() {
        let s = parse(COPY_FAIL).unwrap();
        let a = |f: KernelFacts| applies(&s.kernel, &f);
        assert!(matches!(
            a(facts("ubuntu", "24.04", Some("6.8.0-151.161"), "6.8.12")),
            Applies::Affected(_)
        ));
        assert!(matches!(
            a(facts("ubuntu", "24.04", Some("6.8.0-152.162"), "6.8.12")),
            Applies::NotAffected(_)
        ));
        assert!(matches!(
            a(facts("ubuntu", "22.04", Some("5.15.0-1.1"), "6.8.12")),
            Applies::Affected(_)
        ));
        assert!(matches!(
            a(facts("arch", "", None, "6.12.57")),
            Applies::Affected(_)
        ));
        assert!(matches!(
            a(facts("arch", "", None, "6.12.58")),
            Applies::NotAffected(_)
        ));
        assert!(
            matches!(
                a(facts("arch", "", None, "6.18.1")),
                Applies::NotAffected(_)
            ),
            "newer than every fixed branch"
        );
        assert!(
            matches!(
                a(facts("arch", "", None, "4.9.300")),
                Applies::NotAffected(_)
            ),
            "before the flaw"
        );
        let only_ubuntu = parse(&COPY_FAIL.replace(
            "  { upstream = true, introduced = \"4.14\", fixed = [\"6.12.58\", \"6.17.8\"] },\n",
            "",
        ))
        .unwrap();
        assert_eq!(
            applies(
                &only_ubuntu.kernel,
                &facts("debian", "12", Some("6.1.1-1"), "6.1.1")
            ),
            Applies::NotHere
        );
    }

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (p, t) in files {
            let path = dir.path().join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, t).unwrap();
        }
        dir
    }

    #[test]
    fn facts_from_ubuntu_and_debian_files() {
        let u = tree(&[
            ("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            (
                "proc/version_signature",
                "Ubuntu 6.8.0-151.161-generic 6.8.12\n",
            ),
        ]);
        let f = KernelFacts::read(u.path());
        assert_eq!((f.distro.as_str(), f.release.as_str()), ("ubuntu", "24.04"));
        assert_eq!(f.package.as_deref(), Some("6.8.0-151.161"));
        assert_eq!(f.upstream.as_deref(), Some("6.8.12"));
        let d = tree(&[
            ("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
            (
                "proc/version",
                "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)\n",
            ),
        ]);
        let f = KernelFacts::read(d.path());
        assert_eq!(f.package.as_deref(), Some("6.1.119-1"));
        assert_eq!(f.upstream.as_deref(), Some("6.1.119"));
        let a = tree(&[
            ("proc/version", "Linux version 7.3.6-arch1-1\n"),
            ("proc/sys/kernel/osrelease", "7.3.6-arch1-1\n"),
        ]);
        assert_eq!(
            KernelFacts::read(a.path()).upstream.as_deref(),
            Some("7.3.6")
        );
    }

    #[test]
    fn the_fallback_joins_when_the_module_is_already_in_the_kernel() {
        let s = parse(COPY_FAIL).unwrap();
        let rel = "6.6.30-x";
        let idle = tree(&[
            ("proc/sys/kernel/osrelease", rel),
            ("proc/modules", "tcp_bbr 20480 0 - Live 0x0\n"),
            (
                &format!("lib/modules/{rel}/modules.builtin"),
                "kernel/crypto/sha256_generic.ko\n",
            ),
        ]);
        let mods = Modules::read(idle.path());
        let (cut, fb) = cut_in_force(&s, &mods, idle.path());
        assert_eq!(fb, None);
        assert!(cut.socket_families.resolve().is_empty());
        let loaded = tree(&[
            ("proc/sys/kernel/osrelease", rel),
            ("proc/modules", "algif_aead 16384 0 - Live 0x0\n"),
        ]);
        let (cut, fb) = cut_in_force(&s, &Modules::read(loaded.path()), loaded.path());
        assert_eq!(fb.as_deref(), Some("algif_aead"));
        assert_eq!(cut.socket_families.resolve(), vec![38]);
        assert_eq!(cut.blocked_modules, vec!["algif_aead".to_string()]);
        let builtin = tree(&[
            ("proc/sys/kernel/osrelease", rel),
            ("proc/modules", ""),
            (
                &format!("lib/modules/{rel}/modules.builtin"),
                "kernel/crypto/algif_aead.ko\n",
            ),
        ]);
        assert!(
            cut_in_force(&s, &Modules::read(builtin.path()), builtin.path())
                .1
                .is_some(),
            "built in"
        );
    }

    #[test]
    fn hints_become_rules_where_the_program_exists_unless_refused() {
        let s = parse(COPY_FAIL).unwrap();
        let fallback_cut = union(&s.cut, &s.fallback.as_ref().unwrap().cut);
        let host = tree(&[("usr/lib/iwd/iwd", "")]);
        let none = ShieldSettings::default();
        let rules = hint_rules(&s, &fallback_cut, &none, host.path());
        assert_eq!(rules.len(), 1, "iwd exists, cryptsetup does not: {rules:?}");
        let (name, spec) = &rules[0];
        assert_eq!(name, "iwd");
        assert_eq!((spec.hook, spec.family), (Hook::SocketCreate, Some(38)));
        assert_eq!(spec.service, Some(Service::Unit("iwd.service".into())));
        assert!(
            hint_rules(&s, &s.cut, &none, host.path()).is_empty(),
            "a module block takes no allow rule"
        );
        let refused = ShieldSettings {
            refuse_hints: vec!["SPEC-2026-0001:iwd".into()],
            ..ShieldSettings::default()
        };
        assert!(hint_rules(&s, &fallback_cut, &refused, host.path()).is_empty());
    }

    #[test]
    fn learned_operations_that_use_a_cut() {
        let s = parse(COPY_FAIL).unwrap();
        let op = |hook, family, module: Option<&str>| Operation {
            hook,
            family,
            protocol: None,
            module: module.map(str::to_string),
            in_userns: false,
        };
        assert!(uses(
            &s.cut,
            &op(Hook::KernelModuleRequest, None, Some("algif-aead"))
        ));
        assert!(uses(
            &s.cut,
            &op(Hook::KernelReadFile, None, Some("algif_aead"))
        ));
        assert!(
            !uses(&s.cut, &op(Hook::SocketCreate, Some(38), None)),
            "AF_ALG only with the fallback"
        );
        let both = union(&s.cut, &s.fallback.as_ref().unwrap().cut);
        assert!(uses(&both, &op(Hook::SocketCreate, Some(38), None)));
        assert!(!uses(&both, &op(Hook::SocketCreate, Some(30), None)));
    }

    #[test]
    fn lifecycle_audit_then_enforce_or_held_and_p2() {
        let mut s = parse(COPY_FAIL).unwrap();
        s.audit_secs = 100;
        let hit = Applies::Affected("x".into());
        let none = ShieldSettings::default();
        let mut rt = Runtime::default();
        assert_eq!(
            evaluate(&s, &hit, &none, None, &mut rt, 1000).0,
            Mode::Audit
        );
        assert_eq!(rt.first_active, Some(1000));
        assert_eq!(
            evaluate(&s, &hit, &none, None, &mut rt, 1099).0,
            Mode::Audit
        );
        assert_eq!(
            evaluate(&s, &hit, &none, None, &mut rt, 1100).0,
            Mode::Enforce,
            "nothing would have broken"
        );
        let mut rt = Runtime::default();
        evaluate(&s, &hit, &none, None, &mut rt, 1000);
        rt.record_would_deny("/usr/sbin/iwd".into());
        let (mode, why) = evaluate(&s, &hit, &none, None, &mut rt, 2000);
        assert_eq!(mode, Mode::Held);
        assert!(
            why.contains("/usr/sbin/iwd") && why.contains("[shields] enforce"),
            "{why}"
        );
        let forced = ShieldSettings {
            enforce: vec![s.id.clone()],
            ..ShieldSettings::default()
        };
        assert_eq!(
            evaluate(&s, &hit, &forced, None, &mut rt, 2000).0,
            Mode::Enforce
        );
        let audit_only = ShieldSettings {
            audit_only: true,
            ..ShieldSettings::default()
        };
        assert_eq!(
            evaluate(&s, &hit, &audit_only, None, &mut Runtime::default(), 5000).0,
            Mode::Audit
        );
        let disabled = ShieldSettings {
            disabled: vec![s.id.clone()],
            ..ShieldSettings::default()
        };
        assert_eq!(
            evaluate(&s, &hit, &disabled, None, &mut Runtime::default(), 5000).0,
            Mode::Off
        );
        assert_eq!(
            evaluate(
                &s,
                &Applies::NotAffected("fixed".into()),
                &none,
                None,
                &mut Runtime::default(),
                5000
            )
            .0,
            Mode::Off
        );
        assert_eq!(
            evaluate(&s, &hit, &none, None, &mut Runtime::default(), s.expires).0,
            Mode::Off
        );
        // A clean, long enough history enforces at once; a short one or
        // a used surface waits for the audit.
        let clean = History {
            learned: CLEAN_HISTORY,
            users: vec![],
        };
        let (mode, why) = evaluate(&s, &hit, &none, Some(&clean), &mut Runtime::default(), 1000);
        assert_eq!(mode, Mode::Enforce);
        assert!(why.contains(""), "{why}");
        let short = History {
            learned: CLEAN_HISTORY / 2,
            users: vec![],
        };
        assert_eq!(
            evaluate(&s, &hit, &none, Some(&short), &mut Runtime::default(), 1000).0,
            Mode::Audit
        );
        let used = History {
            learned: CLEAN_HISTORY,
            users: vec!["/usr/bin/kcapi".into()],
        };
        assert_eq!(
            evaluate(&s, &hit, &none, Some(&used), &mut Runtime::default(), 1000).0,
            Mode::Audit
        );
    }
}
