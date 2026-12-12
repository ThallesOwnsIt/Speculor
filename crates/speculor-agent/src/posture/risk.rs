//! Attack surfaces ranked by risk without reference to CVEs:
//! who on this host can reach each surface of the catalogue
//! (`data/surfaces.toml`), and how often its code broke under the kernel's
//! continuous fuzzer, syzbot (`data/syzbot.toml`, a dated snapshot written
//! by `scripts/syzbot-snapshot.py`; nothing is fetched at run time).
//!
//! It ranks surfaces, not flaws: few bugs found is no promise of none.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use serde::{Deserialize, Serialize};

use super::kernel::Distro;
use super::modules::{Inventory, ModuleState};
use super::surface::{Finding, Status};
use super::sysroot::SysRoot;

const CATALOGUE: &str = include_str!("../../data/surfaces.toml");
const SNAPSHOT: &str = include_str!("../../data/syzbot.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalogue {
    surface: Vec<SurfaceDef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReachDef {
    Anyone,
    Userns,
    Group,
}

/// One entry of the catalogue. The matching fields (`subsystems`,
/// `functions`, `functions_in`, `exclude`) are for the snapshot script; the
/// agent only checks them in its tests.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SurfaceDef {
    slug: String,
    title: String,
    reach: ReachDef,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    gate: Option<String>,
    #[serde(default)]
    device: Option<String>,
    #[serde(default)]
    modules: Vec<String>,
    /// The kernel loads `modules` on demand for anyone (default), or only
    /// for privileged callers.
    #[serde(default = "yes")]
    autoload: bool,
    cut: String,
    #[serde(default)]
    subsystems: Vec<String>,
    #[serde(default)]
    functions: Vec<String>,
    #[serde(default)]
    functions_in: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    note: Option<String>,
    /// Names the kernel asks modprobe for when it needs `modules`.
    #[serde(default)]
    aliases: Vec<String>,
    /// Who legitimately uses it.
    #[serde(default)]
    used_by: Option<String>,
}

/// What a module request, a module or a socket gives access to, for the
/// people reading a decision line, a hint or the candidate policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceInfo {
    pub slug: &'static str,
    pub title: &'static str,
    pub used_by: Option<&'static str>,
    /// The first module that implements it (the one to load at boot).
    pub module: Option<&'static str>,
    /// Bugs syzbot found in it within the snapshot's window, and the date
    /// the window starts.
    pub bugs: Option<(u32, &'static str)>,
}

struct Lookup {
    catalogue: Catalogue,
    snapshot: Snapshot,
}

fn lookup() -> &'static Lookup {
    static LOOKUP: std::sync::OnceLock<Lookup> = std::sync::OnceLock::new();
    LOOKUP.get_or_init(|| Lookup {
        catalogue: catalogue(),
        snapshot: snapshot(),
    })
}

fn surface_info(s: &'static SurfaceDef) -> SurfaceInfo {
    let snap = &lookup().snapshot;
    SurfaceInfo {
        slug: &s.slug,
        title: &s.title,
        used_by: s.used_by.as_deref(),
        module: s.modules.first().map(String::as_str),
        bugs: snap
            .surface
            .get(&s.slug)
            .map(|b| (b.window, snap.window_from.as_str())),
    }
}

/// An alias ending in `-` or `_` is a prefix; any other matches itself and
/// the names it starts, up to a `-` (`net-pf-2-proto-132` matches
/// `net-pf-2-proto-132-type-1`, `net-pf-3` does not match `net-pf-38`).
fn alias_matches(alias: &str, name: &str) -> bool {
    if alias.ends_with(['-', '_']) {
        name.starts_with(alias)
    } else {
        name.strip_prefix(alias)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    }
}

/// The surface a module request (`net-pf-2-proto-132-type-1`,
/// `tty-ldisc-13`) or a module (`algif_aead`) opens.
pub fn module_surface(name: &str) -> Option<SurfaceInfo> {
    let norm = name.replace('-', "_");
    lookup()
        .catalogue
        .surface
        .iter()
        .find(|s| {
            s.aliases.iter().any(|a| alias_matches(a, name))
                || s.modules.iter().any(|m| m.replace('-', "_") == norm)
        })
        .map(surface_info)
}

/// The surface of a socket family, or of a transport inside one.
/// A surface by its catalogue name.
pub fn surface(slug: &str) -> Option<SurfaceInfo> {
    lookup()
        .catalogue
        .surface
        .iter()
        .find(|s| s.slug == slug)
        .map(surface_info)
}

pub fn socket_surface(family: u32, protocol: Option<i32>) -> Option<SurfaceInfo> {
    protocol
        .and_then(|p| module_surface(&format!("net-pf-{family}-proto-{p}")))
        .or_else(|| module_surface(&format!("net-pf-{family}")))
}

/// Bugs syzbot found in a surface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Bugs {
    /// Reported within the window.
    pub window: u32,
    /// Still open when the snapshot was taken.
    pub open: u32,
    /// Reported at any time up to the snapshot.
    pub total: u32,
}

#[derive(Debug, Deserialize)]
struct Snapshot {
    source: String,
    taken: String,
    as_of: String,
    window_from: String,
    bugs: u32,
    surface: BTreeMap<String, Bugs>,
    #[allow(dead_code)]
    subsystem: BTreeMap<String, Bugs>,
}

/// Who can reach a surface on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// Any local user, with a plain system call.
    Anyone,
    /// Any local user, by creating a user namespace first.
    Userns,
    /// Through a user namespace, but a restriction stands in the way for
    /// most programs (Ubuntu's AppArmor rule).
    UsernsRestricted,
    /// Members of a group.
    Group(String),
    /// In the kernel, but closed on this host (a sysctl, blocked modules,
    /// user namespaces off).
    Closed,
    /// Not in this kernel.
    Absent,
    Unknown,
}

impl Reach {
    pub fn label(&self) -> String {
        match self {
            Reach::Anyone => "any user".into(),
            Reach::Userns => "via userns".into(),
            Reach::UsernsRestricted => "userns, restricted".into(),
            Reach::Group(g) => format!("group {g}"),
            Reach::Closed => "closed".into(),
            Reach::Absent => "absent".into(),
            Reach::Unknown => "unknown".into(),
        }
    }

    /// Ranking class: open to every local user first.
    fn class(&self) -> u8 {
        match self {
            Reach::Anyone | Reach::Userns => 0,
            Reach::UsernsRestricted | Reach::Group(_) => 1,
            Reach::Unknown => 2,
            Reach::Closed | Reach::Absent => 3,
        }
    }

    /// Whether every local user can get to it.
    pub fn open_to_all(&self) -> bool {
        self.class() == 0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SurfaceRisk {
    pub slug: String,
    pub title: String,
    pub reach: Reach,
    /// Facts behind `reach`: module states, the gate, the device node.
    pub evidence: Vec<String>,
    pub bugs: Bugs,
    /// The policy line that cuts it; `None`: not cuttable yet.
    pub cut: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who legitimately uses it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RiskReport {
    /// Where the bug counts come from.
    pub source: String,
    pub taken: String,
    pub window_from: String,
    pub window_to: String,
    /// Bugs in the snapshot (open and fixed).
    pub bugs: u32,
    /// Most exposed and most fuzzing bugs first.
    pub surfaces: Vec<SurfaceRisk>,
}

fn yes() -> bool {
    true
}

fn catalogue() -> Catalogue {
    toml::from_str(CATALOGUE).expect("data/surfaces.toml is checked by the tests")
}

fn snapshot() -> Snapshot {
    toml::from_str(SNAPSHOT).expect("data/syzbot.toml is checked by the tests")
}

fn finding<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
    findings.iter().find(|f| f.id == id)
}

/// perf_event_open stays open to users at any `kernel.perf_event_paranoid`
/// upstream (values above 2 act as 2, which only limits what they measure);
/// Debian's patch, carried by Ubuntu, denies it to them at 3 and above.
fn perf_gate(root: &SysRoot, evidence: &mut Vec<String>) -> Option<Reach> {
    let level = root.sysctl("kernel.perf_event_paranoid")?;
    let distro = Distro::load(root);
    let family = format!(
        "{} {}",
        distro.id.as_deref().unwrap_or(""),
        distro.id_like.as_deref().unwrap_or("")
    );
    let debian = family
        .split_whitespace()
        .any(|d| d == "debian" || d == "ubuntu");
    let closed = debian && level.parse::<i32>().is_ok_and(|l| l >= 3);
    evidence.push(format!(
        "kernel.perf_event_paranoid = {level}{}",
        if closed {
            " (this Debian-family kernel denies perf events to users)"
        } else {
            ""
        }
    ));
    closed.then_some(Reach::Closed)
}

/// Reach from the modules that implement a surface, if it names any.
fn module_reach(def: &SurfaceDef, inv: &Inventory, evidence: &mut Vec<String>) -> Option<Reach> {
    if def.modules.is_empty() {
        return None;
    }
    let states: Vec<(&str, Option<ModuleState>)> = def
        .modules
        .iter()
        .map(|m| (m.as_str(), inv.state(m)))
        .collect();
    for (m, s) in &states {
        if let Some(s) = s
            && *s != ModuleState::Absent
        {
            let only_privileged = !def.autoload && *s == ModuleState::Loadable;
            evidence.push(format!(
                "{m}: {}{}",
                s.label(),
                if only_privileged {
                    " (the kernel loads it on demand only for privileged callers)"
                } else {
                    ""
                }
            ));
        }
    }
    let reachable = |s: ModuleState| s.reachable() && (def.autoload || s != ModuleState::Loadable);
    if states.iter().any(|(_, s)| s.is_some_and(reachable)) {
        return None; // present and reachable: the reach class decides
    }
    if states.iter().any(|(_, s)| s.is_none()) {
        evidence.push("module state unknown (no module tree for this kernel)".into());
        return Some(Reach::Unknown);
    }
    if states.iter().all(|(_, s)| *s == Some(ModuleState::Absent)) {
        return Some(Reach::Absent);
    }
    Some(Reach::Closed)
}

fn assess(
    def: &SurfaceDef,
    bugs: Bugs,
    root: &SysRoot,
    inv: &Inventory,
    findings: &[Finding],
) -> SurfaceRisk {
    let mut evidence = Vec::new();
    let mut reach = module_reach(def, inv, &mut evidence);

    if reach.is_none() && def.gate.as_deref() == Some("perf_event_paranoid") {
        reach = perf_gate(root, &mut evidence);
    } else if reach.is_none()
        && let Some(id) = &def.gate
    {
        match finding(findings, id) {
            Some(f) if f.status == Status::Ok => {
                evidence.extend(f.evidence.iter().cloned());
                reach = Some(Reach::Closed);
            }
            Some(f) if f.status == Status::Partial => {
                evidence.extend(f.evidence.iter().cloned());
            }
            _ => {}
        }
    }

    let device = def.device.as_deref().map(|d| d.trim_start_matches('/'));
    let device_mode = device.and_then(|d| {
        std::fs::metadata(root.path(d))
            .ok()
            .map(|m| m.permissions().mode())
    });
    if reach.is_none() && def.reach == ReachDef::Group {
        reach = Some(match (device, device_mode) {
            (Some(d), Some(mode)) if mode & 0o006 == 0o006 => {
                evidence.push(format!(
                    "/{d} is read-write for every user ({:o})",
                    mode & 0o777
                ));
                Reach::Anyone
            }
            (Some(d), Some(mode)) => {
                evidence.push(format!("/{d} mode {:o}", mode & 0o777));
                Reach::Group(def.group.clone().unwrap_or_else(|| "?".into()))
            }
            (Some(d), None) => {
                evidence.push(format!("no /{d}"));
                Reach::Absent
            }
            (None, _) => Reach::Group(def.group.clone().unwrap_or_else(|| "?".into())),
        });
    }

    if reach.is_none() && def.reach == ReachDef::Userns {
        reach = Some(
            match finding(findings, "kernel.userns.unprivileged").map(|f| f.status) {
                Some(Status::Ok) => {
                    evidence.push("user namespaces closed to unprivileged users".into());
                    Reach::Closed
                }
                Some(Status::Partial) => {
                    evidence.push(
                        "AppArmor restricts unprivileged user namespaces (bypasses were published)"
                            .into(),
                    );
                    Reach::UsernsRestricted
                }
                _ => Reach::Userns,
            },
        );
    }

    SurfaceRisk {
        slug: def.slug.clone(),
        title: def.title.clone(),
        reach: reach.unwrap_or(Reach::Anyone),
        evidence,
        bugs,
        cut: (!def.cut.is_empty()).then(|| def.cut.clone()),
        note: def.note.clone(),
        used_by: def.used_by.clone(),
    }
}

/// The catalogue assessed on this host, ranked.
pub fn rank(root: &SysRoot, inv: &Inventory, findings: &[Finding]) -> RiskReport {
    let snap = snapshot();
    let mut surfaces: Vec<SurfaceRisk> = catalogue()
        .surface
        .iter()
        .map(|def| {
            let bugs = snap.surface.get(&def.slug).copied().unwrap_or_default();
            assess(def, bugs, root, inv, findings)
        })
        .collect();
    surfaces.sort_by(|a, b| {
        a.reach
            .class()
            .cmp(&b.reach.class())
            .then(b.bugs.window.cmp(&a.bugs.window))
            .then(b.bugs.total.cmp(&a.bugs.total))
            .then(a.slug.cmp(&b.slug))
    });
    RiskReport {
        source: format!("syzbot, upstream bugs open and fixed ({})", snap.source),
        taken: snap.taken,
        window_from: snap.window_from,
        window_to: snap.as_of,
        bugs: snap.bugs,
        surfaces,
    }
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    #[test]
    fn module_requests_modules_and_sockets_name_their_surface() {
        let slug = |n: &str| module_surface(n).map(|i| i.slug);
        assert_eq!(slug("net-pf-2-proto-132-type-1"), Some("sctp"));
        assert_eq!(slug("net-pf-10-proto-132"), Some("sctp"));
        assert_eq!(slug("net-pf-38"), Some("af_alg"));
        assert_eq!(slug("algif-aead"), Some("af_alg"));
        assert_eq!(slug("algif_aead"), Some("af_alg"), "a module name");
        assert_eq!(slug("tty-ldisc-13"), Some("ldisc"));
        assert_eq!(slug("tty-ldisc-1"), None, "N_SLIP is not catalogued");
        assert_eq!(slug("net-pf-3"), Some("hamradio"));
        assert_eq!(slug("net-pf-38x"), None);
        assert_eq!(slug("sch_netem"), Some("net_sched"));
        assert_eq!(slug("fs-overlay"), Some("overlayfs"));
        assert_eq!(slug("nonexistent-module"), None);
        let sctp = socket_surface(2, Some(132)).unwrap();
        assert_eq!(sctp.slug, "sctp");
        assert_eq!(sctp.module, Some("sctp"));
        assert!(sctp.used_by.is_some_and(|u| u.contains("telecom")));
        assert!(sctp.bugs.is_some_and(|(n, from)| n > 0 && !from.is_empty()));
        assert_eq!(socket_surface(38, None).map(|i| i.slug), Some("af_alg"));
        assert_eq!(
            socket_surface(16, Some(12)).map(|i| i.slug),
            Some("nfnetlink")
        );
        assert_eq!(
            socket_surface(2, Some(6)),
            None,
            "TCP is not a catalogued surface"
        );
    }

    #[test]
    fn every_surface_with_modules_says_who_uses_it_and_aliases_are_sane() {
        for s in &lookup().catalogue.surface {
            if !s.modules.is_empty() && !s.aliases.is_empty() {
                assert!(s.used_by.is_some(), "{}: aliases but no used_by", s.slug);
            }
            for a in &s.aliases {
                assert!(
                    !a.is_empty()
                        && a.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)),
                    "{}: alias {a:?}",
                    s.slug
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::sysroot::fake::FakeRoot;
    use std::collections::BTreeSet;

    #[test]
    fn catalogue_and_snapshot_agree() {
        let cat = catalogue();
        let snap = snapshot();
        let slugs: BTreeSet<&str> = cat.surface.iter().map(|s| s.slug.as_str()).collect();
        assert_eq!(slugs.len(), cat.surface.len(), "duplicate slugs");
        let counted: BTreeSet<&str> = snap.surface.keys().map(String::as_str).collect();
        assert_eq!(
            slugs, counted,
            "rerun scripts/syzbot-snapshot.py after editing data/surfaces.toml"
        );
        for s in &cat.surface {
            assert!(
                !s.subsystems.is_empty() || !s.functions.is_empty(),
                "{}: nothing to count bugs by",
                s.slug
            );
            for x in &s.exclude {
                assert!(
                    slugs.contains(x.as_str()),
                    "{}: exclude {x} is not a surface",
                    s.slug
                );
            }
            assert_eq!(
                s.reach == ReachDef::Group,
                s.group.is_some(),
                "{}: group",
                s.slug
            );
            if let Some(cut) = s.cut.strip_prefix("socket_protocols = [\"") {
                let op = cut.split('"').next().unwrap();
                assert!(
                    crate::policy::SocketProtocol::parse(op).is_ok(),
                    "{}: {op} is not a valid socket_protocols entry",
                    s.slug
                );
            }
            if let Some(cut) = s.cut.strip_prefix("socket_options = [\"") {
                let op = cut.split('"').next().unwrap();
                assert!(
                    crate::policy::SocketOption::parse(op).is_ok(),
                    "{}: {op} is not a valid socket_options entry",
                    s.slug
                );
            }
            if let Some(cut) = s.cut.strip_prefix("userns_inside = [\"") {
                let op = cut.split('"').next().unwrap();
                assert!(
                    crate::policy::UsernsOp::parse(op).is_ok(),
                    "{}: {op} is not a valid userns_inside entry",
                    s.slug
                );
            }
        }
        assert!(snap.bugs > 1000);
    }

    fn rel_root() -> FakeRoot {
        const REL: &str = "6.8.0-45-generic";
        FakeRoot::new()
            .file(
                &format!("lib/modules/{REL}/modules.dep"),
                "kernel/crypto/af_alg.ko.zst:\nkernel/net/tipc/tipc.ko.zst:\nkernel/net/sctp/sctp.ko.zst:\n",
            )
            .file(
                &format!("lib/modules/{REL}/modules.builtin"),
                "kernel/net/packet/af_packet.ko\n",
            )
            .file("proc/modules", "")
            .file("etc/modprobe.d/sctp.conf", "install sctp /bin/false\n")
            .file("dev/kvm", "")
    }

    fn surface<'a>(r: &'a RiskReport, slug: &str) -> &'a SurfaceRisk {
        r.surfaces.iter().find(|s| s.slug == slug).unwrap()
    }

    fn status_finding(id: &str, status: Status) -> Finding {
        Finding {
            id: id.into(),
            severity: crate::posture::surface::Severity::High,
            status,
            title: String::new(),
            evidence: vec![format!("{id} evidence")],
            why: String::new(),
            mitigations: vec![],
        }
    }

    #[test]
    fn module_tree_missing_is_unknown_unless_loaded() {
        let fake = FakeRoot::new().dir("lib/modules/7.3.5-arch1-1");
        let root = fake.root();
        let inv = Inventory::load(&root, "7.3.4-arch1-2");
        assert_eq!(
            surface(&rank(&root, &inv, &[]), "af_alg").reach,
            Reach::Unknown
        );

        let fake = fake.file(
            "proc/modules",
            "algif_aead 16384 0 - Live 0x0000000000000000\n",
        );
        let root = fake.root();
        let inv = Inventory::load(&root, "7.3.4-arch1-2");
        let r = rank(&root, &inv, &[]);
        assert_eq!(surface(&r, "af_alg").reach, Reach::Anyone);
        assert!(
            surface(&r, "af_alg")
                .evidence
                .contains(&"algif_aead: loaded".into())
        );
    }

    #[test]
    fn ktls_needs_its_module_loaded_or_built_in() {
        let rel = "6.8.0-45-generic";
        let ktls = |loaded: &str| {
            let fake = FakeRoot::new()
                .file(
                    &format!("lib/modules/{rel}/modules.dep"),
                    "kernel/net/tls/tls.ko.zst:\n",
                )
                .file("proc/modules", loaded);
            let root = fake.root();
            let inv = Inventory::load(&root, rel);
            let r = rank(&root, &inv, &[]);
            surface(&r, "ktls").clone()
        };
        let idle = ktls("");
        assert_eq!(idle.reach, Reach::Closed, "{:?}", idle.evidence);
        assert!(idle.evidence[0].contains("only for privileged callers"));
        assert_eq!(ktls("tls 155648 0 - Live 0x0\n").reach, Reach::Anyone);
    }

    #[test]
    fn perf_closes_only_on_debian_family_kernels() {
        let perf = |os: &str, level: &str| {
            let fake = FakeRoot::new()
                .file("etc/os-release", os)
                .sysctl("kernel.perf_event_paranoid", level);
            let root = fake.root();
            let inv = Inventory::load(&root, "6.8.0");
            surface(&rank(&root, &inv, &[]), "perf").reach.clone()
        };
        assert_eq!(perf("ID=ubuntu\nID_LIKE=debian\n", "4"), Reach::Closed);
        assert_eq!(
            perf("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n", "3"),
            Reach::Closed
        );
        assert_eq!(perf("ID=ubuntu\n", "2"), Reach::Anyone);
        assert_eq!(perf("ID=arch\n", "3"), Reach::Anyone);
    }

    #[test]
    fn reach_follows_modules_gates_userns_and_devices() {
        let fake = rel_root();
        let root = fake.root();
        std::fs::set_permissions(root.path("dev/kvm"), std::fs::Permissions::from_mode(0o660))
            .unwrap();
        let inv = Inventory::load(&root, "6.8.0-45-generic");
        let findings = vec![
            status_finding("kernel.io_uring", Status::Ok),
            status_finding("kernel.userns.unprivileged", Status::Exposed),
        ];
        let r = rank(&root, &inv, &findings);

        assert_eq!(surface(&r, "af_alg").reach, Reach::Anyone);
        assert!(
            surface(&r, "af_alg")
                .evidence
                .contains(&"af_alg: loadable on demand".into())
        );
        assert_eq!(surface(&r, "sctp").reach, Reach::Closed);
        assert_eq!(surface(&r, "x25").reach, Reach::Absent);
        assert_eq!(surface(&r, "io_uring").reach, Reach::Closed);
        assert_eq!(surface(&r, "packet").reach, Reach::Userns);
        assert_eq!(surface(&r, "kvm").reach, Reach::Group("kvm".into()));
        assert_eq!(
            surface(&r, "io_uring").cut.as_deref(),
            Some("io_uring = true")
        );

        // Ranked: every surface open to all before any other, most bugs first.
        let classes: Vec<u8> = r.surfaces.iter().map(|s| s.reach.class()).collect();
        assert!(classes.is_sorted(), "{classes:?}");
        let open: Vec<u32> = r
            .surfaces
            .iter()
            .filter(|s| s.reach.open_to_all())
            .map(|s| s.bugs.window)
            .collect();
        assert!(open.is_sorted_by(|a, b| a >= b), "{open:?}");

        // World-writable /dev/kvm, AppArmor's userns rule, userns off.
        std::fs::set_permissions(root.path("dev/kvm"), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        let findings = vec![status_finding(
            "kernel.userns.unprivileged",
            Status::Partial,
        )];
        let r = rank(&root, &inv, &findings);
        assert_eq!(surface(&r, "kvm").reach, Reach::Anyone);
        assert_eq!(surface(&r, "packet").reach, Reach::UsernsRestricted);
        let findings = vec![status_finding("kernel.userns.unprivileged", Status::Ok)];
        let r = rank(&root, &inv, &findings);
        assert_eq!(surface(&r, "packet").reach, Reach::Closed);
    }
}
