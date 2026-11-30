//! Shields on the host (ADR 0010, D26): their format, which kernels they
//! are for, their lifecycle, and the store a verified bundle is imported
//! into.
//!
//! A shield answers one threat with a cut in the policy's vocabulary, for
//! the kernels its `[applies]` names (from distribution trackers), until the
//! running kernel is fixed or it expires. On a host it arrives in audit;
//! after its audit time it enforces by itself if nothing outside the allow
//! rules would have been denied, otherwise it is held in audit and says
//! what it would break. The operator can disable a shield, enforce a held
//! one, or keep all of them in audit (`[shields]` in the policy).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use speculor_shield::envelope::Envelope;
use speculor_shield::trust::{self, State};

use crate::policy::{self, Cut, ShieldSettings};

/// Where imported shields live.
pub const DEFAULT_STORE: &str = "/var/lib/speculor/shields";
/// The root of trust the package installs (until the key ceremony, none).
pub const DEFAULT_ANCHOR: &str = "/usr/share/speculor/root.json";

/// Programs remembered per shield as what it would have denied.
const MAX_PROGRAMS: usize = 16;

// ---- the format -------------------------------------------------------------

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
    title: String,
    #[serde(default)]
    threat: Vec<String>,
    #[serde(default)]
    advisory: Option<String>,
    severity: Severity,
    /// A backstop: the shield stops applying then, fixed or not.
    expires: String,
    applies: AppliesEntry,
    cut: toml::Table,
    #[serde(default)]
    allow_hint: AllowHint,
    #[serde(default)]
    rollout: Rollout,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppliesEntry {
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowHint {
    #[serde(default)]
    programs: Vec<String>,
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
    pub title: String,
    pub threat: Vec<String>,
    pub advisory: Option<String>,
    pub severity: Severity,
    /// Unix seconds.
    pub expires: u64,
    pub kernel: Vec<KernelLine>,
    pub cut: Cut,
    /// Programs known to use what it cuts, for the operator.
    pub allow_hint: Vec<String>,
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
    if f.applies.kernel.is_empty() {
        return Err(format!("{}: [applies] names no kernel", f.id));
    }
    for l in &f.applies.kernel {
        let ok = match (&l.distro, &l.release, l.upstream) {
            (Some(d), Some(r), false) => {
                !d.is_empty() && !r.is_empty() && matches!(&l.fixed, Fixed::One(v) if !v.is_empty())
            }
            (None, None, true) => {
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
    Ok(Shield {
        id: f.id,
        title: f.title,
        threat: f.threat,
        advisory: f.advisory,
        severity: f.severity,
        expires,
        kernel: f.applies.kernel,
        cut,
        allow_hint: f.allow_hint.programs,
        audit_secs: (f.rollout.audit_hours * 3600.0) as u64,
    })
}

// ---- which kernels ------------------------------------------------------------

/// What decides whether a shield is for this host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KernelFacts {
    /// `ID` in os-release.
    pub distro: String,
    /// `VERSION_ID` in os-release.
    pub release: String,
    /// The running kernel's package version, where the distribution says
    /// it (Ubuntu: /proc/version_signature; Debian: /proc/version).
    pub package: Option<String>,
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
            upstream: None,
        };
        // "Ubuntu 6.8.0-151.161-generic 6.8.12"
        if let Some(sig) = read("proc/version_signature") {
            let mut words = sig.split_whitespace().skip(1);
            if let (Some(pkg), Some(up)) = (words.next(), words.next()) {
                let pkg = match pkg.rsplit_once('-') {
                    Some((p, flavour)) if flavour.chars().all(|c| c.is_ascii_alphabetic()) => p,
                    _ => pkg,
                };
                f.package = Some(pkg.to_string());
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

/// A line for this distribution release decides; otherwise the upstream
/// line; otherwise the shield is not for this host.
pub fn applies(lines: &[KernelLine], f: &KernelFacts) -> Applies {
    for l in lines {
        if l.distro.as_deref() == Some(&f.distro) && l.release.as_deref() == Some(&f.release) {
            let fixed = l.fixed.list()[0];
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

    fn bundle(&self) -> PathBuf {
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
    /// was imported is noted, not refused (D25f).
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
socket_families = [38]
blocked_modules = ["algif_aead"]

[allow_hint]
programs = ["iwd", "cryptsetup"]
"#;

    #[test]
    fn parses_a_shield_and_refuses_what_it_must_not_carry() {
        let s = parse(COPY_FAIL).unwrap();
        assert_eq!(s.id, "SPEC-2026-0001");
        assert_eq!(s.cut.socket_families.resolve(), vec![38]);
        assert_eq!(s.cut.blocked_modules, vec!["algif_aead".to_string()]);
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
                COPY_FAIL.replace(
                    "socket_families = [38]\nblocked_modules = [\"algif_aead\"]",
                    "",
                ),
                "cuts nothing",
            ),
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
            upstream: Some(upstream.into()),
        }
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
        // Another release falls to the upstream line: 6.8 has no fix there.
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

    #[test]
    fn facts_from_ubuntu_and_debian_files() {
        let dir = tempfile::tempdir().unwrap();
        let w = |p: &str, t: &str| {
            let path = dir.path().join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, t).unwrap();
        };
        w("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        w(
            "proc/version_signature",
            "Ubuntu 6.8.0-151.161-generic 6.8.12\n",
        );
        let f = KernelFacts::read(dir.path());
        assert_eq!((f.distro.as_str(), f.release.as_str()), ("ubuntu", "24.04"));
        assert_eq!(f.package.as_deref(), Some("6.8.0-151.161"));
        assert_eq!(f.upstream.as_deref(), Some("6.8.12"));
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::create_dir_all(d.path().join("proc/sys/kernel")).unwrap();
        std::fs::write(
            d.path().join("etc/os-release"),
            "ID=debian\nVERSION_ID=\"12\"\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("proc/version"),
            "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)\n",
        )
        .unwrap();
        let f = KernelFacts::read(d.path());
        assert_eq!(f.package.as_deref(), Some("6.1.119-1"));
        assert_eq!(f.upstream.as_deref(), Some("6.1.119"));
        std::fs::write(
            d.path().join("proc/version"),
            "Linux version 7.3.6-arch1-1\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("proc/sys/kernel/osrelease"),
            "7.3.6-arch1-1\n",
        )
        .unwrap();
        assert_eq!(
            KernelFacts::read(d.path()).upstream.as_deref(),
            Some("7.3.6")
        );
    }

    #[test]
    fn lifecycle_audit_then_enforce_or_held() {
        let mut s = parse(COPY_FAIL).unwrap();
        s.audit_secs = 100;
        let hit = Applies::Affected("x".into());
        let none = ShieldSettings::default();
        let mut rt = Runtime::default();
        assert_eq!(evaluate(&s, &hit, &none, &mut rt, 1000).0, Mode::Audit);
        assert_eq!(rt.first_active, Some(1000));
        assert_eq!(evaluate(&s, &hit, &none, &mut rt, 1099).0, Mode::Audit);
        assert_eq!(
            evaluate(&s, &hit, &none, &mut rt, 1100).0,
            Mode::Enforce,
            "nothing would have broken"
        );
        // Would have denied something: held, says what, until enforced by hand.
        let mut rt = Runtime::default();
        evaluate(&s, &hit, &none, &mut rt, 1000);
        rt.record_would_deny("/usr/sbin/iwd".into());
        let (mode, why) = evaluate(&s, &hit, &none, &mut rt, 2000);
        assert_eq!(mode, Mode::Held);
        assert!(
            why.contains("/usr/sbin/iwd") && why.contains("[shields] enforce"),
            "{why}"
        );
        let forced = ShieldSettings {
            enforce: vec![s.id.clone()],
            ..ShieldSettings::default()
        };
        assert_eq!(evaluate(&s, &hit, &forced, &mut rt, 2000).0, Mode::Enforce);
        let audit_only = ShieldSettings {
            audit_only: true,
            ..ShieldSettings::default()
        };
        assert_eq!(
            evaluate(&s, &hit, &audit_only, &mut Runtime::default(), 5000).0,
            Mode::Audit
        );
        let disabled = ShieldSettings {
            disabled: vec![s.id.clone()],
            ..ShieldSettings::default()
        };
        assert_eq!(
            evaluate(&s, &hit, &disabled, &mut Runtime::default(), 5000).0,
            Mode::Off
        );
        assert_eq!(
            evaluate(
                &s,
                &Applies::NotAffected("fixed".into()),
                &none,
                &mut Runtime::default(),
                5000
            )
            .0,
            Mode::Off
        );
        assert_eq!(
            evaluate(&s, &hit, &none, &mut Runtime::default(), s.expires).0,
            Mode::Off
        );
    }
}
