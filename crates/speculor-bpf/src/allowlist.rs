//! Allowlist policy (ADR 0004): rules written with paths, units and users,
//! resolved to the facts the kernel compares, and kept current.
//!
//! An [`AllowSpec`] names an executable by path and a service by unit or
//! cgroup directory. The kernel cannot use either: it compares executable
//! keys and cgroup ids. [`Resolver::resolve`] turns specs into
//! [`AllowRule`]s and must run again whenever the facts change:
//!
//! - a package upgrade installs a new inode at the path, so the key changes;
//! - a unit restart creates a new cgroup, so the id changes.
//!
//! [`crate::watch::Watcher`] on [`Resolver::watch_dirs`] says when.
//!
//! Failures close: a path that does not resolve to a trusted file, or a
//! service that is not running, yields no rule, so the operation stays
//! denied. One exception keeps upgrades from breaking running programs: an
//! old key stays allowed while a process still runs that old inode (for
//! instance a daemon not yet restarted after the upgrade), and is dropped
//! once none does. Only keys this resolver itself trusted before are kept.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::guard::{ALLOW_PER_OP, AllowRule, Hook};
use crate::identity::{self, ExeKey};

/// The service part ("where") of a spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// A systemd system unit, e.g. `iwd.service`.
    Unit(String),
    /// A cgroup directory under `/sys/fs/cgroup`.
    Cgroup(PathBuf),
}

/// An allow rule as people write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowSpec {
    pub hook: Hook,
    pub family: Option<u32>,
    /// `socket_create`: one protocol of the family; `None` = any.
    pub protocol: Option<i32>,
    pub module: Option<String>,
    pub exe: Option<PathBuf>,
    pub service: Option<Service>,
    pub euid: Option<u32>,
}

impl AllowSpec {
    /// Same checks as [`AllowRule::validate`], before anything is resolved.
    pub fn validate(&self) -> Result<(), String> {
        AllowRule {
            hook: self.hook,
            family: self.family,
            protocol: self.protocol,
            module: self.module.clone(),
            exe: None,
            cgroup_id: self.service.as_ref().map(|_| 0),
            euid: self.euid,
        }
        .validate()
    }
}

/// Result of one resolution.
#[derive(Debug, Default)]
pub struct Resolution {
    pub rules: Vec<AllowRule>,
    /// Index of the spec each rule came from, parallel to `rules`.
    pub origin: Vec<usize>,
    /// Facts that did not resolve, by spec index. Such a spec yields no rule
    /// for the missing fact.
    pub problems: Vec<(usize, String)>,
    /// Old executable keys kept because a process still runs them.
    pub retained: Vec<(usize, ExeKey)>,
}

#[derive(Debug, Default, Clone)]
struct Known {
    /// Canonical path of the executable when it last resolved.
    canonical: Option<PathBuf>,
    /// Keys this spec resolved to: the current one and old ones still running.
    keys: Vec<ExeKey>,
    /// cgroup directory the service last resolved to.
    cgroup_dir: Option<PathBuf>,
    /// While a unit is not running: its slice's cgroup directory, where its
    /// cgroup will appear when it starts (at boot, often after the agent).
    waiting_dir: Option<PathBuf>,
}

/// Turns specs into kernel rules and keeps them current.
#[derive(Debug)]
pub struct Resolver {
    specs: Vec<AllowSpec>,
    known: Vec<Known>,
}

impl Resolver {
    pub fn new(specs: Vec<AllowSpec>) -> Result<Self, String> {
        for (i, s) in specs.iter().enumerate() {
            s.validate().map_err(|e| format!("allow spec {i}: {e}"))?;
            if let Some(Service::Cgroup(dir)) = &s.service
                && !dir.is_absolute()
            {
                return Err(format!("allow spec {i}: cgroup path must be absolute"));
            }
        }
        let known = vec![Known::default(); specs.len()];
        Ok(Self { specs, known })
    }

    pub fn specs(&self) -> &[AllowSpec] {
        &self.specs
    }

    /// Resolves every spec against the system as it is now.
    pub fn resolve(&mut self) -> Resolution {
        let mut out = Resolution::default();
        for (i, spec) in self.specs.iter().enumerate() {
            let known = &mut self.known[i];
            let cgroup_id = match &spec.service {
                None => None,
                Some(service) => match resolve_service(service) {
                    Ok((dir, id)) => {
                        known.cgroup_dir = Some(dir);
                        known.waiting_dir = None;
                        Some(id)
                    }
                    Err(e) => {
                        if let Service::Unit(unit) = service {
                            known.waiting_dir = identity::unit_slice_cgroup(unit).ok();
                        }
                        out.problems.push((i, e));
                        continue;
                    }
                },
            };
            let base = AllowRule {
                hook: spec.hook,
                family: spec.family,
                protocol: spec.protocol,
                module: spec.module.clone(),
                exe: None,
                cgroup_id,
                euid: spec.euid,
            };
            let Some(path) = &spec.exe else {
                out.rules.push(base);
                out.origin.push(i);
                continue;
            };

            let mut keys = Vec::new();
            match identity::resolve_trusted(path) {
                Ok(key) => {
                    keys.push(key);
                    known.canonical = std::fs::canonicalize(path).ok();
                }
                Err(e) => out.problems.push((i, format!("{}: {e}", path.display()))),
            }
            if let Some(canonical) = &known.canonical {
                let running = running_keys(canonical);
                for old in &known.keys {
                    if !keys.contains(old) && running.contains(old) {
                        keys.push(*old);
                        out.retained.push((i, *old));
                    }
                }
            }
            known.keys.clone_from(&keys);
            for key in keys {
                out.rules.push(AllowRule {
                    exe: Some(key),
                    ..base.clone()
                });
                out.origin.push(i);
            }
        }
        // The kernel holds ALLOW_PER_OP rules per operation; keep the first
        // ones (current keys come before retained old keys) and say so.
        type Op = (Hook, Option<u32>, Option<i32>, Option<String>);
        let mut per_op: Vec<(Op, usize)> = Vec::new();
        let mut keep = Vec::with_capacity(out.rules.len());
        for r in &out.rules {
            let op: Op = (r.hook, r.family, r.protocol, r.module.clone());
            let n = match per_op.iter_mut().find(|(o, _)| *o == op) {
                Some(e) => {
                    e.1 += 1;
                    e.1
                }
                None => {
                    per_op.push((op, 1));
                    1
                }
            };
            keep.push(n <= ALLOW_PER_OP);
        }
        if keep.iter().any(|k| !k) {
            out.problems.push((
                usize::MAX,
                format!("more than {ALLOW_PER_OP} rules for one operation; the rest are dropped"),
            ));
            let mut it = keep.iter();
            out.rules.retain(|_| *it.next().unwrap_or(&false));
            let mut it = keep.iter();
            out.origin.retain(|_| *it.next().unwrap_or(&false));
        }
        out
    }

    /// Directories to watch: where the next resolution could differ.
    pub fn watch_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let mut add = |p: &Path| {
            if let Some(parent) = p.parent()
                && !dirs.iter().any(|d: &PathBuf| d == parent)
            {
                dirs.push(parent.to_path_buf());
            }
        };
        for (spec, known) in self.specs.iter().zip(&self.known) {
            if let Some(exe) = &spec.exe {
                add(exe);
            }
            if let Some(canonical) = &known.canonical {
                add(canonical);
            }
            if let Some(Service::Cgroup(dir)) = &spec.service {
                add(dir);
            }
            if let Some(dir) = &known.cgroup_dir {
                add(dir);
            }
        }
        // The slice itself: a waiting unit's cgroup is created inside it.
        for dir in self.known.iter().filter_map(|k| k.waiting_dir.as_ref()) {
            if !dirs.contains(dir) {
                dirs.push(dir.clone());
            }
        }
        dirs
    }
}

fn resolve_service(service: &Service) -> Result<(PathBuf, u64), String> {
    let dir = match service {
        Service::Unit(unit) => identity::unit_cgroup(unit).map_err(|e| format!("{unit}: {e}"))?,
        Service::Cgroup(dir) => dir.clone(),
    };
    let id = identity::trusted_cgroup_id(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok((dir, id))
}

/// Keys of the files that running processes execute from `canonical`, or
/// from what was at `canonical` before it was replaced (`" (deleted)"`).
/// Only those processes are opened, so a process running from a slow or
/// hostile filesystem (FUSE) elsewhere cannot stall the resolver.
fn running_keys(canonical: &Path) -> Vec<ExeKey> {
    let mut deleted = canonical.as_os_str().to_os_string();
    deleted.push(" (deleted)");
    let mut keys = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return keys;
    };
    for entry in procs.filter_map(Result::ok) {
        let name = entry.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let exe = entry.path().join("exe");
        let Ok(link) = std::fs::read_link(&exe) else {
            continue;
        };
        if link.as_os_str() != canonical.as_os_str() && link.as_os_str() != deleted {
            continue;
        }
        if let Ok(key) = File::open(&exe)
            .map_err(identity::KeyError::from)
            .and_then(|f| identity::key_of_open(&f))
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::AF_ALG;

    fn spec() -> AllowSpec {
        AllowSpec {
            hook: Hook::SocketCreate,
            family: Some(AF_ALG),
            protocol: None,
            module: None,
            exe: None,
            service: None,
            euid: None,
        }
    }

    #[test]
    fn specs_follow_adr_0004() {
        let exe_only = AllowSpec {
            exe: Some("/usr/bin/env".into()),
            ..spec()
        };
        assert!(Resolver::new(vec![exe_only.clone()]).is_err());
        let with_unit = AllowSpec {
            service: Some(Service::Unit("iwd.service".into())),
            ..exe_only
        };
        assert!(Resolver::new(vec![with_unit]).is_ok());
        let relative = AllowSpec {
            service: Some(Service::Cgroup("system.slice/x".into())),
            ..spec()
        };
        assert!(Resolver::new(vec![relative]).is_err());
    }

    #[test]
    fn user_only_specs_resolve_without_a_key() {
        let mut r = Resolver::new(vec![AllowSpec {
            euid: Some(1000),
            ..spec()
        }])
        .unwrap();
        let res = r.resolve();
        assert!(res.problems.is_empty(), "{:?}", res.problems);
        assert_eq!(res.rules.len(), 1);
        assert_eq!(res.rules[0].euid, Some(1000));
        assert_eq!(res.rules[0].exe, None);
    }

    #[test]
    fn unresolvable_paths_fail_closed() {
        let mut r = Resolver::new(vec![AllowSpec {
            exe: Some("/nonexistent/speculor-tool".into()),
            euid: Some(1000),
            ..spec()
        }])
        .unwrap();
        let res = r.resolve();
        assert!(res.rules.is_empty());
        assert_eq!(res.problems.len(), 1);
        assert!(r.watch_dirs().contains(&PathBuf::from("/nonexistent")));
    }

    #[test]
    fn services_that_are_not_running_fail_closed() {
        let mut r = Resolver::new(vec![AllowSpec {
            service: Some(Service::Unit("speculor-no-such-unit-xyz.service".into())),
            ..spec()
        }])
        .unwrap();
        let res = r.resolve();
        assert!(res.rules.is_empty());
        assert_eq!(res.problems.len(), 1);
    }

    #[test]
    fn units_not_running_are_awaited_in_their_slice() {
        // Every systemd host runs the journal in system.slice.
        let Ok(slice) = identity::unit_slice_cgroup("systemd-journald.service") else {
            return; // no systemd here (a container)
        };
        assert!(slice.ends_with("system.slice"), "{}", slice.display());
        let mut r = Resolver::new(vec![AllowSpec {
            service: Some(Service::Unit("speculor-not-started-xyz.service".into())),
            ..spec()
        }])
        .unwrap();
        let res = r.resolve();
        assert!(res.rules.is_empty(), "not running: fail closed");
        if let Some(dir) = r.known[0].waiting_dir.as_ref() {
            assert!(r.watch_dirs().contains(dir), "its slice is watched");
        }
    }

    #[test]
    fn running_keys_finds_this_test_binary() {
        let me = std::fs::canonicalize("/proc/self/exe").unwrap();
        match identity::key_of(&me) {
            Ok(key) => assert!(running_keys(&me).contains(&key)),
            Err(identity::KeyError::NotEligible { .. }) => {} // tmpfs/overlay build dir
            Err(e) => panic!("{e}"),
        }
    }
}
