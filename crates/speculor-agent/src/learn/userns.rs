//! User namespaces that already exist (ADR 0006).
//!
//! Learning sees a user namespace only when one is created. A container or
//! sandbox started before the session already lives in its namespace and
//! creates none while learning; cutting creation would break it at its next
//! restart, or at the host's next boot. So learning also looks at which
//! processes live in a user namespace other than its own, at the start and
//! at the end of the session.

use std::collections::BTreeMap;
use std::path::Path;

/// One user namespace other than the initial one, and who lives in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingUserns {
    /// The namespace's inode (`user:[<inode>]`).
    pub inode: u64,
    /// Processes seen in it.
    pub processes: usize,
    /// A few of them, lowest pid first: `(pid, program, euid)`.
    pub examples: Vec<(u32, String, u32)>,
}

const EXAMPLES: usize = 3;

/// `user:[4026531837]` → 4026531837.
fn ns_inode(link: &str) -> Option<u64> {
    link.strip_prefix("user:[")?.strip_suffix(']')?.parse().ok()
}

/// The effective uid from a `status` file.
fn status_euid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Processes under `proc` (normally `/proc`) whose user namespace differs
/// from this process's, grouped by namespace. `None` when this process's own
/// namespace cannot be read: then nothing is known.
pub fn scan(proc: &Path) -> Option<Vec<ExistingUserns>> {
    let mine = ns_inode(
        std::fs::read_link(proc.join("self/ns/user"))
            .ok()?
            .to_str()?,
    )?;
    let mut by_ns: BTreeMap<u64, ExistingUserns> = BTreeMap::new();
    let mut pids: Vec<u32> = std::fs::read_dir(proc)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        let dir = proc.join(pid.to_string());
        // A process may exit while it is read; skip it then.
        let Some(ns) = std::fs::read_link(dir.join("ns/user"))
            .ok()
            .and_then(|l| ns_inode(l.to_str()?))
        else {
            continue;
        };
        if ns == mine {
            continue;
        }
        let prog = std::fs::read_link(dir.join("exe"))
            .map(|p| {
                let s = p.to_string_lossy().into_owned();
                s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
            })
            .or_else(|_| {
                std::fs::read_to_string(dir.join("comm")).map(|c| format!("[{}]", c.trim()))
            })
            .unwrap_or_else(|_| "?".into());
        let euid = std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|s| status_euid(&s))
            .unwrap_or(u32::MAX);
        let e = by_ns.entry(ns).or_insert_with(|| ExistingUserns {
            inode: ns,
            processes: 0,
            examples: Vec::new(),
        });
        e.processes += 1;
        if e.examples.len() < EXAMPLES
            && !e.examples.iter().any(|(_, p, u)| *p == prog && *u == euid)
        {
            e.examples.push((pid, prog, euid));
        }
    }
    Some(by_ns.into_values().collect())
}

/// Namespaces seen in either scan, counted by the larger of the two.
pub fn merge(a: Vec<ExistingUserns>, b: Vec<ExistingUserns>) -> Vec<ExistingUserns> {
    let mut by_ns: BTreeMap<u64, ExistingUserns> = BTreeMap::new();
    for e in a.into_iter().chain(b) {
        match by_ns.get_mut(&e.inode) {
            Some(old) if old.processes >= e.processes => {}
            _ => {
                by_ns.insert(e.inode, e);
            }
        }
    }
    by_ns.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn process(proc: &Path, pid: u32, ns: u64, exe: &str, euid: u32) {
        let dir = proc.join(pid.to_string());
        std::fs::create_dir_all(dir.join("ns")).unwrap();
        symlink(format!("user:[{ns}]"), dir.join("ns/user")).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
        std::fs::write(
            dir.join("status"),
            format!("Name:\tx\nUid:\t{euid}\t{euid}\t{euid}\t{euid}\n"),
        )
        .unwrap();
    }

    #[test]
    fn finds_processes_in_other_user_namespaces() {
        let tmp = tempfile::tempdir().unwrap();
        let proc = tmp.path();
        std::fs::create_dir_all(proc.join("self/ns")).unwrap();
        symlink("user:[100]", proc.join("self/ns/user")).unwrap();
        process(proc, 1, 100, "/usr/lib/systemd/systemd", 0);
        process(proc, 4100, 777, "/usr/bin/conmon", 1000);
        process(proc, 4000, 777, "/usr/bin/podman", 1000);
        process(proc, 4200, 777, "/usr/bin/podman (deleted)", 1000);
        process(proc, 5000, 888, "/usr/bin/bwrap", 1000);
        let found = scan(proc).unwrap();
        assert_eq!(found.len(), 2, "{found:#?}");
        assert_eq!(found[0].inode, 777);
        assert_eq!(found[0].processes, 3);
        assert_eq!(
            found[0].examples,
            vec![
                (4000, "/usr/bin/podman".to_string(), 1000),
                (4100, "/usr/bin/conmon".to_string(), 1000)
            ],
            "lowest pid first, no repeats"
        );
        assert_eq!(found[1].examples[0].1, "/usr/bin/bwrap");
        let later = vec![ExistingUserns {
            inode: 999,
            processes: 1,
            examples: vec![],
        }];
        assert_eq!(merge(found, later).len(), 3);
    }

    #[test]
    fn unknown_without_its_own_namespace() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(scan(tmp.path()).is_none());
    }

    #[test]
    fn this_host_can_be_scanned() {
        assert!(scan(Path::new("/proc")).is_some());
        assert_eq!(ns_inode("user:[4026531837]"), Some(4026531837));
        assert_eq!(ns_inode("net:[1]"), None);
        assert_eq!(status_euid("Uid:\t1000\t1001\t1000\t1000\n"), Some(1001));
    }
}
