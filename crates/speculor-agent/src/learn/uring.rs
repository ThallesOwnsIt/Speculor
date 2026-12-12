//! io_urings that already exist.
//!
//! Learning sees an io_uring only when one is created. A service started
//! before the session already holds its ring and creates none while learning;
//! cutting creation would break it at its next restart. So learning also
//! looks at which programs hold one, at the start and at the end of the
//! session.

use std::collections::BTreeSet;
use std::path::Path;

/// What `/proc/<pid>/fd` links to for a ring.
const RING: &str = "anon_inode:[io_uring]";

/// Programs under `proc` (normally `/proc`) holding an io_uring. `None` when
/// `proc` cannot be read: then nothing is known.
pub fn scan(proc: &Path) -> Option<BTreeSet<String>> {
    let mut programs = BTreeSet::new();
    for entry in std::fs::read_dir(proc).ok()?.filter_map(Result::ok) {
        let pid = entry.file_name();
        if !pid
            .to_str()
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let dir = entry.path();
        // A process may exit while it is read; skip it then.
        let Ok(fds) = std::fs::read_dir(dir.join("fd")) else {
            continue;
        };
        let holds = fds
            .filter_map(Result::ok)
            .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == RING));
        if holds {
            let exe = std::fs::read_link(dir.join("exe"));
            let name = exe.map_or_else(|_| "unknown".into(), |p| p.display().to_string());
            programs.insert(name);
        }
    }
    Some(programs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn finds_the_programs_holding_a_ring() {
        let proc = tempfile::tempdir().unwrap();
        for (pid, program, fd) in [
            ("10", "/usr/bin/db", RING),
            ("11", "/usr/bin/other", "socket:[1]"),
        ] {
            let dir = proc.path().join(pid);
            std::fs::create_dir_all(dir.join("fd")).unwrap();
            symlink(program, dir.join("exe")).unwrap();
            symlink(fd, dir.join("fd/3")).unwrap();
        }
        assert_eq!(
            scan(proc.path()),
            Some(BTreeSet::from(["/usr/bin/db".to_string()]))
        );
        assert_eq!(scan(&proc.path().join("missing")), None);
    }
}
