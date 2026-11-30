//! Executable identity for allowlists.
//!
//! Key = (device as `stat(2)` reports it, inode, inode generation). The
//! device must be the one `stat` shows, not the superblock's: on btrfs, inode
//! numbers repeat across subvolumes of one filesystem, and only the
//! per-subvolume device tells them apart. The generation defeats inode
//! recycling. The BPF side computes the same triple (`exe_stat_dev` in
//! `guard.bpf.c`), so policies written from userspace match what the kernel
//! sees.
//!
//! Only some filesystems are eligible: those whose generation is meaningful
//! and readable, and whose device semantics the kernel side handles.

// fstatfs and the FS_IOC_GETVERSION ioctl have no std wrappers. Both calls
// write into memory owned here and are checked for errors.
#![allow(unsafe_code)]

use std::fmt;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const EXT4_SUPER_MAGIC: u64 = 0xEF53;
pub const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const V9FS_MAGIC: u64 = 0x0102_1997;
const OVERLAYFS_SUPER_MAGIC: u64 = 0x794C_7630;

/// `_IOR('v', 1, long)`.
const FS_IOC_GETVERSION: libc::Ioctl = 0x8008_7601 as libc::Ioctl;

/// Executable key: equal keys mean the same file, across subvolumes and
/// over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExeKey {
    /// `st_dev` encoding (what `stat(2)` reports).
    pub dev: u64,
    pub ino: u64,
    pub generation: u32,
}

impl fmt::Display for ExeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let major = (self.dev >> 8) & 0xfff | ((self.dev >> 32) & !0xfff);
        let minor = (self.dev & 0xff) | ((self.dev >> 12) & !0xff);
        write!(
            f,
            "dev {major}:{minor} ino {} gen {}",
            self.ino, self.generation
        )
    }
}

/// Filesystems whose executables can be matched by key. Each one is enabled
/// only after the lab verified that the kernel and userspace keys agree
/// (`examples/identity.rs`). xfs is planned but not verified yet.
pub fn eligible_fs(magic: u64) -> bool {
    matches!(magic & 0xffff_ffff, EXT4_SUPER_MAGIC | BTRFS_SUPER_MAGIC)
}

pub fn fs_name(magic: u64) -> &'static str {
    match magic & 0xffff_ffff {
        EXT4_SUPER_MAGIC => "ext4",
        XFS_SUPER_MAGIC => "xfs",
        BTRFS_SUPER_MAGIC => "btrfs",
        TMPFS_MAGIC => "tmpfs",
        V9FS_MAGIC => "9p",
        OVERLAYFS_SUPER_MAGIC => "overlayfs",
        _ => "other",
    }
}

#[derive(Debug)]
pub enum KeyError {
    /// The file is on a filesystem that is never matched by key.
    NotEligible {
        fs: &'static str,
        magic: u64,
    },
    /// The file, or a directory above it, could be replaced by someone
    /// other than root.
    Untrusted(String),
    Io(io::Error),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotEligible { fs, magic } => {
                write!(f, "not eligible: {fs} (magic {magic:#x})")
            }
            KeyError::Untrusted(why) => write!(f, "untrusted: {why}"),
            KeyError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for KeyError {
    fn from(e: io::Error) -> Self {
        KeyError::Io(e)
    }
}

/// Computes the key of the file at `path` as userspace sees it.
pub fn key_of(path: &Path) -> Result<ExeKey, KeyError> {
    key_of_file(&File::open(path)?)
}

/// Like [`key_of`], but only for files an unprivileged user cannot replace:
/// the file and every directory above it must be owned by root and writable
/// by nobody else. A root-owned sticky directory such as `/tmp` is accepted,
/// because the sticky bit stops other users from replacing entries they do
/// not own. This is how allowlisted paths are resolved, including after a
/// package upgrade writes a new inode.
pub fn resolve_trusted(path: &Path) -> Result<ExeKey, KeyError> {
    let canonical = std::fs::canonicalize(path)?;
    let file = File::open(&canonical)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(KeyError::Untrusted(format!(
            "{} is not a regular file",
            canonical.display()
        )));
    }
    check_owner_and_mode(&canonical, meta.uid(), meta.mode(), false)?;
    for dir in canonical.ancestors().skip(1) {
        let m = std::fs::metadata(dir)?;
        check_owner_and_mode(dir, m.uid(), m.mode(), true)?;
    }
    key_of_file(&file)
}

fn check_owner_and_mode(path: &Path, uid: u32, mode: u32, is_dir: bool) -> Result<(), KeyError> {
    if uid != 0 {
        return Err(KeyError::Untrusted(format!(
            "{} is owned by uid {uid}, not root",
            path.display()
        )));
    }
    let writable_by_others = mode & 0o022 != 0;
    let sticky = mode & 0o1000 != 0;
    if writable_by_others && !(is_dir && sticky) {
        return Err(KeyError::Untrusted(format!(
            "{} is writable by group or others (mode {:o})",
            path.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

/// Root of the cgroup v2 hierarchy.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// cgroup v2 id of a cgroup directory: the inode number cgroupfs reports,
/// which is what `bpf_get_current_cgroup_id()` returns in the kernel.
pub fn cgroup_id(dir: &Path) -> io::Result<u64> {
    Ok(std::fs::metadata(dir)?.ino())
}

/// cgroup id of a cgroup directory a rule may trust as a service:
/// under the cgroup v2 root, outside `user.slice`, and owned by root all the
/// way up. systemd hands delegated subtrees (user units, `Delegate=` services
/// running as a user) to their owner, who could create a cgroup with any name
/// there; requiring root ownership excludes them.
pub fn trusted_cgroup_id(dir: &Path) -> io::Result<u64> {
    let root = Path::new(CGROUP_ROOT);
    let untrusted = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
    if !dir.starts_with(root) || dir.components().any(|c| c.as_os_str() == "..") {
        return Err(untrusted(format!(
            "{} is not under {CGROUP_ROOT}",
            dir.display()
        )));
    }
    if dir.starts_with(root.join("user.slice")) {
        return Err(untrusted(format!(
            "{} is delegated to a user; use euid instead",
            dir.display()
        )));
    }
    for d in dir.ancestors().take_while(|d| d.starts_with(root)) {
        let uid = std::fs::metadata(d)?.uid();
        if uid != 0 {
            return Err(untrusted(format!(
                "{} is owned by uid {uid} (delegated), not root",
                d.display()
            )));
        }
    }
    cgroup_id(dir)
}

/// cgroup directory of a running systemd unit, as systemd reports it.
pub fn unit_cgroup(unit: &str) -> io::Result<PathBuf> {
    let valid = !unit.is_empty()
        && !unit.starts_with('-')
        && unit != "."
        && unit != ".."
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":_.@-\\".contains(c));
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid unit name {unit:?}"),
        ));
    }
    // Never hand systemd's notification socket to a child: systemctl reports
    // its exit status there (systemd 254 and later), which systemd refuses
    // from anyone but the service's main process, and a stream of those
    // during a daemon-reload has crashed systemd 255.
    let out = std::process::Command::new("systemctl")
        .env_remove("NOTIFY_SOCKET")
        .args(["show", "--property=ControlGroup", "--value", "--", unit])
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("systemctl: {e}")))?;
    let cg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || cg.is_empty() || !cg.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no cgroup for {unit}; is it running?"),
        ));
    }
    Ok(Path::new(CGROUP_ROOT).join(cg.trim_start_matches('/')))
}

/// The cgroup directory of the slice a unit runs in (`/sys/fs/cgroup/system.slice`),
/// known even while the unit is not running: its cgroup will be created
/// there when it starts, which is the moment to resolve rules naming it.
pub fn unit_slice_cgroup(unit: &str) -> io::Result<PathBuf> {
    unit_cgroup(unit).map_or_else(
        |_| {
            let out = std::process::Command::new("systemctl")
                .env_remove("NOTIFY_SOCKET")
                .args(["show", "--property=Slice", "--value", "--", unit])
                .stderr(std::process::Stdio::null())
                .output()
                .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("systemctl: {e}")))?;
            let slice = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !out.status.success() || !slice.ends_with(".slice") {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no slice for {unit}"),
                ));
            }
            unit_cgroup(&slice)
        },
        |dir| {
            dir.parent().map(Path::to_path_buf).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("no slice for {unit}"))
            })
        },
    )
}

/// cgroup id of a running system unit (`iwd.service`). The id changes when
/// the unit restarts, so callers must re-resolve (see `allowlist`).
pub fn unit_cgroup_id(unit: &str) -> io::Result<u64> {
    trusted_cgroup_id(&unit_cgroup(unit)?)
}

/// Key of an open file, e.g. `/proc/<pid>/exe` of a running process.
pub fn key_of_open(file: &File) -> Result<ExeKey, KeyError> {
    key_of_file(file)
}

fn key_of_file(file: &File) -> Result<ExeKey, KeyError> {
    let magic = fs_magic(file)?;
    if !eligible_fs(magic) {
        return Err(KeyError::NotEligible {
            fs: fs_name(magic),
            magic,
        });
    }
    let meta = file.metadata()?;
    Ok(ExeKey {
        dev: meta.dev(),
        ino: meta.ino(),
        generation: generation(file)?,
    })
}

/// Filesystem magic of the filesystem holding `file`.
pub fn fs_magic(file: &File) -> io::Result<u64> {
    let mut buf = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: the descriptor is open for the lifetime of `file`, and `buf`
    // is a properly sized, writable `statfs`.
    let rc = unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs returned 0, so it filled the struct.
    let st = unsafe { buf.assume_init() };
    Ok((st.f_type as u64) & 0xffff_ffff)
}

/// Inode generation (`FS_IOC_GETVERSION`).
pub fn generation(file: &File) -> io::Result<u32> {
    let mut value: libc::c_long = 0;
    // SAFETY: the descriptor is valid, and the kernel writes at most an int
    // into `value`, which is a writable long.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION, &mut value) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // The kernel writes an int; truncation keeps exactly that value.
    Ok(value as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_follows_the_adr() {
        assert!(eligible_fs(EXT4_SUPER_MAGIC));
        assert!(eligible_fs(BTRFS_SUPER_MAGIC));
        assert!(!eligible_fs(XFS_SUPER_MAGIC), "not verified in the lab yet");
        for magic in [
            TMPFS_MAGIC,
            V9FS_MAGIC,
            OVERLAYFS_SUPER_MAGIC,
            0x6969, /* nfs */
        ] {
            assert!(!eligible_fs(magic), "{magic:#x}");
        }
    }

    #[test]
    fn displays_major_minor() {
        let key = ExeKey {
            dev: 0x10301,
            ino: 7,
            generation: 9,
        };
        assert_eq!(key.to_string(), "dev 259:1 ino 7 gen 9");
    }

    #[test]
    fn key_of_this_test_binary_matches_its_metadata() {
        let exe = std::env::current_exe().unwrap();
        match key_of(&exe) {
            Ok(key) => {
                let meta = std::fs::metadata(&exe).unwrap();
                assert_eq!(key.dev, meta.dev());
                assert_eq!(key.ino, meta.ino());
            }
            Err(KeyError::NotEligible { .. }) => {} // e.g. the build dir on tmpfs or 9p
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn files_users_can_replace_are_untrusted() {
        if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
            eprintln!("running as root; ownership checks cannot fail here, skipping");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tool");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        match resolve_trusted(&path) {
            Err(KeyError::Untrusted(why)) => assert!(why.contains("not root"), "{why}"),
            other => panic!("expected Untrusted, got {other:?}"),
        }
    }

    #[test]
    fn system_binaries_are_trusted() {
        // Root-owned file in root-owned directories: never Untrusted. It may
        // still be NotEligible when /usr sits on overlayfs (containers).
        match resolve_trusted(Path::new("/usr/bin/env")) {
            Ok(_) | Err(KeyError::NotEligible { .. }) => {}
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn sticky_root_directories_are_accepted_others_are_not() {
        let p = Path::new("/x");
        assert!(
            check_owner_and_mode(p, 0, 0o41777, true).is_ok(),
            "/tmp style"
        );
        assert!(
            check_owner_and_mode(p, 0, 0o40777, true).is_err(),
            "world-writable"
        );
        assert!(
            check_owner_and_mode(p, 0, 0o40775, true).is_err(),
            "group-writable"
        );
        assert!(
            check_owner_and_mode(p, 0, 0o101777, false).is_err(),
            "sticky file"
        );
        assert!(
            check_owner_and_mode(p, 1000, 0o100755, false).is_err(),
            "not root"
        );
        assert!(check_owner_and_mode(p, 0, 0o100755, false).is_ok());
    }

    #[test]
    fn unit_names_are_validated() {
        for bad in ["", "..", ".", "../etc", "a/b"] {
            let err = unit_cgroup_id(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        let missing = unit_cgroup_id("speculor-no-such-unit-xyz.service").unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            unit_cgroup_id("--user").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn running_system_units_resolve_to_their_cgroup() {
        // Only meaningful where systemd runs (the CI runner, most hosts).
        let Ok(dir) = unit_cgroup("systemd-journald.service") else {
            eprintln!("no systemd here, skipping");
            return;
        };
        assert!(dir.starts_with(CGROUP_ROOT), "{}", dir.display());
        let id = trusted_cgroup_id(&dir).unwrap();
        assert_eq!(id, std::fs::metadata(&dir).unwrap().ino());
    }

    #[test]
    fn cgroups_outside_the_trusted_tree_are_refused() {
        for dir in [
            "/tmp/x",
            "/sys/fs/cgroup/../../tmp",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice",
        ] {
            let err = trusted_cgroup_id(Path::new(dir)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{dir}");
        }
    }
}
