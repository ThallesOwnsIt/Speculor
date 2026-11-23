//! Executable identity for allowlists (ADR 0004).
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
use std::path::Path;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    Io(io::Error),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotEligible { fs, magic } => {
                write!(f, "not eligible: {fs} (magic {magic:#x})")
            }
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
    let file = File::open(path)?;
    let magic = fs_magic(&file)?;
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
        generation: generation(&file)?,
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
}
