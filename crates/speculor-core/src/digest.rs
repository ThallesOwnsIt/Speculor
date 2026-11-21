//! SHA-256 digests of files, read safely.
//!
//! Rewritten from the legacy `fim::hasher` (BLAKE3, three "layers"):
//! - SHA-256, so digests compare directly with rpm/dpkg package manifests and
//!   satisfy FIPS-minded buyers;
//! - the final path component is opened with `O_NOFOLLOW` and `O_NONBLOCK`, so
//!   a symlink or FIFO planted at a monitored path is refused instead of being
//!   followed or blocking the reader;
//! - metadata comes from `fstat` on the open descriptor, not a separate `stat`
//!   on the path (the legacy code had a stat/open race);
//! - metadata is re-read after hashing, and a file that changed mid-read is
//!   reported instead of producing a digest of a torn read;
//! - no partial (head + tail) hashing: a digest always covers the whole file.
//!
//! Callers must not skip re-hashing because [`FileIdentity`] is unchanged.
//! Page-cache corruption exploits (Dirty Pipe, Copy Fail and kin) alter file
//! contents without touching size, mtime or ctime. The legacy "fingerprint
//! unchanged, skip hash" shortcut was blind to exactly that class.
//!
//! `O_NOFOLLOW` only covers the last component; symlinks in parent directories
//! are still followed.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const CHUNK: usize = 64 * 1024;

/// Inode-level identity and change markers, taken from the open descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
}

impl FileIdentity {
    fn from_metadata(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }

    fn same_content_markers(&self, other: &Self) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && self.size == other.size
            && self.mtime == other.mtime
            && self.ctime == other.ctime
    }
}

/// Digest of a regular file plus the identity it was taken from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub sha256: [u8; 32],
    pub identity: FileIdentity,
}

impl FileDigest {
    pub fn sha256_hex(&self) -> String {
        hex(&self.sha256)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    #[error("cannot open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path} is not a regular file")]
    NotRegularFile { path: PathBuf },
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path} changed while it was being hashed")]
    ChangedDuringRead { path: PathBuf },
}

impl DigestError {
    /// True when `path` is a symbolic link (refused by `O_NOFOLLOW`).
    pub fn is_symlink_refusal(&self) -> bool {
        matches!(self, DigestError::Open { source, .. } if source.raw_os_error() == Some(libc::ELOOP))
    }
}

/// Computes the SHA-256 of the regular file at `path`.
///
/// Blocking: call it from a blocking context, never on an async executor thread.
pub fn digest_file(path: &Path) -> Result<FileDigest, DigestError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|source| DigestError::Open {
            path: path.to_path_buf(),
            source,
        })?;

    let before = fstat(&file, path)?;
    if !before.is_file() {
        return Err(DigestError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let identity = FileIdentity::from_metadata(&before);

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(DigestError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        hasher.update(&buf[..n]);
    }

    let after = FileIdentity::from_metadata(&fstat(&file, path)?);
    if !identity.same_content_markers(&after) {
        return Err(DigestError::ChangedDuringRead {
            path: path.to_path_buf(),
        });
    }

    Ok(FileDigest {
        sha256: hasher.finalize().into(),
        identity,
    })
}

fn fstat(file: &File, path: &Path) -> Result<Metadata, DigestError> {
    file.metadata().map_err(|source| DigestError::Read {
        path: path.to_path_buf(),
        source,
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn write(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn matches_known_sha256_vectors() {
        let dir = tempfile::tempdir().unwrap();
        let abc = write(dir.path(), "abc", b"abc");
        assert_eq!(
            digest_file(&abc).unwrap().sha256_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let empty = write(dir.path(), "empty", b"");
        assert_eq!(
            digest_file(&empty).unwrap().sha256_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hashes_files_larger_than_one_chunk_completely() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = vec![0u8; CHUNK * 3 + 17];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let path = write(dir.path(), "big", &data);
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(digest_file(&path).unwrap().sha256, expected);
    }

    #[test]
    fn identity_comes_from_the_opened_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "f", b"hello");
        let meta = std::fs::metadata(&path).unwrap();
        let digest = digest_file(&path).unwrap();
        assert_eq!(digest.identity.ino, meta.ino());
        assert_eq!(digest.identity.dev, meta.dev());
        assert_eq!(digest.identity.size, 5);
    }

    #[test]
    fn refuses_a_symlink_at_the_final_component() {
        let dir = tempfile::tempdir().unwrap();
        let target = write(dir.path(), "target", b"secret");
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        let err = digest_file(&link).unwrap_err();
        assert!(err.is_symlink_refusal(), "{err}");
    }

    #[test]
    fn refuses_directories() {
        let dir = tempfile::tempdir().unwrap();
        let err = digest_file(dir.path()).unwrap_err();
        assert!(matches!(err, DigestError::NotRegularFile { .. }), "{err}");
    }

    #[test]
    fn refuses_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !matches!(made, Ok(s) if s.success()) {
            eprintln!("mkfifo unavailable; skipping");
            return;
        }
        let err = digest_file(&fifo).unwrap_err();
        assert!(matches!(err, DigestError::NotRegularFile { .. }), "{err}");
    }

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }
}
