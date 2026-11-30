//! Directory watcher that tells the allowlist when to re-resolve.
//!
//! Package managers install a new executable by writing a temporary file and
//! renaming it over the old one; systemd restarts a unit by removing its
//! cgroup directory and creating a new one. Both show up as inotify events on
//! the parent directory, so watching the parents of allowlisted paths and
//! cgroups is enough to notice them.

// inotify and poll have no std wrappers. Every call is checked, and reads
// go into a buffer owned here.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

const MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;

/// Watches directories for entries being created, replaced or removed.
#[derive(Debug)]
pub struct Watcher {
    fd: OwnedFd,
}

impl Watcher {
    pub fn new() -> io::Result<Self> {
        // SAFETY: inotify_init1 takes flags only; the result is checked.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Starts watching `dir`. Watching a directory twice is harmless; call
    /// again after a resolution, since a removed directory drops its watch.
    pub fn watch(&self, dir: &Path) -> io::Result<()> {
        let path = CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        // SAFETY: the descriptor is open and `path` is a valid C string.
        let wd = unsafe {
            libc::inotify_add_watch(self.fd.as_raw_fd(), path.as_ptr(), MASK | libc::IN_ONLYDIR)
        };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Waits up to `timeout` for a change. Returns true if anything changed
    /// (including a queue overflow), after draining every pending event, so
    /// one burst of changes leads to one resolution.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `pfd` is one valid pollfd for the duration of the call.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            };
        }
        if n == 0 {
            return Ok(false);
        }
        self.drain()?;
        Ok(true)
    }

    fn drain(&self) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: `buf` is writable for its full length.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::WouldBlock {
                    Ok(())
                } else {
                    Err(e)
                };
            }
            if n == 0 {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_a_rename_into_a_watched_directory() {
        let dir = tempfile::tempdir().unwrap();
        let w = Watcher::new().unwrap();
        w.watch(dir.path()).unwrap();
        assert!(
            !w.wait(Duration::from_millis(10)).unwrap(),
            "quiet at first"
        );
        let tmp = dir.path().join("tool.new");
        std::fs::write(&tmp, b"v2").unwrap();
        std::fs::rename(&tmp, dir.path().join("tool")).unwrap();
        // Tests run in parallel threads, and some spawn processes: a fork
        // while the file was open holds it until the child's exec, so its
        // close event can come a moment late. Let the burst settle.
        std::thread::sleep(Duration::from_millis(100));
        assert!(w.wait(Duration::from_secs(1)).unwrap());
        assert!(
            !w.wait(Duration::from_millis(10)).unwrap(),
            "one burst, one wake-up"
        );
    }

    #[test]
    fn refuses_files_and_missing_directories() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"").unwrap();
        let w = Watcher::new().unwrap();
        assert!(w.watch(&file).is_err());
        assert!(w.watch(&dir.path().join("missing")).is_err());
    }
}
