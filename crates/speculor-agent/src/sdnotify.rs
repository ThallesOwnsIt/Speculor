//! The systemd service protocol, as far as the `speculor` service uses it:
//! readiness (`READY=1`) and the file descriptor store, which keeps the
//! guard's programs attached across crashes, restarts and upgrades.
//!
//! systemd holds copies of the descriptors the service stores. While it
//! does, the programs stay attached, with the rules they had, even with no
//! Speculor process running. When it starts the service again it passes
//! them back (`LISTEN_FDS`); the new process attaches its own programs, and
//! only then gives the old ones up, so protection never lapses. When the
//! service is stopped, or fails for good, systemd closes them and every
//! program detaches: nothing is ever left behind.
//!
//! Outside systemd (no `NOTIFY_SOCKET`), every call here does nothing.

// sendmsg with SCM_RIGHTS and fcntl have no std wrappers. Every call is
// checked; buffers are owned here and outlive the calls.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Descriptors systemd passed back to this process: `(name, fd)`. Takes
/// ownership of fds 3 and up: call it once, before opening anything else.
pub fn inherited() -> Vec<(String, OwnedFd)> {
    let ours = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .is_some_and(|p| p == std::process::id());
    let n: usize = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    if !ours || n == 0 {
        return Vec::new();
    }
    let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
    let mut names = names.split(':');
    (0..n)
        .map(|i| {
            let fd = 3 + i as RawFd;
            let name = names.next().unwrap_or("unknown").to_string();
            // SAFETY: systemd passed fds 3..3+n to this process, and nothing
            // else owns them; each is wrapped once.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // Not for children (the canary self-tests run some).
            // SAFETY: fcntl on a descriptor this process owns.
            unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
            (name, owned)
        })
        .collect()
}

/// Whether this process runs under systemd's notification protocol.
pub fn active() -> bool {
    std::env::var_os("NOTIFY_SOCKET").is_some()
}

/// Sends a state (`READY=1`, `STATUS=...`). Ok(false) outside systemd.
pub fn notify(state: &str) -> io::Result<bool> {
    send(state, &[])
}

/// Stores `fds` in systemd under `name`. Ok(false) outside systemd.
pub fn store(name: &str, fds: &[BorrowedFd<'_>]) -> io::Result<bool> {
    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    send(&format!("FDSTORE=1\nFDNAME={name}"), &raw)
}

/// Asks systemd to close and forget every descriptor stored under `name`.
pub fn remove(name: &str) -> io::Result<bool> {
    send(&format!("FDSTOREREMOVE=1\nFDNAME={name}"), &[])
}

fn send(msg: &str, fds: &[RawFd]) -> io::Result<bool> {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(path) => send_to(path.as_encoded_bytes(), msg, fds).map(|()| true),
        None => Ok(false),
    }
}

/// Sends one notification datagram to the socket at `path` (a leading `@`
/// names an abstract socket), with `fds` attached when there are any.
fn send_to(path: &[u8], msg: &str, fds: &[RawFd]) -> io::Result<()> {
    // SAFETY: an all-zero sockaddr_un is valid; the path is copied in below
    // within bounds.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path.is_empty() || path.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad NOTIFY_SOCKET",
        ));
    }
    // A leading '@' names an abstract socket: a NUL byte instead.
    for (i, b) in path.iter().enumerate() {
        addr.sun_path[i] = if i == 0 && *b == b'@' {
            0
        } else {
            *b as libc::c_char
        };
    }
    let addr_len = std::mem::size_of::<libc::sa_family_t>() + path.len();
    // SAFETY: socket takes plain arguments; the result is checked.
    let sock = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sock` is a fresh descriptor that nothing else owns.
    let sock = unsafe { OwnedFd::from_raw_fd(sock) };

    let mut payload = msg.as_bytes().to_vec();
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let data_len = std::mem::size_of_val(fds) as u32;
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = if fds.is_empty() {
        0
    } else {
        unsafe { libc::CMSG_SPACE(data_len) as usize }
    };
    let mut control = vec![0u8; space];
    // SAFETY: an all-zero msghdr is valid; every pointer set below refers to
    // a buffer that outlives sendmsg.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = (&raw mut addr).cast();
    hdr.msg_namelen = addr_len as libc::socklen_t;
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1;
    if !fds.is_empty() {
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = space as _;
        // SAFETY: msg_control holds one cmsg with room for `fds` (CMSG_SPACE
        // above), so CMSG_FIRSTHDR is non-null and CMSG_DATA is in bounds.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&hdr);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                data_len as usize,
            );
        }
    }
    // SAFETY: the socket is open and `hdr` describes valid buffers.
    if unsafe { libc::sendmsg(sock.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn nothing_happens_outside_systemd() {
        if active() {
            return; // the test itself runs under a notify socket
        }
        assert!(!notify("READY=1").unwrap());
        assert!(inherited().is_empty());
    }

    #[test]
    fn messages_and_descriptors_reach_the_socket() {
        // A stand-in for systemd: a datagram socket that reads one message
        // with its descriptors.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let srv = UnixDatagram::bind(&path).unwrap();
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        send_to(
            path.as_os_str().as_encoded_bytes(),
            "FDSTORE=1\nFDNAME=speculor-42",
            &[file.as_raw_fd()],
        )
        .unwrap();

        let mut buf = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut control = vec![0u8; 64];
        // SAFETY (test): recvmsg into the buffers described by `hdr`.
        let (n, received) = unsafe {
            let mut hdr: libc::msghdr = std::mem::zeroed();
            hdr.msg_iov = &raw mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = control.as_mut_ptr().cast();
            hdr.msg_controllen = control.len() as _;
            let n = libc::recvmsg(srv.as_raw_fd(), &mut hdr, 0);
            let cmsg = libc::CMSG_FIRSTHDR(&hdr);
            let fd = if cmsg.is_null() {
                -1
            } else {
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>())
            };
            (n, fd)
        };
        assert_eq!(
            std::str::from_utf8(&buf[..n as usize]).unwrap(),
            "FDSTORE=1\nFDNAME=speculor-42"
        );
        assert!(received >= 0, "the descriptor came along");
        // SAFETY (test): the received descriptor is ours to close.
        unsafe { libc::close(received) };
    }
}
