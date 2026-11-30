//! The daemon's control socket: `speculor status` and `speculor ctl` talk to
//! the running agent through it. One command per connection, one line in,
//! one JSON reply out. Only root may connect: the socket is owner-only and
//! every peer's credentials are checked (`SO_PEERCRED`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the service listens (`RuntimeDirectory=speculor`).
pub const DEFAULT_SOCKET: &str = "/run/speculor/control.sock";

/// What a client may ask.
pub const COMMANDS: [&str; 6] = ["status", "reload", "relax", "restore", "snapshot", "canary"];

/// The listening socket. Removed when dropped, if it is still ours.
#[derive(Debug)]
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
    ino: u64,
}

/// A command read from a connection, to be answered on it.
#[derive(Debug)]
pub struct Request {
    stream: UnixStream,
    pub command: Result<String, String>,
}

impl Request {
    pub fn reply(mut self, json: &str) {
        let _ = self.stream.write_all(json.as_bytes());
        let _ = self.stream.write_all(b"\n");
    }
}

impl Listener {
    /// Listens at `path`, replacing a socket left there by an earlier
    /// process. Its directory is created owner-only if missing.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(dir) = path.parent()
            && !dir.exists()
        {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        let inner = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        inner.set_nonblocking(true)?;
        let ino = std::fs::symlink_metadata(path)?.ino();
        Ok(Self {
            inner,
            path: path.to_path_buf(),
            ino,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Connections waiting now, each with its command read (or why not).
    /// Never blocks for long: a client gets half a second to send its line.
    pub fn pending(&self) -> Vec<Request> {
        let mut v = Vec::new();
        while let Ok((stream, _)) = self.inner.accept() {
            let command = read_command(&stream);
            v.push(Request { stream, command });
        }
        v
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // A later process may have replaced it already.
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.ino) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The uid of the process at the other end.
#[allow(unsafe_code)]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: a valid socket, and a buffer of the size given for ucred.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

fn read_command(stream: &UnixStream) -> Result<String, String> {
    // Read the line before answering, refusal included: closing a socket
    // with unread data resets it, and the client would never see why.
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(Duration::from_millis(500))))
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    let read = BufReader::new(stream.take(256)).read_line(&mut line);
    match peer_uid(stream) {
        Some(0) => {}
        Some(uid) => return Err(format!("only root may control speculor (uid {uid} asked)")),
        None => return Err("cannot tell who is asking".into()),
    }
    read.map_err(|e| format!("reading the command: {e}"))?;
    let cmd = line.trim().to_string();
    if COMMANDS.contains(&cmd.as_str()) {
        Ok(cmd)
    } else {
        Err(format!(
            "unknown command {cmd:?}; expected one of: {}",
            COMMANDS.join(", ")
        ))
    }
}

/// `{"ok": .., "message": ..}`: the reply to a command other than status.
pub fn reply(ok: bool, message: &str) -> String {
    serde_json::json!({ "ok": ok, "message": message }).to_string()
}

/// Sends `command` to the agent listening at `path` and returns its reply.
pub fn request(path: &Path, command: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => format!(
            "no speculor daemon listening at {} (is the speculor service running?)",
            path.display()
        ),
        io::ErrorKind::PermissionDenied => {
            format!("{}: permission denied (run as root)", path.display())
        }
        _ => format!("{}: {e}", path.display()),
    })?;
    s.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    s.write_all(format!("{command}\n").as_bytes())
        .map_err(|e| format!("sending the command: {e}"))?;
    let mut reply = String::new();
    s.read_to_string(&mut reply)
        .map_err(|e| format!("reading the reply: {e}"))?;
    if reply.is_empty() {
        return Err("the daemon closed the connection without a reply".into());
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_goes_in_and_a_reply_comes_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/control.sock");
        let l = Listener::bind(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let client = {
            let path = path.clone();
            std::thread::spawn(move || request(&path, "status"))
        };
        let mut got = Vec::new();
        for _ in 0..100 {
            got = l.pending();
            if !got.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let r = got.pop().unwrap();
        // The test runs as whoever runs it: as root the command is read; as
        // anyone else the peer check refuses it, which is what it is for.
        let expect_root = unsafe_free_uid() == 0;
        match (&r.command, expect_root) {
            (Ok(c), true) => assert_eq!(c, "status"),
            (Err(e), false) => assert!(e.contains("only root"), "{e}"),
            other => panic!("unexpected {other:?}"),
        }
        r.reply(&reply(true, "fine"));
        let answer = client.join().unwrap().unwrap();
        assert!(answer.contains("\"fine\""), "{answer}");
        drop(l);
        assert!(!path.exists(), "the socket is removed with the listener");
    }

    fn unsafe_free_uid() -> u32 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap()
    }

    #[test]
    fn a_stale_socket_is_replaced_and_other_files_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let first = Listener::bind(&path).unwrap();
        std::mem::forget(first); // as if the process had died
        assert!(Listener::bind(&path).is_ok());
        let file = dir.path().join("plain");
        std::fs::write(&file, "x").unwrap();
        assert!(Listener::bind(&file).is_err());
    }
}
