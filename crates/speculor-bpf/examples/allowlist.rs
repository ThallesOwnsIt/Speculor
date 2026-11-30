//! Lab check for allow rules. Run as root, inside a VM.
//!
//! The binary copies itself twice onto an eligible filesystem (same content,
//! two inodes), denies AF_ALG sockets and user namespaces for its own
//! children, and allows them only for one copy with a given user or service.
//! Each case runs a child that tries the operation and reports the outcome.
//!
//! Usage: allowlist <work directory on ext4 or btrfs>
//! Child modes (used by this lab and by `scripts/vm-learn.sh` and
//! `scripts/vm-userns.sh`): `--child-alg`, `--child-userns`,
//! `--child-socket <family> [type] [protocol]`,
//! `--child-userns-socket <family> [type] [protocol]` (new user and network
//! namespaces), `--child-userns-only-socket <family> [type] [protocol]` (new
//! user namespace, the host's network), `--child-xtables [level] [option]`,
//! `--child-userns-xtables [level] [option]`,
//! `--child-xtables-handoff [level] [option]`,
//! `--child-fsconfig <type> [key] [value]`,
//! `--child-userns-fsconfig <type> [key] [value]`,
//! `--child-fsconfig-handoff <type> [key] [value]`, `--child-alg-bind <type> <name>`.
//! `scripts/vm-allowlist.sh` prepares the filesystems and runs it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use speculor_bpf::allowlist::{AllowSpec, Resolver, Service};
use speculor_bpf::guard::{AF_ALG, Action, AllowRule, EventKind, Guard, Hook, select_tiers};
use speculor_bpf::identity::{self, ExeKey, KeyError};
use speculor_bpf::watch::Watcher;

const NOBODY: u32 = 65534;
const SOCK_SEQPACKET: i32 = 5;
const TEST_CGROUP: &str = "/sys/fs/cgroup/speculor-allowlist-test";

/// Child exit codes.
const OK: i32 = 0;
const DENIED: i32 = 1;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--child-alg") => child_alg(),
        Some("--child-tcp-ulp") => child_tcp_ulp(),
        Some("--child-ldisc") => child_ldisc(args.get(2).and_then(|d| d.parse().ok())),
        Some(
            mode @ ("--child-tc"
            | "--child-userns-tc"
            | "--child-userns-tc-batch"
            | "--child-userns-tc-flood"
            | "--child-userns-rtnl"),
        ) => child_rtnetlink(mode),
        Some("--child-userns") => child_userns(),
        Some("--child-alg-on") => child_alg_on(args.get(2).map(Path::new)),
        Some("--child-socket") => child_socket(
            args.get(2).and_then(|f| f.parse().ok()),
            args.get(3).and_then(|t| t.parse().ok()).unwrap_or(2),
            args.get(4).and_then(|p| p.parse().ok()),
        ),
        Some("--child-userns-socket") => child_userns_socket(
            libc::CLONE_NEWUSER | libc::CLONE_NEWNET,
            args.get(2).and_then(|f| f.parse().ok()),
            args.get(3).and_then(|t| t.parse().ok()).unwrap_or(2),
            args.get(4).and_then(|p| p.parse().ok()),
        ),
        Some("--child-userns-only-socket") => child_userns_socket(
            libc::CLONE_NEWUSER,
            args.get(2).and_then(|f| f.parse().ok()),
            args.get(3).and_then(|t| t.parse().ok()).unwrap_or(2),
            args.get(4).and_then(|p| p.parse().ok()),
        ),
        Some(
            mode @ ("--child-fsconfig" | "--child-userns-fsconfig" | "--child-fsconfig-handoff"),
        ) => {
            let fs = args.get(2).map_or("", String::as_str);
            let key = args.get(3).map(String::as_str);
            let value = args.get(4).map(String::as_str);
            match mode {
                "--child-fsconfig" => child_fsconfig(fs, key, value),
                "--child-userns-fsconfig" => {
                    match enter_namespaces(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
                        Err(code) => code,
                        Ok(()) => child_fsconfig(fs, key, value),
                    }
                }
                _ => child_fsconfig_handoff(fs, key, value),
            }
        }
        Some(mode @ ("--child-xtables" | "--child-userns-xtables" | "--child-xtables-handoff")) => {
            let level = args.get(2).and_then(|l| l.parse().ok()).unwrap_or(0);
            let option = args
                .get(3)
                .and_then(|o| o.parse().ok())
                .unwrap_or(IPT_SO_SET_REPLACE);
            match mode {
                "--child-xtables" => child_xtables(level, option),
                "--child-userns-xtables" => child_userns_xtables(level, option),
                _ => child_xtables_handoff(level, option),
            }
        }
        Some("--child-alg-bind") => child_alg_bind(
            args.get(2).map_or("", String::as_str),
            args.get(3).map_or("", String::as_str),
        ),
        Some(dir) => run(Path::new(dir)),
        None => {
            eprintln!("usage: allowlist <work directory on ext4 or btrfs>");
            ExitCode::from(2)
        }
    }
}

fn child_alg() -> ExitCode {
    match Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    ) {
        Ok(_) => ExitCode::from(OK as u8),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        Err(_) => ExitCode::from(2),
    }
}

/// Sets line discipline `disc` (13: N_HDLC) on a new pseudo-terminal.
/// Exit 0 if set, 1 if denied (EPERM), 2 otherwise (no such discipline,
/// no /dev/ptmx).
#[allow(unsafe_code)]
fn child_ldisc(disc: Option<libc::c_int>) -> ExitCode {
    let Some(disc) = disc else {
        return ExitCode::from(2);
    };
    // SAFETY: plain syscalls on a descriptor this function opens and closes.
    unsafe {
        let fd = libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return ExitCode::from(2);
        }
        let r = libc::ioctl(fd, libc::TIOCSETD, &raw const disc);
        let err = std::io::Error::last_os_error().raw_os_error();
        libc::close(fd);
        match (r, err) {
            (0, _) => ExitCode::from(OK as u8),
            (_, Some(libc::EPERM)) => ExitCode::from(DENIED as u8),
            _ => ExitCode::from(2),
        }
    }
}

/// Attaches the "tls" upper-layer protocol (kTLS) to a TCP socket. Only
/// the hook answers EPERM: past it, TCP refuses an unconnected socket
/// (ENOTCONN) or a ULP whose module is not loaded (ENOENT; it autoloads only
/// for CAP_NET_ADMIN). Exit 1 if denied, 0 if the call got past the hook, 2
/// if there was no socket.
#[allow(unsafe_code)]
fn child_tcp_ulp() -> ExitCode {
    let Ok(s) = Socket::new(Domain::IPV4, Type::STREAM, None) else {
        return ExitCode::from(2);
    };
    let name = b"tls";
    // SAFETY: a valid socket, and a buffer of the length given.
    let r = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&s),
            libc::SOL_TCP,
            libc::TCP_ULP,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if r != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        ExitCode::from(DENIED as u8)
    } else {
        ExitCode::from(OK as u8)
    }
}

/// One netlink message: header, then `body`, padded to 4 bytes.
fn nlmsg(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let len = 16 + body.len();
    let mut m = Vec::with_capacity(len.next_multiple_of(4));
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&1u32.to_ne_bytes()); // sequence
    m.extend_from_slice(&0u32.to_ne_bytes()); // port id
    m.extend_from_slice(body);
    m.resize(len.next_multiple_of(4), 0);
    m
}

/// A traffic control message on `lo` (ifindex 1): RTM_NEWQDISC adds a root
/// pfifo, RTM_DELQDISC removes the root qdisc.
fn qdisc_msg(kind: u16) -> Vec<u8> {
    const REQUEST: u16 = 1;
    const ACK: u16 = 4;
    const EXCL: u16 = 0x200;
    const CREATE: u16 = 0x400;
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 0, 0, 0]); // family AF_UNSPEC, padding
    body.extend_from_slice(&1i32.to_ne_bytes()); // ifindex: lo
    body.extend_from_slice(&0x0001_0000u32.to_ne_bytes()); // handle 1:
    body.extend_from_slice(&u32::MAX.to_ne_bytes()); // parent: root
    body.extend_from_slice(&0u32.to_ne_bytes()); // info
    // TCA_KIND "pfifo"
    body.extend_from_slice(&10u16.to_ne_bytes());
    body.extend_from_slice(&1u16.to_ne_bytes());
    body.extend_from_slice(b"pfifo\0\0\0");
    let flags = if kind == 36 {
        REQUEST | ACK | CREATE | EXCL
    } else {
        REQUEST | ACK
    };
    nlmsg(kind, flags, &body)
}

/// rtnetlink sends. `--child-tc`: remove lo's root qdisc in this network;
/// `--child-userns-tc`: add one inside new user and network namespaces;
/// `-batch`: the same behind a harmless RTM_GETLINK in one send; `-flood`:
/// 65 no-op messages in one send; `--child-userns-rtnl`: only RTM_GETLINK
/// (what `ip link` does). Only the hook answers EPERM to the send itself
/// (rtnetlink reports its own refusals in the reply). Exit 0 if the send
/// went through, 1 if denied, 3 if the namespaces were refused, 2 otherwise.
#[allow(unsafe_code)]
fn child_rtnetlink(mode: &str) -> ExitCode {
    if mode != "--child-tc"
        && let Err(code) = enter_namespaces(libc::CLONE_NEWUSER | libc::CLONE_NEWNET)
    {
        return code;
    }
    let getlink = nlmsg(18, 1, &[0u8; 16]); // RTM_GETLINK, NLM_F_REQUEST, ifinfomsg
    let msg: Vec<u8> = match mode {
        "--child-tc" => qdisc_msg(37),
        "--child-userns-tc" => qdisc_msg(36),
        "--child-userns-tc-batch" => [getlink, qdisc_msg(36)].concat(),
        "--child-userns-tc-flood" => (0..65).flat_map(|_| nlmsg(1, 1, &[])).collect(),
        _ => getlink,
    };
    // SAFETY: plain syscalls on a descriptor this function owns, with
    // buffers of the lengths given.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE);
        if fd < 0 {
            return ExitCode::from(2);
        }
        let mut dst: libc::sockaddr_nl = std::mem::zeroed();
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = libc::sendto(
            fd,
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&raw const dst).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        let err = std::io::Error::last_os_error().raw_os_error();
        libc::close(fd);
        match (sent, err) {
            (n, _) if n >= 0 => ExitCode::from(OK as u8),
            (_, Some(libc::EPERM)) => ExitCode::from(DENIED as u8),
            _ => ExitCode::from(2),
        }
    }
}

/// Asks for a socket of any family, type (default SOCK_DGRAM) and protocol,
/// e.g. family 19 (the kernel requests module `net-pf-19`) or 2 1 132
/// (SCTP over IPv4). Exit 0 if created, 1 if denied, 2 otherwise.
fn child_socket(family: Option<i32>, kind: i32, protocol: Option<i32>) -> ExitCode {
    let Some(family) = family else {
        return ExitCode::from(2);
    };
    match Socket::new(
        Domain::from(family),
        Type::from(kind),
        protocol.map(Protocol::from),
    ) {
        Ok(_) => ExitCode::from(OK as u8),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        Err(_) => ExitCode::from(2),
    }
}

/// Enters new namespaces (`flags`: a user namespace, and a network one too
/// as an unprivileged exploit does to gain CAP_NET_ADMIN there), then asks
/// for a socket like `--child-socket` (e.g. 16 3 12: netlink,
/// NETLINK_NETFILTER, which configures nf_tables). Exit 0 if created, 1 if
/// the socket was denied, 3 if the namespaces could not be created (EPERM:
/// user namespace creation cut), 2 otherwise.
fn child_userns_socket(
    flags: libc::c_int,
    family: Option<i32>,
    kind: i32,
    protocol: Option<i32>,
) -> ExitCode {
    if let Err(code) = enter_namespaces(flags) {
        return code;
    }
    child_socket(family, kind, protocol)
}

/// `IPT_SO_SET_REPLACE`: replaces an iptables table.
const IPT_SO_SET_REPLACE: i32 = 64;
const SOL_IPV6: i32 = 41;

#[allow(unsafe_code)]
fn enter_namespaces(flags: libc::c_int) -> Result<(), ExitCode> {
    // SAFETY: unshare takes a flag word and touches no memory of ours. The
    // caller is single-threaded, as CLONE_NEWUSER requires.
    if unsafe { libc::unshare(flags) } == 0 {
        return Ok(());
    }
    Err(match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM) => ExitCode::from(3),
        _ => ExitCode::from(2),
    })
}

/// A socket the x_tables option `level` applies to.
fn xtables_socket(level: i32) -> std::io::Result<Socket> {
    let domain = if level == SOL_IPV6 {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    Socket::new(domain, Type::DGRAM, None)
}

/// Sets x_tables option `option` at `level` on `fd`, with no data: the
/// kernel refuses the empty table, but only after Speculor's hook and its
/// own capability check. 1 if denied (EPERM), 0 if the call got past both.
#[allow(unsafe_code)]
fn set_xtables(fd: std::os::fd::RawFd, level: i32, option: i32) -> ExitCode {
    // SAFETY: a null option value of length 0 is valid to pass; the kernel
    // reads nothing of ours.
    let rc = unsafe { libc::setsockopt(fd, level, option, std::ptr::null(), 0) };
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        ExitCode::from(DENIED as u8)
    } else {
        ExitCode::from(OK as u8)
    }
}

/// x_tables configuration on a socket of this process's network.
fn child_xtables(level: i32, option: i32) -> ExitCode {
    match xtables_socket(level) {
        Ok(s) => set_xtables(std::os::fd::AsRawFd::as_raw_fd(&s), level, option),
        Err(_) => ExitCode::from(2),
    }
}

/// x_tables configuration from inside new user and network namespaces.
fn child_userns_xtables(level: i32, option: i32) -> ExitCode {
    if let Err(code) = enter_namespaces(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) {
        return code;
    }
    child_xtables(level, option)
}

/// The way around a check on the caller's credentials: a child
/// enters new user and network namespaces, creates a socket there and hands
/// it to this process, still in the initial user namespace, which as the
/// namespace's owner holds every capability in it and configures x_tables
/// on that socket. 1 if denied, 0 if the call got through, 3 if the child
/// could not create its namespaces, 2 otherwise.
#[allow(unsafe_code)]
fn child_xtables_handoff(level: i32, option: i32) -> ExitCode {
    let mut pair = [0 as libc::c_int; 2];
    // SAFETY: `pair` has room for the two descriptors socketpair writes.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) } != 0 {
        return ExitCode::from(2);
    }
    // SAFETY: this process is single-threaded; the child only makes
    // syscalls and then calls _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ExitCode::from(2);
    }
    if pid == 0 {
        let code = match enter_namespaces(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) {
            Err(_) => 3,
            Ok(()) => match xtables_socket(level) {
                Ok(s) => {
                    if send_fd(pair[1], std::os::fd::AsRawFd::as_raw_fd(&s)) {
                        0
                    } else {
                        2
                    }
                }
                Err(_) => 2,
            },
        };
        // SAFETY: ends the forked child without running the parent's exit
        // handlers.
        unsafe { libc::_exit(code) };
    }
    let fd = recv_fd(pair[0]);
    let mut status = 0;
    // SAFETY: `pid` is our child; `status` is a valid out pointer.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    match fd {
        Some(fd) => {
            let code = set_xtables(fd, level, option);
            // SAFETY: `fd` was received above and is ours to close.
            unsafe { libc::close(fd) };
            code
        }
        None if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 3 => ExitCode::from(3),
        None => ExitCode::from(2),
    }
}

/// Opens a mount context for filesystem `fs` (fsopen). Its user namespace
/// is this process's. `None` if the kernel refuses (printed).
#[allow(unsafe_code)]
fn fsopen(fs: &str) -> Option<libc::c_int> {
    let name = std::ffi::CString::new(fs).ok()?;
    // SAFETY: fsopen takes a C string and flags; the result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_fsopen, name.as_ptr(), 0) };
    if fd < 0 {
        eprintln!("fsopen({fs}): {}", std::io::Error::last_os_error());
        return None;
    }
    Some(fd as libc::c_int)
}

/// Sets one parameter on mount context `fd` (fsconfig: a string, or a flag
/// without a value), and nothing else: no mount is created. 1 if denied
/// (EPERM), 0 if the filesystem got the parameter (whether or not it
/// accepted it).
#[allow(unsafe_code)]
fn fsconfig(fd: libc::c_int, key: Option<&str>, value: Option<&str>) -> ExitCode {
    const FSCONFIG_SET_FLAG: libc::c_long = 0;
    const FSCONFIG_SET_STRING: libc::c_long = 1;
    let key = std::ffi::CString::new(key.unwrap_or("source")).unwrap_or_default();
    let value = value.and_then(|v| std::ffi::CString::new(v).ok());
    let (cmd, val) = match &value {
        Some(v) => (FSCONFIG_SET_STRING, v.as_ptr()),
        None => (FSCONFIG_SET_FLAG, std::ptr::null()),
    };
    // SAFETY: fd is an open mount context; key and value are C strings or
    // null for a flag.
    let rc = unsafe { libc::syscall(libc::SYS_fsconfig, fd, cmd, key.as_ptr(), val, 0) };
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        ExitCode::from(DENIED as u8)
    } else {
        ExitCode::from(OK as u8)
    }
}

fn child_fsconfig(fs: &str, key: Option<&str>, value: Option<&str>) -> ExitCode {
    match fsopen(fs) {
        Some(fd) => fsconfig(fd, key, value),
        None => ExitCode::from(2),
    }
}

/// A child enters new user and mount namespaces and opens a mount context
/// there; this process, still in the initial user namespace, sets the
/// parameter on it. The context keeps its creator's user namespace, which
/// is what the cut looks at. 1 if denied, 0 if not, 3 if the child could not
/// create its namespaces, 2 otherwise.
#[allow(unsafe_code)]
fn child_fsconfig_handoff(fs: &str, key: Option<&str>, value: Option<&str>) -> ExitCode {
    let mut pair = [0 as libc::c_int; 2];
    // SAFETY: `pair` has room for the two descriptors socketpair writes.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) } != 0 {
        return ExitCode::from(2);
    }
    // SAFETY: this process is single-threaded; the child only makes
    // syscalls and then calls _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ExitCode::from(2);
    }
    if pid == 0 {
        let code = match enter_namespaces(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
            Err(_) => 3,
            Ok(()) => match fsopen(fs) {
                Some(fd) if send_fd(pair[1], fd) => 0,
                _ => 2,
            },
        };
        // SAFETY: ends the forked child without running the parent's exit
        // handlers.
        unsafe { libc::_exit(code) };
    }
    let fd = recv_fd(pair[0]);
    let mut status = 0;
    // SAFETY: `pid` is our child; `status` is a valid out pointer.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    match fd {
        Some(fd) => {
            let code = fsconfig(fd, key, value);
            // SAFETY: `fd` was received above and is ours to close.
            unsafe { libc::close(fd) };
            code
        }
        None if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 3 => ExitCode::from(3),
        None => ExitCode::from(2),
    }
}

/// Sends `fd` over the unix socket `via` (SCM_RIGHTS).
#[allow(unsafe_code)]
fn send_fd(via: libc::c_int, fd: libc::c_int) -> bool {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: an all-zero msghdr is valid; the fields set below point at
    // buffers that outlive the sendmsg call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: msg_control has room for one cmsg carrying one int (CMSG_SPACE
    // above), so CMSG_FIRSTHDR is non-null and CMSG_DATA is in bounds.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
        libc::sendmsg(via, &msg, 0) == 1
    }
}

/// Receives a descriptor sent with [`send_fd`].
#[allow(unsafe_code)]
fn recv_fd(via: libc::c_int) -> Option<libc::c_int> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: as in send_fd; recvmsg fills the buffers it is given.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: recvmsg writes within the buffers described by `msg`; the cmsg
    // is checked for the expected type before its data is read.
    unsafe {
        if libc::recvmsg(via, &mut msg, 0) < 1 {
            return None;
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return None;
        }
        Some(std::ptr::read_unaligned(
            libc::CMSG_DATA(cmsg).cast::<libc::c_int>(),
        ))
    }
}

/// Binds an AF_ALG socket to `name` of `kind` ("aead", "skcipher"), which
/// makes the kernel look the algorithm up and, for a template that is not
/// loaded, probe it from a kernel thread (`cryptomgr_probe`). Exit 0 if the
/// bind worked, 1 if denied, 2 otherwise.
#[allow(unsafe_code)]
fn child_alg_bind(kind: &str, name: &str) -> ExitCode {
    let Ok(sock) = Socket::new(
        Domain::from(AF_ALG as i32),
        Type::from(SOCK_SEQPACKET),
        None,
    ) else {
        return ExitCode::from(DENIED as u8);
    };
    // SAFETY: sockaddr_alg is plain data; all-zero is a valid value.
    let mut sa: libc::sockaddr_alg = unsafe { std::mem::zeroed() };
    sa.salg_family = AF_ALG as libc::sa_family_t;
    if kind.len() >= sa.salg_type.len() || name.len() >= sa.salg_name.len() {
        return ExitCode::from(2);
    }
    sa.salg_type[..kind.len()].copy_from_slice(kind.as_bytes());
    sa.salg_name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: the descriptor is open and `sa` is a valid sockaddr_alg of
    // the length given.
    let rc = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&sock),
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_alg>() as libc::socklen_t,
        )
    };
    let err = std::io::Error::last_os_error();
    if rc == 0 {
        ExitCode::from(OK as u8)
    } else if err.raw_os_error() == Some(libc::EPERM) {
        ExitCode::from(DENIED as u8)
    } else {
        eprintln!("bind {kind} {name}: {err}");
        ExitCode::from(2)
    }
}

/// Waits (up to 20 s) for `go` to exist, then tries the socket: stands for
/// a daemon that keeps running the old file across an upgrade.
fn child_alg_on(go: Option<&Path>) -> ExitCode {
    let Some(go) = go else {
        return ExitCode::from(2);
    };
    for _ in 0..400 {
        if go.exists() {
            return child_alg();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ExitCode::from(3)
}

#[allow(unsafe_code)]
fn child_userns() -> ExitCode {
    // SAFETY: unshare takes a flag word and touches no memory of ours. This
    // process is single-threaded, as CLONE_NEWUSER requires.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    if rc == 0 {
        return ExitCode::from(OK as u8);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM) => ExitCode::from(DENIED as u8),
        _ => ExitCode::from(2),
    }
}

struct Lab {
    guard: Guard,
    failed: usize,
}

impl Lab {
    fn line(&mut self, name: &str, ok: bool, detail: &str) {
        let dots = ".".repeat(56usize.saturating_sub(name.len()));
        println!("  {name} {dots} {}", if ok { "PASS" } else { "FAIL" });
        if !detail.is_empty() {
            println!("    {detail}");
        }
        if !ok {
            self.failed += 1;
        }
    }

    /// Runs `cmd` (a child of this process), expects `want` as its exit
    /// code, and checks the decision event agrees.
    fn case(&mut self, name: &str, mut cmd: Command, hook: Hook, want: i32) {
        let child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        let Ok(mut child) = child else {
            self.line(name, false, "cannot spawn child");
            return;
        };
        let pid = child.id();
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let events = self
            .guard
            .poll_events(Duration::from_millis(300))
            .unwrap_or_default();
        let event = events
            .iter()
            .find(|e| e.kind == EventKind::Decision && e.hook == hook && e.tgid == pid);
        let event_ok = match (want, event) {
            (OK, Some(e)) => e.allowed && !e.denied,
            (DENIED, Some(e)) => e.denied && !e.allowed,
            _ => false,
        };
        let outcome = |c: i32| match c {
            OK => "allowed",
            DENIED => "denied (EPERM)",
            _ => "error",
        };
        let detail = format!(
            "child {}, event {}",
            outcome(code),
            match event {
                Some(e) if e.allowed => "allowed by rule",
                Some(e) if e.denied => "denied",
                Some(_) => "audit only",
                None => "missing",
            }
        );
        self.line(name, code == want && event_ok, &detail);
    }
}

fn as_nobody(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new("setpriv");
    c.args([
        format!("--reuid={NOBODY}"),
        format!("--regid={NOBODY}"),
        "--clear-groups".into(),
    ])
    .arg(exe)
    .arg(mode);
    c
}

fn as_root(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new(exe);
    c.arg(mode);
    c
}

fn in_cgroup(exe: &Path, mode: &str) -> Command {
    let mut c = Command::new("sh");
    c.arg("-c")
        .arg(format!(
            "echo $$ > {TEST_CGROUP}/cgroup.procs && exec \"$0\" {mode}"
        ))
        .arg(exe);
    c
}

fn rule(hook: Hook, exe: ExeKey) -> AllowRule {
    AllowRule {
        hook,
        family: (hook == Hook::SocketCreate).then_some(AF_ALG),
        protocol: None,
        module: None,
        exe: Some(exe),
        cgroup_id: None,
        euid: None,
    }
}

fn copy_self(to: &Path) -> std::io::Result<()> {
    let me = std::fs::read_link("/proc/self/exe")?;
    let tmp = to.with_extension("new");
    std::fs::copy(&me, &tmp)?;
    std::fs::rename(&tmp, to)
}

fn run(work: &Path) -> ExitCode {
    let selection = select_tiers(&[Hook::SocketCreate, Hook::UsernsCreate]);
    let Some(_) = selection.tier_of(Hook::SocketCreate) else {
        eprintln!("allowlist: socket_create works at no tier here (run as root?)");
        return ExitCode::from(2);
    };
    let userns = selection.tier_of(Hook::UsernsCreate).is_some();
    let guard = match Guard::load(&selection.chosen) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("allowlist: cannot load guard: {e:#}");
            return ExitCode::from(2);
        }
    };
    let mut lab = Lab { guard, failed: 0 };
    let me = std::process::id();
    let _ = lab.guard.set_target_tgid(me);

    let allowed: PathBuf = work.join("allowed");
    let other: PathBuf = work.join("other");
    if let Err(e) = copy_self(&allowed).and_then(|()| copy_self(&other)) {
        eprintln!("allowlist: cannot copy self into {}: {e}", work.display());
        return ExitCode::from(2);
    }
    let (key_a, key_b) = match (
        identity::resolve_trusted(&allowed),
        identity::resolve_trusted(&other),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            eprintln!("allowlist: cannot resolve keys: {a:?} / {b:?}");
            return ExitCode::from(2);
        }
    };
    println!(
        "work {} · tiers {:?}\n  allowed copy: {key_a}\n  other copy:   {key_b}",
        work.display(),
        selection.chosen
    );

    let _ = lab.guard.set_socket_family(AF_ALG, Action::Deny);
    if userns {
        let _ = lab.guard.set_userns(Action::Deny);
    }

    // What + who.
    let mut rules = vec![AllowRule {
        euid: Some(NOBODY),
        ..rule(Hook::SocketCreate, key_a)
    }];
    if userns {
        rules.push(AllowRule {
            euid: Some(NOBODY),
            ..rule(Hook::UsernsCreate, key_a)
        });
    }
    if let Err(e) = lab.guard.set_allow_rules(&rules) {
        eprintln!("allowlist: cannot set rules: {e:#}");
        return ExitCode::from(2);
    }
    println!("\nrules: allowed copy + uid {NOBODY}");
    lab.case(
        "AF_ALG: allowed copy, allowed user",
        as_nobody(&allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    lab.case(
        "AF_ALG: allowed copy, other user (root)",
        as_root(&allowed, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    lab.case(
        "AF_ALG: other copy (same bytes), allowed user",
        as_nobody(&other, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    if userns {
        lab.case(
            "userns: allowed copy, allowed user",
            as_nobody(&allowed, "--child-userns"),
            Hook::UsernsCreate,
            OK,
        );
        lab.case(
            "userns: allowed copy, other user (root)",
            as_root(&allowed, "--child-userns"),
            Hook::UsernsCreate,
            DENIED,
        );
        lab.case(
            "userns: other copy (same bytes), allowed user",
            as_nobody(&other, "--child-userns"),
            Hook::UsernsCreate,
            DENIED,
        );
    } else {
        println!("  userns cases skipped: userns_create works at no tier on this kernel");
    }

    // What + where.
    let _ = std::fs::create_dir(TEST_CGROUP);
    match identity::cgroup_id(Path::new(TEST_CGROUP)) {
        Ok(cg) => {
            let rules = [AllowRule {
                cgroup_id: Some(cg),
                ..rule(Hook::SocketCreate, key_a)
            }];
            let set = lab.guard.set_allow_rules(&rules);
            println!("\nrules: allowed copy + test cgroup {cg}");
            lab.line("rule with executable and service accepted", set.is_ok(), "");
            lab.case(
                "AF_ALG: allowed copy inside the service",
                in_cgroup(&allowed, "--child-alg"),
                Hook::SocketCreate,
                OK,
            );
            lab.case(
                "AF_ALG: allowed copy outside the service",
                as_root(&allowed, "--child-alg"),
                Hook::SocketCreate,
                DENIED,
            );
        }
        Err(e) => println!("  cgroup cases skipped: {e}"),
    }
    let _ = std::fs::remove_dir(TEST_CGROUP);

    // Validation.
    println!("\nvalidation");
    let exe_only = lab
        .guard
        .set_allow_rules(&[rule(Hook::SocketCreate, key_a)]);
    lab.line(
        "rule with the executable alone is refused",
        exe_only
            .as_ref()
            .is_err_and(|e| e.to_string().contains("launched and injected by anyone")),
        &exe_only.err().map(|e| e.to_string()).unwrap_or_default(),
    );

    automatic(&mut lab, work, &allowed, key_a);

    // Untrusted location.
    println!("\ntrust");
    let open_dir = work.join("world-writable");
    let _ = std::fs::create_dir(&open_dir);
    let _ = Command::new("chmod").arg("0777").arg(&open_dir).status();
    let planted = open_dir.join("tool");
    let refused = copy_self(&planted).is_ok()
        && matches!(
            identity::resolve_trusted(&planted),
            Err(KeyError::Untrusted(_))
        );
    lab.line(
        "a copy in a world-writable directory is untrusted",
        refused,
        "",
    );

    let _ = lab.guard.set_allow_rules(&[]);
    println!(
        "\nSummary: {}",
        if lab.failed == 0 {
            "all checks passed".to_string()
        } else {
            format!("{} check(s) failed", lab.failed)
        }
    );
    ExitCode::SUCCESS
}

/// Upgrades and restarts handled by the resolver and the watcher, with no
/// manual step: what the daemon will do.
fn automatic(lab: &mut Lab, work: &Path, allowed: &Path, old_key: ExeKey) {
    println!("\nautomatic re-resolution (resolver + watcher)");
    let _ = std::fs::create_dir(TEST_CGROUP);
    let specs = vec![
        AllowSpec {
            hook: Hook::SocketCreate,
            family: Some(AF_ALG),
            protocol: None,
            module: None,
            exe: Some(allowed.to_path_buf()),
            service: None,
            euid: Some(NOBODY),
        },
        AllowSpec {
            hook: Hook::SocketCreate,
            family: Some(AF_ALG),
            protocol: None,
            module: None,
            exe: Some(allowed.to_path_buf()),
            service: Some(Service::Cgroup(TEST_CGROUP.into())),
            euid: None,
        },
    ];
    let (mut resolver, watcher) = match (Resolver::new(specs), Watcher::new()) {
        (Ok(r), Ok(w)) => (r, w),
        (r, w) => {
            lab.line(
                "set up resolver and watcher",
                false,
                &format!("{r:?} / {w:?}"),
            );
            return;
        }
    };
    let apply = |lab: &mut Lab, resolver: &mut Resolver| {
        let res = resolver.resolve();
        let set = lab.guard.set_allow_rules(&res.rules);
        for dir in resolver.watch_dirs() {
            let _ = watcher.watch(&dir);
        }
        (res, set.is_ok())
    };
    let (res, set) = apply(lab, &mut resolver);
    lab.line(
        "initial resolution: 2 rules, no problems",
        set && res.rules.len() == 2 && res.problems.is_empty(),
        &format!("{} rules, problems {:?}", res.rules.len(), res.problems),
    );

    // A daemon that started before the upgrade keeps running the old inode.
    let go = work.join("go");
    let _ = std::fs::remove_file(&go);
    let old_daemon = {
        let mut c = as_nobody(allowed, "--child-alg-on");
        c.arg(&go).stdout(Stdio::null()).stderr(Stdio::null());
        c.spawn()
    };
    std::thread::sleep(Duration::from_millis(200));

    // Upgrade: rename a new inode over the path, as package managers do.
    if copy_self(allowed).is_err() {
        lab.line("replace the allowed file", false, "copy failed");
        return;
    }
    lab.case(
        "AF_ALG: new file before re-resolution (stale key)",
        as_nobody(allowed, "--child-alg"),
        Hook::SocketCreate,
        DENIED,
    );
    let woke = watcher.wait(Duration::from_secs(2)).unwrap_or(false);
    lab.line("watcher noticed the upgrade", woke, "");
    let (res, _) = apply(lab, &mut resolver);
    let new_key = identity::resolve_trusted(allowed).ok();
    lab.line(
        "old key kept while a process still runs it",
        res.retained.iter().any(|(_, k)| *k == old_key) && new_key != Some(old_key),
        &format!(
            "now {}, retained {:?}",
            new_key.map(|k| k.to_string()).unwrap_or_default(),
            res.retained
                .iter()
                .map(|(i, k)| format!("spec {i}: {k}"))
                .collect::<Vec<_>>()
        ),
    );
    lab.case(
        "AF_ALG: new file after automatic re-resolution",
        as_nobody(allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    let _ = std::fs::write(&go, b"");
    let old_code = old_daemon
        .ok()
        .and_then(|mut c| c.wait().ok())
        .and_then(|s| s.code());
    let _ = lab.guard.poll_events(Duration::from_millis(200));
    lab.line(
        "AF_ALG: process running the old file still allowed",
        old_code == Some(OK),
        &format!("child exit {old_code:?}"),
    );
    let (res, _) = apply(lab, &mut resolver);
    lab.line(
        "old key dropped once no process runs it",
        res.retained.is_empty() && res.rules.len() == 2,
        &format!("{} rules, retained {}", res.rules.len(), res.retained.len()),
    );

    // Restart: the service's cgroup is removed and created again.
    let old_cg = identity::cgroup_id(Path::new(TEST_CGROUP)).ok();
    let _ = watcher.wait(Duration::from_millis(50));
    let restarted =
        std::fs::remove_dir(TEST_CGROUP).is_ok() && std::fs::create_dir(TEST_CGROUP).is_ok();
    let new_cg = identity::cgroup_id(Path::new(TEST_CGROUP)).ok();
    lab.line(
        "service restart gives a new cgroup id",
        restarted && old_cg.is_some() && new_cg != old_cg,
        &format!("{old_cg:?} -> {new_cg:?}"),
    );
    let woke = watcher.wait(Duration::from_secs(2)).unwrap_or(false);
    lab.line("watcher noticed the restart", woke, "");
    let (res, _) = apply(lab, &mut resolver);
    lab.line(
        "rule follows the new cgroup",
        res.rules
            .iter()
            .any(|r| r.cgroup_id.is_some() && r.cgroup_id == new_cg),
        "",
    );
    lab.case(
        "AF_ALG: allowed file in the restarted service",
        in_cgroup(allowed, "--child-alg"),
        Hook::SocketCreate,
        OK,
    );
    let _ = std::fs::remove_dir(TEST_CGROUP);
}
