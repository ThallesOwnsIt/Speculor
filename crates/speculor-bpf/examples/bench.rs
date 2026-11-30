//! Cost of the guard's hooks on operations that pass (VM lab:
//! `scripts/vm-bench.sh`). Each line is the median over rounds of the mean
//! time per call, in nanoseconds. Run once without Speculor and once with
//! it enforcing, and compare.
//!
//! Usage: bench [rounds] [calls per round]

use std::os::fd::AsRawFd;
use std::time::Instant;

use socket2::{Domain, Socket, Type};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Mean ns per call of `f`, median over `rounds`.
fn measure(rounds: usize, calls: usize, mut f: impl FnMut()) -> f64 {
    // Warm up caches and the JIT'ed programs.
    for _ in 0..calls / 10 {
        f();
    }
    median(
        (0..rounds)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..calls {
                    f();
                }
                t.elapsed().as_nanos() as f64 / calls as f64
            })
            .collect(),
    )
}

#[allow(unsafe_code)]
fn setsockopt_int(fd: i32, level: i32, name: i32, value: i32) {
    // SAFETY: a valid socket, an int option and its size.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
}

#[allow(unsafe_code)]
fn netlink_route() -> i32 {
    // SAFETY: a plain syscall; the descriptor lives as long as the process.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    assert!(fd >= 0, "netlink socket");
    fd
}

#[allow(unsafe_code)]
fn send_netlink(fd: i32, msg: &[u8]) {
    // SAFETY: a valid socket, a buffer of the length given, a zeroed
    // sockaddr_nl (the kernel).
    unsafe {
        let mut dst: libc::sockaddr_nl = std::mem::zeroed();
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        libc::sendto(
            fd,
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&raw const dst).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rounds: usize = args.get(1).and_then(|r| r.parse().ok()).unwrap_or(9);
    let calls: usize = args.get(2).and_then(|c| c.parse().ok()).unwrap_or(200_000);
    let udp = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("udp socket");
    let fd = udp.as_raw_fd();

    // Returns at once in the program: not an IP level.
    let sol_socket = measure(rounds, calls, || {
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)
    });
    // Goes through the program's lookup: an IP level, not an x_tables option.
    let sol_ip = measure(rounds, calls, || {
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL, 64)
    });
    // A TCP option other than TCP_ULP: returns at once too.
    let tcp = Socket::new(Domain::IPV4, Type::STREAM, None).expect("tcp socket");
    let tcp_fd = tcp.as_raw_fd();
    let tcp_nodelay = measure(rounds, calls, || {
        setsockopt_int(tcp_fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)
    });
    // A netlink send on the host's network: the traffic control program
    // returns after a lookup and two reads.
    let nl = netlink_route();
    let noop = {
        let mut m = [0u8; 16];
        m[0..4].copy_from_slice(&16u32.to_ne_bytes());
        m[4..6].copy_from_slice(&1u16.to_ne_bytes()); // NLMSG_NOOP
        m[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
        m
    };
    let netlink = measure(rounds, calls, || send_netlink(nl, &noop));
    // An ioctl other than TIOCSETD: the line discipline program returns at
    // its first compare. Every ioctl on the host pays this.
    let ioctl = measure(rounds, calls, || fionread(fd));
    // socket_create for a family no cut covers, then close.
    let socket_inet = measure(rounds, calls / 4, || {
        drop(Socket::new(Domain::IPV4, Type::DGRAM, None));
    });
    println!("setsockopt SOL_SOCKET/SO_REUSEADDR {sol_socket:8.1} ns");
    println!("setsockopt SOL_IP/IP_TTL           {sol_ip:8.1} ns");
    println!("setsockopt SOL_TCP/TCP_NODELAY     {tcp_nodelay:8.1} ns");
    println!("netlink send NLMSG_NOOP (route)    {netlink:8.1} ns");
    println!("ioctl FIONREAD (socket)            {ioctl:8.1} ns");
    println!("socket AF_INET + close             {socket_inet:8.1} ns");
}

#[allow(unsafe_code)]
fn fionread(fd: std::os::fd::RawFd) {
    let mut n: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int into `n`.
    unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut n) };
}
