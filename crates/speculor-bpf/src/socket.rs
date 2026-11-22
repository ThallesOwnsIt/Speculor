//! Address-family guard on `socket_create`, at T1 (BPF-LSM) or T1b
//! (`fmod_ret` on `security_socket_create`, experimental).

use std::mem::MaybeUninit;
use std::sync::mpsc;
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, RingBuffer, RingBufferBuilder};

use crate::skel::socket::{SocketSkel, SocketSkelBuilder};

pub const AF_INET: u32 = 2;
pub const AF_ALG: u32 = 38;
/// Families at or above this value are never filtered (map size).
pub const MAX_FAMILY: u32 = 64;

/// How the program is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attach {
    /// T1: BPF-LSM program on the `socket_create` hook.
    Lsm,
    /// T1b: `fmod_ret` program on `security_socket_create`.
    FmodRet,
}

impl Attach {
    pub fn tier(self) -> &'static str {
        match self {
            Attach::Lsm => "T1",
            Attach::FmodRet => "T1b",
        }
    }

    pub fn section(self) -> &'static str {
        match self {
            Attach::Lsm => "lsm/socket_create",
            Attach::FmodRet => "fmod_ret/security_socket_create",
        }
    }
}

/// Rule for one address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    None = 0,
    Audit = 1,
    Deny = 2,
}

/// One decision reported by the kernel side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEvent {
    pub tgid: u32,
    pub uid: u32,
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub action: u8,
    pub tier: u8,
    pub denied: bool,
    /// Device of the executable's superblock, kernel encoding.
    pub exe_dev: u32,
    pub exe_ino: u64,
    /// Process name, for display only: any process can set it.
    pub comm: String,
}

/// Size of `struct event` in `socket.bpf.c`.
const EVENT_SIZE: usize = 56;

impl SocketEvent {
    /// Decodes `struct event` (see `socket.bpf.c`, `struct socket_event`) without unsafe casts.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < EVENT_SIZE {
            return None;
        }
        let u32_at =
            |o: usize| u32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let i32_at =
            |o: usize| i32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let mut ino = [0u8; 8];
        ino.copy_from_slice(&data[0..8]);
        let comm_bytes = &data[36..52];
        let comm_len = comm_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(comm_bytes.len());
        Some(Self {
            exe_ino: u64::from_ne_bytes(ino),
            exe_dev: u32_at(8),
            tgid: u32_at(12),
            uid: u32_at(16),
            family: i32_at(20),
            sock_type: i32_at(24),
            protocol: i32_at(28),
            action: data[32],
            tier: data[33],
            denied: data[34] != 0,
            comm: String::from_utf8_lossy(&comm_bytes[..comm_len]).into_owned(),
        })
    }
}

/// Converts a kernel-internal `dev_t` (major << 20 | minor) to the encoding
/// `stat(2)` reports in `st_dev`.
pub fn kernel_dev_to_user(dev: u32) -> u64 {
    let major = u64::from(dev >> 20);
    let minor = u64::from(dev & 0xfffff);
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// A loaded and attached `socket_create` guard. Dropping it detaches the
/// program; nothing is pinned.
pub struct SocketGuard {
    // Field order is drop order: ring buffer, link, then the BPF object.
    ringbuf: RingBuffer<'static>,
    events: mpsc::Receiver<SocketEvent>,
    _link: Link,
    skel: SocketSkel<'static>,
    attach: Attach,
}

impl std::fmt::Debug for SocketGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketGuard")
            .field("attach", &self.attach)
            .finish_non_exhaustive()
    }
}

impl SocketGuard {
    /// Loads the program and attaches it. Every family starts at
    /// [`Action::None`], so attaching alone changes nothing.
    pub fn load(attach: Attach) -> libbpf_rs::Result<Self> {
        // The skeleton borrows its object storage for its whole life. A guard
        // lives as long as the agent, so leaking this small box is the simple,
        // safe way to give it a 'static home.
        let storage: &'static mut MaybeUninit<OpenObject> =
            Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = SocketSkelBuilder::default().open(storage)?;
        match attach {
            Attach::Lsm => open.progs.t1b_socket_create.set_autoload(false),
            Attach::FmodRet => open.progs.t1_socket_create.set_autoload(false),
        }
        let skel = open.load()?;
        let link = match attach {
            Attach::Lsm => skel.progs.t1_socket_create.attach_lsm()?,
            Attach::FmodRet => skel.progs.t1b_socket_create.attach_trace()?,
        };

        let (tx, events) = mpsc::channel();
        let mut builder = RingBufferBuilder::new();
        builder.add(&skel.maps.socket_events, move |data: &[u8]| {
            if let Some(event) = SocketEvent::parse(data) {
                let _ = tx.send(event);
            }
            0
        })?;
        let ringbuf = builder.build()?;

        Ok(Self {
            ringbuf,
            events,
            _link: link,
            skel,
            attach,
        })
    }

    pub fn attach(&self) -> Attach {
        self.attach
    }

    /// Restricts every rule to one thread group (0 = all processes).
    pub fn set_target_tgid(&self, tgid: u32) -> libbpf_rs::Result<()> {
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&tgid.to_ne_bytes());
        self.skel
            .maps
            .socket_config
            .update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)
    }

    pub fn set_family(&self, family: u32, action: Action) -> libbpf_rs::Result<()> {
        if family >= MAX_FAMILY {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("address family {family} is out of range (max {MAX_FAMILY})"),
            )
            .into());
        }
        self.skel
            .maps
            .socket_rules
            .update(&family.to_ne_bytes(), &[action as u8], MapFlags::ANY)
    }

    /// Waits up to `timeout` for events and returns everything received.
    pub fn poll_events(&self, timeout: Duration) -> libbpf_rs::Result<Vec<SocketEvent>> {
        self.ringbuf.poll(timeout)?;
        Ok(self.events.try_iter().collect())
    }

    /// Events lost because the ring buffer was full.
    pub fn dropped(&self) -> libbpf_rs::Result<u64> {
        let value = self
            .skel
            .maps
            .socket_dropped
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
            .unwrap_or_default();
        let mut bytes = [0u8; 8];
        let n = value.len().min(8);
        bytes[..n].copy_from_slice(&value[..n]);
        Ok(u64::from_ne_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut d = vec![0u8; EVENT_SIZE];
        d[0..8].copy_from_slice(&123_456u64.to_ne_bytes());
        d[8..12].copy_from_slice(&((8u32 << 20) | 1).to_ne_bytes());
        d[12..16].copy_from_slice(&4242u32.to_ne_bytes());
        d[16..20].copy_from_slice(&1000u32.to_ne_bytes());
        d[20..24].copy_from_slice(&38i32.to_ne_bytes());
        d[24..28].copy_from_slice(&5i32.to_ne_bytes());
        d[28..32].copy_from_slice(&0i32.to_ne_bytes());
        d[32] = Action::Deny as u8;
        d[33] = 2;
        d[34] = 1;
        d[36..41].copy_from_slice(b"lab\0x");
        d
    }

    #[test]
    fn parses_events() {
        let e = SocketEvent::parse(&sample()).unwrap();
        assert_eq!(e.exe_ino, 123_456);
        assert_eq!(e.tgid, 4242);
        assert_eq!(e.uid, 1000);
        assert_eq!(e.family, 38);
        assert_eq!(e.sock_type, 5);
        assert_eq!(e.action, 2);
        assert_eq!(e.tier, 2);
        assert!(e.denied);
        assert_eq!(e.comm, "lab");
    }

    #[test]
    fn rejects_short_events() {
        assert_eq!(SocketEvent::parse(&[0u8; EVENT_SIZE - 1]), None);
    }

    #[test]
    fn converts_kernel_dev_to_stat_encoding() {
        // 8:1 (sda1) is 0x801 in st_dev; 259:2 (nvme0n1p2) is 0x10302.
        assert_eq!(kernel_dev_to_user((8 << 20) | 1), 0x801);
        assert_eq!(kernel_dev_to_user((259 << 20) | 2), 0x10302);
        // Minor bits above 0xff move to bit 20 and up: 0:0x123 is 0x100023.
        assert_eq!(kernel_dev_to_user(0x123), 0x10_0023);
    }
}
