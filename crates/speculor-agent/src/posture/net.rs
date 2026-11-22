//! Network-facing services: sockets listening on non-loopback addresses,
//! mapped to their process and systemd unit when permissions allow.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use super::sysroot::SysRoot;

const TCP_LISTEN: &str = "0A";
const UDP_UNCONNECTED: &str = "07";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Listener {
    pub protocol: &'static str,
    pub address: String,
    pub port: u16,
    pub processes: Vec<ProcessRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub exe: Option<String>,
    pub unit: Option<String>,
}

/// Exposed listeners plus how many sockets could not be tied to a process
/// (other users' processes are invisible without root).
pub fn exposed_listeners(root: &SysRoot) -> (Vec<Listener>, usize) {
    let mut sockets = Vec::new();
    for (file, protocol, state) in [
        ("proc/net/tcp", "tcp", TCP_LISTEN),
        ("proc/net/tcp6", "tcp6", TCP_LISTEN),
        ("proc/net/udp", "udp", UDP_UNCONNECTED),
        ("proc/net/udp6", "udp6", UDP_UNCONNECTED),
    ] {
        let text = root.read(file).unwrap_or_default();
        sockets.extend(
            text.lines()
                .skip(1)
                .filter_map(|line| parse_line(line, protocol, state))
                .filter(|s| !s.addr.is_loopback()),
        );
    }

    let wanted: HashSet<u64> = sockets.iter().map(|s| s.inode).collect();
    let owners = socket_owners(root, &wanted);

    let mut merged: HashMap<(&'static str, IpAddr, u16), BTreeSet<ProcessRef>> = HashMap::new();
    let mut unattributed = 0;
    for s in &sockets {
        let entry = merged.entry((s.protocol, s.addr, s.port)).or_default();
        match owners.get(&s.inode) {
            Some(procs) => entry.extend(procs.iter().cloned()),
            None => unattributed += 1,
        }
    }
    let mut listeners: Vec<Listener> = merged
        .into_iter()
        .map(|((protocol, addr, port), procs)| Listener {
            protocol,
            address: addr.to_string(),
            port,
            processes: procs.into_iter().collect(),
        })
        .collect();
    listeners
        .sort_by(|a, b| (a.port, a.protocol, &a.address).cmp(&(b.port, b.protocol, &b.address)));
    (listeners, unattributed)
}

#[derive(Debug, PartialEq, Eq)]
struct RawSocket {
    protocol: &'static str,
    addr: IpAddr,
    port: u16,
    inode: u64,
}

/// One row of `/proc/net/{tcp,udp}[6]`.
fn parse_line(line: &str, protocol: &'static str, want_state: &str) -> Option<RawSocket> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (local, remote, state, inode) = (
        fields.get(1)?,
        fields.get(2)?,
        fields.get(3)?,
        fields.get(9)?,
    );
    if *state != want_state {
        return None;
    }
    let (_, remote_port) = remote.split_once(':')?;
    if protocol.starts_with("udp") && remote_port != "0000" {
        return None;
    }
    let (addr_hex, port_hex) = local.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if port == 0 {
        return None;
    }
    Some(RawSocket {
        protocol,
        addr: parse_addr(addr_hex)?,
        port,
        inode: inode.parse().ok()?,
    })
}

/// The kernel prints each 32-bit word of the address in host byte order.
fn parse_addr(hex: &str) -> Option<IpAddr> {
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(u32::to_ne_bytes);
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(hex)?))),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(&hex[i * 8..i * 8 + 8])?);
            }
            let v6 = Ipv6Addr::from(bytes);
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            })
        }
        _ => None,
    }
}

fn socket_owners(root: &SysRoot, wanted: &HashSet<u64>) -> HashMap<u64, Vec<ProcessRef>> {
    let mut owners: HashMap<u64, Vec<ProcessRef>> = HashMap::new();
    if wanted.is_empty() {
        return owners;
    }
    for pid in root
        .list("proc")
        .iter()
        .filter_map(|n| n.parse::<u32>().ok())
    {
        let mut cached: Option<ProcessRef> = None;
        for fd in root.list(&format!("proc/{pid}/fd")) {
            let Some(target) = root.read_link(&format!("proc/{pid}/fd/{fd}")) else {
                continue;
            };
            let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if wanted.contains(&inode) {
                let process = cached.get_or_insert_with(|| ProcessRef {
                    pid,
                    exe: root.read_link(&format!("proc/{pid}/exe")),
                    unit: root
                        .read(&format!("proc/{pid}/cgroup"))
                        .and_then(|c| systemd_unit(&c)),
                });
                owners.entry(inode).or_default().push(process.clone());
            }
        }
    }
    owners
}

/// Deepest `*.service` in the process's cgroup path.
fn systemd_unit(cgroup: &str) -> Option<String> {
    cgroup
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .flat_map(|path| path.split('/'))
        .rfind(|seg| seg.ends_with(".service"))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::sysroot::fake::FakeRoot;
    use std::os::unix::fs::symlink;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    /// Hex of an IPv4 address as the kernel prints it on this host.
    fn v4(a: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(a))
    }

    fn row(local: &str, remote: &str, state: &str, inode: u64) -> String {
        format!(
            "   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
        )
    }

    #[test]
    fn parses_v4_and_skips_loopback_and_non_listening() {
        let ssh = row(
            &format!("{}:0016", v4([0, 0, 0, 0])),
            "00000000:0000",
            "0A",
            100,
        );
        let local_only = row(
            &format!("{}:1F90", v4([127, 0, 0, 1])),
            "00000000:0000",
            "0A",
            101,
        );
        let established = row(
            &format!("{}:0016", v4([10, 0, 0, 5])),
            "0500000A:C350",
            "01",
            102,
        );
        let fake = FakeRoot::new().file(
            "proc/net/tcp",
            &format!("{HEADER}{ssh}{local_only}{established}"),
        );
        let (listeners, unattributed) = exposed_listeners(&fake.root());
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].address, "0.0.0.0");
        assert_eq!(listeners[0].port, 22);
        assert_eq!(unattributed, 1);
    }

    #[test]
    fn parses_v6_and_v4_mapped_addresses() {
        assert_eq!(
            parse_addr(&"0".repeat(32)),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        let mapped = Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped().octets();
        let hex: String = mapped
            .chunks(4)
            .map(|c| format!("{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]])))
            .collect();
        assert_eq!(
            parse_addr(&hex),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        let loopback6: String = Ipv6Addr::LOCALHOST
            .octets()
            .chunks(4)
            .map(|c| format!("{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]])))
            .collect();
        assert!(parse_addr(&loopback6).unwrap().is_loopback());
    }

    #[test]
    fn udp_keeps_only_unconnected_bound_sockets() {
        let dns = row(
            &format!("{}:0035", v4([0, 0, 0, 0])),
            "00000000:0000",
            "07",
            200,
        );
        let client = row(
            &format!("{}:D431", v4([10, 0, 0, 5])),
            "08080808:0035",
            "07",
            201,
        );
        assert!(parse_line(dns.trim(), "udp", UDP_UNCONNECTED).is_some());
        assert!(parse_line(client.trim(), "udp", UDP_UNCONNECTED).is_none());
    }

    #[test]
    fn maps_sockets_to_processes_and_units() {
        let sshd = row(
            &format!("{}:0016", v4([0, 0, 0, 0])),
            "00000000:0000",
            "0A",
            4242,
        );
        let fake = FakeRoot::new()
            .file("proc/net/tcp", &format!("{HEADER}{sshd}"))
            .file("proc/812/cgroup", "0::/system.slice/sshd.service\n")
            .dir("proc/812/fd");
        symlink("socket:[4242]", fake.base().join("proc/812/fd/3")).unwrap();
        symlink("/usr/bin/sshd", fake.base().join("proc/812/exe")).unwrap();

        let (listeners, unattributed) = exposed_listeners(&fake.root());
        assert_eq!(unattributed, 0);
        let p = &listeners[0].processes[0];
        assert_eq!(p.pid, 812);
        assert_eq!(p.exe.as_deref(), Some("/usr/bin/sshd"));
        assert_eq!(p.unit.as_deref(), Some("sshd.service"));
    }

    #[test]
    fn picks_deepest_service_from_cgroup() {
        assert_eq!(
            systemd_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo.service\n"
            )
            .as_deref(),
            Some("app-foo.service")
        );
        assert_eq!(systemd_unit("0::/init.scope\n"), None);
    }
}
