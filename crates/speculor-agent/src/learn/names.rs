//! Translating kernel facts into names people review: paths, cgroups,
//! users, address families and times.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use speculor_bpf::identity::{self, ExeKey};

/// Linux address family names, indexed by number (`include/linux/socket.h`).
const FAMILIES: [&str; 46] = [
    "AF_UNSPEC",
    "AF_UNIX",
    "AF_INET",
    "AF_AX25",
    "AF_IPX",
    "AF_APPLETALK",
    "AF_NETROM",
    "AF_BRIDGE",
    "AF_ATMPVC",
    "AF_X25",
    "AF_INET6",
    "AF_ROSE",
    "AF_DECnet",
    "AF_NETBEUI",
    "AF_SECURITY",
    "AF_KEY",
    "AF_NETLINK",
    "AF_PACKET",
    "AF_ASH",
    "AF_ECONET",
    "AF_ATMSVC",
    "AF_RDS",
    "AF_SNA",
    "AF_IRDA",
    "AF_PPPOX",
    "AF_WANPIPE",
    "AF_LLC",
    "AF_IB",
    "AF_MPLS",
    "AF_CAN",
    "AF_TIPC",
    "AF_BLUETOOTH",
    "AF_IUCV",
    "AF_RXRPC",
    "AF_ISDN",
    "AF_PHONET",
    "AF_IEEE802154",
    "AF_CAIF",
    "AF_ALG",
    "AF_NFC",
    "AF_VSOCK",
    "AF_KCM",
    "AF_QIPCRTR",
    "AF_SMC",
    "AF_XDP",
    "AF_MCTP",
];

pub fn family_name(family: u32) -> &'static str {
    FAMILIES.get(family as usize).copied().unwrap_or("AF_?")
}

/// `AF_NETLINK`.
pub const AF_NETLINK: u32 = 16;

/// Netlink protocol names, indexed by number (`include/uapi/linux/netlink.h`;
/// 1 and 17 are unassigned).
const NETLINK_PROTOCOLS: [Option<&str>; 23] = [
    Some("NETLINK_ROUTE"),
    None,
    Some("NETLINK_USERSOCK"),
    Some("NETLINK_FIREWALL"),
    Some("NETLINK_SOCK_DIAG"),
    Some("NETLINK_NFLOG"),
    Some("NETLINK_XFRM"),
    Some("NETLINK_SELINUX"),
    Some("NETLINK_ISCSI"),
    Some("NETLINK_AUDIT"),
    Some("NETLINK_FIB_LOOKUP"),
    Some("NETLINK_CONNECTOR"),
    Some("NETLINK_NETFILTER"),
    Some("NETLINK_IP6_FW"),
    Some("NETLINK_DNRTMSG"),
    Some("NETLINK_KOBJECT_UEVENT"),
    Some("NETLINK_GENERIC"),
    None,
    Some("NETLINK_SCSITRANSPORT"),
    Some("NETLINK_ECRYPTFS"),
    Some("NETLINK_RDMA"),
    Some("NETLINK_CRYPTO"),
    Some("NETLINK_SMC"),
];

pub fn netlink_protocol_name(protocol: i32) -> Option<&'static str> {
    usize::try_from(protocol)
        .ok()
        .and_then(|p| NETLINK_PROTOCOLS.get(p).copied().flatten())
}

/// The netlink protocol called `name` in a policy (`netfilter`, `sock-diag`).
pub fn netlink_protocol_by_name(name: &str) -> Option<i32> {
    let want = format!("NETLINK_{}", name.to_ascii_uppercase().replace('-', "_"));
    NETLINK_PROTOCOLS
        .iter()
        .position(|n| *n == Some(want.as_str()))
        .and_then(|p| i32::try_from(p).ok())
}

/// Line discipline names (`include/uapi/linux/tty.h`), indexed by number.
const LDISCS: [&str; 31] = [
    "N_TTY",
    "N_SLIP",
    "N_MOUSE",
    "N_PPP",
    "N_STRIP",
    "N_AX25",
    "N_X25",
    "N_6PACK",
    "N_MASC",
    "N_R3964",
    "N_PROFIBUS_FDL",
    "N_IRDA",
    "N_SMSBLOCK",
    "N_HDLC",
    "N_SYNC_PPP",
    "N_HCI",
    "N_GIGASET_M101",
    "N_SLCAN",
    "N_PPS",
    "N_V253",
    "N_CAIF",
    "N_GSM0710",
    "N_TI_WL",
    "N_TRACESINK",
    "N_TRACEROUTER",
    "N_NCI",
    "N_SPEAKUP",
    "N_NULL",
    "N_MCTP",
    "N_DEVELOPMENT",
    "N_CAN327",
];

/// A line discipline as a person reads it: `N_HDLC (13)`; -1 is a number
/// that could not be read.
pub fn ldisc_name(disc: i32) -> String {
    match usize::try_from(disc).ok().and_then(|d| LDISCS.get(d)) {
        Some(n) => format!("{n} ({disc})"),
        None if disc < 0 => "(number unreadable)".into(),
        None => format!("number {disc}"),
    }
}

/// IPv4 and IPv6 transport protocol names (`include/uapi/linux/in.h`).
pub fn inet_protocol_name(protocol: i32) -> Option<&'static str> {
    Some(match protocol {
        6 => "IPPROTO_TCP",
        17 => "IPPROTO_UDP",
        33 => "IPPROTO_DCCP",
        132 => "IPPROTO_SCTP",
        136 => "IPPROTO_UDPLITE",
        262 => "IPPROTO_MPTCP",
        _ => return None,
    })
}

/// A socket as a person reads it: `AF_ALG (38)`, or with a protocol,
/// `AF_NETLINK/NETLINK_NETFILTER (16/12)`, `AF_INET/IPPROTO_SCTP (2/132)`.
pub fn socket_name(family: u32, protocol: Option<i32>) -> String {
    match protocol {
        None => format!("{} ({family})", family_name(family)),
        Some(p) => {
            let proto = if family == AF_NETLINK {
                netlink_protocol_name(p).map(str::to_string)
            } else if crate::policy::is_inet(family) {
                inet_protocol_name(p).map(str::to_string)
            } else {
                None
            };
            match proto {
                Some(n) => format!("{}/{n} ({family}/{p})", family_name(family)),
                None => format!("{} protocol {p} ({family}/{p})", family_name(family)),
            }
        }
    }
}

/// User names from `/etc/passwd`, for display.
pub fn users() -> HashMap<u32, String> {
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

/// Path of the executable a process runs, if it is still the file with
/// `key`. A process can exit, or exec something else, between the event and
/// this read; comparing keys catches both. Without a key (filesystem not
/// eligible), the path is for display only.
pub fn proc_exe(tgid: u32, key: Option<ExeKey>) -> Option<PathBuf> {
    let link = PathBuf::from(format!("/proc/{tgid}/exe"));
    let target = std::fs::read_link(&link).ok()?;
    if let Some(key) = key {
        let file = File::open(&link).ok()?;
        if identity::key_of_open(&file).ok()? != key {
            return None;
        }
    }
    let s = target.to_string_lossy();
    Some(PathBuf::from(s.strip_suffix(" (deleted)").unwrap_or(&s)))
}

/// Where executables usually live. Searched only for keys whose process
/// exited before its path could be read.
const EXE_DIRS: [&str; 9] = [
    "/usr/bin",
    "/usr/sbin",
    "/usr/libexec",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/opt",
];

/// Finds the files with the given keys under [`EXE_DIRS`].
pub fn find_executables(wanted: &[ExeKey]) -> HashMap<ExeKey, PathBuf> {
    let mut found = HashMap::new();
    let mut seen_dirs = Vec::new();
    for dir in EXE_DIRS {
        // /usr/lib64 is often a link to /usr/lib: walk each real tree once.
        let Ok(real) = std::fs::canonicalize(dir) else {
            continue;
        };
        if seen_dirs.iter().any(|d: &PathBuf| real.starts_with(d)) {
            continue;
        }
        walk(&real, 0, wanted, &mut found);
        seen_dirs.push(real);
        if found.len() == wanted.len() {
            break;
        }
    }
    found
}

fn walk(dir: &Path, depth: usize, wanted: &[ExeKey], found: &mut HashMap<ExeKey, PathBuf>) {
    if depth > 8 || found.len() == wanted.len() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            walk(&entry.path(), depth + 1, wanted, found);
        } else if meta.is_file()
            && meta.permissions().mode() & 0o111 != 0
            && wanted
                .iter()
                .any(|k| k.ino == meta.ino() && k.dev == meta.dev())
            && let Ok(key) = identity::key_of(&entry.path())
            && wanted.contains(&key)
        {
            found.entry(key).or_insert_with(|| entry.path());
        }
    }
}

/// Every cgroup v2 directory, by id (its cgroupfs inode).
pub fn cgroup_tree() -> HashMap<u64, PathBuf> {
    let mut map = HashMap::new();
    let root = Path::new(identity::CGROUP_ROOT);
    if let Ok(meta) = std::fs::metadata(root) {
        map.insert(meta.ino(), root.to_path_buf());
    }
    walk_cgroups(root, 0, &mut map);
    map
}

fn walk_cgroups(dir: &Path, depth: usize, map: &mut HashMap<u64, PathBuf>) {
    if depth > 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        if entry.file_type().is_ok_and(|t| t.is_dir())
            && let Ok(meta) = entry.metadata()
        {
            map.insert(meta.ino(), entry.path());
            walk_cgroups(&entry.path(), depth + 1, map);
        }
    }
}

/// `2026-11-23T10:04:05Z`.
pub fn utc(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// `1h 2m 3s`.
pub fn span(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s % 3600 / 60, s % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, m, s) => format!("{h}h {m}m {s}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_families() {
        assert_eq!(family_name(38), "AF_ALG");
        assert_eq!(family_name(17), "AF_PACKET");
        assert_eq!(family_name(45), "AF_MCTP");
        assert_eq!(family_name(63), "AF_?");
    }

    #[test]
    fn names_netlink_protocols() {
        assert_eq!(netlink_protocol_name(12), Some("NETLINK_NETFILTER"));
        assert_eq!(netlink_protocol_name(0), Some("NETLINK_ROUTE"));
        assert_eq!(netlink_protocol_name(1), None);
        assert_eq!(netlink_protocol_name(-1), None);
        assert_eq!(netlink_protocol_name(99), None);
        assert_eq!(netlink_protocol_by_name("netfilter"), Some(12));
        assert_eq!(netlink_protocol_by_name("sock-diag"), Some(4));
        assert_eq!(netlink_protocol_by_name("nope"), None);
        assert_eq!(
            socket_name(16, Some(12)),
            "AF_NETLINK/NETLINK_NETFILTER (16/12)"
        );
        assert_eq!(
            socket_name(17, Some(768)),
            "AF_PACKET protocol 768 (17/768)"
        );
        assert_eq!(socket_name(38, None), "AF_ALG (38)");
        assert_eq!(socket_name(2, Some(132)), "AF_INET/IPPROTO_SCTP (2/132)");
        assert_eq!(ldisc_name(13), "N_HDLC (13)");
        assert_eq!(ldisc_name(21), "N_GSM0710 (21)");
        assert_eq!(ldisc_name(-1), "(number unreadable)");
        assert_eq!(ldisc_name(99), "number 99");
        assert_eq!(socket_name(10, Some(33)), "AF_INET6/IPPROTO_DCCP (10/33)");
    }

    #[test]
    fn formats_times() {
        assert_eq!(utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_795_435_445);
        assert_eq!(utc(t), "2026-11-23T12:04:05Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(utc(leap), "2000-02-29T00:00:00Z");
        assert_eq!(span(Duration::from_secs(5)), "5s");
        assert_eq!(span(Duration::from_secs(3723)), "1h 2m 3s");
    }

    #[test]
    fn finds_this_process_executable() {
        let me = std::fs::canonicalize("/proc/self/exe").unwrap();
        let key = identity::key_of(&me).ok();
        if let Some(p) = proc_exe(std::process::id(), key) {
            assert_eq!(p, me);
        } else {
            panic!("own executable not found");
        }
    }

    #[test]
    fn cgroup_tree_contains_the_root() {
        if Path::new(identity::CGROUP_ROOT)
            .join("cgroup.procs")
            .exists()
        {
            assert!(
                cgroup_tree()
                    .values()
                    .any(|p| p == Path::new(identity::CGROUP_ROOT))
            );
        }
    }
}
