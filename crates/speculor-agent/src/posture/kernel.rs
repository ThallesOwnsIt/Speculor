//! Kernel identity: release and version, build configuration, boot command
//! line, distribution.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::io::Read;

use serde::Serialize;

use super::sysroot::SysRoot;

/// Upstream version prefix of a kernel release (`5.14.0-427.el9` → 5.14.0).
///
/// Distribution kernels backport features, so this is a floor for feature
/// checks, never proof that a fix is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl KernelVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn parse(release: &str) -> Option<Self> {
        let numeric: String = release
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut parts = numeric.split('.').filter(|p| !p.is_empty());
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        Some(Self::new(major, minor, patch))
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Orders two kernel release strings segment by segment: digit runs compare
/// numerically, other runs lexically, and a digit run sorts after a non-digit
/// run. Good enough to spot "a newer kernel is installed"; not a full rpm or
/// dpkg version comparison.
pub fn compare_release(a: &str, b: &str) -> Ordering {
    let (sa, sb) = (segments(a), segments(b));
    for (x, y) in sa.iter().zip(sb.iter()) {
        let ord = match (x, y) {
            (Segment::Num(x), Segment::Num(y)) => x.cmp(y),
            (Segment::Text(x), Segment::Text(y)) => x.cmp(y),
            (Segment::Num(_), Segment::Text(_)) => Ordering::Greater,
            (Segment::Text(_), Segment::Num(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    sa.len().cmp(&sb.len())
}

#[derive(Debug, PartialEq, Eq)]
enum Segment<'a> {
    Num(u64),
    Text(&'a str),
}

fn segments(s: &str) -> Vec<Segment<'_>> {
    let mut out = Vec::new();
    let mut start = None::<(usize, bool)>;
    for (i, c) in s.char_indices() {
        let kind = if c.is_ascii_digit() {
            Some(true)
        } else if c.is_ascii_alphabetic() {
            Some(false)
        } else {
            None
        };
        match (start, kind) {
            (Some((_, d)), Some(k)) if d == k => {}
            (Some((from, d)), _) => {
                push_segment(&mut out, &s[from..i], d);
                start = kind.map(|k| (i, k));
            }
            (None, Some(k)) => start = Some((i, k)),
            (None, None) => {}
        }
    }
    if let Some((from, d)) = start {
        push_segment(&mut out, &s[from..], d);
    }
    out
}

fn push_segment<'a>(out: &mut Vec<Segment<'a>>, text: &'a str, digits: bool) {
    if digits {
        out.push(Segment::Num(text.parse().unwrap_or(u64::MAX)));
    } else {
        out.push(Segment::Text(text));
    }
}

/// Parsed kernel build configuration (`CONFIG_*`).
#[derive(Debug, Clone)]
pub struct KernelConfig {
    pub source: String,
    values: HashMap<String, String>,
}

impl KernelConfig {
    pub fn parse(source: &str, text: &str) -> Self {
        let mut values = HashMap::new();
        for line in text.lines().map(str::trim) {
            let unset = line
                .strip_prefix("# ")
                .and_then(|rest| rest.strip_suffix(" is not set"))
                .filter(|name| name.starts_with("CONFIG_"));
            if let Some(name) = unset {
                values.insert(name.to_string(), "n".to_string());
            } else if let Some((name, value)) = line
                .split_once('=')
                .filter(|(name, _)| name.starts_with("CONFIG_"))
            {
                values.insert(name.to_string(), value.trim_matches('"').to_string());
            }
        }
        Self {
            source: source.to_string(),
            values,
        }
    }

    /// Finds the configuration of the running kernel.
    pub fn load(root: &SysRoot, release: &str) -> Option<Self> {
        if let Some(gz) = root.read_bytes("proc/config.gz") {
            let mut text = String::new();
            if flate2::read::GzDecoder::new(gz.as_slice())
                .read_to_string(&mut text)
                .is_ok()
            {
                return Some(Self::parse("/proc/config.gz", &text));
            }
        }
        for candidate in [
            format!("boot/config-{release}"),
            format!("lib/modules/{release}/config"),
            format!("usr/lib/modules/{release}/config"),
        ] {
            if let Some(text) = root.read(&candidate) {
                return Some(Self::parse(&format!("/{candidate}"), &text));
            }
        }
        None
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Built in or as a module. An option missing from a loaded config is off.
    pub fn enabled(&self, name: &str) -> bool {
        matches!(self.get(name), Some("y" | "m"))
    }
}

/// `Some(enabled)` when the config is known, `None` when it is not.
pub fn config_flag(config: Option<&KernelConfig>, name: &str) -> Option<bool> {
    config.map(|c| c.enabled(name))
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Distro {
    pub id: Option<String>,
    /// Distributions this one derives from (`ID_LIKE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_like: Option<String>,
    pub version_id: Option<String>,
    pub pretty_name: Option<String>,
}

impl Distro {
    pub fn load(root: &SysRoot) -> Self {
        root.read("etc/os-release")
            .or_else(|| root.read("usr/lib/os-release"))
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn parse(text: &str) -> Self {
        let mut d = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            let value = value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            match key {
                "ID" => d.id = Some(value),
                "ID_LIKE" => d.id_like = Some(value),
                "VERSION_ID" => d.version_id = Some(value),
                "PRETTY_NAME" => d.pretty_name = Some(value),
                _ => {}
            }
        }
        d
    }
}

/// Value of `name=` on the kernel command line, if present.
pub fn cmdline_param(cmdline: &str, name: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .filter_map(|tok| tok.split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .next_back()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::sysroot::fake::FakeRoot;
    use std::io::Write;

    #[test]
    fn parses_distribution_kernel_releases() {
        let cases = [
            ("7.3.4-arch1-2", (7, 3, 4)),
            ("6.6.87.2-microsoft-standard-WSL2", (6, 6, 87)),
            ("4.18.0-305.el8.x86_64", (4, 18, 0)),
            ("5.15.0-91-generic", (5, 15, 0)),
            ("6.1.0-21-amd64", (6, 1, 0)),
            ("6.8", (6, 8, 0)),
        ];
        for (release, (ma, mi, pa)) in cases {
            assert_eq!(
                KernelVersion::parse(release),
                Some(KernelVersion::new(ma, mi, pa)),
                "{release}"
            );
        }
        assert_eq!(KernelVersion::parse("garbage"), None);
        assert_eq!(KernelVersion::parse("6"), None);
    }

    #[test]
    fn orders_releases_like_a_human_would() {
        use Ordering::*;
        let cases = [
            ("7.3.5-arch1-1", "7.3.4-arch1-2", Greater),
            ("6.8.0-48-generic", "6.8.0-45-generic", Greater),
            (
                "5.14.0-503.11.1.el9_5.x86_64",
                "5.14.0-427.13.1.el9_4.x86_64",
                Greater,
            ),
            ("6.1.0-21-amd64", "6.1.0-25-amd64", Less),
            ("6.10.0", "6.9.0", Greater),
            ("6.8.0-45-generic", "6.8.0-45-generic", Equal),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_release(a, b), want, "{a} vs {b}");
        }
    }

    #[test]
    fn parses_kernel_config_lines() {
        let cfg = KernelConfig::parse(
            "test",
            "CONFIG_BPF_LSM=y\n# CONFIG_IO_URING is not set\nCONFIG_LSM=\"landlock,bpf\"\nCONFIG_KPROBES=m\n",
        );
        assert!(cfg.enabled("CONFIG_BPF_LSM"));
        assert!(cfg.enabled("CONFIG_KPROBES"));
        assert!(!cfg.enabled("CONFIG_IO_URING"));
        assert!(!cfg.enabled("CONFIG_MISSING"));
        assert_eq!(cfg.get("CONFIG_LSM"), Some("landlock,bpf"));
        assert_eq!(cfg.get("CONFIG_IO_URING"), Some("n"));
    }

    #[test]
    fn loads_gzipped_proc_config_first() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"CONFIG_BPF_LSM=y\n").unwrap();
        let bytes = gz.finish().unwrap();
        let fake = FakeRoot::new().file("boot/config-6.1.0", "CONFIG_BPF_LSM=n\n");
        std::fs::create_dir_all(fake.base().join("proc")).unwrap();
        std::fs::write(fake.base().join("proc/config.gz"), bytes).unwrap();

        let cfg = KernelConfig::load(&fake.root(), "6.1.0").unwrap();
        assert_eq!(cfg.source, "/proc/config.gz");
        assert!(cfg.enabled("CONFIG_BPF_LSM"));
    }

    #[test]
    fn falls_back_to_boot_config() {
        let fake = FakeRoot::new().file("boot/config-6.1.0-21-amd64", "CONFIG_BPF_LSM=y\n");
        let cfg = KernelConfig::load(&fake.root(), "6.1.0-21-amd64").unwrap();
        assert_eq!(cfg.source, "/boot/config-6.1.0-21-amd64");
        assert!(KernelConfig::load(&fake.root(), "6.1.0-other").is_none());
    }

    #[test]
    fn parses_os_release() {
        let d = Distro::parse(
            "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME='Ubuntu 24.04.1 LTS'\n",
        );
        assert_eq!(d.id.as_deref(), Some("ubuntu"));
        assert_eq!(d.version_id.as_deref(), Some("24.04"));
        assert_eq!(d.pretty_name.as_deref(), Some("Ubuntu 24.04.1 LTS"));
    }

    #[test]
    fn reads_cmdline_parameters() {
        let line = "BOOT_IMAGE=/vmlinuz root=UUID=x ro lsm=landlock,yama,bpf quiet lsm=yama,bpf";
        assert_eq!(cmdline_param(line, "lsm").as_deref(), Some("yama,bpf"));
        assert_eq!(cmdline_param(line, "ia32_emulation"), None);
    }
}
