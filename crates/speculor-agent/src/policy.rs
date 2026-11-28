//! Policy files: allow rules as people write and review them (TOML).
//!
//! ```toml
//! [[allow]]
//! hook = "socket_create"
//! family = 38                  # AF_ALG
//! exe = "/usr/lib/iwd/iwd"
//! unit = "iwd.service"
//! ```
//!
//! Fields: `hook` (required), `family` and optionally `protocol`
//! (socket_create), `module` (kernel_module_request), `exe`, one of `unit`
//! or `cgroup`, and `euid`. A rule needs `unit`, `cgroup` or `euid`; `exe`
//! never stands alone (ADR 0004). Unknown fields are errors, so a typo
//! cannot silently widen or narrow a rule.
//!
//! What gets cut, i.e. denied unless an allow rule matches, is in `[cut]`;
//! nothing is cut without it. Approved kernel-thread requests (ADR 0005)
//! are `[[kernel]]` tables:
//!
//! ```toml
//! [cut]
//! socket_families = "rare"     # all but unix, inet, inet6, netlink; or [38, 19]
//! userns = true                # creating user namespaces
//! userns_inside = ["netlink-netfilter"]  # cut inside user namespaces (ADR 0006)
//! module_autoload = true       # the request matrix of ADR 0005
//! risky_modules = ["net-pf-38", "algif-*"]
//! blocked_modules = []         # refused at load, whoever asks
//! module_integrity = true      # module files: root-owned, under /lib/modules
//! executor = true              # usermode helper: root-owned files only
//!
//! [[kernel]]
//! function = "some_kernel_function"
//! module = "crypto-xyz"        # omit for any module
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;
use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::{Hook, MAX_FAMILY, MODULE_NAME_LEN, USERNS_INSIDE_MAX};

use crate::learn::names::{self, AF_NETLINK};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    allow: Vec<AllowEntry>,
    cut: Option<CutEntry>,
    #[serde(default)]
    kernel: Vec<KernelEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CutEntry {
    #[serde(default)]
    socket_families: Option<FamiliesEntry>,
    #[serde(default)]
    userns: bool,
    #[serde(default)]
    userns_inside: Vec<String>,
    #[serde(default)]
    module_autoload: bool,
    #[serde(default)]
    risky_modules: Vec<String>,
    #[serde(default)]
    blocked_modules: Vec<String>,
    #[serde(default)]
    module_integrity: bool,
    #[serde(default)]
    executor: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FamiliesEntry {
    Named(String),
    List(Vec<u32>),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KernelEntry {
    function: String,
    module: Option<String>,
}

/// Socket families a policy cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Families {
    None,
    /// Every family except unix, inet, inet6 and netlink.
    Rare,
    List(Vec<u32>),
}

impl Families {
    /// The families this cuts.
    pub fn resolve(&self) -> Vec<u32> {
        match self {
            Families::None => Vec::new(),
            Families::Rare => (0..MAX_FAMILY)
                .filter(|f| !crate::learn::EVERYDAY_FAMILIES.contains(f))
                .collect(),
            Families::List(l) => l.clone(),
        }
    }
}

/// A socket operation cut for callers inside a user namespace (ADR 0006).
/// Written `netlink-netfilter`, or `16/12`, or `17/*` for every protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UsernsOp {
    pub family: u32,
    /// `None`: every protocol of the family.
    pub protocol: Option<i32>,
}

impl UsernsOp {
    /// nf_tables configuration (`NETLINK_NETFILTER`).
    pub const NETFILTER: Self = Self {
        family: AF_NETLINK,
        protocol: Some(12),
    };

    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "cut.userns_inside: {s:?} is not \"netlink-<protocol>\" or \"<family>/<protocol>\" \
                 (protocol may be *)"
            )
        };
        let op = if let Some(name) = s.strip_prefix("netlink-") {
            Self {
                family: AF_NETLINK,
                protocol: Some(names::netlink_protocol_by_name(name).ok_or_else(bad)?),
            }
        } else {
            let (f, p) = s.split_once('/').ok_or_else(bad)?;
            Self {
                family: f.trim().parse().map_err(|_| bad())?,
                protocol: match p.trim() {
                    "*" => None,
                    p => Some(p.parse().map_err(|_| bad())?),
                },
            }
        };
        if op.family >= MAX_FAMILY {
            return Err(format!(
                "cut.userns_inside: socket family {} is out of range",
                op.family
            ));
        }
        Ok(op)
    }

    /// The policy spelling: a name when there is one.
    pub fn name(&self) -> String {
        match (self.family, self.protocol) {
            (AF_NETLINK, Some(p)) if names::netlink_protocol_name(p).is_some() => format!(
                "netlink-{}",
                names::netlink_protocol_name(p)
                    .unwrap_or_default()
                    .trim_start_matches("NETLINK_")
                    .to_ascii_lowercase()
                    .replace('_', "-")
            ),
            (f, Some(p)) => format!("{f}/{p}"),
            (f, None) => format!("{f}/*"),
        }
    }

    /// For people: `AF_NETLINK/NETLINK_NETFILTER (16/12)`.
    pub fn describe(&self) -> String {
        names::socket_name(self.family, self.protocol)
    }
}

/// The operations P9 (ADR 0006) cuts inside user namespaces by default:
/// the ones that are clearly dangerous and rarely legitimate there. The rest
/// is the operator's choice.
pub fn default_userns_inside() -> Vec<UsernsOp> {
    vec![UsernsOp::NETFILTER]
}

/// What a policy denies unless an allow rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub socket_families: Families,
    /// Creating user namespaces.
    pub userns: bool,
    /// Socket operations denied to callers inside a user namespace.
    pub userns_inside: Vec<UsernsOp>,
    /// The ADR 0005 request matrix for module autoload.
    pub module_autoload: bool,
    pub risky_modules: Vec<String>,
    pub blocked_modules: Vec<String>,
    pub module_integrity: bool,
    pub executor: bool,
}

/// An approved (kernel function, module) pair; `None` = any module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelApproval {
    pub function: String,
    pub module: Option<String>,
}

/// A whole policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub allow: Vec<AllowSpec>,
    pub cut: Option<Cut>,
    pub kernel: Vec<KernelApproval>,
}

fn check_module_pattern(p: &str, what: &str) -> Result<(), String> {
    let name = p.strip_suffix('*').unwrap_or(p);
    if (name.is_empty() && !p.ends_with('*'))
        || name.len() >= MODULE_NAME_LEN
        || name.contains('\0')
    {
        return Err(format!("{what}: bad module name {p:?}"));
    }
    Ok(())
}

/// Parses and validates a whole policy.
pub fn parse_policy(text: &str) -> Result<Policy, String> {
    let file: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let allow = allow_specs(file.allow)?;
    let cut = match file.cut {
        None => None,
        Some(c) => {
            let socket_families = match c.socket_families {
                None => Families::None,
                Some(FamiliesEntry::Named(n)) if n == "rare" => Families::Rare,
                Some(FamiliesEntry::Named(n)) if n == "none" => Families::None,
                Some(FamiliesEntry::Named(n)) => {
                    return Err(format!(
                        "cut: socket_families must be \"rare\", \"none\" or a list, not {n:?}"
                    ));
                }
                Some(FamiliesEntry::List(l)) => {
                    if let Some(f) = l.iter().find(|f| **f >= MAX_FAMILY) {
                        return Err(format!("cut: socket family {f} is out of range"));
                    }
                    Families::List(l)
                }
            };
            for p in &c.risky_modules {
                check_module_pattern(p, "cut.risky_modules")?;
            }
            for p in &c.blocked_modules {
                if p.ends_with('*') {
                    return Err(format!(
                        "cut.blocked_modules: {p:?}: blocks take exact names"
                    ));
                }
                check_module_pattern(p, "cut.blocked_modules")?;
            }
            let mut userns_inside = Vec::new();
            for s in &c.userns_inside {
                let op = UsernsOp::parse(s)?;
                if !userns_inside.contains(&op) {
                    userns_inside.push(op);
                }
            }
            if userns_inside.len() > USERNS_INSIDE_MAX {
                return Err(format!(
                    "cut.userns_inside: more than {USERNS_INSIDE_MAX} operations"
                ));
            }
            Some(Cut {
                socket_families,
                userns: c.userns,
                userns_inside,
                module_autoload: c.module_autoload,
                risky_modules: c.risky_modules,
                blocked_modules: c.blocked_modules,
                module_integrity: c.module_integrity,
                executor: c.executor,
            })
        }
    };
    let kernel = file
        .kernel
        .into_iter()
        .enumerate()
        .map(|(i, k)| {
            if k.function.is_empty() {
                return Err(format!("kernel rule {}: empty function", i + 1));
            }
            if let Some(m) = &k.module {
                check_module_pattern(m, &format!("kernel rule {}", i + 1))?;
            }
            Ok(KernelApproval {
                function: k.function,
                module: k.module,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(Policy { allow, cut, kernel })
}

pub fn load_policy(path: &Path) -> Result<Policy, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_policy(&text).map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowEntry {
    hook: String,
    family: Option<u32>,
    protocol: Option<i32>,
    module: Option<String>,
    exe: Option<PathBuf>,
    unit: Option<String>,
    cgroup: Option<PathBuf>,
    euid: Option<u32>,
}

/// Hook by its policy name (`socket_create`, ...).
pub fn hook_by_name(name: &str) -> Option<Hook> {
    Hook::ALL.into_iter().find(|h| h.name() == name)
}

/// Parses and validates a policy's allow rules. Errors name the rule
/// (1-based).
pub fn parse(text: &str) -> Result<Vec<AllowSpec>, String> {
    parse_policy(text).map(|p| p.allow)
}

fn allow_specs(entries: Vec<AllowEntry>) -> Result<Vec<AllowSpec>, String> {
    entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let n = i + 1;
            let hook = hook_by_name(&e.hook)
                .ok_or_else(|| format!("rule {n}: unknown hook {:?}", e.hook))?;
            let service = match (e.unit, e.cgroup) {
                (Some(_), Some(_)) => {
                    return Err(format!("rule {n}: give either unit or cgroup, not both"));
                }
                (Some(u), None) => Some(Service::Unit(u)),
                (None, Some(c)) => Some(Service::Cgroup(c)),
                (None, None) => None,
            };
            if let Some(exe) = &e.exe
                && !exe.is_absolute()
            {
                return Err(format!("rule {n}: exe must be an absolute path"));
            }
            let spec = AllowSpec {
                hook,
                family: e.family,
                protocol: e.protocol,
                module: e.module,
                exe: e.exe,
                service,
                euid: e.euid,
            };
            spec.validate().map_err(|err| format!("rule {n}: {err}"))?;
            Ok(spec)
        })
        .collect()
}

pub fn load(path: &Path) -> Result<Vec<AllowSpec>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// TOML basic string, escaped.
pub fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A `[cut]` table.
pub fn render_cut(cut: &Cut) -> String {
    let list = |v: &[String]| v.iter().map(|m| toml_str(m)).collect::<Vec<_>>().join(", ");
    let families = match &cut.socket_families {
        Families::None => toml_str("none"),
        Families::Rare => toml_str("rare"),
        Families::List(l) => format!(
            "[{}]",
            l.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        ),
    };
    let inside: Vec<String> = cut.userns_inside.iter().map(UsernsOp::name).collect();
    format!(
        "[cut]\nsocket_families = {families}\nuserns = {}\nuserns_inside = [{}]\n\
         module_autoload = {}\nrisky_modules = [{}]\nblocked_modules = [{}]\n\
         module_integrity = {}\nexecutor = {}\n",
        cut.userns,
        list(&inside),
        cut.module_autoload,
        list(&cut.risky_modules),
        list(&cut.blocked_modules),
        cut.module_integrity,
        cut.executor
    )
}

/// A `[[kernel]]` table.
pub fn render_kernel(k: &KernelApproval) -> String {
    let mut s = format!("[[kernel]]\nfunction = {}\n", toml_str(&k.function));
    if let Some(m) = &k.module {
        s += &format!("module = {}\n", toml_str(m));
    }
    s
}

/// One `[[allow]]` table for `spec`. Paths that are not valid UTF-8 cannot
/// be written as TOML strings; they yield `None`.
pub fn render_spec(spec: &AllowSpec) -> Option<String> {
    let mut s = String::from("[[allow]]\n");
    s += &format!("hook = {}\n", toml_str(spec.hook.name()));
    if let Some(f) = spec.family {
        s += &format!("family = {f}\n");
    }
    if let Some(p) = spec.protocol {
        s += &format!("protocol = {p}\n");
    }
    if let Some(m) = &spec.module {
        s += &format!("module = {}\n", toml_str(m));
    }
    if let Some(exe) = &spec.exe {
        s += &format!("exe = {}\n", toml_str(exe.to_str()?));
    }
    match &spec.service {
        Some(Service::Unit(u)) => s += &format!("unit = {}\n", toml_str(u)),
        Some(Service::Cgroup(c)) => s += &format!("cgroup = {}\n", toml_str(c.to_str()?)),
        None => {}
    }
    if let Some(uid) = spec.euid {
        s += &format!("euid = {uid}\n");
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_policy() {
        let specs = parse(
            r#"
            [[allow]]
            hook = "socket_create"
            family = 38
            exe = "/usr/lib/iwd/iwd"
            unit = "iwd.service"

            [[allow]]
            hook = "userns_create"
            exe = "/usr/bin/podman"
            euid = 1000

            [[allow]]
            hook = "kernel_module_request"
            module = "tcp_bbr"
            cgroup = "/sys/fs/cgroup/system.slice/x.service"
            "#,
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].service, Some(Service::Unit("iwd.service".into())));
        assert_eq!(specs[1].euid, Some(1000));
        assert_eq!(specs[2].module.as_deref(), Some("tcp_bbr"));
    }

    #[test]
    fn empty_policy_is_valid() {
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn rejects_what_alone_typos_and_ambiguity() {
        let exe_only = "[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/usr/bin/x\"\n";
        assert!(parse(exe_only).unwrap_err().contains("ADR 0004"));
        let typo = "[[allow]]\nhook = \"socket_create\"\nfamily = 38\neuid = 0\nexee = \"/x\"\n";
        assert!(parse(typo).is_err());
        let both = "[[allow]]\nhook = \"userns_create\"\nunit = \"a.service\"\ncgroup = \"/sys/fs/cgroup/a\"\n";
        assert!(parse(both).unwrap_err().contains("not both"));
        let hook = "[[allow]]\nhook = \"socket\"\neuid = 0\n";
        assert!(parse(hook).unwrap_err().contains("unknown hook"));
        let relative = "[[allow]]\nhook = \"userns_create\"\nexe = \"bin/x\"\neuid = 0\n";
        assert!(parse(relative).unwrap_err().contains("absolute"));
    }

    #[test]
    fn parses_cut_and_kernel_approvals() {
        let p = parse_policy(
            r#"
            [cut]
            socket_families = "rare"
            userns = true
            module_autoload = true
            risky_modules = ["net-pf-38", "nft-*"]
            blocked_modules = ["algif_aead"]
            module_integrity = true
            executor = true

            [[kernel]]
            function = "some_driver_work"
            module = "crypto-ccm"

            [[kernel]]
            function = "other_work"
            "#,
        )
        .unwrap();
        let cut = p.cut.unwrap();
        assert_eq!(cut.socket_families, Families::Rare);
        assert_eq!(cut.socket_families.resolve().len(), 60);
        assert!(cut.userns && cut.module_autoload && cut.module_integrity && cut.executor);
        assert_eq!(p.kernel.len(), 2);
        assert_eq!(p.kernel[1].module, None);
    }

    #[test]
    fn nothing_is_cut_without_a_cut_table() {
        let p = parse_policy("[[allow]]\nhook = \"userns_create\"\neuid = 0\n").unwrap();
        assert!(p.cut.is_none());
        let empty = parse_policy("[cut]\n").unwrap().cut.unwrap();
        assert_eq!(empty.socket_families, Families::None);
        assert!(!empty.userns && !empty.module_autoload && !empty.executor);
    }

    #[test]
    fn rejects_bad_cuts() {
        for bad in [
            "[cut]\nsocket_families = \"most\"\n",
            "[cut]\nsocket_families = [64]\n",
            "[cut]\nblocked_modules = [\"algif-*\"]\n",
            "[cut]\nrisky_modules = [\"\"]\n",
            "[cut]\nuserns = true\nuser_ns = true\n",
            "[[kernel]]\nfunction = \"\"\n",
            "[cut]\nuserns_inside = [\"netlink-nope\"]\n",
            "[cut]\nuserns_inside = [\"64/1\"]\n",
            "[cut]\nuserns_inside = [\"16\"]\n",
            "[cut]\nuserns_inside = [\"16/x\"]\n",
            "[[allow]]\nhook = \"userns_create\"\nprotocol = 12\neuid = 0\n",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_operations_cut_inside_user_namespaces() {
        let cut = parse_policy(
            "[cut]\nuserns = false\n\
             userns_inside = [\"netlink-netfilter\", \"16/0\", \"17/*\", \"16/12\"]\n",
        )
        .unwrap()
        .cut
        .unwrap();
        assert!(!cut.userns);
        assert_eq!(
            cut.userns_inside,
            vec![
                UsernsOp::NETFILTER,
                UsernsOp {
                    family: 16,
                    protocol: Some(0)
                },
                UsernsOp {
                    family: 17,
                    protocol: None
                },
            ],
            "duplicates merged, names and numbers agree"
        );
        let names: Vec<String> = cut.userns_inside.iter().map(UsernsOp::name).collect();
        assert_eq!(names, ["netlink-netfilter", "netlink-route", "17/*"]);
        assert_eq!(
            UsernsOp::NETFILTER.describe(),
            "AF_NETLINK/NETLINK_NETFILTER (16/12)"
        );
        assert_eq!(default_userns_inside(), vec![UsernsOp::NETFILTER]);
        assert!(
            parse_policy("[cut]\n")
                .unwrap()
                .cut
                .unwrap()
                .userns_inside
                .is_empty(),
            "nothing is cut inside user namespaces unless the policy says so"
        );
    }

    #[test]
    fn socket_rules_may_name_a_protocol() {
        let specs = parse(
            "[[allow]]\nhook = \"socket_create\"\nfamily = 16\nprotocol = 12\n\
             exe = \"/usr/bin/netavark\"\neuid = 1000\n",
        )
        .unwrap();
        assert_eq!(specs[0].protocol, Some(12));
        assert_eq!(parse(&render_spec(&specs[0]).unwrap()).unwrap(), specs);
    }

    #[test]
    fn rendered_cut_and_kernel_parse_back() {
        let cut = Cut {
            socket_families: Families::List(vec![38, 19]),
            userns: true,
            userns_inside: vec![
                UsernsOp::NETFILTER,
                UsernsOp {
                    family: 17,
                    protocol: None,
                },
            ],
            module_autoload: true,
            risky_modules: vec!["net-pf-38".into(), "crypto-*".into()],
            blocked_modules: vec!["algif_aead".into()],
            module_integrity: false,
            executor: true,
        };
        let k = KernelApproval {
            function: "f".into(),
            module: Some("crypto-ccm".into()),
        };
        let p = parse_policy(&format!("{}\n{}", render_cut(&cut), render_kernel(&k))).unwrap();
        assert_eq!(p.cut, Some(cut));
        assert_eq!(p.kernel, vec![k]);
    }

    #[test]
    fn rendered_specs_parse_back() {
        let specs = vec![
            AllowSpec {
                hook: Hook::SocketCreate,
                family: Some(38),
                protocol: None,
                module: None,
                exe: Some("/opt/we\"ird\\path".into()),
                service: Some(Service::Unit("iwd.service".into())),
                euid: None,
            },
            AllowSpec {
                hook: Hook::KernelModuleRequest,
                family: None,
                protocol: None,
                module: Some("net-pf-38".into()),
                exe: None,
                service: Some(Service::Cgroup("/sys/fs/cgroup/a b".into())),
                euid: Some(0),
            },
        ];
        let text: String = specs
            .iter()
            .map(|s| render_spec(s).unwrap() + "\n")
            .collect();
        assert_eq!(parse(&text).unwrap(), specs);
    }
}
