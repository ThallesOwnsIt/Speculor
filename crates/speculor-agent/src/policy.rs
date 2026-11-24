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
//! Fields: `hook` (required), `family` (socket_create), `module`
//! (kernel_module_request), `exe`, one of `unit` or `cgroup`, and `euid`.
//! A rule needs `unit`, `cgroup` or `euid`; `exe` never stands alone
//! (ADR 0004). Unknown fields are errors, so a typo cannot silently widen
//! or narrow a rule.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use speculor_bpf::allowlist::{AllowSpec, Service};
use speculor_bpf::guard::Hook;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    allow: Vec<AllowEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowEntry {
    hook: String,
    family: Option<u32>,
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

/// Parses and validates a policy. Errors name the rule (1-based).
pub fn parse(text: &str) -> Result<Vec<AllowSpec>, String> {
    let file: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    file.allow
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

/// One `[[allow]]` table for `spec`. Paths that are not valid UTF-8 cannot
/// be written as TOML strings; they yield `None`.
pub fn render_spec(spec: &AllowSpec) -> Option<String> {
    let mut s = String::from("[[allow]]\n");
    s += &format!("hook = {}\n", toml_str(spec.hook.name()));
    if let Some(f) = spec.family {
        s += &format!("family = {f}\n");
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
    fn rendered_specs_parse_back() {
        let specs = vec![
            AllowSpec {
                hook: Hook::SocketCreate,
                family: Some(38),
                module: None,
                exe: Some("/opt/we\"ird\\path".into()),
                service: Some(Service::Unit("iwd.service".into())),
                euid: None,
            },
            AllowSpec {
                hook: Hook::KernelModuleRequest,
                family: None,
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
