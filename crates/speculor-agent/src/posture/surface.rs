//! Exposure checks: reachable kernel attack surface and fixes that are
//! installed but not running.
//!
//! Severities and the module list are a first pass, to be reviewed together
//! with the shield catalog.

use serde::Serialize;

use super::kernel::{KernelConfig, cmdline_param, compare_release, config_flag};
use super::modules::{self, Inventory, RISKY_FAMILIES};
use super::sysroot::SysRoot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Exposed,
    Partial,
    Unknown,
    Ok,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Exposed => "exposed",
            Status::Partial => "partial",
            Status::Unknown => "unknown",
            Status::Ok => "ok",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub status: Status,
    pub title: String,
    pub evidence: Vec<String>,
    pub why: String,
    pub mitigations: Vec<String>,
}

/// Facts shared by the checks.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub root: &'a SysRoot,
    pub release: &'a str,
    pub config: Option<&'a KernelConfig>,
    pub arch: &'a str,
    pub cmdline: &'a str,
}

pub fn check_all(cx: &Context<'_>, inventory: &Inventory) -> Vec<Finding> {
    let mut findings = vec![
        reboot_pending(cx),
        user_namespaces(cx),
        io_uring(cx),
        unprivileged_bpf(cx),
        userfaultfd(cx),
    ];
    findings.extend(risky_modules(inventory));
    findings.extend([
        kptr_restrict(cx),
        dmesg_restrict(cx),
        perf_events(cx),
        ptrace_scope(cx),
    ]);
    if cx.arch == "x86_64" {
        findings.push(ia32_emulation(cx));
    }
    findings.sort_by(|a, b| a.status.cmp(&b.status).then(b.severity.cmp(&a.severity)));
    findings
}

struct Draft {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    why: &'static str,
    mitigations: &'static [&'static str],
}

impl Draft {
    fn finish(&self, status: Status, evidence: Vec<String>) -> Finding {
        Finding {
            id: self.id.to_string(),
            severity: self.severity,
            status,
            title: self.title.to_string(),
            evidence,
            why: self.why.to_string(),
            mitigations: self.mitigations.iter().map(|m| m.to_string()).collect(),
        }
    }
}

fn sysctl_evidence(cx: &Context<'_>, names: &[&str]) -> (Vec<Option<String>>, Vec<String>) {
    let values: Vec<Option<String>> = names.iter().map(|n| cx.root.sysctl(n)).collect();
    let evidence = names
        .iter()
        .zip(&values)
        .filter_map(|(n, v)| v.as_ref().map(|v| format!("{n}={v}")))
        .collect();
    (values, evidence)
}

fn reboot_pending(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.reboot_pending",
        severity: Severity::High,
        title: "Installed kernel is newer than the running one",
        why: "Fixes shipped in a kernel update do nothing until the host boots into it. The running kernel keeps every flaw the update fixed.",
        mitigations: &[
            "Reboot into the installed kernel when possible: that is the real fix",
            "Until then, shields for the flaws fixed in the newer kernel stay active (lifecycle, M3)",
        ],
    };
    let mut evidence = Vec::new();
    if cx.root.exists("run/reboot-required") || cx.root.exists("var/run/reboot-required") {
        evidence.push("/run/reboot-required is present".to_string());
    }
    let mut installed: Vec<String> = ["lib/modules", "usr/lib/modules"]
        .iter()
        .flat_map(|d| cx.root.list(d))
        .filter(|n| n.starts_with(|c: char| c.is_ascii_digit()))
        .collect();
    installed.sort();
    installed.dedup();
    let running_present = installed.iter().any(|n| n == cx.release);
    let newer: Vec<&String> = installed
        .iter()
        .filter(|n| compare_release(n, cx.release).is_gt())
        .collect();
    if !newer.is_empty() {
        let list: Vec<&str> = newer.iter().map(|s| s.as_str()).collect();
        evidence.push(format!(
            "running {}; newer installed: {}",
            cx.release,
            list.join(", ")
        ));
    }
    if !running_present && !installed.is_empty() {
        evidence.push(format!(
            "modules of the running kernel ({}) are gone from disk; it was replaced in place",
            cx.release
        ));
    }
    let status = if evidence.is_empty() {
        Status::Ok
    } else {
        Status::Exposed
    };
    D.finish(status, evidence)
}

fn user_namespaces(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.userns.unprivileged",
        severity: Severity::High,
        title: "Unprivileged user namespaces",
        why: "Any local user can become \"root\" inside a new user namespace, which makes netfilter, OverlayFS and other kernel bugs reachable without privileges (CVE-2024-1086, GameOver(lay)).",
        mitigations: &[
            "T1/T1b: deny namespace creation outside an allowlist (userns_create hook, kernel 6.1+)",
            "T2: deny unshare/clone with CLONE_NEWUSER outside an allowlist; clone3 returns ENOSYS",
            "T3: user.max_user_namespaces=0 (breaks rootless containers and some sandboxes)",
        ],
    };
    if config_flag(cx.config, "CONFIG_USER_NS") == Some(false) {
        return D.finish(
            Status::Ok,
            vec!["kernel built without CONFIG_USER_NS".into()],
        );
    }
    let (v, evidence) = sysctl_evidence(
        cx,
        &[
            "user.max_user_namespaces",
            "kernel.unprivileged_userns_clone",
            "kernel.apparmor_restrict_unprivileged_userns",
        ],
    );
    let status = if v[0].as_deref() == Some("0") || v[1].as_deref() == Some("0") {
        Status::Ok
    } else if v[2].as_deref() == Some("1") {
        // Ubuntu's AppArmor restriction; Qualys published bypasses in 2025.
        Status::Partial
    } else if v[0].is_none() {
        Status::Unknown
    } else {
        Status::Exposed
    };
    D.finish(status, evidence)
}

fn io_uring(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.io_uring",
        severity: Severity::Medium,
        title: "io_uring available to all users",
        why: "io_uring is a large, fast-moving interface behind many recent kernel LPEs (most kernel reports to Google's VRP in 2022). Its operations also bypass syscall-based monitoring (the Curing rootkit).",
        mitigations: &[
            "T2: deny io_uring_setup outside an allowlist (no argument inspection needed)",
            "T3: kernel.io_uring_disabled=2, or 1 plus kernel.io_uring_group (kernel 6.6+)",
        ],
    };
    if config_flag(cx.config, "CONFIG_IO_URING") == Some(false) {
        return D.finish(
            Status::Ok,
            vec!["kernel built without CONFIG_IO_URING".into()],
        );
    }
    let (v, mut evidence) = sysctl_evidence(cx, &["kernel.io_uring_disabled"]);
    let status = match v[0].as_deref() {
        Some("2") => Status::Ok,
        Some("1") => Status::Partial,
        Some(_) => Status::Exposed,
        None if config_flag(cx.config, "CONFIG_IO_URING") == Some(true) => {
            evidence.push("no kernel.io_uring_disabled sysctl (kernel older than 6.6)".into());
            Status::Exposed
        }
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn unprivileged_bpf(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.bpf.unprivileged",
        severity: Severity::High,
        title: "Unprivileged BPF",
        why: "Lets any user feed programs to the BPF verifier and JIT. Verifier bugs have repeatedly become local privilege escalation.",
        mitigations: &[
            "T3: kernel.unprivileged_bpf_disabled=2 (or 1, which cannot be undone without a reboot)",
            "T1/T1b: bpf hook denies program loads outside an allowlist (also protects the agent)",
        ],
    };
    if config_flag(cx.config, "CONFIG_BPF_SYSCALL") == Some(false) {
        return D.finish(
            Status::Ok,
            vec!["kernel built without CONFIG_BPF_SYSCALL".into()],
        );
    }
    let (v, evidence) = sysctl_evidence(cx, &["kernel.unprivileged_bpf_disabled"]);
    let status = match v[0].as_deref() {
        Some("0") => Status::Exposed,
        Some(_) => Status::Ok,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn userfaultfd(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.userfaultfd.unprivileged",
        severity: Severity::Medium,
        title: "Unprivileged userfaultfd",
        why: "Lets a user pause the kernel in the middle of copying memory, a standard way to win race conditions in kernel exploits.",
        mitigations: &[
            "T3: vm.unprivileged_userfaultfd=0",
            "T2: deny userfaultfd() outside an allowlist",
        ],
    };
    if config_flag(cx.config, "CONFIG_USERFAULTFD") == Some(false) {
        return D.finish(
            Status::Ok,
            vec!["kernel built without CONFIG_USERFAULTFD".into()],
        );
    }
    let (v, evidence) = sysctl_evidence(cx, &["vm.unprivileged_userfaultfd"]);
    let status = match v[0].as_deref() {
        Some("0") => Status::Ok,
        Some(_) => Status::Exposed,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn risky_modules(inv: &Inventory) -> Vec<Finding> {
    RISKY_FAMILIES
        .iter()
        .filter_map(|family| {
            let mitigations = vec![
                "T1/T1b: deny the module request or socket family outside an allowlist".to_string(),
                "T2: deny socket() with this family outside an allowlist".to_string(),
                format!(
                    "T3: `install <module> /bin/false` in /etc/modprobe.d for {} (unload if loaded; impossible for built-in code)",
                    family.modules.join(", ")
                ),
            ];
            let id = format!("kernel.module.{}", family.slug);
            let severity = if family.high {
                Severity::High
            } else {
                Severity::Medium
            };
            let states = modules::family_states(inv, family);
            let any_unknown = states.iter().any(|(_, s)| s.is_none());
            let present: Vec<(&str, modules::ModuleState)> = states
                .iter()
                .filter_map(|(m, s)| s.map(|s| (*m, s)))
                .filter(|(_, s)| *s != modules::ModuleState::Absent)
                .collect();
            let mut evidence: Vec<String> = present
                .iter()
                .map(|(m, s)| format!("{m}: {}", s.label()))
                .collect();
            if any_unknown {
                evidence.push(
                    "module directory of the running kernel not found; modules not loaded are unknown"
                        .into(),
                );
            }
            // A loaded or built-in module is a certain exposure even when the
            // module tree is gone; otherwise missing data means unknown.
            let status = if present.iter().any(|(_, s)| s.reachable()) {
                Status::Exposed
            } else if any_unknown {
                Status::Unknown
            } else if present.is_empty() {
                return None;
            } else {
                Status::Ok
            };
            Some(Finding {
                id,
                severity,
                status,
                title: family.title.to_string(),
                evidence,
                why: family.why.to_string(),
                mitigations,
            })
        })
        .collect()
}

fn kptr_restrict(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.kptr_restrict",
        severity: Severity::Low,
        title: "Kernel pointers visible to users",
        why: "Kernel addresses in /proc help an exploit defeat KASLR.",
        mitigations: &["T3: kernel.kptr_restrict=1"],
    };
    let (v, evidence) = sysctl_evidence(cx, &["kernel.kptr_restrict"]);
    let status = match v[0].as_deref() {
        Some("0") => Status::Exposed,
        Some(_) => Status::Ok,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn dmesg_restrict(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.dmesg_restrict",
        severity: Severity::Low,
        title: "Kernel log readable by users",
        why: "The kernel log leaks addresses and state that help exploits.",
        mitigations: &["T3: kernel.dmesg_restrict=1"],
    };
    let (v, evidence) = sysctl_evidence(cx, &["kernel.dmesg_restrict"]);
    let status = match v[0].as_deref() {
        Some("0") => Status::Exposed,
        Some(_) => Status::Ok,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn perf_events(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.perf_event_paranoid",
        severity: Severity::Low,
        title: "perf events open to users",
        why: "perf_event_open is a large interface with a history of kernel exploits.",
        mitigations: &[
            "T3: kernel.perf_event_paranoid=2 or higher",
            "T2: deny perf_event_open outside an allowlist",
        ],
    };
    let (v, evidence) = sysctl_evidence(cx, &["kernel.perf_event_paranoid"]);
    let status = match v[0].as_deref().and_then(|s| s.parse::<i32>().ok()) {
        Some(level) if level >= 2 => Status::Ok,
        Some(_) => Status::Exposed,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn ptrace_scope(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.yama.ptrace_scope",
        severity: Severity::Low,
        title: "Unrestricted ptrace",
        why: "Any process can attach to other processes of the same user, which is used to steal credentials and inject code.",
        mitigations: &["T3: kernel.yama.ptrace_scope=1 or higher"],
    };
    let (v, evidence) = sysctl_evidence(cx, &["kernel.yama.ptrace_scope"]);
    let status = match v[0].as_deref() {
        Some("0") => Status::Exposed,
        Some(_) => Status::Ok,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

fn ia32_emulation(cx: &Context<'_>) -> Finding {
    const D: Draft = Draft {
        id: "kernel.ia32_emulation",
        severity: Severity::Info,
        title: "32-bit syscall entry reachable",
        why: "64-bit processes can call the 32-bit syscall table through int 0x80, a classic way around syscall-level filtering. T2 shields must cover or deny it.",
        mitigations: &[
            "T3: boot with ia32_emulation=0 (kernel 6.7+) if no 32-bit software runs",
            "T2: deny 32-bit syscalls outside an allowlist",
        ],
    };
    let built = config_flag(cx.config, "CONFIG_IA32_EMULATION");
    let default_off =
        config_flag(cx.config, "CONFIG_IA32_EMULATION_DEFAULT_DISABLED") == Some(true);
    let param = cmdline_param(cx.cmdline, "ia32_emulation");
    let mut evidence = Vec::new();
    if let Some(p) = &param {
        evidence.push(format!("ia32_emulation={p} on the kernel command line"));
    }
    let on = match param.as_deref() {
        Some("0" | "false" | "n" | "off") => Some(false),
        Some(_) => built,
        None => built.map(|b| b && !default_off),
    };
    if built == Some(true) {
        evidence.push("kernel built with CONFIG_IA32_EMULATION".into());
    }
    let status = match on {
        Some(true) => Status::Exposed,
        Some(false) => Status::Ok,
        None => Status::Unknown,
    };
    D.finish(status, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::sysroot::fake::FakeRoot;

    fn check(fake: &FakeRoot, release: &str, config: Option<&KernelConfig>) -> Vec<Finding> {
        let root = fake.root();
        let cx = Context {
            root: &root,
            release,
            config,
            arch: "x86_64",
            cmdline: "ro quiet",
        };
        let inv = Inventory::load(&root, release);
        check_all(&cx, &inv)
    }

    fn get<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings
            .iter()
            .find(|f| f.id == id)
            .unwrap_or_else(|| panic!("no finding {id}"))
    }

    #[test]
    fn detects_kernel_replaced_without_reboot() {
        let fake = FakeRoot::new().dir("lib/modules/7.3.5-arch1-1");
        let f = check(&fake, "7.3.4-arch1-2", None);
        let reboot = get(&f, "kernel.reboot_pending");
        assert_eq!(reboot.status, Status::Exposed);
        assert!(reboot.evidence.iter().any(|e| e.contains("7.3.5-arch1-1")));
        assert!(reboot.evidence.iter().any(|e| e.contains("gone from disk")));
    }

    #[test]
    fn no_reboot_pending_when_running_is_newest() {
        let fake = FakeRoot::new()
            .dir("lib/modules/6.8.0-45-generic")
            .dir("lib/modules/6.8.0-40-generic");
        let f = check(&fake, "6.8.0-45-generic", None);
        assert_eq!(get(&f, "kernel.reboot_pending").status, Status::Ok);
    }

    #[test]
    fn debian_reboot_required_flag_counts() {
        let fake = FakeRoot::new()
            .dir("lib/modules/6.1.0-25-amd64")
            .file("run/reboot-required", "*** System restart required ***\n");
        let f = check(&fake, "6.1.0-25-amd64", None);
        assert_eq!(get(&f, "kernel.reboot_pending").status, Status::Exposed);
    }

    #[test]
    fn user_namespace_states() {
        let open = FakeRoot::new().sysctl("user.max_user_namespaces", "31180");
        assert_eq!(
            get(&check(&open, "6.8.0", None), "kernel.userns.unprivileged").status,
            Status::Exposed
        );

        let debian_off = FakeRoot::new()
            .sysctl("user.max_user_namespaces", "31180")
            .sysctl("kernel.unprivileged_userns_clone", "0");
        assert_eq!(
            get(
                &check(&debian_off, "6.8.0", None),
                "kernel.userns.unprivileged"
            )
            .status,
            Status::Ok
        );

        let ubuntu = FakeRoot::new()
            .sysctl("user.max_user_namespaces", "31180")
            .sysctl("kernel.apparmor_restrict_unprivileged_userns", "1");
        assert_eq!(
            get(&check(&ubuntu, "6.8.0", None), "kernel.userns.unprivileged").status,
            Status::Partial
        );

        let unknown = FakeRoot::new();
        assert_eq!(
            get(
                &check(&unknown, "6.8.0", None),
                "kernel.userns.unprivileged"
            )
            .status,
            Status::Unknown
        );
    }

    #[test]
    fn io_uring_states() {
        let cfg = KernelConfig::parse("t", "CONFIG_IO_URING=y\n");
        let open = FakeRoot::new().sysctl("kernel.io_uring_disabled", "0");
        assert_eq!(
            get(&check(&open, "6.8.0", Some(&cfg)), "kernel.io_uring").status,
            Status::Exposed
        );
        let group = FakeRoot::new().sysctl("kernel.io_uring_disabled", "1");
        assert_eq!(
            get(&check(&group, "6.8.0", Some(&cfg)), "kernel.io_uring").status,
            Status::Partial
        );
        let old_kernel = FakeRoot::new();
        let f = check(&old_kernel, "5.15.0", Some(&cfg));
        assert_eq!(get(&f, "kernel.io_uring").status, Status::Exposed);
        let off = KernelConfig::parse("t", "# CONFIG_IO_URING is not set\n");
        assert_eq!(
            get(&check(&old_kernel, "5.15.0", Some(&off)), "kernel.io_uring").status,
            Status::Ok
        );
    }

    #[test]
    fn risky_module_family_findings() {
        let rel = "6.8.0-45-generic";
        let fake = FakeRoot::new()
            .file(
                &format!("lib/modules/{rel}/modules.dep"),
                "kernel/crypto/af_alg.ko.zst:\nkernel/crypto/algif_aead.ko.zst:\nkernel/net/dccp/dccp.ko.zst:\n",
            )
            .file("etc/modprobe.d/off.conf", "install dccp /bin/false\n");
        let f = check(&fake, rel, None);
        let alg = get(&f, "kernel.module.af_alg");
        assert_eq!(alg.status, Status::Exposed);
        assert_eq!(alg.severity, Severity::High);
        assert!(
            alg.evidence
                .contains(&"algif_aead: loadable on demand".to_string())
        );
        assert_eq!(get(&f, "kernel.module.rare_protocols").status, Status::Ok);
        assert!(
            !f.iter().any(|x| x.id == "kernel.module.legacy_protocols"),
            "absent families are omitted"
        );
    }

    #[test]
    fn missing_module_tree_makes_module_checks_unknown() {
        let fake = FakeRoot::new().dir("lib/modules/7.3.5-arch1-1");
        let f = check(&fake, "7.3.4-arch1-2", None);
        assert_eq!(get(&f, "kernel.module.af_alg").status, Status::Unknown);
    }

    #[test]
    fn loaded_module_is_exposed_even_without_module_tree() {
        let fake = FakeRoot::new().dir("lib/modules/7.3.5-arch1-1").file(
            "proc/modules",
            "algif_aead 16384 0 - Live 0x0000000000000000\n",
        );
        let f = check(&fake, "7.3.4-arch1-2", None);
        let alg = get(&f, "kernel.module.af_alg");
        assert_eq!(alg.status, Status::Exposed);
        assert!(alg.evidence.iter().any(|e| e == "algif_aead: loaded"));
    }

    #[test]
    fn ia32_emulation_respects_cmdline_and_default() {
        let cfg = KernelConfig::parse("t", "CONFIG_IA32_EMULATION=y\n");
        let root = FakeRoot::new();
        let sys = root.root();
        let base = Context {
            root: &sys,
            release: "6.8.0",
            config: Some(&cfg),
            arch: "x86_64",
            cmdline: "ro",
        };
        assert_eq!(ia32_emulation(&base).status, Status::Exposed);
        let off = Context {
            cmdline: "ro ia32_emulation=0",
            ..base
        };
        assert_eq!(ia32_emulation(&off).status, Status::Ok);
        let default_off = KernelConfig::parse(
            "t",
            "CONFIG_IA32_EMULATION=y\nCONFIG_IA32_EMULATION_DEFAULT_DISABLED=y\n",
        );
        let d = Context {
            config: Some(&default_off),
            ..base
        };
        assert_eq!(ia32_emulation(&d).status, Status::Ok);
    }

    #[test]
    fn findings_sort_exposed_first_then_by_severity() {
        let fake = FakeRoot::new()
            .sysctl("kernel.kptr_restrict", "0")
            .sysctl("kernel.unprivileged_bpf_disabled", "0")
            .sysctl("kernel.dmesg_restrict", "1");
        let f = check(&fake, "6.8.0", None);
        let first_ok = f.iter().position(|x| x.status == Status::Ok).unwrap();
        assert!(f[..first_ok].iter().all(|x| x.status != Status::Ok));
        let exposed: Vec<&Finding> = f.iter().filter(|x| x.status == Status::Exposed).collect();
        assert!(exposed.windows(2).all(|w| w[0].severity >= w[1].severity));
    }
}
