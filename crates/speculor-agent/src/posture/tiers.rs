//! Which enforcement tiers (ADR 0003) this host can use.
//!
//! This is static detection from kernel version, build config and runtime
//! state. The engine will confirm each tier with real BPF feature probes
//! before relying on it.

use serde::Serialize;

use super::kernel::{KernelConfig, KernelVersion, config_flag};

const V4_16: KernelVersion = KernelVersion::new(4, 16, 0);
const V5_3: KernelVersion = KernelVersion::new(5, 3, 0);
const V5_7: KernelVersion = KernelVersion::new(5, 7, 0);
const V6_0: KernelVersion = KernelVersion::new(6, 0, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Tier {
    T1,
    T1b,
    T2,
    T3,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::T1 => "T1",
            Tier::T1b => "T1b",
            Tier::T2 => "T2",
            Tier::T3 => "T3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Available,
    /// Supported by the kernel build; one reboot with a changed `lsm=` enables it.
    NeedsReboot,
    /// Prerequisites present, mechanism not yet proven in the lab.
    Unverified,
    Unavailable,
    Unknown,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::Available => "available",
            Availability::NeedsReboot => "needs reboot",
            Availability::Unverified => "unverified",
            Availability::Unavailable => "unavailable",
            Availability::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TierStatus {
    pub tier: Tier,
    pub availability: Availability,
    pub detail: String,
    /// Confirmed by loading programs and running the canary self-test on
    /// this host (`posture --verify`), not just inferred from kernel facts.
    pub verified: bool,
}

/// Facts the tier decision depends on.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    pub kernel: Option<KernelVersion>,
    pub config: Option<&'a KernelConfig>,
    pub active_lsms: Option<&'a [String]>,
    pub btf: bool,
    pub lockdown: Option<&'a str>,
    pub arch: &'a str,
}

pub fn evaluate(i: &Inputs<'_>) -> Vec<TierStatus> {
    vec![t1(i), t1b(i), t2(i), t3()]
}

/// Strongest tier that is available and proven. T1b counts only once a live
/// self-test on this host has confirmed it.
pub fn best_verified(tiers: &[TierStatus]) -> Tier {
    tiers
        .iter()
        .find(|t| t.availability == Availability::Available && (t.tier != Tier::T1b || t.verified))
        .map(|t| t.tier)
        .unwrap_or(Tier::T3)
}

fn status(tier: Tier, availability: Availability, detail: impl Into<String>) -> TierStatus {
    TierStatus {
        tier,
        availability,
        detail: detail.into(),
        verified: false,
    }
}

fn at_least(kernel: Option<KernelVersion>, min: KernelVersion) -> Option<bool> {
    kernel.map(|k| k >= min)
}

fn trampolines(i: &Inputs<'_>) -> Option<bool> {
    let direct_calls = config_flag(i.config, "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS");
    match i.arch {
        "x86_64" => direct_calls,
        "aarch64" => match at_least(i.kernel, V6_0) {
            Some(false) => Some(false),
            _ => direct_calls,
        },
        _ => None,
    }
}

fn t1(i: &Inputs<'_>) -> TierStatus {
    use Availability::*;
    match at_least(i.kernel, V5_7) {
        None => return status(Tier::T1, Unknown, "kernel version unknown"),
        Some(false) => return status(Tier::T1, Unavailable, "kernel older than 5.7"),
        Some(true) => {}
    }
    if !i.btf {
        return status(
            Tier::T1,
            Unavailable,
            "no kernel BTF (/sys/kernel/btf/vmlinux)",
        );
    }
    let built = config_flag(i.config, "CONFIG_BPF_LSM");
    if built == Some(false) {
        return status(
            Tier::T1,
            Unavailable,
            "kernel built without CONFIG_BPF_LSM; only a different kernel enables it",
        );
    }
    match i.active_lsms {
        None => status(
            Tier::T1,
            Unknown,
            "active LSM list unreadable (/sys/kernel/security/lsm)",
        ),
        Some(list) if list.iter().any(|l| l == "bpf") => {
            status(Tier::T1, Available, "bpf is in the active LSM list")
        }
        Some(_) if built == Some(true) => status(
            Tier::T1,
            NeedsReboot,
            "kernel supports the BPF LSM but bpf is not in the active list; LSM programs attach and never fire until it is",
        ),
        Some(_) => status(
            Tier::T1,
            Unknown,
            "bpf is not in the active LSM list and the kernel config is unavailable",
        ),
    }
}

fn t1b(i: &Inputs<'_>) -> TierStatus {
    use Availability::*;
    match at_least(i.kernel, V5_7) {
        None => return status(Tier::T1b, Unknown, "kernel version unknown"),
        Some(false) => return status(Tier::T1b, Unavailable, "kernel older than 5.7"),
        Some(true) => {}
    }
    if !i.btf {
        return status(Tier::T1b, Unavailable, "no kernel BTF");
    }
    if config_flag(i.config, "CONFIG_SECURITY") == Some(false) {
        return status(
            Tier::T1b,
            Unavailable,
            "kernel built without CONFIG_SECURITY",
        );
    }
    match trampolines(i) {
        Some(false) => status(Tier::T1b, Unavailable, "no BPF trampoline support"),
        None => status(
            Tier::T1b,
            Unknown,
            "cannot tell whether BPF trampolines are supported",
        ),
        Some(true) => status(
            Tier::T1b,
            Unverified,
            "prerequisites present; proven in the lab for all three guard hooks; `posture --verify` confirms it on this host",
        ),
    }
}

fn t2(i: &Inputs<'_>) -> TierStatus {
    use Availability::*;
    if i.lockdown == Some("confidentiality") {
        return status(
            Tier::T2,
            Unknown,
            "lockdown=confidentiality restricts kprobes and kernel reads; verify in the lab",
        );
    }
    let mut mechanisms = Vec::new();
    let mut unknown = false;

    match (
        at_least(i.kernel, V4_16),
        config_flag(i.config, "CONFIG_BPF_KPROBE_OVERRIDE"),
    ) {
        (Some(true), Some(true)) => mechanisms.push("kprobe override"),
        (Some(false), _) | (_, Some(false)) => {}
        _ => unknown = true,
    }

    match (
        at_least(i.kernel, V5_7),
        config_flag(i.config, "CONFIG_FUNCTION_ERROR_INJECTION"),
        trampolines(i),
    ) {
        (Some(true), Some(true), Some(true)) if i.btf => mechanisms.push("fmod_ret on syscalls"),
        (Some(false), _, _) | (_, Some(false), _) | (_, _, Some(false)) => {}
        _ if !i.btf => {}
        _ => unknown = true,
    }

    match (
        at_least(i.kernel, V5_3),
        config_flag(i.config, "CONFIG_KPROBES"),
    ) {
        (Some(true), Some(true)) => mechanisms.push("SIGKILL on syscall"),
        (Some(false), _) | (_, Some(false)) => {}
        _ => unknown = true,
    }

    if !mechanisms.is_empty() {
        status(
            Tier::T2,
            Available,
            format!("mechanisms: {}", mechanisms.join(", ")),
        )
    } else if unknown {
        status(Tier::T2, Unknown, "kernel config unavailable")
    } else {
        status(Tier::T2, Unavailable, "no syscall-level BPF mechanism")
    }
}

fn t3() -> TierStatus {
    status(
        Tier::T3,
        Availability::Available,
        "modprobe and sysctl configuration; coarse, affects every process",
    )
}

/// `lsm=` value that adds `bpf` to the currently active list, if it is missing.
/// Appends, never replaces: dropping SELinux or AppArmor from `lsm=` silently
/// disables them.
pub fn suggested_lsm_param(active: &[String]) -> Option<String> {
    if active.iter().any(|l| l == "bpf") {
        return None;
    }
    let mut list: Vec<&str> = active
        .iter()
        .map(String::as_str)
        .filter(|l| *l != "capability")
        .collect();
    list.push("bpf");
    Some(format!("lsm={}", list.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(text: &str) -> KernelConfig {
        KernelConfig::parse("test", text)
    }

    fn lsms(list: &str) -> Vec<String> {
        list.split(',').map(str::to_string).collect()
    }

    fn find(tiers: &[TierStatus], tier: Tier) -> Availability {
        tiers.iter().find(|t| t.tier == tier).unwrap().availability
    }

    const MODERN: &str = "CONFIG_BPF_LSM=y\nCONFIG_SECURITY=y\nCONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y\nCONFIG_BPF_KPROBE_OVERRIDE=y\nCONFIG_FUNCTION_ERROR_INJECTION=y\nCONFIG_KPROBES=y\n";

    #[test]
    fn modern_kernel_with_bpf_active_gets_t1() {
        let c = cfg(MODERN);
        let active = lsms("capability,landlock,lockdown,yama,bpf");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("7.3.4-arch1-2"),
            config: Some(&c),
            active_lsms: Some(&active),
            btf: true,
            lockdown: Some("none"),
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T1), Availability::Available);
        assert_eq!(find(&tiers, Tier::T1b), Availability::Unverified);
        assert_eq!(find(&tiers, Tier::T2), Availability::Available);
        assert_eq!(best_verified(&tiers), Tier::T1);
    }

    #[test]
    fn bpf_lsm_built_but_inactive_needs_one_reboot() {
        let c = cfg(MODERN);
        let active = lsms("capability,lockdown,landlock,yama,apparmor");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("5.15.0-91-generic"),
            config: Some(&c),
            active_lsms: Some(&active),
            btf: true,
            lockdown: Some("none"),
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T1), Availability::NeedsReboot);
        assert_eq!(best_verified(&tiers), Tier::T2);
        assert_eq!(
            suggested_lsm_param(&active).as_deref(),
            Some("lsm=lockdown,landlock,yama,apparmor,bpf")
        );
    }

    #[test]
    fn old_backport_kernel_without_btf_falls_to_t2_or_t3() {
        let c = cfg("CONFIG_BPF_KPROBE_OVERRIDE=y\nCONFIG_KPROBES=y\nCONFIG_SECURITY=y\n");
        let active = lsms("capability,yama,selinux");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("4.18.0-305.el8.x86_64"),
            config: Some(&c),
            active_lsms: Some(&active),
            btf: false,
            lockdown: Some("none"),
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T1), Availability::Unavailable);
        assert_eq!(find(&tiers, Tier::T1b), Availability::Unavailable);
        let t2 = tiers.iter().find(|t| t.tier == Tier::T2).unwrap();
        assert_eq!(t2.availability, Availability::Available);
        assert_eq!(t2.detail, "mechanisms: kprobe override");
        assert_eq!(best_verified(&tiers), Tier::T2);
    }

    #[test]
    fn kernel_without_bpf_lsm_cannot_be_fixed_by_reboot() {
        let c = cfg("# CONFIG_BPF_LSM is not set\n");
        let active = lsms("capability,selinux");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("6.1.0"),
            config: Some(&c),
            active_lsms: Some(&active),
            btf: true,
            lockdown: None,
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T1), Availability::Unavailable);
        assert_eq!(find(&tiers, Tier::T2), Availability::Unavailable);
        assert_eq!(best_verified(&tiers), Tier::T3);
    }

    #[test]
    fn missing_config_yields_unknown_not_guesses() {
        let active = lsms("capability,yama");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("6.8.0"),
            config: None,
            active_lsms: Some(&active),
            btf: true,
            lockdown: None,
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T1), Availability::Unknown);
        assert_eq!(find(&tiers, Tier::T1b), Availability::Unknown);
        assert_eq!(find(&tiers, Tier::T2), Availability::Unknown);
        assert_eq!(find(&tiers, Tier::T3), Availability::Available);
    }

    #[test]
    fn confidentiality_lockdown_makes_t2_unknown() {
        let c = cfg(MODERN);
        let active = lsms("capability,lockdown,bpf");
        let tiers = evaluate(&Inputs {
            kernel: KernelVersion::parse("6.8.0"),
            config: Some(&c),
            active_lsms: Some(&active),
            btf: true,
            lockdown: Some("confidentiality"),
            arch: "x86_64",
        });
        assert_eq!(find(&tiers, Tier::T2), Availability::Unknown);
        assert_eq!(find(&tiers, Tier::T1), Availability::Available);
    }

    #[test]
    fn no_lsm_suggestion_when_bpf_already_active() {
        assert_eq!(suggested_lsm_param(&lsms("capability,bpf")), None);
    }
}
