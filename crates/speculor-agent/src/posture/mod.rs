//! `speculor posture`: a read-only report of what an attacker can reach on this
//! host and which enforcement tiers (ADR 0003) it supports.
//!
//! It needs no BPF and changes nothing, so it is safe to run anywhere. Run as
//! root for complete results: other users' processes are otherwise invisible.

pub mod kernel;
pub mod modules;
pub mod net;
pub mod render;
pub mod risk;
pub mod surface;
pub mod sysroot;
pub mod tiers;
pub mod verify;

use serde::Serialize;

use kernel::{Distro, KernelConfig, KernelVersion, cmdline_param};
use net::Listener;
use surface::Finding;
use sysroot::SysRoot;
use tiers::{Tier, TierStatus};

pub const SCHEMA: &str = "speculor.posture/v1";

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub generated_at: u64,
    pub privileged: bool,
    pub host: Host,
    pub enforcement: Enforcement,
    pub findings: Vec<Finding>,
    /// Attack surfaces ranked by reach and fuzzing bugs (ADR 0008).
    pub surfaces: risk::RiskReport,
    pub exposed_services: Vec<Listener>,
    pub limitations: Vec<String>,
    /// Live per-hook results from `posture --verify`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<verify::Verification>,
}

impl Report {
    /// Adds live verification results and corrects the tier table with them.
    pub fn attach_verification(&mut self, v: verify::Verification) {
        verify::apply(&mut self.enforcement.tiers, &v);
        self.enforcement.best_verified = tiers::best_verified(&self.enforcement.tiers);
        self.verification = Some(v);
    }
}

#[derive(Debug, Serialize)]
pub struct Host {
    pub hostname: Option<String>,
    pub kernel_release: String,
    pub kernel_version: Option<KernelVersion>,
    pub arch: String,
    pub distro: Distro,
    pub kernel_config: Option<String>,
    pub active_lsms: Option<Vec<String>>,
    pub lsm_cmdline: Option<String>,
    pub lockdown: Option<String>,
    pub btf: bool,
    pub live_patching: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Enforcement {
    pub tiers: Vec<TierStatus>,
    pub best_verified: Tier,
    /// Boot parameter that would enable T1, when it is one reboot away.
    pub suggested_lsm: Option<String>,
}

pub fn collect(root: &SysRoot) -> Report {
    let release = root
        .read_trimmed("proc/sys/kernel/osrelease")
        .unwrap_or_else(|| "unknown".into());
    let version = KernelVersion::parse(&release);
    let arch = root
        .read_trimmed("proc/sys/kernel/arch")
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let config = KernelConfig::load(root, &release);
    let cmdline = root.read("proc/cmdline").unwrap_or_default();
    let active_lsms: Option<Vec<String>> = root.read_trimmed("sys/kernel/security/lsm").map(|s| {
        s.split(',')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    });
    let lockdown = root
        .read("sys/kernel/security/lockdown")
        .and_then(|s| parse_lockdown(&s));
    let btf = root.exists("sys/kernel/btf/vmlinux");

    let tier_list = tiers::evaluate(&tiers::Inputs {
        kernel: version,
        config: config.as_ref(),
        active_lsms: active_lsms.as_deref(),
        btf,
        lockdown: lockdown.as_deref(),
        arch: &arch,
    });
    let t1_needs_reboot = tier_list
        .iter()
        .any(|t| t.tier == Tier::T1 && t.availability == tiers::Availability::NeedsReboot);
    let suggested_lsm = if t1_needs_reboot {
        active_lsms.as_deref().and_then(tiers::suggested_lsm_param)
    } else {
        None
    };

    let inventory = modules::Inventory::load(root, &release);
    let findings = surface::check_all(&surface::Context {
        root,
        release: &release,
        config: config.as_ref(),
        arch: &arch,
        cmdline: &cmdline,
    });
    let surfaces = risk::rank(root, &inventory, &findings);

    let (exposed_services, unattributed) = net::exposed_listeners(root);
    let privileged = effective_uid(root) == Some(0);

    let mut limitations = Vec::new();
    if !privileged {
        limitations.push(
            "Not running as root: sockets and executables of other users' processes are not visible."
                .to_string(),
        );
    }
    if config.is_none() {
        limitations.push(
            "Kernel build config not found (/proc/config.gz, /boot/config-*): several checks are unknown."
                .to_string(),
        );
    }
    if unattributed > 0 {
        limitations.push(format!(
            "{unattributed} exposed socket(s) could not be tied to a process."
        ));
    }

    Report {
        schema: SCHEMA,
        generated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        privileged,
        host: Host {
            hostname: root.read_trimmed("proc/sys/kernel/hostname"),
            kernel_release: release,
            kernel_version: version,
            arch,
            distro: Distro::load(root),
            kernel_config: config.as_ref().map(|c| c.source.clone()),
            active_lsms,
            lsm_cmdline: cmdline_param(&cmdline, "lsm"),
            lockdown,
            btf,
            live_patching: live_patching(root),
        },
        enforcement: Enforcement {
            best_verified: tiers::best_verified(&tier_list),
            tiers: tier_list,
            suggested_lsm,
        },
        findings,
        surfaces,
        exposed_services,
        limitations,
        verification: None,
    }
}

/// `[none] integrity confidentiality` → `none`.
fn parse_lockdown(text: &str) -> Option<String> {
    let start = text.find('[')? + 1;
    let end = start + text[start..].find(']')?;
    Some(text[start..end].to_string())
}

fn effective_uid(root: &SysRoot) -> Option<u32> {
    root.read("proc/self/status")?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|euid| euid.parse().ok())
}

fn live_patching(root: &SysRoot) -> Vec<String> {
    let mut found: Vec<String> = root
        .list("sys/kernel/livepatch")
        .into_iter()
        .map(|name| format!("livepatch: {name}"))
        .collect();
    let kcare_loaded = root
        .read("proc/modules")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().next() == Some("kcare"));
    if kcare_loaded {
        found.push("KernelCare".to_string());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysroot::fake::FakeRoot;

    #[test]
    fn parses_lockdown_mode() {
        assert_eq!(
            parse_lockdown("[none] integrity confidentiality\n").as_deref(),
            Some("none")
        );
        assert_eq!(
            parse_lockdown("none [integrity] confidentiality").as_deref(),
            Some("integrity")
        );
        assert_eq!(parse_lockdown("garbage"), None);
    }

    #[test]
    fn collects_an_ubuntu_like_host_end_to_end() {
        let rel = "5.15.0-91-generic";
        let fake = FakeRoot::new()
            .file("proc/sys/kernel/osrelease", &format!("{rel}\n"))
            .file("proc/sys/kernel/hostname", "web-01\n")
            .file("proc/self/status", "Name:\tspeculor\nUid:\t0\t0\t0\t0\n")
            .file("proc/cmdline", "BOOT_IMAGE=/vmlinuz ro quiet\n")
            .file(
                &format!("boot/config-{rel}"),
                "CONFIG_BPF_LSM=y\nCONFIG_SECURITY=y\nCONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y\nCONFIG_BPF_KPROBE_OVERRIDE=y\nCONFIG_FUNCTION_ERROR_INJECTION=y\nCONFIG_KPROBES=y\nCONFIG_IO_URING=y\nCONFIG_USER_NS=y\n",
            )
            .file("sys/kernel/security/lsm", "capability,lockdown,landlock,yama,apparmor")
            .file("sys/kernel/security/lockdown", "[none] integrity confidentiality\n")
            .file("sys/kernel/btf/vmlinux", "")
            .file("etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n")
            .file(&format!("lib/modules/{rel}/modules.dep"), "kernel/crypto/algif_aead.ko:\n")
            .dir("lib/modules/5.15.0-94-generic")
            .sysctl("user.max_user_namespaces", "63000")
            .sysctl("kernel.unprivileged_bpf_disabled", "2");

        let mut report = collect(&fake.root());
        assert!(report.privileged);
        assert_eq!(report.host.hostname.as_deref(), Some("web-01"));
        assert_eq!(report.host.distro.id.as_deref(), Some("ubuntu"));
        assert_eq!(report.enforcement.best_verified, Tier::T2);
        assert_eq!(
            report.enforcement.suggested_lsm.as_deref(),
            Some("lsm=lockdown,landlock,yama,apparmor,bpf")
        );
        let exposed: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.status == surface::Status::Exposed)
            .map(|f| f.id.as_str())
            .collect();
        for id in [
            "kernel.reboot_pending",
            "kernel.userns.unprivileged",
            "kernel.io_uring",
        ] {
            assert!(
                exposed.contains(&id),
                "{id} should be exposed, got {exposed:?}"
            );
        }
        assert!(report.limitations.is_empty(), "{:?}", report.limitations);

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema"], SCHEMA);
        assert_eq!(
            json["enforcement"]["tiers"][0]["availability"],
            "needs_reboot"
        );

        let text = render::text(&report, false);
        assert!(text.contains("T1   needs reboot"), "{text}");
        assert!(
            text.contains("lsm=lockdown,landlock,yama,apparmor,bpf"),
            "{text}"
        );
        assert!(text.contains("(inferred; run `posture --verify`"), "{text}");
        // The ranking: io_uring is open to every user here (no sysctl), and
        // mount parameters through a user namespace (63000 namespaces).
        assert!(text.contains("ATTACK SURFACE"), "{text}");
        let io = &report
            .surfaces
            .surfaces
            .iter()
            .find(|s| s.slug == "io_uring")
            .unwrap();
        assert_eq!(io.reach, risk::Reach::Anyone);
        let nf = &report
            .surfaces
            .surfaces
            .iter()
            .find(|s| s.slug == "fs_params")
            .unwrap();
        assert_eq!(nf.reach, risk::Reach::Userns);
        assert!(json["surfaces"]["surfaces"].as_array().unwrap().len() > 30);

        // What `--verify` measured on the Ubuntu 24.04 runner: T1 silent,
        // T1b works, for every hook.
        use speculor_bpf::guard::{self, Hook, ProbeOutcome, Selection};
        let mut selection = Selection {
            chosen: vec![],
            probes: vec![],
        };
        for hook in Hook::ALL {
            selection
                .probes
                .push((hook, guard::Tier::T1, ProbeOutcome::Silent));
            selection
                .probes
                .push((hook, guard::Tier::T1b, ProbeOutcome::Works));
            selection.chosen.push((hook, guard::Tier::T1b));
        }
        report.attach_verification(verify::from_selection(&selection));
        assert_eq!(report.enforcement.best_verified, Tier::T1b);

        let text = render::text(&report, false);
        assert!(
            text.contains("Best verified tier: T1b (confirmed live)"),
            "{text}"
        );
        assert!(text.contains("LIVE VERIFICATION"), "{text}");
        assert!(
            text.contains("userns_create          T1b   T1: attached but never fired; T1b: works"),
            "{text}"
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["verification"]["hooks"][2]["selected"], "T1b");
    }

    #[test]
    fn empty_root_degrades_to_unknowns_without_panicking() {
        let fake = FakeRoot::new();
        let report = collect(&fake.root());
        assert_eq!(report.host.kernel_release, "unknown");
        assert_eq!(report.enforcement.best_verified, Tier::T3);
        assert!(!report.privileged);
        assert!(report.limitations.len() >= 2);
        let _ = render::text(&report, true);
    }
}
