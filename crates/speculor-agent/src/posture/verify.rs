//! Live verification for `posture --verify` (root only).
//!
//! The rest of posture infers tiers from kernel facts. This module asks the
//! guard engine instead: it loads each guard program on its own, runs the
//! canary self-test, and records which tier really works for each hook on
//! this host. Rules stay empty throughout, so no verdict changes. The canary
//! operations are a loopback UDP socket, `unshare --user true` in a child,
//! and a request for the nonexistent module `net-pf-19`.

use serde::Serialize;
use speculor_bpf::guard::{self, Hook, ProbeOutcome, Selection};

use super::tiers::{Availability, Tier, TierStatus};

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub hooks: Vec<HookResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HookResult {
    pub hook: String,
    /// Strongest tier that passed the self-test; `None` if none did.
    pub selected: Option<Tier>,
    pub probes: Vec<Probe>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub tier: Tier,
    pub outcome: Outcome,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Works,
    /// Loaded and attached, but the canary never arrived.
    Silent,
    NotInKernel,
    /// Not tried: bpf is not an active LSM (the tier table says why).
    Skipped,
    LoadFailed,
    /// The canary trigger failed before reaching the hook.
    Inconclusive,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Works => "works",
            Outcome::Silent => "attached but never fired",
            Outcome::NotInKernel => "not in this kernel",
            Outcome::Skipped => "skipped: bpf is not an active LSM",
            Outcome::LoadFailed => "load failed",
            Outcome::Inconclusive => "inconclusive",
        }
    }
}

/// Runs the engine's tier selection for every hook. Needs root.
pub fn run() -> Verification {
    from_selection(&guard::select_tiers(&Hook::ALL))
}

fn tier_of(t: guard::Tier) -> Tier {
    match t {
        guard::Tier::T1 => Tier::T1,
        guard::Tier::T1b => Tier::T1b,
    }
}

pub(crate) fn from_selection(selection: &Selection) -> Verification {
    let hooks = Hook::ALL
        .iter()
        .map(|&hook| HookResult {
            hook: hook.name().to_string(),
            selected: selection.tier_of(hook).map(tier_of),
            probes: selection
                .probes
                .iter()
                .filter(|(h, _, _)| *h == hook)
                .map(|(_, t, outcome)| {
                    let (outcome, detail) = match outcome {
                        ProbeOutcome::Works => (Outcome::Works, None),
                        ProbeOutcome::Silent => (Outcome::Silent, None),
                        ProbeOutcome::NotInKernel => (Outcome::NotInKernel, None),
                        ProbeOutcome::LsmInactive => (Outcome::Skipped, None),
                        ProbeOutcome::LoadFailed(e) => (Outcome::LoadFailed, Some(e.clone())),
                        ProbeOutcome::TriggerFailed(r) => (Outcome::Inconclusive, Some(r.clone())),
                    };
                    Probe {
                        tier: tier_of(*t),
                        outcome,
                        detail,
                    }
                })
                .collect(),
        })
        .collect();
    Verification { hooks }
}

impl Verification {
    fn hooks_with(&self, tier: Tier, outcome: Outcome) -> Vec<&str> {
        self.hooks
            .iter()
            .filter(|h| {
                h.probes
                    .iter()
                    .any(|p| p.tier == tier && p.outcome == outcome)
            })
            .map(|h| h.hook.as_str())
            .collect()
    }
}

/// Corrects the inferred tier table with what the live probes showed.
pub fn apply(tiers: &mut [TierStatus], v: &Verification) {
    for tier in [Tier::T1, Tier::T1b] {
        let Some(status) = tiers.iter_mut().find(|t| t.tier == tier) else {
            continue;
        };
        let works = v.hooks_with(tier, Outcome::Works);
        let silent = v.hooks_with(tier, Outcome::Silent);
        let mut detail = Vec::new();
        if !works.is_empty() {
            detail.push(format!("verified on this host for {}", works.join(", ")));
        }
        if !silent.is_empty() {
            detail.push(format!(
                "attaches but never fires for {}",
                silent.join(", ")
            ));
        }
        if detail.is_empty() {
            continue;
        }
        if !works.is_empty() {
            status.availability = Availability::Available;
            status.verified = true;
        } else if status.availability != Availability::NeedsReboot {
            // Silent everywhere. A T1 that is one reboot away keeps saying so.
            status.availability = Availability::Unavailable;
        }
        status.detail = detail.join("; ");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::kernel::{KernelConfig, KernelVersion};
    use crate::posture::tiers::{self, Inputs};

    fn ubuntu_like_tiers() -> Vec<TierStatus> {
        let cfg = KernelConfig::parse(
            "t",
            "CONFIG_BPF_LSM=y\nCONFIG_SECURITY=y\nCONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y\nCONFIG_BPF_KPROBE_OVERRIDE=y\nCONFIG_FUNCTION_ERROR_INJECTION=y\nCONFIG_KPROBES=y\n",
        );
        let active: Vec<String> = ["lockdown", "capability", "yama", "apparmor"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        tiers::evaluate(&Inputs {
            kernel: KernelVersion::parse("7.0.0-1017-azure"),
            config: Some(&cfg),
            active_lsms: Some(&active),
            btf: true,
            lockdown: Some("none"),
            arch: "x86_64",
        })
    }

    /// What the CI lab measured on Ubuntu 24.04: T1 silent, T1b works.
    fn ubuntu_selection() -> Selection {
        let mut probes = Vec::new();
        let mut chosen = Vec::new();
        for hook in Hook::ALL {
            probes.push((hook, guard::Tier::T1, ProbeOutcome::Silent));
            probes.push((hook, guard::Tier::T1b, ProbeOutcome::Works));
            chosen.push((hook, guard::Tier::T1b));
        }
        Selection { chosen, probes }
    }

    #[test]
    fn maps_engine_selection() {
        let v = from_selection(&ubuntu_selection());
        assert_eq!(v.hooks.len(), Hook::ALL.len());
        let s = &v.hooks[0];
        assert_eq!(s.hook, "socket_create");
        assert_eq!(s.selected, Some(Tier::T1b));
        assert_eq!(s.probes[0].outcome, Outcome::Silent);
        assert_eq!(s.probes[1].outcome, Outcome::Works);
    }

    #[test]
    fn live_t1b_becomes_the_best_verified_tier() {
        let mut t = ubuntu_like_tiers();
        assert_eq!(
            tiers::best_verified(&t),
            Tier::T2,
            "inferred: T1b does not count"
        );
        apply(&mut t, &from_selection(&ubuntu_selection()));

        let t1b = t.iter().find(|s| s.tier == Tier::T1b).unwrap();
        assert_eq!(t1b.availability, Availability::Available);
        assert!(t1b.verified);
        assert!(t1b.detail.contains("socket_create"), "{}", t1b.detail);

        let t1 = t.iter().find(|s| s.tier == Tier::T1).unwrap();
        assert_eq!(
            t1.availability,
            Availability::NeedsReboot,
            "still one reboot away"
        );
        assert!(t1.detail.contains("never fires"), "{}", t1.detail);

        assert_eq!(tiers::best_verified(&t), Tier::T1b);
    }

    #[test]
    fn inconclusive_probes_change_nothing() {
        let mut t = ubuntu_like_tiers();
        let before: Vec<(Availability, bool)> =
            t.iter().map(|s| (s.availability, s.verified)).collect();
        let selection = Selection {
            chosen: vec![],
            probes: vec![(
                Hook::UsernsCreate,
                guard::Tier::T1b,
                ProbeOutcome::TriggerFailed("user namespaces disabled".into()),
            )],
        };
        let v = from_selection(&selection);
        assert_eq!(v.hooks[1].probes[0].outcome, Outcome::Inconclusive);
        apply(&mut t, &v);
        let after: Vec<(Availability, bool)> =
            t.iter().map(|s| (s.availability, s.verified)).collect();
        assert_eq!(before, after);
    }
}
