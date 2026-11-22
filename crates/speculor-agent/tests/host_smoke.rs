//! Runs posture against the real host. In CI this exercises the runner's
//! kernel; locally, the developer's.

use speculor_agent::posture::{self, sysroot::SysRoot, tiers};

#[test]
fn posture_runs_on_the_real_host() {
    let report = posture::collect(&SysRoot::host());

    assert_ne!(
        report.host.kernel_release, "unknown",
        "/proc must be readable"
    );
    assert!(report.host.kernel_version.is_some());
    assert!(
        report
            .enforcement
            .tiers
            .iter()
            .any(|t| t.tier == tiers::Tier::T3 && t.availability == tiers::Availability::Available)
    );
    assert!(!report.findings.is_empty());

    let json = serde_json::to_string(&report).expect("report must serialize");
    assert!(json.contains(posture::SCHEMA));
    assert!(!posture::render::text(&report, false).is_empty());
}
