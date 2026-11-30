//! Human-readable rendering of a posture [`Report`].

use std::fmt::Write;

use super::Report;
use super::risk::{Reach, RiskReport, SurfaceRisk};
use super::surface::{Finding, Severity, Status};
use super::tiers::Availability;

struct Painter {
    color: bool,
}

impl Painter {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn header(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn severity(&self, s: Severity) -> String {
        let code = match s {
            Severity::High => "1;31",
            Severity::Medium => "33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        self.paint(code, &format!("{:<7}", s.label()))
    }
}

/// Renders the report as plain text, with ANSI colors when `color` is set.
pub fn text(r: &Report, color: bool) -> String {
    let p = Painter { color };
    let mut out = String::new();
    let host = &r.host;

    let _ = writeln!(
        out,
        "{}{}",
        p.header("Speculor posture"),
        host.hostname
            .as_deref()
            .map(|h| format!(" · {h}"))
            .unwrap_or_default()
    );
    let _ = writeln!(out, "Read-only report. Nothing was changed on this host.\n");

    let _ = writeln!(out, "{}", p.header("HOST"));
    let row = |out: &mut String, k: &str, v: &str| {
        let _ = writeln!(out, "  {k:<11} {v}");
    };
    row(
        &mut out,
        "Kernel",
        &format!("{} ({})", host.kernel_release, host.arch),
    );
    row(
        &mut out,
        "Distro",
        host.distro
            .pretty_name
            .as_deref()
            .or(host.distro.id.as_deref())
            .unwrap_or("unknown"),
    );
    row(
        &mut out,
        "Config",
        host.kernel_config.as_deref().unwrap_or("not found"),
    );
    row(
        &mut out,
        "LSMs",
        &host
            .active_lsms
            .as_ref()
            .map(|l| l.join(","))
            .unwrap_or_else(|| "unreadable".into()),
    );
    row(
        &mut out,
        "Lockdown",
        host.lockdown.as_deref().unwrap_or("unknown"),
    );
    row(&mut out, "BTF", if host.btf { "yes" } else { "no" });
    row(
        &mut out,
        "Live patch",
        &if host.live_patching.is_empty() {
            "none detected".to_string()
        } else {
            host.live_patching.join(", ")
        },
    );

    let _ = writeln!(out, "\n{}", p.header("ENFORCEMENT"));
    for t in &r.enforcement.tiers {
        let avail = format!("{:<14}", t.availability.label());
        let avail = match t.availability {
            Availability::Available => p.paint("32", &avail),
            Availability::NeedsReboot | Availability::Unverified => p.paint("33", &avail),
            Availability::Unavailable | Availability::Unknown => p.paint("2", &avail),
        };
        let _ = writeln!(out, "  {:<4} {avail} {}", t.tier.label(), t.detail);
    }
    let _ = writeln!(
        out,
        "  Best verified tier: {}{}",
        p.header(r.enforcement.best_verified.label()),
        if r.verification.is_some() {
            " (confirmed live)"
        } else {
            " (inferred; run `posture --verify` as root to confirm)"
        }
    );

    if let Some(v) = &r.verification {
        let _ = writeln!(out, "\n{}", p.header("LIVE VERIFICATION"));
        for h in &v.hooks {
            let selected = h.selected.map(|t| t.label()).unwrap_or("none");
            let trail: Vec<String> = h
                .probes
                .iter()
                .map(|probe| {
                    let mut s = format!("{}: {}", probe.tier.label(), probe.outcome.label());
                    if let Some(d) = &probe.detail {
                        let _ = write!(s, " ({d})");
                    }
                    s
                })
                .collect();
            let selected = if h.selected.is_some() {
                p.paint("32", &format!("{selected:<5}"))
            } else {
                p.paint("1;31", &format!("{selected:<5}"))
            };
            let _ = writeln!(out, "  {:<22} {selected} {}", h.hook, trail.join("; "));
        }
    }

    let count = |s: Status| r.findings.iter().filter(|f| f.status == s).count();
    let _ = writeln!(
        out,
        "\n{}  {} exposed · {} partial · {} unknown · {} ok",
        p.header("EXPOSURE"),
        count(Status::Exposed),
        count(Status::Partial),
        count(Status::Unknown),
        count(Status::Ok)
    );
    for f in r.findings.iter().filter(|f| f.status != Status::Ok) {
        finding(&mut out, &p, f);
    }
    let ok: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.status == Status::Ok)
        .map(|f| f.title.as_str())
        .collect();
    if !ok.is_empty() {
        let _ = writeln!(
            out,
            "  {} {}",
            p.paint("32", "checked, not exposed:"),
            ok.join("; ")
        );
    }

    surfaces(&mut out, &p, &r.surfaces);

    let _ = writeln!(out, "\n{}", p.header("EXPOSED SERVICES"));
    if r.exposed_services.is_empty() {
        let _ = writeln!(out, "  none found on non-loopback addresses");
    }
    for l in &r.exposed_services {
        let addr = if l.address.contains(':') {
            format!("[{}]:{}", l.address, l.port)
        } else {
            format!("{}:{}", l.address, l.port)
        };
        let owner = if l.processes.is_empty() {
            "owner not visible".to_string()
        } else {
            l.processes
                .iter()
                .map(|pr| {
                    let exe = pr.exe.as_deref().unwrap_or("?");
                    match &pr.unit {
                        Some(unit) => format!("{unit} ({exe}, pid {})", pr.pid),
                        None => format!("{exe} (pid {})", pr.pid),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "  {:<5} {addr:<24} {owner}", l.protocol);
    }

    let steps = next_steps(r);
    if !steps.is_empty() {
        let _ = writeln!(out, "\n{}", p.header("NEXT STEPS"));
        for s in steps {
            let _ = writeln!(out, "  - {s}");
        }
    }

    if !r.limitations.is_empty() {
        let _ = writeln!(out, "\n{}", p.header("NOTES"));
        for l in &r.limitations {
            let _ = writeln!(out, "  - {l}");
        }
    }
    out
}

fn surfaces(out: &mut String, p: &Painter, r: &RiskReport) {
    let _ = writeln!(
        out,
        "\n{}  ranked by who can reach it, then by bugs the kernel's fuzzer found in it",
        p.header("ATTACK SURFACE")
    );
    let _ = writeln!(
        out,
        "  BUGS: reported to syzbot {}..{} (snapshot {}); OPEN: not fixed yet. Few bugs found is no promise of none.",
        r.window_from, r.window_to, r.taken
    );
    let row = |out: &mut String, s: &SurfaceRisk| {
        let title = if s.reach.open_to_all() {
            p.paint("1", &s.title)
        } else {
            s.title.clone()
        };
        let _ = writeln!(
            out,
            "  {:>5} {:>5}  {:<19} {title}",
            s.bugs.window,
            s.bugs.open,
            s.reach.label()
        );
        let cut = match &s.cut {
            Some(c) => format!("cut: {c}"),
            None => p.paint("33", "not cuttable yet"),
        };
        let _ = writeln!(out, "  {:>32} {cut}", "");
        if let Some(u) = &s.used_by {
            let _ = writeln!(
                out,
                "  {:>32} {}",
                "",
                p.paint("2", &format!("used by: {u}"))
            );
        }
    };
    let open: Vec<&SurfaceRisk> = r
        .surfaces
        .iter()
        .filter(|s| s.reach.open_to_all())
        .collect();
    let _ = writeln!(
        out,
        "  {:>5} {:>5}  {:<19} SURFACE",
        "BUGS", "OPEN", "REACH"
    );
    for s in &open {
        row(out, s);
    }
    let some: Vec<&SurfaceRisk> = r
        .surfaces
        .iter()
        .filter(|s| matches!(s.reach, Reach::Group(_) | Reach::UsernsRestricted))
        .collect();
    if !some.is_empty() {
        let _ = writeln!(
            out,
            "  {}",
            p.paint("2", "-- some users or programs only --")
        );
        for s in &some {
            row(out, s);
        }
    }
    let names = |want: &dyn Fn(&Reach) -> bool| -> Vec<&str> {
        r.surfaces
            .iter()
            .filter(|s| want(&s.reach))
            .map(|s| s.slug.as_str())
            .collect()
    };
    let unknown = names(&|r| *r == Reach::Unknown);
    if !unknown.is_empty() {
        let _ = writeln!(out, "  unknown here: {}", unknown.join(", "));
    }
    let closed = names(&|r| matches!(r, Reach::Closed | Reach::Absent));
    if !closed.is_empty() {
        let _ = writeln!(
            out,
            "  {} {}",
            p.paint("32", "closed or absent here:"),
            closed.join(", ")
        );
    }
}

fn finding(out: &mut String, p: &Painter, f: &Finding) {
    let status = format!("{:<8}", f.status.label());
    let status = if f.status == Status::Exposed {
        p.paint("1", &status)
    } else {
        status
    };
    let _ = writeln!(out, "  {} {status} {}", p.severity(f.severity), f.title);
    for e in &f.evidence {
        let _ = writeln!(out, "                   {e}");
    }
    if f.status == Status::Unknown {
        return;
    }
    let _ = writeln!(out, "                   why: {}", f.why);
    for (i, m) in f.mitigations.iter().enumerate() {
        let label = if i == 0 { "cut:" } else { "    " };
        let _ = writeln!(out, "                   {label} {m}");
    }
}

fn next_steps(r: &Report) -> Vec<String> {
    let mut steps = Vec::new();
    let reboot_pending = r
        .findings
        .iter()
        .any(|f| f.id == "kernel.reboot_pending" && f.status == Status::Exposed);
    if reboot_pending {
        steps.push(
            "Reboot into the newest installed kernel when you can: it applies every fix that update carries."
                .to_string(),
        );
    }
    if let Some(lsm) = &r.enforcement.suggested_lsm {
        let mut step = format!(
            "To enable T1 with {} reboot, set the kernel parameter `{lsm}` (it appends bpf to the active list; review before applying).",
            if reboot_pending { "that same" } else { "one" }
        );
        if let Some(current) = &r.host.lsm_cmdline {
            let _ = write!(
                step,
                " The command line already sets lsm={current}; edit that value."
            );
        }
        steps.push(step);
    }
    steps
}
