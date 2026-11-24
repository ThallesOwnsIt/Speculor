use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use speculor_agent::posture::{self, render, sysroot::SysRoot};
use speculor_agent::{learn, policy};
use speculor_bpf::allowlist::{Resolver, Service};
use speculor_bpf::guard::{Hook, Tier};

#[derive(Debug, Parser)]
#[command(
    name = "speculor",
    version,
    about = "Shields Linux servers from exploitation."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Report what an attacker can reach on this host and which enforcement
    /// tiers it supports. Read-only; needs no BPF.
    Posture {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        /// Confirm each hook live: briefly load every guard program and run
        /// its canary self-test. Needs root; changes no verdict.
        #[arg(long)]
        verify: bool,
        /// Inspect another filesystem root (testing only).
        #[arg(long, default_value = "/", hide = true)]
        root: PathBuf,
    },
    /// Watch which programs, services and users use what a shield could cut
    /// (rare socket families, user namespaces, module autoload) and propose
    /// allow rules. Audits only; never denies. Needs root.
    Learn {
        /// How long to watch, in seconds. Ctrl-C stops early and still
        /// writes the result.
        #[arg(long, default_value_t = 600)]
        duration: u64,
        /// Where to write the candidate rules (TOML, owner-only).
        #[arg(long, default_value = "speculor-learned.toml")]
        out: PathBuf,
    },
    /// Work with allow-rule policy files.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse a policy and show what each rule resolves to on this host now.
    Check {
        /// Policy file (TOML).
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Posture { json, verify, root } => {
            let mut report = posture::collect(&SysRoot::at(root));
            if verify {
                if !report.privileged {
                    eprintln!(
                        "speculor: --verify needs root: it loads BPF programs to test each hook"
                    );
                    return ExitCode::from(2);
                }
                report.attach_verification(posture::verify::run());
            }
            let output = if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => s + "\n",
                    Err(e) => {
                        eprintln!("speculor: cannot encode report: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                let stdout = std::io::stdout();
                let color = stdout.is_terminal() && std::env::var_os("NO_COLOR").is_none();
                render::text(&report, color)
            };
            write_stdout(&output)
        }
        Command::Learn { duration, out } => {
            eprintln!(
                "speculor: learning for {}; audit only, nothing is denied (Ctrl-C to stop early)",
                learn::names::span(Duration::from_secs(duration))
            );
            let started = |plan: &[(Hook, Tier)]| {
                let hooks: Vec<String> = plan
                    .iter()
                    .map(|(h, t)| format!("{} {}", h.name(), t.label()))
                    .collect();
                eprintln!("speculor: auditing now ({})", hooks.join(", "));
            };
            match learn::run(Duration::from_secs(duration), &out, started) {
                Ok((learner, session)) => write_stdout(&learn::text(&learner, &session, &out)),
                Err(e) => {
                    eprintln!("speculor: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Command::Policy {
            action: PolicyCommand::Check { file },
        } => policy_check(&file),
    }
}

fn policy_check(file: &Path) -> ExitCode {
    let specs = match policy::load(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("speculor: {e}");
            return ExitCode::from(2);
        }
    };
    let mut resolver = match Resolver::new(specs) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("speculor: {e}");
            return ExitCode::from(2);
        }
    };
    let res = resolver.resolve();
    let mut out = format!("{}: {} rules\n", file.display(), resolver.specs().len());
    for (i, spec) in resolver.specs().iter().enumerate() {
        let mut what = vec![spec.hook.name().to_string()];
        if let Some(f) = spec.family {
            what.push(format!("family {f}"));
        }
        if let Some(m) = &spec.module {
            what.push(format!("module {m}"));
        }
        if let Some(e) = &spec.exe {
            what.push(format!("exe {}", e.display()));
        }
        match &spec.service {
            Some(Service::Unit(u)) => what.push(format!("unit {u}")),
            Some(Service::Cgroup(c)) => what.push(format!("cgroup {}", c.display())),
            None => {}
        }
        if let Some(u) = spec.euid {
            what.push(format!("euid {u}"));
        }
        out += &format!("\n{}. {}\n", i + 1, what.join(", "));
        for (_, problem) in res.problems.iter().filter(|(j, _)| *j == i) {
            out += &format!("   problem: {problem} (no rule: denied)\n");
        }
        if res.problems.iter().all(|(j, _)| *j != i) {
            for r in res
                .rules
                .iter()
                .zip(&res.origin)
                .filter(|(_, o)| **o == i)
                .map(|(r, _)| r)
            {
                let exe = r.exe.map(|k| format!("exe {k}")).unwrap_or_default();
                let cg = r
                    .cgroup_id
                    .map(|c| format!(" cgroup id {c}"))
                    .unwrap_or_default();
                out += &format!("   resolves to: {exe}{cg}\n");
            }
        }
    }
    let code = if res.problems.is_empty() {
        out += "\nAll rules resolve.\n";
        ExitCode::SUCCESS
    } else {
        out += &format!(
            "\n{} problem(s); those rules would deny.\n",
            res.problems.len()
        );
        ExitCode::from(1)
    };
    match write_stdout(&out) {
        c if c == ExitCode::SUCCESS => code,
        c => c,
    }
}

/// Writes to stdout, treating a closed pipe (`| head`) as success.
fn write_stdout(text: &str) -> ExitCode {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("speculor: cannot write output: {e}");
            ExitCode::from(2)
        }
    }
}
