use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use speculor_agent::posture::{self, render, sysroot::SysRoot};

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
