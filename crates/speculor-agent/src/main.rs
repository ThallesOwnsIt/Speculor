use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use speculor_agent::posture::{self, render, sysroot::SysRoot};
use speculor_agent::{brand, control, enforce, fetch, journal, learn, policy, report, shield};
use speculor_bpf::allowlist::{Resolver, Service};
use speculor_bpf::guard::{Hook, Tier};

#[derive(Debug, Parser)]
#[command(
    name = "speculor",
    version,
    about = "Cuts the kernel attack surface your server does not use. No reboot."
)]
struct Cli {
    /// Without one: speculor at a glance (`speculor fetch`).
    #[command(subcommand)]
    command: Option<Command>,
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
        /// How long to watch, in seconds; 0 watches until stopped. Ctrl-C
        /// or SIGTERM stops early and still writes the result.
        #[arg(long, default_value_t = 600)]
        duration: u64,
        /// Where to write the candidate rules (TOML, owner-only).
        #[arg(long, default_value = "speculor-learned.toml")]
        out: PathBuf,
        /// Continue the learning recorded in this file and record this
        /// session in it, so learning spans restarts and reboots (the
        /// speculor-learn service uses it).
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// Apply a policy in the foreground: deny what its [cut] lists unless an
    /// allow rule matches. Needs root. Ctrl-C, SIGTERM or any exit detaches
    /// everything; nothing is pinned. While it runs, SIGHUP reloads the
    /// policy, SIGUSR1 stops cutting user namespace creation (operations
    /// inside them stay cut) and SIGUSR2 cuts it again.
    Enforce {
        /// Policy file (TOML), e.g. reviewed output of `learn`.
        #[arg(long)]
        policy: PathBuf,
        /// Report what would be denied, deny nothing.
        #[arg(long)]
        observe: bool,
        /// Stop after this many seconds (default: run until stopped).
        #[arg(long)]
        duration: Option<u64>,
    },
    /// The service: applies the policy when there is one, learns
    /// in the background all the time, answers `speculor status` and
    /// `speculor ctl`, and re-runs every hook's self-test periodically.
    /// Without a policy file it only learns. Needs root.
    Daemon {
        /// Policy file; missing means learning only until one is written and
        /// reloaded.
        #[arg(long, default_value = "/etc/speculor/policy.toml")]
        policy: PathBuf,
        /// Report what the policy would deny, deny nothing.
        #[arg(long)]
        observe: bool,
        /// Where background learning writes candidate rules.
        #[arg(long, default_value = "/var/lib/speculor/learned.toml")]
        learned: PathBuf,
        /// The learning carried across restarts and reboots.
        #[arg(long, default_value = "/var/lib/speculor/learn-state.json")]
        state: PathBuf,
        /// Control socket for `speculor status` and `speculor ctl`.
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
        /// Seconds between periodic self-tests of every hook; 0 turns them off.
        #[arg(long, default_value_t = 300)]
        canary_every: u64,
        /// `text` (journal entries with fields under systemd) or `json`.
        #[arg(long, default_value = "text")]
        log_format: String,
        /// Where imported shields are kept.
        #[arg(long, default_value = shield::DEFAULT_STORE)]
        shields_store: PathBuf,
        /// The root of trust shields are checked against.
        #[arg(long, default_value = shield::DEFAULT_ANCHOR)]
        trust_anchor: PathBuf,
        /// Stop after this many seconds (labs).
        #[arg(long, hide = true)]
        duration: Option<u64>,
    },
    /// Waits until no guard program is attached any more (the package's
    /// removal uses it: the kernel detaches a moment after the last holder
    /// lets go). Exit 1 if some are still there after `wait` seconds.
    #[command(hide = true)]
    Detached {
        #[arg(long, default_value_t = 5)]
        wait: u64,
    },
    /// speculor at a glance: the mark and this host's state (what `speculor`
    /// alone shows). Status needs root; without it, what any user can see.
    Fetch {
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Show what the running daemon does: mode, policy, hooks and their last
    /// self-test, decisions, learning. Needs root.
    Status {
        /// Print the daemon's JSON as is.
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Steer the running daemon: reload (the policy), relax (stop cutting
    /// user namespace creation at once; operations inside stay cut), restore
    /// (cut it again), snapshot (write what was learned now), canary (prove
    /// every hook now). Needs root.
    Ctl {
        /// reload, relax, restore, snapshot or canary.
        command: String,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Shields: fetch the published ones or import a signed bundle (checked
    /// against the root of trust, never older than what was accepted),
    /// which the daemon then applies.
    Shield {
        #[command(subcommand)]
        action: ShieldCommand,
    },
    /// Write one file with what is needed to look into a problem: this host,
    /// the service, its status, posture, policy and recent journal. Nothing
    /// is sent anywhere; read the file before sending it. Needs root.
    Report {
        /// Where to write (default: speculor-report-<host>-<time>.txt here).
        #[arg(long)]
        out: Option<PathBuf>,
        /// How far back the journal goes, as journalctl --since takes it.
        #[arg(long, default_value = "-24h", allow_hyphen_values = true)]
        since: String,
        /// Include the candidate policy (it lists every program learned).
        #[arg(long)]
        with_learned: bool,
        #[arg(long, default_value = "/etc/speculor/policy.toml")]
        policy: PathBuf,
        #[arg(long, default_value = "/var/lib/speculor/learned.toml")]
        learned: PathBuf,
        #[arg(long, default_value = "/etc/speculor/speculor.env")]
        env: PathBuf,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Review the allow rules with checkboxes: what the policy allows, what
    /// learning saw each program do, and what each surface is. Writing keeps
    /// the old policy beside it and reloads speculor. Needs root and a
    /// terminal.
    Review {
        #[arg(long, default_value = "/etc/speculor/policy.toml")]
        policy: PathBuf,
        #[arg(long, default_value = "/var/lib/speculor/learned.toml")]
        learned: PathBuf,
        #[arg(long, default_value = "/var/lib/speculor/learn-state.json")]
        state: PathBuf,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Work with allow-rule policy files.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ShieldCommand {
    /// Check a shield file and say what it would do on this host (for
    /// review and for whoever writes shields). Reads files only.
    Check {
        /// The shield file (TOML).
        file: PathBuf,
    },
    /// Verify a bundle and make it this host's shields; the running daemon
    /// reloads. Needs root.
    Import {
        /// The bundle directory (timestamp.json, feed.json, shields/...).
        bundle: PathBuf,
        #[arg(long, default_value = shield::DEFAULT_STORE)]
        store: PathBuf,
        #[arg(long, default_value = shield::DEFAULT_ANCHOR)]
        anchor: PathBuf,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
    },
    /// Fetch the published shields (over HTTPS) and import them when they
    /// changed; the running daemon reloads. A timer runs it daily. Needs
    /// root.
    Update {
        /// Where the bundle is published (https://, or file:/// for a mirror).
        #[arg(long, env = "SPECULOR_SHIELDS_URL", default_value = fetch::DEFAULT_URL)]
        url: String,
        #[arg(long, default_value = shield::DEFAULT_STORE)]
        store: PathBuf,
        #[arg(long, default_value = shield::DEFAULT_ANCHOR)]
        anchor: PathBuf,
        #[arg(long, default_value = control::DEFAULT_SOCKET)]
        control: PathBuf,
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
    // `speculor --version`: the banner in a terminal; outside one, the
    // plain line scripts read.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && (args[1] == "--version" || args[1] == "-V") {
        let style = brand::Style::detect();
        let version = env!("CARGO_PKG_VERSION");
        return if style.color {
            write_stdout(&brand::version_banner(&style, version))
        } else {
            write_stdout(&format!("speculor {version}\n"))
        };
    }
    // The help with the mark on top, in a terminal.
    let style = brand::Style::detect();
    let mut cmd = <Cli as clap::CommandFactory>::command();
    if style.color {
        cmd = cmd.before_help(style.mark(brand::MINI).join("\n"));
    }
    let cli = match <Cli as clap::FromArgMatches>::from_arg_matches(&cmd.get_matches()) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    let Some(command) = cli.command else {
        return write_stdout(&fetch_view(
            &brand::Style::detect(),
            Path::new(control::DEFAULT_SOCKET),
        ));
    };
    match command {
        Command::Posture { json, verify, root } => {
            let mut report = posture::collect(&SysRoot::at(root));
            if verify {
                if !report.privileged {
                    fail(format_args!(
                        "--verify needs root: it loads BPF programs to test each hook"
                    ));
                    return ExitCode::from(2);
                }
                report.attach_verification(posture::verify::run());
            }
            let output = if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => s + "\n",
                    Err(e) => {
                        fail(format_args!("cannot encode report: {e}"));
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
        Command::Learn {
            duration,
            out,
            state,
        } => {
            let duration = (duration > 0).then(|| Duration::from_secs(duration));
            eprintln!(
                "speculor: learning {}; audit only, nothing is denied (Ctrl-C to stop{})",
                duration.map_or_else(
                    || "until stopped".to_string(),
                    |d| format!("for {}", learn::names::span(d))
                ),
                if duration.is_some() { " early" } else { "" }
            );
            if let Some(s) = &state {
                eprintln!(
                    "speculor: continuing the learning recorded in {}",
                    s.display()
                );
            }
            let started = |plan: &[(Hook, Tier)]| {
                let hooks: Vec<String> = plan
                    .iter()
                    .map(|(h, t)| format!("{} {}", h.name(), t.label()))
                    .collect();
                eprintln!("speculor: auditing now ({})", hooks.join(", "));
            };
            match learn::run(duration, &out, state.as_deref(), started) {
                Ok((learner, session)) => write_stdout(&learn::text(&learner, &session, &out)),
                Err(e) => {
                    fail(format_args!("{e}"));
                    ExitCode::from(2)
                }
            }
        }
        Command::Enforce {
            policy,
            observe,
            duration,
        } => {
            let opts = enforce::Options {
                observe,
                duration: duration.map(Duration::from_secs),
                ..enforce::Options::default()
            };
            run_agent(&policy, opts)
        }
        Command::Daemon {
            policy,
            observe,
            learned,
            state,
            control,
            canary_every,
            log_format,
            shields_store,
            trust_anchor,
            duration,
        } => {
            let log = match log_format.as_str() {
                "text" => journal::Format::Text,
                "json" => journal::Format::Json,
                other => {
                    fail(format_args!(
                        "--log-format must be text or json, not {other:?}"
                    ));
                    return ExitCode::from(2);
                }
            };
            let opts = enforce::Options {
                observe,
                duration: duration.map(Duration::from_secs),
                learn: Some(enforce::LearnOpts {
                    out: learned,
                    state: Some(state),
                }),
                control: Some(control),
                canary_every: (canary_every > 0).then(|| Duration::from_secs(canary_every)),
                log,
                policy_optional: true,
                shields: Some(enforce::ShieldOpts {
                    store: shields_store,
                    anchor: trust_anchor,
                }),
            };
            run_agent(&policy, opts)
        }
        Command::Shield {
            action: ShieldCommand::Check { file },
        } => shield_check(&file),
        Command::Shield {
            action:
                ShieldCommand::Import {
                    bundle,
                    store,
                    anchor,
                    control,
                },
        } => shield_import(&bundle, &store, &anchor, &control),
        Command::Shield {
            action:
                ShieldCommand::Update {
                    url,
                    store,
                    anchor,
                    control,
                },
        } => shield_update(&url, &store, &anchor, &control),
        Command::Report {
            out,
            since,
            with_learned,
            policy,
            learned,
            env,
            control,
        } => {
            // /proc/self belongs to the process's effective user.
            let euid = std::fs::metadata("/proc/self")
                .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
                .unwrap_or(u32::MAX);
            if euid != 0 {
                fail(format_args!(
                    "report needs root (the journal and the control socket)"
                ));
                return ExitCode::from(2);
            }
            let status = control::request(&control, "status").and_then(|reply| {
                match serde_json::from_str::<serde_json::Value>(&reply) {
                    Ok(v) if v.get("ok") == Some(&serde_json::Value::Bool(false)) => {
                        Err(v["message"].as_str().unwrap_or(&reply).to_string())
                    }
                    Ok(v) => Ok((
                        status_text(&v),
                        serde_json::to_string_pretty(&v).unwrap_or(reply) + "\n",
                    )),
                    Err(e) => Err(format!("unreadable reply ({e})")),
                }
            });
            let opts = report::Options {
                out,
                since,
                with_learned,
                policy,
                learned,
                env,
                status,
            };
            match report::write(&opts) {
                Ok(w) => {
                    let names: Vec<String> = w.sections.iter().map(|(n, _)| n.clone()).collect();
                    println!(
                        "speculor: report written to {} ({} KB)",
                        w.path.display(),
                        w.bytes.div_ceil(1024)
                    );
                    println!("  {}", names.join(" · "));
                    println!(
                        "  It names this host, and the programs, services and users seen on it. \
                         Read it before sending it."
                    );
                    if !with_learned {
                        println!("  The candidate policy is left out; add it with --with-learned.");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    fail(format_args!("cannot write the report: {e}"));
                    ExitCode::from(1)
                }
            }
        }
        Command::Detached { wait } => {
            let deadline = std::time::Instant::now() + Duration::from_secs(wait);
            loop {
                let n = speculor_bpf::guard::guard_programs_loaded();
                if n == 0 {
                    return ExitCode::SUCCESS;
                }
                if std::time::Instant::now() >= deadline {
                    fail(format_args!(
                        "{n} guard program(s) still loaded after {wait} s \
                         (another speculor running?)"
                    ));
                    return ExitCode::from(1);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Command::Fetch { control } => write_stdout(&fetch_view(&brand::Style::detect(), &control)),
        Command::Status { json, control } => match control::request(&control, "status") {
            Ok(reply) if json => write_stdout(&reply),
            Ok(reply) => match serde_json::from_str::<serde_json::Value>(&reply) {
                Ok(v) if v.get("ok") == Some(&serde_json::Value::Bool(false)) => {
                    fail(format_args!("{}", v["message"].as_str().unwrap_or(&reply)));
                    ExitCode::from(1)
                }
                Ok(v) => write_stdout(&status_styled(&v, &brand::Style::detect())),
                Err(e) => {
                    fail(format_args!("unreadable reply ({e}): {reply}"));
                    ExitCode::from(2)
                }
            },
            Err(e) => {
                fail(format_args!("{e}"));
                ExitCode::from(2)
            }
        },
        Command::Ctl { command, control } => {
            if command == "status" || !control::COMMANDS.contains(&command.as_str()) {
                fail(format_args!(
                    "ctl takes reload, relax, restore, snapshot or canary, not {command:?}"
                ));
                return ExitCode::from(2);
            }
            match control::request(&control, &command) {
                Ok(reply) => {
                    let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
                    let msg = v["message"].as_str().unwrap_or(reply.trim());
                    if v["ok"] == serde_json::Value::Bool(true) {
                        write_stdout(&format!("{msg}\n"))
                    } else {
                        fail(format_args!("{msg}"));
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    fail(format_args!("{e}"));
                    ExitCode::from(2)
                }
            }
        }
        Command::Policy {
            action: PolicyCommand::Check { file },
        } => policy_check(&file),
        Command::Review {
            policy,
            learned,
            state,
            control,
        } => review(policy, learned, state, &control),
    }
}

/// Runs `enforce` or `daemon` and prints the closing line. Exit 3: the
/// periodic canary failed and systemd should restart the service.
fn run_agent(policy: &Path, opts: enforce::Options) -> ExitCode {
    let mut out = std::io::stdout();
    match enforce::run(policy, opts, &mut out) {
        Ok(s) => {
            let code = write_stdout(&format!(
                "speculor: {} {} denied, {} allowed by rule, {} audited, {} lost, {} resolutions\n",
                if s.held_by_systemd {
                    "exiting; systemd holds the programs until it starts speculor again or stops it."
                } else {
                    "detached."
                },
                s.denied,
                s.allowed_by_rule,
                s.audited,
                s.dropped,
                s.resolutions
            ));
            if s.canary_failed.is_some() || s.restart.is_some() {
                ExitCode::from(3)
            } else {
                code
            }
        }
        Err(e) => {
            fail(format_args!("{e}"));
            ExitCode::from(2)
        }
    }
}

fn shield_check(file: &Path) -> ExitCode {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => {
            fail(format_args!("{}: {e}", file.display()));
            return ExitCode::from(2);
        }
    };
    let s = match shield::parse(&text) {
        Ok(s) => s,
        Err(e) => {
            fail(format_args!("{}: {e}", file.display()));
            return ExitCode::from(1);
        }
    };
    let root = Path::new("/");
    let facts = shield::KernelFacts::read(root);
    let applies = s.applies_to(&facts);
    let (cut, fallback) = shield::cut_in_force(&s, &shield::Modules::read(root), root);
    let ops = |c: &policy::Cut| {
        let mut v = Vec::new();
        let fam = c.socket_families.resolve();
        if !fam.is_empty() {
            v.push(format!(
                "socket families {}",
                fam.iter()
                    .map(|f| learn::names::family_name(*f).to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if c.userns {
            v.push("user namespace creation".into());
        }
        v.extend(
            c.userns_inside
                .iter()
                .map(|o| format!("inside user namespaces: {}", o.describe())),
        );
        v.extend(
            c.socket_protocols
                .iter()
                .map(|p| format!("transport {}", p.describe())),
        );
        v.extend(
            c.socket_options
                .iter()
                .map(|o| format!("socket option {}", o.describe())),
        );
        if c.tty_ldisc {
            v.push("setting terminal line disciplines".into());
        }
        if c.io_uring {
            v.push("creating an io_uring".into());
        }
        if !c.blocked_modules.is_empty() {
            v.push(format!("module loads: {}", c.blocked_modules.join(", ")));
        }
        v.join("; ")
    };
    println!("{}: {} ({:?} shield)", s.id, s.title, s.kind);
    if let Some(sev) = s.severity {
        println!("  threat: {} ({sev:?})", s.threat.join(", "));
    }
    if let Some(r) = &s.rationale {
        println!("  rationale: {r}");
    }
    println!("  expires: {}", speculor_shield::time::format(s.expires));
    println!("  cuts: {}", ops(&s.cut));
    if let Some(fb) = &s.fallback {
        println!(
            "  fallback, when {} is in the kernel: {}",
            fb.when_loaded.join(" or "),
            ops(&fb.cut)
        );
    }
    for h in &s.allow_hint {
        println!(
            "  allow hint: {} ({}; {})",
            h.name,
            h.exe
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            h.unit
                .clone()
                .unwrap_or_else(|| format!("uid {}", h.euid.unwrap_or(0)))
        );
        if !h.cuts.is_empty() {
            println!("    only for: {}", h.cuts.join(", "));
        }
    }
    if s.all_kernels {
        println!("  kernels: every kernel");
    } else {
        println!("  kernels named: {}", s.kernel.len());
    }
    println!(
        "this host: {} {} kernel package {} ({}), upstream {}",
        facts.distro,
        facts.release,
        facts.source.as_deref().unwrap_or("linux"),
        facts.package.as_deref().unwrap_or("unknown"),
        facts.upstream.as_deref().unwrap_or("unknown")
    );
    match &applies {
        shield::Applies::Affected(w) => {
            println!("  affected: {w}");
            println!("  it would cut here: {}", ops(&cut));
            if let Some(m) = fallback {
                println!("  (fallback on: {m} is already in the kernel)");
            }
        }
        shield::Applies::NotAffected(w) => {
            println!("  not affected: {w}; the shield stays off here")
        }
        shield::Applies::NotHere => {
            println!("  no line names this kernel; the shield stays off here")
        }
    }
    ExitCode::SUCCESS
}

/// Fetches the published bundle next to the store, then imports it like a
/// bundle carried by hand, unless it is what the store holds already.
fn shield_update(url: &str, store: &Path, anchor: &Path, control: &Path) -> ExitCode {
    let scratch = store.with_extension("fetch");
    let _ = std::fs::remove_dir_all(&scratch);
    let result = match fetch::fetch_bundle(url, &scratch) {
        Err(e) => {
            fail(format_args!(
                "cannot fetch the shields, nothing changed: {e}"
            ));
            ExitCode::from(1)
        }
        Ok(version) if fetch::same_as(&scratch, &shield::Store::new(store).bundle()) => {
            println!("speculor: shields up to date (feed {version}, {url})");
            ExitCode::SUCCESS
        }
        Ok(_) => shield_import(&scratch, store, anchor, control),
    };
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn shield_import(bundle: &Path, store: &Path, anchor: &Path, control: &Path) -> ExitCode {
    let anchor = match shield::load_anchor(anchor) {
        Ok(a) => a,
        Err(e) => {
            fail(format_args!(
                "no root of trust ({e}); this build has none yet (the key ceremony is \
                 pending), or pass --anchor"
            ));
            return ExitCode::from(2);
        }
    };
    let store = shield::Store::new(store);
    match store.import(&anchor, bundle, speculor_shield::time::now()) {
        Ok(i) => {
            println!(
                "speculor: imported feed {}: {} active ({}), {} withdrawn{}",
                i.feed_version,
                i.active.len(),
                i.active.join(", "),
                i.withdrawn.len(),
                if i.withdrawn.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", i.withdrawn.join(", "))
                }
            );
            for n in &i.notes {
                println!("speculor: note: {n}");
            }
            match control::request(control, "reload") {
                Ok(_) => println!("speculor: the daemon reloaded and applies them"),
                Err(e) => println!("speculor: not applied yet: {e}"),
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            fail(format_args!("bundle refused, nothing changed: {e}"));
            ExitCode::from(1)
        }
    }
}

/// An error for people, on stderr: `speculor: <message>`, with the critical
/// color and a cross in a terminal (never the accent, which is not an error).
fn fail(msg: std::fmt::Arguments<'_>) {
    let st = brand::Style::detect_stderr();
    if st.color {
        eprintln!("{} {msg}", st.paint(brand::CRITICAL, "\u{2715} speculor:"));
    } else {
        eprintln!("speculor: {msg}");
    }
}

/// `speculor fetch`: the mark with a panel of this host's state beside it
/// (80 columns and more), under it (narrower), or the panel alone outside a
/// terminal.
fn fetch_view(style: &brand::Style, control: &Path) -> String {
    let status = control::request(control, "status")
        .ok()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok())
        .filter(|v| v.get("ok") != Some(&serde_json::Value::Bool(false)));
    let panel = fetch_panel(style, status.as_ref());
    if !style.color {
        return panel.join("\n") + "\n";
    }
    let mut out = String::new();
    match style.width {
        Some(w) if w < 24 => out += &format!("{}\n", style.paint(brand::SIGNAL, "speculor")),
        Some(w) if w < 80 => {
            for l in style.mark(brand::MINI) {
                out += &format!("{l}\n");
            }
            out.push('\n');
            for l in &panel {
                out += &format!("{l}\n");
            }
        }
        _ => {
            let mark = style.mark(brand::FETCH);
            let widths: Vec<usize> = brand::FETCH
                .iter()
                .map(|(t, _)| t.chars().count())
                .collect();
            let rows = mark.len().max(panel.len() + 1);
            for i in 0..rows {
                let (m, w) = match (mark.get(i), widths.get(i)) {
                    (Some(m), Some(w)) => (m.as_str(), *w),
                    _ => ("", 0),
                };
                let p = i
                    .checked_sub(1)
                    .and_then(|j| panel.get(j))
                    .map_or("", String::as_str);
                out += &format!("{m}{}   {p}\n", " ".repeat(46usize.saturating_sub(w)));
            }
        }
    }
    out
}

/// The lines of the fetch panel.
fn fetch_panel(st: &brand::Style, status: Option<&serde_json::Value>) -> Vec<String> {
    use brand::{MIST, OK, PAPER, SIGNAL, WARN};
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let host = read("/proc/sys/kernel/hostname");
    let row = |label: &str, value: String| {
        format!("{}  {value}", st.paint(SIGNAL, &format!("{label:<8}")))
    };
    let uptime = read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|u| u.parse::<f64>().ok())
        .map(|u| {
            let u = u as u64;
            format!("{}d {:02}h", u / 86_400, u % 86_400 / 3600)
        })
        .unwrap_or_default();
    let mut v = vec![
        format!(
            "{}{}{}",
            st.paint(SIGNAL, "speculor"),
            st.paint(MIST, "@"),
            st.paint(PAPER, &host)
        ),
        st.paint(MIST, &"\u{2500}".repeat(21)),
    ];
    let version = env!("CARGO_PKG_VERSION");
    match status {
        Some(s) => {
            let mode = s["mode"].as_str().unwrap_or("?");
            v.push(row("agent", format!("{version} \u{00b7} {mode}")));
            v.push(row("kernel", read("/proc/sys/kernel/osrelease")));
            v.push(row(
                "host",
                format!("{host} \u{00b7} {}", std::env::consts::ARCH),
            ));
            v.push(row("uptime", uptime));
            let hooks = s["hooks"].as_array().cloned().unwrap_or_default();
            let proven = hooks
                .iter()
                .filter(|h| h["working"] == serde_json::Value::Bool(true))
                .count();
            let tier = hooks
                .first()
                .and_then(|h| h["tier"].as_str())
                .unwrap_or("?");
            let hooks_text = format!("{proven} of {} proven ({tier})", hooks.len());
            v.push(row(
                "hooks",
                if proven == hooks.len() {
                    st.paint(OK, &hooks_text)
                } else {
                    st.paint(WARN, &hooks_text)
                },
            ));
            let cuts = s["cuts"].as_array().map_or(0, Vec::len);
            v.push(row("cuts", format!("{cuts} in the policy")));
            let shields = s["shields"]["shields"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let count = |m: &str| {
                shields
                    .iter()
                    .filter(|x| x["mode"].as_str() == Some(m))
                    .count()
            };
            v.push(row(
                "shields",
                format!(
                    "{} enforcing \u{00b7} {} in audit \u{00b7} {} off",
                    count("enforcing"),
                    count("audit"),
                    count("off")
                ),
            ));
            if let Some(n) = s["learning"]["observations"].as_u64() {
                v.push(row("learned", format!("{n} observations")));
            }
            let degraded = s["degraded"].as_array().is_some_and(|d| !d.is_empty());
            v.push(row(
                "health",
                if degraded {
                    st.paint(WARN, "! degraded (speculor status)")
                } else {
                    st.paint(OK, "\u{2713} ok")
                },
            ));
        }
        None => {
            v.push(row(
                "agent",
                format!("{version} \u{00b7} status needs root and a running service"),
            ));
            v.push(row("kernel", read("/proc/sys/kernel/osrelease")));
            v.push(row(
                "host",
                format!("{host} \u{00b7} {}", std::env::consts::ARCH),
            ));
            v.push(row("uptime", uptime));
        }
    }
    if st.color {
        v.push(String::new());
        let strip: String = [
            brand::Rgb(0x0B, 0x0D, 0x10),
            brand::CRITICAL,
            OK,
            SIGNAL,
            brand::Rgb(0x6F, 0x9B, 0xC4),
            brand::Rgb(0xB4, 0x8E, 0xAD),
            brand::Rgb(0x79, 0xB8, 0xB4),
            PAPER,
        ]
        .iter()
        .map(|c| st.paint(*c, "\u{2588}\u{2588}\u{2588}"))
        .collect();
        v.push(strip);
    }
    v
}

/// `speculor status` in a terminal: the mark with who and where beside it,
/// then the same lines as [`status_text`], colored by what they say.
/// Outside a terminal, exactly [`status_text`].
fn status_styled(v: &serde_json::Value, style: &brand::Style) -> String {
    let plain = status_text(v);
    if !style.color {
        return plain;
    }
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let s = |k: &str| v[k].as_str().unwrap_or("?").to_string();
    let beside = [
        String::new(),
        format!(
            "{} {}",
            style.paint(brand::SIGNAL, "speculor"),
            style.paint(brand::PAPER, &format!("{} · {}", s("version"), s("mode")))
        ),
        style.paint(
            brand::MIST,
            &format!(
                "{} · {}",
                read("/proc/sys/kernel/hostname"),
                read("/proc/sys/kernel/osrelease")
            ),
        ),
        style.paint(
            brand::MIST,
            &format!("pid {} · since {}", v["pid"], s("started")),
        ),
        String::new(),
        String::new(),
    ];
    let mut out = String::new();
    for (line, info) in style.mark(brand::MINI).iter().zip(beside.iter()) {
        let pad = 22usize.saturating_sub(
            brand::MINI
                .iter()
                .map(|(t, _)| t.chars().count())
                .max()
                .unwrap_or(0),
        );
        out += &format!("{line}{}   {info}\n", " ".repeat(pad));
    }
    out.push('\n');
    for line in plain.lines().skip(1) {
        out += &status_line(line, style);
        out.push('\n');
    }
    out
}

/// One line of the status, colored: labels in mist; ok in green, trouble in
/// yellow or red; the accent only for what is being watched (observing,
/// learning, a shield in audit). The words stay the same.
fn status_line(line: &str, st: &brand::Style) -> String {
    use brand::{CRITICAL, MIST, OK, PAPER, SIGNAL, WARN};
    let paint_word = |text: &str| -> String {
        let mut t = text.to_string();
        for (word, color, mark) in [
            (" ok (", OK, "\u{2713} ok ("),
            (" enforcing", OK, " enforcing"),
            (" observing", SIGNAL, " \u{25cf} observing"),
            (" learning only", SIGNAL, " \u{25cf} learning only"),
            (" audit ", SIGNAL, " audit "),
            (" held in audit", WARN, " held in audit"),
            (" off ", MIST, " off "),
            (" withdrawn", MIST, " withdrawn"),
        ] {
            if t.contains(word) {
                // The leading space stays outside the color.
                let painted = format!(" {}", st.paint(color, mark.trim_start()));
                t = t.replacen(word, &painted, 1);
                break;
            }
        }
        t
    };
    if let Some(rest) = line.strip_prefix("health: ") {
        let v = if rest == "ok" {
            st.paint(OK, "\u{2713} ok")
        } else {
            st.paint(WARN, &format!("! {rest}"))
        };
        return format!("{} {v}", st.paint(MIST, "health:"));
    }
    if line.starts_with("  ") {
        // A hook or a shield.
        if line.contains(" FAIL") || line.contains("failed") || line.contains("Silent") {
            return st.paint(CRITICAL, line);
        }
        return paint_word(line);
    }
    match line.split_once(": ") {
        Some((label, value)) => {
            let value = if label == "decisions" {
                value
                    .split(", ")
                    .map(|part| match part.split_once(' ') {
                        Some((n, rest)) if n != "0" && rest == "denied" => {
                            st.paint(CRITICAL, &format!("\u{2715} {n} denied"))
                        }
                        Some((n, rest)) if n != "0" && rest == "lost" => {
                            st.paint(WARN, &format!("! {n} lost"))
                        }
                        _ => st.paint(PAPER, part),
                    })
                    .collect::<Vec<_>>()
                    .join(&st.paint(MIST, ", "))
            } else {
                let v = paint_word(&format!(" {value}"));
                v.strip_prefix(' ').unwrap_or(&v).to_string()
            };
            format!("{} {value}", st.paint(MIST, &format!("{label}:")))
        }
        None => st.paint(PAPER, line),
    }
}

/// `speculor status` for people.
fn status_text(v: &serde_json::Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or("?").to_string();
    let mut out = format!(
        "speculor {} · pid {} · since {}\nmode: {}\npolicy: {} ({})\nuser namespace creation: {}\n",
        s("version"),
        v["pid"],
        s("started"),
        s("mode"),
        s("policy"),
        match v["policy_loaded"].as_str() {
            Some(t) => format!("{} allow rules, loaded {t}", v["allow_rules"]),
            None => "no policy file: learning only".into(),
        },
        s("user_namespace_creation"),
    );
    let cuts: Vec<&str> = v["cuts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str())
        .collect();
    if !cuts.is_empty() {
        out += &format!("cuts: {}\n", cuts.join(" · "));
    }
    out += &format!(
        "decisions: {} denied, {} allowed by rule, {} audited, {} lost\n",
        v["decisions"]["denied"],
        v["decisions"]["allowed_by_rule"],
        v["decisions"]["audited"],
        v["decisions"]["lost"]
    );
    out += &format!(
        "programs held by systemd across restarts: {}\nhooks:\n",
        if v["held_by_systemd"] == serde_json::Value::Bool(true) {
            "yes"
        } else {
            "no"
        }
    );
    for h in v["hooks"].as_array().into_iter().flatten() {
        out += &format!(
            "  {:<22} {:<4} {}{}\n",
            h["hook"].as_str().unwrap_or("?"),
            h["tier"].as_str().unwrap_or("?"),
            h["canary"].as_str().unwrap_or("?"),
            h["last_canary"]
                .as_str()
                .map(|t| format!(" (last self-test {t})"))
                .unwrap_or_default()
        );
    }
    for h in v["hooks_off"].as_array().into_iter().flatten() {
        out += &format!(
            "  {:<22} off  {}\n",
            h[0].as_str().unwrap_or("?"),
            h[1].as_str().unwrap_or("")
        );
    }
    match v["learning"].as_object() {
        Some(l) => {
            out += &format!(
                "learning: {} observations; candidates in {}{}\n",
                l["observations"],
                l["candidates"].as_str().unwrap_or("?"),
                l["last_snapshot"]
                    .as_str()
                    .map(|t| format!(", written {t}"))
                    .unwrap_or_default()
            );
        }
        None => out += "learning: off\n",
    }
    if let Some(sh) = v["shields"].as_object() {
        out += &format!(
            "shields: feed {} · trust anchor {}\n",
            sh["feed_version"],
            sh["trust_anchor"].as_str().unwrap_or("?")
        );
        for s in sh["shields"].as_array().into_iter().flatten() {
            out += &format!(
                "  {:<18} {:<14} {} ({} shield)\n                     {}\n",
                s["id"].as_str().unwrap_or("?"),
                s["mode"].as_str().unwrap_or("?"),
                s["title"].as_str().unwrap_or("?"),
                s["kind"].as_str().unwrap_or("?"),
                s["why"].as_str().unwrap_or("")
            );
            if s["covered"] == serde_json::Value::Bool(true) {
                out += "                     already covered by this host's policy: it adds nothing here\n";
            }
            if let Some(m) = s["fallback"].as_str() {
                out += &format!(
                    "                     fallback cut on: {m} is already in the kernel\n"
                );
            }
            let hints: Vec<&str> = s["hints"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|h| h.as_str())
                .collect();
            if !hints.is_empty() {
                out += &format!(
                    "                     allows, from its hints: {} (refuse with [shields] refuse_hints)\n",
                    hints.join(", ")
                );
            }
        }
        for w in sh["withdrawn"].as_array().into_iter().flatten() {
            out += &format!(
                "  {:<18} withdrawn      {}\n",
                w[0].as_str().unwrap_or("?"),
                w[1].as_str().unwrap_or("")
            );
        }
    }
    let degraded: Vec<&str> = v["degraded"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .collect();
    if degraded.is_empty() {
        out += "health: ok\n";
    } else {
        out += "health: DEGRADED\n";
        for d in degraded {
            out += &format!("  - {d}\n");
        }
    }
    out
}

/// `speculor review`: the screen, then the writing and the reload, on the
/// normal terminal again.
fn review(policy: PathBuf, learned: PathBuf, state: PathBuf, control: &Path) -> ExitCode {
    use speculor_agent::review::{self, Review, Sources, ui};
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        fail(format_args!(
            "review needs a terminal; without one, edit {} and check it with \
             speculor policy check",
            policy.display()
        ));
        return ExitCode::from(2);
    }
    let euid = std::fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap_or(u32::MAX);
    if euid != 0 {
        fail(format_args!(
            "review needs root: it reads what speculor learned and writes the policy"
        ));
        return ExitCode::from(2);
    }
    let rev = match Review::load(&Sources {
        policy: policy.clone(),
        learned,
        state,
    }) {
        Ok(r) => r,
        Err(e) => {
            fail(format_args!("{e}"));
            return ExitCode::from(1);
        }
    };
    let mode = control::request(control, "status")
        .ok()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok())
        .and_then(|v| v["mode"].as_str().map(str::to_string));
    let ctx = ui::Context {
        host: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_string())
            .unwrap_or_default(),
        mode,
    };
    let text = match ui::run(rev, ctx) {
        Ok(Some(t)) => t,
        Ok(None) => {
            println!("speculor: nothing written");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            fail(format_args!("the terminal: {e}"));
            return ExitCode::from(1);
        }
    };
    match review::write_policy(&policy, &text) {
        Ok(w) => {
            match &w.backup {
                Some(b) => println!(
                    "speculor: wrote {} (the previous one: {})",
                    policy.display(),
                    b.display()
                ),
                None => println!("speculor: wrote {}", policy.display()),
            }
            for p in &w.problems {
                println!("speculor: {p} (it matches nothing now: denied as if absent)");
            }
        }
        Err(e) => {
            fail(format_args!("{e}"));
            return ExitCode::from(1);
        }
    }
    match control::request(control, "reload") {
        Ok(reply) => {
            let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
            let msg = v["message"].as_str().unwrap_or(reply.trim()).to_string();
            if v["ok"] == serde_json::Value::Bool(true) {
                println!("speculor: {msg}");
                ExitCode::SUCCESS
            } else {
                fail(format_args!(
                    "the policy is written but speculor refused it ({msg}); it keeps the \
                     one it had: fix the file or put the .bak back, then speculor ctl reload"
                ));
                ExitCode::from(1)
            }
        }
        Err(e) => {
            fail(format_args!(
                "the policy is written, but speculor could not be told ({e}); it takes \
                 effect when the service starts or on speculor ctl reload"
            ));
            ExitCode::from(1)
        }
    }
}

fn policy_check(file: &Path) -> ExitCode {
    let pol = match policy::load_policy(file) {
        Ok(p) => p,
        Err(e) => {
            fail(format_args!("{e}"));
            return ExitCode::from(2);
        }
    };
    let mut header = String::new();
    match &pol.cut {
        None => header += "cut: none (nothing would be denied)\n",
        Some(c) => {
            let inside = if c.userns_inside.is_empty() {
                "nothing".to_string()
            } else {
                c.userns_inside
                    .iter()
                    .map(policy::UsernsOp::describe)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let options = if c.socket_options.is_empty() {
                "none".to_string()
            } else {
                c.socket_options
                    .iter()
                    .map(|o| o.describe())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let transports = if c.socket_protocols.is_empty() {
                "none".to_string()
            } else {
                c.socket_protocols
                    .iter()
                    .map(|p| p.describe())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            header += &format!(
                "cut: {} socket families, transports {transports}, userns creation {}, inside \
                 user namespaces {inside}, socket options {options}, line disciplines {}, \
                 io_uring {}, module autoload {} ({} risky patterns), {} blocked modules, module \
                 integrity {}, executor {}\n",
                c.socket_families.resolve().len(),
                c.userns,
                c.tty_ldisc,
                c.io_uring,
                c.module_autoload,
                c.risky_modules.len(),
                c.blocked_modules.len(),
                c.module_integrity,
                c.executor
            );
        }
    }
    if !pol.kernel.is_empty() {
        let ksyms = speculor_bpf::ksyms::Ksyms::load().unwrap_or_default();
        for k in &pol.kernel {
            let found = if !ksyms.usable() {
                "cannot check without root"
            } else if ksyms.address(&k.function).is_some() {
                "present"
            } else {
                "NOT in this kernel"
            };
            header += &format!(
                "kernel: {} may request {} ({found})\n",
                k.function,
                k.module.as_deref().unwrap_or("any module")
            );
        }
    }
    let mut resolver = match Resolver::new(pol.allow) {
        Ok(r) => r,
        Err(e) => {
            fail(format_args!("{e}"));
            return ExitCode::from(2);
        }
    };
    let res = resolver.resolve();
    let mut out = format!(
        "{}: {} allow rules\n{header}",
        file.display(),
        resolver.specs().len()
    );
    for (i, spec) in resolver.specs().iter().enumerate() {
        let mut what = vec![spec.hook.name().to_string()];
        if let Some(f) = spec.family {
            what.push(format!("family {f}"));
        }
        if let Some(p) = spec.protocol {
            what.push(format!("protocol {p}"));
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
            fail(format_args!("cannot write output: {e}"));
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> serde_json::Value {
        serde_json::json!({
            "version": "0.0.1", "pid": 5653, "started": "2026-11-30T14:46:22Z",
            "mode": "observing", "policy": "/etc/speculor/policy.toml",
            "policy_loaded": "2026-11-30T14:46:22Z", "allow_rules": 14,
            "cuts": ["socket families", "transport protocols (SCTP, DCCP)"],
            "user_namespace_creation": "open",
            "decisions": {"denied": 3, "allowed_by_rule": 12, "audited": 0, "lost": 0},
            "held_by_systemd": true,
            "hooks": [
                {"hook": "socket_create", "tier": "T1b", "working": true,
                 "last_canary": "2026-11-30T14:46:21Z", "canary": "ok"}
            ],
            "hooks_off": [["file_ioctl", "tty_ldisc = false: not attached, no cost on ioctls"]],
            "learning": null, "degraded": [], "shields": null
        })
    }

    #[test]
    fn outside_a_terminal_the_status_is_the_plain_text() {
        let v = sample();
        assert_eq!(status_styled(&v, &brand::Style::PLAIN), status_text(&v));
    }

    #[test]
    fn in_a_terminal_the_status_keeps_its_words_with_color_and_marks() {
        let v = sample();
        let st = brand::Style {
            color: true,
            utf8: true,
            width: Some(100),
        };
        let out = status_styled(&v, &st);
        let bare: String = {
            let mut s = String::new();
            let mut esc = false;
            for c in out.chars() {
                match (esc, c) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (true, _) => {}
                    (false, c) => s.push(c),
                }
            }
            s
        };
        if std::env::var_os("SPECULOR_PREVIEW").is_some() {
            eprintln!("{bare}");
        }
        assert!(out.contains('\x1b'), "colored");
        for want in [
            "speculor 0.0.1 · observing",
            "\u{25cf} observing",
            "\u{2715} 3 denied",
            "12 allowed by rule",
            "\u{2713} ok (last self-test",
            "file_ioctl",
            "cuts: socket families",
        ] {
            assert!(bare.contains(want), "{want:?} in\n{bare}");
        }
        assert!(bare.starts_with("sPECULo"), "the mini mark first:\n{bare}");
    }
}
