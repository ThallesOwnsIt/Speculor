//! Lab check: enforce a learned policy on this process's children only.
//! Run as root, inside a VM.
//!
//! Everything learning audits is denied (rare socket families, user
//! namespaces, module autoload) except what the policy's allow rules cover.
//! Each case runs a command and expects it to be allowed or denied.
//!
//! Usage: enforce <policy.toml> <allow|deny>:<command> ...
//! Commands run as `sh -c 'exec <command>'`, so the program keeps the pid of
//! a direct child (the scope covers direct children only). They report 0
//! when the operation succeeded and 1 when it was denied (EPERM), like the
//! child modes of `speculor-bpf/examples/allowlist.rs`.

use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use speculor_agent::learn::EVERYDAY_FAMILIES;
use speculor_agent::policy;
use speculor_bpf::allowlist::Resolver;
use speculor_bpf::guard::{Action, AllowRule, EventKind, Guard, Hook, MAX_FAMILY, select_tiers};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((file, cases)) = args.split_first() else {
        eprintln!("usage: enforce <policy.toml> <allow|deny>:<command> ...");
        return ExitCode::from(2);
    };
    let specs = match policy::load(Path::new(file)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("enforce: {e}");
            return ExitCode::from(2);
        }
    };
    let mut resolver = match Resolver::new(specs) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("enforce: {e}");
            return ExitCode::from(2);
        }
    };
    let res = resolver.resolve();
    for (i, p) in &res.problems {
        println!("  policy problem (rule {}): {p}", i + 1);
    }

    let selection = select_tiers(&Hook::ALL);
    let mut guard = match Guard::load(&selection.chosen) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("enforce: cannot load guard: {e}");
            return ExitCode::from(2);
        }
    };
    let setup = apply(&mut guard, &res.rules);
    if let Err(e) = setup {
        eprintln!("enforce: cannot set policy: {e}");
        return ExitCode::from(2);
    }
    println!(
        "enforcing {} allow rules from {file} · tiers {:?}",
        res.rules.len(),
        guard.plan()
    );

    let mut failed = 0;
    for case in cases {
        let Some((want, cmd)) = case.split_once(':') else {
            eprintln!("enforce: bad case {case:?}");
            return ExitCode::from(2);
        };
        let want_allowed = match want {
            "allow" => true,
            "deny" => false,
            _ => {
                eprintln!("enforce: case must start with allow: or deny:");
                return ExitCode::from(2);
            }
        };
        let child = Command::new("sh")
            .arg("-c")
            .arg(format!("exec {cmd}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            println!("  FAIL  {case} (cannot spawn)");
            failed += 1;
            continue;
        };
        let pid = child.id();
        let code = child.wait().ok().and_then(|s| s.code());
        let events = guard
            .poll_events(Duration::from_millis(300))
            .unwrap_or_default();
        let decisions: Vec<_> = events
            .iter()
            .filter(|e| e.kind == EventKind::Decision && e.tgid == pid)
            .collect();
        let ok = if want_allowed {
            code == Some(0) && decisions.iter().all(|e| !e.denied)
        } else {
            code == Some(1) && decisions.iter().any(|e| e.denied)
        };
        let seen: Vec<String> = decisions
            .iter()
            .map(|e| {
                format!(
                    "{}{}",
                    e.hook.name(),
                    if e.allowed {
                        " allowed by rule"
                    } else if e.denied {
                        " denied"
                    } else {
                        ""
                    }
                )
            })
            .collect();
        println!(
            "  {}  {want}: {cmd}\n        exit {code:?}; events: {}",
            if ok { "PASS" } else { "FAIL" },
            if seen.is_empty() {
                "none".into()
            } else {
                seen.join(", ")
            }
        );
        if !ok {
            failed += 1;
        }
    }
    println!(
        "Summary: {}",
        if failed == 0 {
            "all checks passed".to_string()
        } else {
            format!("{failed} check(s) failed")
        }
    );
    ExitCode::SUCCESS
}

/// Denies everything learning audits, except what `rules` allow, for this
/// process's direct children.
fn apply(guard: &mut Guard, rules: &[AllowRule]) -> Result<(), String> {
    fn ok<E: std::fmt::Display>(r: Result<(), E>) -> Result<(), String> {
        r.map_err(|e| e.to_string())
    }
    ok(guard.set_target_tgid(std::process::id()))?;
    ok(guard.set_allow_rules(rules))?;
    for (hook, _) in guard.plan() {
        match hook {
            Hook::SocketCreate => {
                for f in (0..MAX_FAMILY).filter(|f| !EVERYDAY_FAMILIES.contains(f)) {
                    ok(guard.set_socket_family(f, Action::Deny))?;
                }
            }
            Hook::UsernsCreate => ok(guard.set_userns(Action::Deny))?,
            Hook::KernelModuleRequest => ok(guard.set_module_default(Action::Deny))?,
            // Load and executor stages have their own policy; off here.
            Hook::KernelReadFile | Hook::BprmCheck => {}
        }
    }
    Ok(())
}
