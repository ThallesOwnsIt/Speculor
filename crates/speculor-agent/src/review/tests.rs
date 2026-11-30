use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::learn::Strength;
use speculor_bpf::allowlist::Service;

const POLICY: &str = r#"# My host's policy.
[cut]
socket_families = [17, 38]
userns = false

[[allow]]
hook = "socket_create"
family = 17
exe = "/usr/bin/dockerd"
unit = "docker.service"

[shields]
# Not on this host.
disabled = ["SPEC-2026-0001"]
"#;

fn spec(family: u32, exe: &str, euid: Option<u32>, unit: Option<&str>) -> AllowSpec {
    AllowSpec {
        hook: Hook::SocketCreate,
        family: Some(family),
        protocol: None,
        module: None,
        exe: Some(PathBuf::from(exe)),
        service: unit.map(|u| Service::Unit(u.into())),
        euid,
    }
}

fn candidate(s: AllowSpec, count: u64) -> Candidate {
    Candidate {
        strength: if s.service.is_some() {
            Strength::ExeService
        } else {
            Strength::ExeUser
        },
        spec: s,
        count,
        comms: BTreeSet::from(["tool".to_string()]),
        euids: BTreeSet::from([0]),
        notes: Vec::new(),
        first_seen: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        last_seen: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    }
}

pub(super) fn review() -> Review {
    Review::build(
        Some(POLICY),
        None,
        vec![
            candidate(
                spec(17, "/usr/bin/dockerd", None, Some("docker.service")),
                214,
            ),
            candidate(spec(17, "/usr/sbin/tcpdump", Some(0), None), 3),
            candidate(spec(38, "/usr/lib/iwd/iwd", None, Some("iwd.service")), 9),
        ],
        Path::new("/etc/speculor/policy.toml"),
    )
    .unwrap()
}

#[test]
fn rules_are_grouped_by_operation_with_what_learning_saw() {
    let r = review();
    assert!(r.had_policy);
    let titles: Vec<&str> = r.groups.iter().map(|g| g.title.as_str()).collect();
    assert_eq!(
        titles,
        vec!["socket_create AF_PACKET (17)", "socket_create AF_ALG (38)"]
    );
    let packet = &r.groups[0];
    assert!(packet.cut, "AF_PACKET is cut by this policy");
    assert_eq!(packet.surface.map(|s| s.slug), Some("packet"));
    let docker = &packet.items[0];
    assert!(docker.checked && docker.was, "in the policy: checked");
    assert_eq!(
        docker.seen.as_ref().map(|s| s.count),
        Some(214),
        "and what learning saw of it"
    );
    let tcpdump = &packet.items[1];
    assert!(
        !tcpdump.checked && !tcpdump.was,
        "proposed by learning: unchecked"
    );
}

#[test]
fn toggling_adds_and_drops_rules() {
    let mut r = review();
    assert!(!r.dirty());
    r.toggle(0, 1); // tcpdump: allow
    r.toggle(0, 0); // dockerd: no longer
    let (added, dropped) = r.changes();
    assert_eq!(added.len(), 1);
    assert_eq!(
        added[0].spec.exe.as_deref(),
        Some(Path::new("/usr/sbin/tcpdump"))
    );
    assert_eq!(dropped.len(), 1);
    assert_eq!(
        dropped[0].spec.exe.as_deref(),
        Some(Path::new("/usr/bin/dockerd"))
    );
    assert!(r.dirty());
}

#[test]
fn the_new_policy_keeps_everything_but_the_allow_tables() {
    let mut r = review();
    r.toggle(1, 0); // iwd
    let text = r.render();
    for kept in [
        "# My host's policy.",
        "socket_families = [17, 38]",
        "[shields]",
        "# Not on this host.",
        "disabled = [\"SPEC-2026-0001\"]",
    ] {
        assert!(text.contains(kept), "{kept} kept:\n{text}");
    }
    assert!(text.contains("/usr/lib/iwd/iwd") && text.contains("/usr/bin/dockerd"));
    assert!(!text.contains("tcpdump"), "unchecked rules are not written");
    assert!(
        text.contains("# socket_create AF_ALG (38): seen 9 times"),
        "{text}"
    );
    let back = policy::parse_policy(&text).unwrap();
    assert_eq!(back.allow.len(), 2);
    assert_eq!(back.shields.disabled, vec!["SPEC-2026-0001".to_string()]);
    // Writing the review of the new policy again changes nothing.
    let again = Review::build(Some(&text), None, Vec::new(), Path::new("/x")).unwrap();
    assert_eq!(
        policy::parse_policy(&again.render()).unwrap().allow,
        back.allow
    );
}

#[test]
fn without_a_policy_the_candidate_file_is_the_start() {
    let learned = "[cut]\nsocket_families = [38]\n\n[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/usr/lib/iwd/iwd\"\nunit = \"iwd.service\"\n";
    let r = Review::build(None, Some(learned), Vec::new(), Path::new("/x")).unwrap();
    assert!(!r.had_policy);
    assert!(r.dirty(), "writing creates the policy");
    assert!(
        r.groups[0].items[0].checked,
        "the file's enabled rules start checked"
    );
    assert!(Review::build(None, None, Vec::new(), Path::new("/x")).is_err());
}

#[test]
fn writing_keeps_the_old_policy_and_its_mode_and_refuses_what_does_not_parse() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.toml");
    std::fs::write(&path, POLICY).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let w = write_policy(&path, "[cut]\nsocket_families = [38]\n").unwrap();
    assert!(w.problems.is_empty());
    let backup = w.backup.unwrap();
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), POLICY);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "[cut]\nsocket_families = [38]\n"
    );
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o640, "an existing policy keeps its mode");
    assert!(write_policy(&path, "this is [[ not toml").is_err());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "[cut]\nsocket_families = [38]\n",
        "unchanged"
    );
    // A new policy lists programs, like the candidate file: 0600.
    let fresh = dir.path().join("new.toml");
    assert!(
        write_policy(&fresh, "[cut]\nsocket_families = [38]\n")
            .unwrap()
            .backup
            .is_none()
    );
    assert_eq!(mode(&fresh), 0o600);
}

#[test]
fn rules_kept_stay_where_they_were_with_their_comments() {
    let text = r#"[cut]
socket_families = [17, 38]

# Docker needs packet sockets.
[[allow]]
# Asked by the platform team.
hook = "socket_create"
family = 17
exe = "/usr/bin/dockerd"
unit = "docker.service"

[[allow]]
hook = "socket_create"
family = 38
exe = "/usr/lib/iwd/iwd"
unit = "iwd.service"

# Shields: one of them is not for this host.
[shields]
disabled = ["SPEC-2026-0001"]
"#;
    let mut r = Review::build(Some(text), None, Vec::new(), Path::new("/x")).unwrap();
    // Unchanged: the same file.
    assert_eq!(r.render(), text);
    // Drop iwd: its table goes, everything else stays where it was.
    let (g, i) = r
        .groups
        .iter()
        .enumerate()
        .find_map(|(g, gr)| {
            gr.items
                .iter()
                .position(|i| i.spec.family == Some(38))
                .map(|i| (g, i))
        })
        .unwrap();
    r.toggle(g, i);
    let out = r.render();
    assert!(!out.contains("iwd"), "{out}");
    assert!(
        out.contains(
            "# Docker needs packet sockets.\n[[allow]]\n# Asked by the platform team.\nhook"
        ),
        "{out}"
    );
    assert!(
        out.contains("# Shields: one of them is not for this host.\n[shields]"),
        "{out}"
    );
    assert_eq!(policy::parse_policy(&out).unwrap().allow.len(), 1);
}

#[test]
fn a_rule_written_twice_is_one_line() {
    let text = "[cut]\nsocket_families = [38]\n\n[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/a\"\neuid = 0\n\n[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/a\"\neuid = 0\n";
    let r = Review::build(Some(text), None, Vec::new(), Path::new("/x")).unwrap();
    assert_eq!(r.groups[0].items.len(), 1);
    assert_eq!(
        r.render(),
        text,
        "both tables kept while the rule is allowed"
    );
}
