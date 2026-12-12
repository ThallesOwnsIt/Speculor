use std::fs::File;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use super::*;
use speculor_bpf::guard::{AF_ALG, Origin, Tier, user_dev_to_kernel};
use speculor_bpf::ksyms::Ksyms;

/// An audit event as the kernel would report it for the file at `exe`.
fn event(hook: Hook, exe: &Path, tgid: u32, euid: u32, cgroup_id: u64) -> Option<GuardEvent> {
    let file = File::open(exe).ok()?;
    let magic = identity::fs_magic(&file).ok()?;
    let key = identity::key_of(exe).ok();
    Some(GuardEvent {
        kind: EventKind::Decision,
        hook,
        tier: Tier::T1b,
        action: Action::Audit as u8,
        denied: false,
        allowed: false,
        tgid,
        uid: euid,
        family: if hook == Hook::SocketCreate {
            AF_ALG as i32
        } else {
            0
        },
        sock_type: 5,
        protocol: 0,
        exe_dev: 0,
        exe_ino: key.map_or(1, |k| k.ino),
        exe_gen: key.map_or(0, |k| k.generation),
        exe_stat_dev: key.map_or(0, |k| user_dev_to_kernel(k.dev)),
        fs_magic: magic,
        cgroup_id,
        euid,
        comm: "test".into(),
        module: if hook == Hook::KernelModuleRequest {
            "net-pf-38".into()
        } else {
            String::new()
        },
        exe_path: None,
        origin: Origin {
            init_userns: true,
            ..Origin::default()
        },
        stack: vec![],
        kclass: None,
        reason: 0,
        path_flags: 0,
    })
}

fn eligible(path: &Path) -> bool {
    File::open(path)
        .ok()
        .and_then(|f| identity::fs_magic(&f).ok())
        .is_some_and(identity::eligible_fs)
}

/// A pid that does not exist, so the path must come from elsewhere.
const GONE: u32 = 0x7fff_fff0;
/// A cgroup id that matches no directory.
const NO_CGROUP: u64 = u64::MAX - 7;

#[test]
fn repeated_events_aggregate() {
    let env = Path::new("/usr/bin/env");
    let Some(e) = event(Hook::SocketCreate, env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    let mut l = Learner::default();
    let t = UNIX_EPOCH + Duration::from_secs(100);
    l.record(&e, t);
    l.record(&e, t + Duration::from_secs(5));
    assert_eq!(l.events, 2);
    let obs = l.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].count, 2);
    assert_eq!(obs[0].last_seen, t + Duration::from_secs(5));
}

#[test]
fn trusted_executable_found_after_exit_gives_a_strong_rule() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    if !eligible(&env) {
        return;
    }
    let mut l = Learner::default();
    for euid in [1000, 1001] {
        let e = event(Hook::SocketCreate, &env, GONE, euid, NO_CGROUP).unwrap();
        l.record(&e, UNIX_EPOCH);
    }
    assert!(l.observations().iter().all(|o| o.exe_path.is_none()));
    l.finish();
    let c = l.candidates();
    assert_eq!(c.len(), 2, "one per user: {c:#?}");
    for cand in &c {
        assert_eq!(cand.strength, Strength::ExeUser);
        assert_eq!(cand.spec.exe.as_deref(), Some(env.as_path()));
        assert_eq!(cand.spec.family, Some(AF_ALG));
    }
}

#[test]
fn user_owned_executables_cannot_be_named() {
    // The test binary lives in the build directory, owned by the developer
    // (or by root in CI containers, where this check cannot fail).
    let me = std::fs::canonicalize("/proc/self/exe").unwrap();
    if std::fs::metadata(&me).is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0) {
        return;
    }
    let Some(e) = event(Hook::UsernsCreate, &me, std::process::id(), 1000, NO_CGROUP) else {
        return;
    };
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    let c = l.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].strength, Strength::User, "{c:#?}");
    assert!(c[0].strength.coarse());
    assert_eq!(c[0].spec.euid, Some(1000));
    assert!(c[0].spec.exe.is_none());
    assert!(!c[0].notes.is_empty(), "the reason is reported");
}

#[test]
fn candidates_file_enables_only_strong_rules() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let me = std::fs::canonicalize("/proc/self/exe").unwrap();
    if !eligible(&env) {
        return;
    }
    let mut l = Learner::default();
    l.record(
        &event(Hook::SocketCreate, &env, GONE, 1000, NO_CGROUP).unwrap(),
        UNIX_EPOCH,
    );
    if let Some(e) = event(
        Hook::KernelModuleRequest,
        &me,
        std::process::id(),
        1000,
        NO_CGROUP,
    ) {
        l.record(&e, UNIX_EPOCH);
    }
    l.finish();
    let session = Session {
        host: "h".into(),
        kernel: "k".into(),
        started: UNIX_EPOCH,
        ended: UNIX_EPOCH + Duration::from_secs(60),
        tiers: vec![(Hook::SocketCreate, Tier::T1b)],
        unverified: vec![],
        dropped: 0,
        existing_userns: Some(vec![]),
        uring_holders: Some(Default::default()),
        boot_id: String::new(),
        history: vec![],
    };
    let text = toml(&l, &session);
    let policy = crate::policy::parse_policy(&text).unwrap();
    let cut = policy.cut.expect("learned files carry a [cut]");
    assert_eq!(cut.socket_families, crate::policy::Families::Rare);
    assert!(!cut.userns, "the userns hook did not run in this session");
    let specs = policy.allow;
    let strong: Vec<_> = l
        .candidates()
        .into_iter()
        .filter(|c| c.disabled_because(cut.userns).is_none())
        .map(|c| c.spec)
        .collect();
    assert_eq!(specs, strong, "{text}");
    assert!(text.contains("NOT ACTIVE"));
}

#[test]
fn operations_describe_themselves() {
    let op = Operation {
        hook: Hook::SocketCreate,
        family: Some(38),
        protocol: None,
        module: None,
        in_userns: false,
    };
    assert_eq!(op.describe(), "socket_create AF_ALG (38)");
    let op = Operation {
        hook: Hook::KernelModuleRequest,
        family: None,
        protocol: None,
        module: Some("net-pf-38".into()),
        in_userns: false,
    };
    assert_eq!(
        op.describe(),
        "kernel_module_request net-pf-38 for AF_ALG crypto sockets"
    );
    let op = Operation {
        hook: Hook::SocketCreate,
        family: Some(16),
        protocol: Some(12),
        module: None,
        in_userns: true,
    };
    assert_eq!(
        op.describe(),
        "socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace"
    );
}

fn session(tiers: Vec<(Hook, Tier)>) -> Session {
    Session {
        host: "h".into(),
        kernel: "k".into(),
        started: UNIX_EPOCH,
        ended: UNIX_EPOCH + Duration::from_secs(60),
        tiers,
        unverified: vec![],
        dropped: 0,
        existing_userns: Some(vec![]),
        uring_holders: Some(Default::default()),
        boot_id: String::new(),
        history: vec![],
    }
}

#[test]
fn io_uring_stays_open_while_a_ring_nobody_was_seen_creating_exists() {
    let quiet = Learner::new();
    let mut s = session(vec![(Hook::IoUring, Tier::T1b)]);
    assert!(render::learned_cut(&quiet, &s).io_uring);
    s.uring_holders = Some(["/usr/bin/db".to_string()].into());
    assert!(!render::learned_cut(&quiet, &s).io_uring);
    s.uring_holders = None;
    assert!(!render::learned_cut(&quiet, &s).io_uring);
}

const ALL_TIERS: [(Hook, Tier); 8] = [
    (Hook::NetlinkSend, Tier::T1b),
    (Hook::SocketCreate, Tier::T1b),
    (Hook::UsernsCreate, Tier::T1b),
    (Hook::KernelModuleRequest, Tier::T1b),
    (Hook::KernelReadFile, Tier::T1b),
    (Hook::BprmCheck, Tier::T1b),
    (Hook::SocketSetsockopt, Tier::T1b),
    (Hook::FsContextParseParam, Tier::T1b),
];

/// The default inside cuts plus overlay, as learning writes them where no
/// overlay was mounted inside a user namespace.
fn defaults_and_overlay() -> Vec<crate::policy::UsernsOp> {
    let mut v = crate::policy::default_userns_inside();
    v.push(crate::policy::UsernsOp::overlay());
    v
}

#[test]
fn creation_is_cut_only_where_nothing_created_a_user_namespace() {
    // The hybrid default.
    let quiet = Learner::default();
    let s = session(ALL_TIERS.to_vec());
    let cut = render::learned_cut(&quiet, &s);
    assert!(cut.userns, "nothing created one: creation is cut");
    assert_eq!(cut.userns_inside, defaults_and_overlay());
    let text = toml(&quiet, &s);
    assert!(
        text.contains("userns = true") && text.contains("sudo kill -USR1"),
        "{text}"
    );
    assert!(
        text.contains("!!! WARNING: CREATING USER NAMESPACES WILL BE DENIED (userns = true) !!!"),
        "{text}"
    );
    let parsed = crate::policy::parse_policy(&text).unwrap().cut.unwrap();
    assert_eq!(parsed, cut, "what is written is what is meant");
    assert!(has_line(
        &render::text(&quiet, &s, Path::new("x")),
        "CUTS creating"
    ));

    let me = std::fs::canonicalize("/proc/self/exe").unwrap();
    let Some(e) = event(Hook::UsernsCreate, &me, std::process::id(), 1000, NO_CGROUP) else {
        return;
    };
    let mut busy = Learner::default();
    busy.record(&e, UNIX_EPOCH);
    let cut = render::learned_cut(&busy, &s);
    assert!(!cut.userns, "something created one: creation stays open");
    assert_eq!(
        cut.userns_inside,
        defaults_and_overlay(),
        "and the operations inside stay cut"
    );
    let text = toml(&busy, &s);
    assert!(
        text.contains("userns = false") && text.contains("Created during the session:"),
        "{text}"
    );
    let policy = crate::policy::parse_policy(&text).unwrap();
    assert!(
        policy.allow.iter().all(|a| a.hook != Hook::UsernsCreate),
        "with creation open, a userns_create rule would change nothing: written disabled\n{text}"
    );
    assert!(has_line(
        &render::text(&busy, &s, Path::new("x")),
        "stays OPEN"
    ));

    let no_userns_hook = session(vec![(Hook::SocketCreate, Tier::T1b)]);
    assert!(
        !render::learned_cut(&quiet, &no_userns_hook).userns,
        "creation cannot be cut where its hook does not run (5.15)"
    );
    assert_eq!(
        render::learned_cut(&quiet, &no_userns_hook).userns_inside,
        vec![
            crate::policy::UsernsOp::NETFILTER,
            crate::policy::UsernsOp::XFRM
        ],
        "the netfilter and IPsec sockets can still be cut (socket_create); x_tables needs its own hook"
    );
}

#[test]
fn rules_for_operations_inside_user_namespaces_name_the_protocol() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let Some(mut e) = event(Hook::SocketCreate, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    if !eligible(&env) {
        return;
    }
    e.family = 16;
    e.protocol = 12;
    e.reason = speculor_bpf::guard::REASON_USERNS;
    e.exe_path = Some(env.clone());
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    let c = l.candidates();
    assert_eq!(c.len(), 1, "{c:#?}");
    assert_eq!((c[0].spec.family, c[0].spec.protocol), (Some(16), Some(12)));
    assert_eq!(c[0].strength, Strength::ExeUser);
    assert!(
        c[0].disabled_because(true).is_some(),
        "the user it names could inject into the program: written disabled"
    );
    let text = toml(&l, &session(ALL_TIERS.to_vec()));
    assert!(
        text.contains("inside a user namespace") && text.contains("# protocol = 12"),
        "{text}"
    );
}

#[test]
fn namespaces_created_before_the_session_keep_creation_open() {
    // A container started before learning lives in its user namespace and
    // creates none while learning; cutting creation would break it at its
    // next restart.
    let quiet = Learner::default();
    let mut s = session(ALL_TIERS.to_vec());
    s.existing_userns = Some(vec![userns::ExistingUserns {
        inode: 4026532200,
        processes: 12,
        examples: vec![(4000, "/usr/bin/podman".into(), 1000)],
    }]);
    let cut = render::learned_cut(&quiet, &s);
    assert!(!cut.userns, "a namespace exists: creation stays open");
    assert!(!cut.userns_inside.is_empty());
    let text = toml(&quiet, &s);
    assert!(
        text.contains("Living in a user namespace when the session started or ended")
            && text.contains("user:[4026532200]: /usr/bin/podman (uid 1000")
            && text.contains("12 processes"),
        "{text}"
    );
    assert!(!text.contains("WILL BE DENIED"), "{text}");
    let summary = render::text(&quiet, &s, Path::new("x"));
    assert!(has_line(&summary, "stays OPEN") && has_line(&summary, "/usr/bin/podman"));

    s.existing_userns = None;
    assert!(
        !render::learned_cut(&quiet, &s).userns,
        "could not look: creation stays open"
    );
    assert!(toml(&quiet, &s).contains("could not be\n# checked"));
}

#[test]
fn programs_enforce_would_break_are_announced_loudly() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    if !eligible(&env) {
        return;
    }
    let Some(mut e) = event(Hook::SocketCreate, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    e.family = 16;
    e.protocol = 12;
    e.reason = speculor_bpf::guard::REASON_USERNS;
    e.exe_path = Some(env.clone());
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    let s = session(ALL_TIERS.to_vec());
    let text = toml(&l, &s);
    let warning = text
        .find("!!! WARNING: AS WRITTEN, `speculor enforce` WILL BREAK THESE PROGRAMS !!!")
        .expect("warning present");
    let cut_table = text.find("\n[cut]").expect("cut table");
    assert!(warning < cut_table, "the warning comes before the policy");
    assert!(
        text.contains(&format!("{} for uid 1000", env.display()))
            && text.contains("Enable its rule")
            && text.contains("Remove the operation from userns_inside"),
        "{text}"
    );
    let summary = render::text(&l, &s, Path::new("out.toml"));
    assert!(
        summary.contains("WILL BREAK THESE PROGRAMS")
            && summary.contains("same warning is at the top of out.toml"),
        "{summary}"
    );
    let quiet = toml(&Learner::default(), &s);
    assert!(
        !quiet.contains("WILL BREAK"),
        "no warning without such programs"
    );
}

#[test]
fn x_tables_configuration_is_one_operation_with_one_rule() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let Some(mut e) = event(Hook::SocketSetsockopt, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    e.family = 2;
    e.sock_type = 0;
    e.protocol = 64;
    e.reason = speculor_bpf::guard::REASON_USERNS;
    let op = Operation::of(&e);
    assert!(op.in_userns && op.family.is_none() && op.protocol.is_none());
    assert_eq!(op.module.as_deref(), Some("xtables"));
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    e.sock_type = 41; // IP6T_SO_SET_REPLACE: the same operation
    l.record(&e, UNIX_EPOCH);
    assert_eq!(l.observations().len(), 1);
    let c = l.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].spec.hook, Hook::SocketSetsockopt);
    assert!(c[0].spec.validate().is_ok(), "{:?}", c[0].spec);
    assert!(Operation::of_spec(&c[0].spec).in_userns);
    let rule = crate::policy::render_spec(&c[0].spec).unwrap();
    assert!(rule.contains("option = \"xtables\""), "{rule}");
}

#[test]
fn tcp_ulp_is_an_operation_for_everyone_with_an_enabled_rule() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let Some(mut e) = event(Hook::SocketSetsockopt, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    e.family = 2;
    (e.sock_type, e.protocol) = speculor_bpf::guard::TCP_ULP;
    e.reason = 0;
    let op = Operation::of(&e);
    assert!(!op.in_userns);
    assert_eq!(op.module.as_deref(), Some("tcp-ulp"));
    assert_eq!(
        op.describe(),
        "socket_setsockopt TCP_ULP (kTLS, ESP over TCP, SMC)"
    );
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    let c = l.candidates();
    assert_eq!(c.len(), 1);
    assert!(c[0].spec.validate().is_ok(), "{:?}", c[0].spec);
    assert!(!Operation::of_spec(&c[0].spec).in_userns);
    // A host program: never held back as a container rule (here only
    // because the test identity is coarse).
    assert_eq!(
        c[0].disabled_because(true),
        Some("Disabled because it is coarse. Uncomment only after review.")
    );
    let rule = crate::policy::render_spec(&c[0].spec).unwrap();
    assert!(rule.contains("option = \"tcp-ulp\""), "{rule}");
    assert_eq!(crate::policy::parse(&rule).unwrap()[0], c[0].spec);
}

fn mount_event(fs: &str, hostfs: bool) -> Option<GuardEvent> {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let mut e = event(Hook::FsContextParseParam, &env, GONE, 1000, NO_CGROUP)?;
    e.module = fs.into();
    e.reason = speculor_bpf::guard::REASON_USERNS
        | if hostfs {
            speculor_bpf::guard::REASON_HOSTFS
        } else {
            0
        };
    e.exe_path = Some(env);
    Some(e)
}

#[test]
fn overlay_is_cut_only_where_nobody_mounted_one_in_a_user_namespace() {
    let s = session(ALL_TIERS.to_vec());
    let Some(e) = mount_event("overlay", false) else {
        return;
    };
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    assert!(l.overlay_in_userns_seen());
    let cut = render::learned_cut(&l, &s);
    assert!(
        !cut.userns_inside
            .contains(&crate::policy::UsernsOp::overlay())
    );
    assert!(
        cut.userns_inside
            .contains(&crate::policy::UsernsOp::cgroup_v1())
    );
    let c = l.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].spec.hook, Hook::FsContextParseParam);
    assert_eq!(c[0].spec.module.as_deref(), Some("overlay"));
    let text = toml(&l, &s);
    assert!(text.contains("fs-overlay left out"), "{text}");
    assert!(
        text.contains("# fs = \"overlay\""),
        "the rule names the filesystem\n{text}"
    );
}

#[test]
fn host_only_mounts_are_reported_never_allowed() {
    let s = session(ALL_TIERS.to_vec());
    let Some(e) = mount_event("ext4", true) else {
        return;
    };
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    assert!(
        l.candidates().is_empty(),
        "no rule can make that mount succeed"
    );
    let text = toml(&l, &s);
    assert!(
        text.contains("SUSPICIOUS") && text.contains("configured ext4"),
        "{text}"
    );
}

#[test]
fn repeats_counted_in_the_kernel_add_to_their_observation() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let Some(e) = event(Hook::SocketCreate, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    let k = e.agg_key().expect("socket_create aggregates");
    let later = UNIX_EPOCH + Duration::from_secs(30);
    l.add_repeats(&[(k, 41)], later);
    let o = l.observations();
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].count, 42, "the reported one and the 41 counted");
    assert_eq!(o[0].last_seen, later);
    assert_eq!(l.events, 42);
    let mut other = e.clone();
    other.euid = 2000;
    l.add_repeats(&[(other.agg_key().unwrap(), 5)], later);
    assert_eq!(
        l.events, 42,
        "repeats of an unknown first report are not invented"
    );
}

fn has_line(s: &str, needle: &str) -> bool {
    s.lines().any(|l| l.contains(needle))
}

#[test]
fn root_and_user_cgroups_are_not_services() {
    assert_eq!(service_for(None), (None, None));
    assert_eq!(
        service_for(Some(Path::new(identity::CGROUP_ROOT))),
        (None, None)
    );
    let user = Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope");
    assert_eq!(service_for(Some(user)), (None, None));
}

#[test]
fn kernel_paths_are_checked_against_the_key() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let Some(mut e) = event(Hook::SocketCreate, &env, GONE, 1000, NO_CGROUP) else {
        return;
    };
    let Some(key) = e.exe_key() else {
        return;
    };
    e.exe_path = Some(env.clone());
    assert_eq!(kernel_path(&e, Some(key)), Some(env.clone()));
    // Another file at the reported path (say, after an upgrade): rejected.
    e.exe_path = Some(std::fs::canonicalize("/proc/self/exe").unwrap());
    assert_eq!(kernel_path(&e, Some(key)), None);
    // Short-lived process, path from the kernel: no /proc needed.
    e.exe_path = Some(env.clone());
    let mut l = Learner::default();
    l.record(&e, UNIX_EPOCH);
    assert_eq!(l.observations()[0].exe_path.as_deref(), Some(env.as_path()));
}

#[test]
fn kernel_threads_are_labelled() {
    let o = Observation {
        op: Operation {
            hook: Hook::KernelModuleRequest,
            family: None,
            protocol: None,
            module: Some("crypto-aes".into()),
            in_userns: false,
        },
        key: None,
        fs_magic: 0,
        cgroup_id: 1,
        euid: 0,
        count: 1,
        comms: BTreeSet::new(),
        exe_path: None,
        cgroup_path: None,
        first_seen: UNIX_EPOCH,
        last_seen: UNIX_EPOCH,
        origin: OriginClass::KernelUnknown,
        call_chain: vec![],
        kfunc: 0,
        kthread: true,
        stack: vec![],
        reason: 0,
        file_path: None,
    };
    let (exe, note) = exe_for(&o);
    assert!(exe.is_none());
    assert!(note.unwrap().contains("kernel thread"));
}

const KSYMS: &str = "\
ffffffff81000000 T bpf_trampoline_6442
ffffffff81001000 T security_kernel_module_request
ffffffff81002000 T __request_module
ffffffff81003000 T __sys_socket
ffffffff81004000 T do_syscall_64
ffffffff81005000 t cryptomgr_probe
ffffffff81006000 T process_one_work
ffffffff81007000 t some_driver_work
";

fn kthread_event(kfunc: u64, worker: bool) -> GuardEvent {
    let env = Path::new("/usr/bin/env");
    let mut e = event(Hook::KernelModuleRequest, env, GONE, 0, NO_CGROUP).unwrap();
    e.exe_ino = 0;
    e.exe_gen = 0;
    e.exe_stat_dev = 0;
    e.fs_magic = 0;
    e.origin = Origin {
        kthread: true,
        wq_worker: worker,
        init_userns: true,
        cap_sys_module: true,
        cap_effective: u64::MAX,
        kfunc,
    };
    e
}

#[test]
fn kernel_thread_origins_are_classified() {
    let k = Ksyms::parse(KSYMS);
    assert_eq!(
        OriginClass::of(true, true, k.name(0xffff_ffff_8100_5000)),
        OriginClass::KernelHandoff {
            function: "cryptomgr_probe".into()
        },
        "a function that serves user requests is not trusted internal work"
    );
    assert_eq!(
        OriginClass::of(true, true, k.name(0xffff_ffff_8100_7010)),
        OriginClass::KernelInternal {
            function: "some_driver_work".into()
        }
    );
    assert_eq!(
        OriginClass::of(true, true, None),
        OriginClass::KernelUnknown
    );
    assert_eq!(
        OriginClass::of(false, true, None),
        OriginClass::User { privileged: true }
    );
}

#[test]
fn kernel_threads_feed_the_matrix_not_allow_rules() {
    let Some(_) = event(
        Hook::KernelModuleRequest,
        Path::new("/usr/bin/env"),
        GONE,
        0,
        NO_CGROUP,
    ) else {
        return;
    };
    let mut l = Learner::default().with_ksyms(Ksyms::parse(KSYMS));
    let mut e = kthread_event(0xffff_ffff_8100_5000, false);
    e.stack = vec![
        0xffff_ffff_8100_0010,
        0xffff_ffff_8100_1010,
        0xffff_ffff_8100_2010,
        0xffff_ffff_8100_5020,
    ];
    l.record(&e, UNIX_EPOCH);
    l.record(&kthread_event(0, true), UNIX_EPOCH);
    assert!(
        l.candidates().is_empty(),
        "no allow rule can name a kernel thread"
    );
    let k = l.kernel_requests();
    assert_eq!(k.len(), 2);
    let handoff = k
        .iter()
        .find(|k| matches!(k.origin, OriginClass::KernelHandoff { .. }))
        .unwrap();
    assert_eq!(handoff.call_chain, vec!["cryptomgr_probe+0x20".to_string()]);
    assert!(k.iter().any(|k| k.origin == OriginClass::KernelUnknown));
}

#[test]
fn privileged_requesters_and_call_chains_are_noted() {
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    if !eligible(&env) {
        return;
    }
    let mut e = event(Hook::KernelModuleRequest, &env, GONE, 0, NO_CGROUP).unwrap();
    e.exe_path = Some(env.clone());
    e.origin.cap_sys_module = true;
    e.stack = vec![
        0xffff_ffff_8100_1010,
        0xffff_ffff_8100_2010,
        0xffff_ffff_8100_3010,
        0xffff_ffff_8100_4010,
    ];
    let mut l = Learner::default().with_ksyms(Ksyms::parse(KSYMS));
    l.record(&e, UNIX_EPOCH);
    let c = l.candidates();
    assert_eq!(c.len(), 1);
    let notes = c[0].notes.join(" | ");
    assert!(notes.contains("CAP_SYS_MODULE"), "{notes}");
    assert!(
        notes.contains("__sys_socket+0x10 <- do_syscall_64+0x10"),
        "{notes}"
    );
}

#[test]
fn call_chains_drop_addresses_no_symbol_covers() {
    let k = Ksyms::parse(KSYMS);
    // 0xffffffff8200_0000 is far past the last symbol (BPF trampoline).
    let chain = call_chain(&[0xffff_ffff_8200_0000, 0xffff_ffff_8100_3010], &k);
    assert_eq!(chain, vec!["__sys_socket+0x10".to_string()]);
    assert!(call_chain(&[0x1234], &k).is_empty());
}

#[test]
fn transport_rules_are_for_everyone_and_netlink_ones_inside_user_namespaces() {
    let spec = |family, protocol| AllowSpec {
        hook: Hook::SocketCreate,
        family: Some(family),
        protocol: Some(protocol),
        module: None,
        exe: Some("/usr/bin/x".into()),
        service: None,
        euid: Some(0),
    };
    let sctp = Operation::of_spec(&spec(2, 132));
    assert!(!sctp.in_userns, "SCTP over IPv4 is cut for everyone");
    assert_eq!(
        sctp.describe(),
        "socket_create AF_INET/IPPROTO_SCTP (2/132)"
    );
    assert!(
        Operation::of_spec(&spec(16, 12)).in_userns,
        "nf_tables is cut inside user namespaces"
    );
}
