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
        .filter(|c| !c.strength.coarse())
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
        module: None,
    };
    assert_eq!(op.describe(), "socket_create AF_ALG (38)");
    let op = Operation {
        hook: Hook::KernelModuleRequest,
        family: None,
        module: Some("net-pf-38".into()),
    };
    assert_eq!(op.describe(), "kernel_module_request net-pf-38");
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
            module: Some("crypto-aes".into()),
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
