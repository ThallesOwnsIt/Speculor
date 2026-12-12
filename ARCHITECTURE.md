# Architecture

> How speculor is built: what runs in the kernel, what runs in userspace, how a decision is made, and how each part proves it works.

[Português](ARCHITECTURE.pt-BR.md)

Speculor finds out which parts of the kernel a server uses and cuts the rest.
A cut is a BPF program on a kernel security hook (LSM: a point where the kernel asks whether an operation is allowed) that returns "operation
not permitted" for an operation the server never needed. Nothing in the kernel
is patched, no kernel module is loaded, and no reboot is needed.

## In one picture

```
            user space                                         kernel
 ┌──────────────────────────────────────┐        ┌────────────────────────────────────┐
 │ speculor service (systemd)           │        │ the kernel's security hooks (LSM)  │
 │                                      │        │                                    │
 │  loader and self-test  ── load ──────┼───────>│  speculor's BPF programs           │
 │  policy and allow rules  ── rules ───┼───────>│  maps: cuts and allow rules        │
 │  learning  <── events ───────────────┼────────│  event buffer                      │
 │  journal: one line per decision      │        └────────────────────────────────────┘
 │  control socket (root only)          │
 │  shield verifier (signed feed)       │        systemd keeps the programs attached
 └──────────────────────────────────────┘        while the service restarts (no gap)

 commands: speculor status · review · ctl · report · posture · learn · enforce · policy check
```

## The cycle

| Step | What happens | Where |
|---|---|---|
| Observe | The service records which programs, services and users use each surface. Nothing is denied | `speculor daemon` with no policy, or `speculor learn` |
| Propose | What was learned becomes a candidate policy: the default cut for this host and allow rules for what it uses | `/var/lib/speculor/learned.toml`, `speculor review` |
| Rehearse | The policy runs without denying: every operation it would deny is logged as `AUDIT` | `--observe` |
| Apply | The policy denies: the operation fails with `EPERM` and a `DENY` line says which surface, which program, and how to allow it | the service, or `speculor enforce` |

Learning goes on while the policy is applied. What the policy does not cut is
still recorded; a denial never becomes a candidate.

## How a decision is made

1. A process makes a system call, for example `socket(AF_ALG, …)`.
2. The kernel reaches the security hook behind it (`security_socket_create`).
3. The guard program reads the facts it needs: the operation (socket family
   and protocol, module name, ioctl, filesystem…), who is asking (executable
   key, effective uid, cgroup) and whether the caller is inside a user
   namespace.
4. It checks whether the operation is cut. If it is, it looks for an allow
   rule indexed by that operation.
5. Verdict: allowed, or `-EPERM`. Under `--observe` nothing is denied and the
   would-be denial is reported.
6. The first decision for each key goes to userspace through a ring buffer.
   Repeats are counted in a kernel map and reported once every 10 seconds, so
   a flood cannot fill the log.
7. The daemon writes the line, names the surface, and adds, the first time a
   program is denied, the commands to undo it:

```
DENY  socket_create AF_ALG (38)  /usr/bin/python3.14 uid 65534 (nobody) pid 306  [no allow rule]
```

Decision lines name surfaces, never CVEs.

## The hooks and what each cuts

| Hook | What it cuts |
|---|---|
| `socket_create` | Rare and specialized socket families (cutting the everyday ones, unix, inet, inet6 and netlink, is outside the scope of this version); the SCTP and DCCP transports inside IPv4/IPv6; netfilter and IPsec configuration over netlink from inside a user namespace |
| `userns_create` | Creating user namespaces, where the host does not use them |
| `kernel_module_request` | A program without the privilege to load modules making the kernel load one for it |
| `kernel_read_file` | Loading a module whose file is not root-owned inside `/lib/modules`, or one a shield blocks |
| `bprm_check_security` | The kernel's usermode helper running a file root does not own (the `modprobe_path` overwrite) |
| `socket_setsockopt` | iptables (x_tables) options on a network a user namespace owns; TCP upper-layer protocols (kTLS, ESP over TCP, SMC) for programs that do not use them |
| `fs_context_parse_param` | Mounts set up from a user namespace: filesystems only the host can mount, cgroup v1, and overlay where it is not used |
| `netlink_send` | Traffic control configuration (qdiscs, classes, filters, actions) on a network a user namespace owns |
| `file_ioctl` | Turning a terminal into a network link by setting its line discipline (`TIOCSETD`: PPP, SLIP, HDLC and others); also on the 32-bit ioctl hook where the kernel has one |
| `io_uring` | Creating an io_uring, except for the programs with an allow rule; before 6.15 it is refused at the ring's anonymous inode |

The cuts inside user namespaces test the network the socket belongs to, not
the caller, so a socket handed out of a namespace is still caught. Root inside
a namespace is caught; the host's own firewall is not touched.

All guard programs are in one BPF object, `crates/speculor-bpf/src/bpf/guard.bpf.c`
(C, CO-RE: built once, runs on kernels other than the one it was built
against).

## Tiers: T1 and T1b

Each hook has two implementations, and both are BPF:

| Tier | Mechanism | Needs |
|---|---|---|
| T1 | BPF LSM program on the hook | `bpf` in the kernel's active LSM list (adding it can take one reboot) |
| T1b | `fmod_ret` program on the `security_*` function behind the same hook | Kernel 5.7+ with BTF and BPF trampolines; no reboot |

**Attaching proves nothing.** Where `bpf` is not in the active LSM list, a T1
program attaches without error and never runs. So after attaching, each hook
runs a harmless canary operation in its own scope and must see its own event
before it counts as working. The engine keeps the first tier that passes, T1
before T1b. On Ubuntu 24.04, where `bpf` is usually not active, it picks T1b
by itself.

The self-test runs again every 5 minutes. A hook that stops proving itself (a
live patch over a hooked function, for example) makes the service exit so
systemd restarts it, while systemd keeps the old programs attached. Run by
hand, it stays up and reports itself degraded. `speculor status` shows every
hook, its tier and its last self-test.

## Who an allow rule matches

A rule matches **what** runs together with **where** (a systemd unit's
cgroup) or **who** (an effective uid). A rule naming only an executable is
refused: anyone could launch that executable and inject code into it.

- **What** is the executable's key: the device `stat` shows, the inode and
  the inode generation. On btrfs, the device is the subvolume's, because
  inode numbers repeat across subvolumes. Kernel and userspace values are
  verified to agree on ext4 and btrfs.
- Rules are written with paths and unit names in `/etc/speculor/policy.toml`
  and resolved to kernel facts. Only root-owned files in root-owned
  directories are accepted; delegated cgroups are refused. What cannot be
  identified (a program on tmpfs, for example) matches no rule.
- A directory watcher re-resolves rules after package upgrades and unit
  restarts. A process still running the old file keeps its rule until it
  exits.

## Learning

The learner records, for every surface a cut could reach, which program,
service and user used it, and proposes allow rules in the strongest form the
facts support. Coarse rules are written disabled.

User namespaces are handled in two layers. Creating them is cut only if
nothing created one during learning and no process was living in one when
learning started or ended. The cut inside namespaces (netfilter, IPsec, traffic
control, host-only mounts) stays on either way. The learned file opens with
warnings: what the policy would break, and what a short learning window cannot
see. With `--state`, learning accumulates across restarts and reboots; inside
the service it never stops.

Creating an io_uring is cut with an allow rule for each program seen creating
one, unless a program held a ring when learning started or ended without being
seen creating one: a service started before learning would break at its next
restart. A ring already open keeps working.

## Module autoload: three authorizations

- **Request:** a matrix by origin (user process with or without
  `CAP_SYS_MODULE`, kernel thread by the kernel function it runs, with
  functions that act for user requests never trusted as internal) and by
  module class. Unprivileged programs cannot make the kernel load any module.
- **Load:** an integrity gate (the module file and every directory above it
  owned by root and writable by no one else, inside `/lib/modules`), plus
  shield blocks by module name, compressed modules included.
- **Executor:** the usermode helper may only run root-owned files.

## Continuity

As a service, the programs are handed to systemd's file descriptor store. A
new process attaches and proves its own programs before the old ones are
released, so a crash, restart or upgrade leaves no gap. `systemctl stop`, and
removing the package, release everything. Run by hand, exiting detaches
everything. Nothing is pinned in the BPF filesystem, so nothing is left
behind.

## Shields

A shield is a signed update of the cuts, sent to hosts. It uses the policy's
vocabulary only; it cannot run code.

- **Trust**, in three roles, TUF-style:
  - an offline root says which keys hold each role, and rotates only with
    the old and the new root's signatures;
  - a shields key signs the feed, where every version names the previous
    one's hash;
  - an online timestamp has a short validity, so a host kept on an old feed
    notices.

  Envelopes are DSSE with Ed25519, verified strictly. Versions only grow, so
  rollback is refused. A stale feed keeps the shields in force and says so.
- **Two kinds:**
  - a *class shield* (the default) updates the baseline cuts with no tie to
    any flaw;
  - a *flaw shield* (the exception) cuts narrowly for one disclosed flaw the
    baseline does not cover, applies only to affected kernels, and retires
    when the running kernel is fixed.
- **On a host:** a shield arrives in audit and enforces by itself after its
  audit time, if nothing outside the allow rules would have been denied.
  Otherwise it is held, and it names what it would break. A timer fetches
  the feed daily.

## Code map

```
crates/speculor-bpf      the engine
  src/bpf/guard.bpf.c      every guard program, both tiers
  src/guard.rs             loading, tier selection, canary self-tests
  src/allowlist.rs         allow rules: paths and units resolved to kernel facts
  src/identity.rs          executable keys
  src/watch.rs             re-resolution after upgrades and restarts
  src/ksyms.rs             kernel function names for module-request origins
crates/speculor-agent    the `speculor` command and the daemon
  src/enforce.rs           applying a policy; the daemon loop
  src/learn/               learning and the candidate policy
  src/policy.rs            the policy file
  src/review/              `speculor review`, the terminal allowlist
  src/posture/             host exposure report, live tier check, risk model
  src/control.rs           control socket (status, reload, relax, restore, snapshot)
  src/journal.rs           decision lines (journal fields, or JSON)
  src/shield.rs, fetch.rs  shields on the host; fetching the feed
  src/report.rs            `speculor report`
crates/speculor-shield   the signed feed: roles, DSSE, verification; `speculor-sign`
crates/speculor-core     shared plumbing (config, spool, backoff, digests)
packaging                systemd units, .deb scripts, the root of trust
scripts                  VM labs, package build and tests, release and shield signing
```

## Rules the code keeps

- A hook counts as working only after its self-test, and again every 5
  minutes.
- A rule never names only an executable.
- No denial ever relaxes anything. Only root relaxes, through the control
  socket.
- Learning never turns a denial into a candidate.
- A policy file that does not parse leaves the current policy in force.
- Stopping detaches everything; nothing is pinned.
- Decision lines name surfaces, not CVEs.

## How it is tested

- **Every push (CI):**
  - format, lints (`clippy -D warnings`) and the unit tests;
  - `posture --verify` and the BPF lab, as root, on the runner's real
    Ubuntu kernel. The lab forces every hook at every tier and checks that
    it passes the self-test, audits, denies and respects its scope.
- **VM labs** (`scripts/vm-*.sh`) on upstream 5.15, 6.1, 6.6, 6.12 and 7.3.
  They cover allow rules across upgrades and restarts, learn → rehearse →
  enforce, the user namespace cuts, the autoload matrix, the daemon,
  continuity, shields, and learning across reboots.
- **The package** is installed, run and removed on the official cloud
  images of Ubuntu 22.04, Ubuntu 24.04 and Debian 12.

## Scope

Speculor reduces the kernel's attack surface to what the server actually
uses. For flaws in code the server does use, flaw shields cut the narrow path
until the kernel has the fix. The package is built for amd64.
