# Speculor

> Patch when you can. Speculor until then.

Speculor is an agent for Linux servers that blocks malicious activity. It
covers two things:

- exploitation of known flaws, from disclosure until a fix is *running*, and
  indefinitely on systems that will never be patched;
- the post-exploitation techniques that unknown flaws converge on.

Protection comes as shields: signed, declarative policies enforced by a small,
fixed set of BPF programs. Each shield is scoped to what it protects. A shield
that targets a specific flaw retires itself once the host is no longer
vulnerable.

## Status

Pre-alpha. Nothing blocks anything unless you run `speculor enforce` in the
foreground; there is no daemon yet.

| Component | State |
|---|---|
| `speculor-core`: strict config loading, durable spool, retry backoff, file digests | Ported from the legacy prototype with defects fixed. Unit-tested, not yet wired into an agent |
| `speculor posture`: host exposure report, no BPF required | Working, read-only. Reports enforcement tiers, kernel attack surface, fixes not yet running, and exposed services. With `--verify` (root), it confirms the tier of each guard hook live through the engine's self-test instead of inferring it. Tested on fake host trees and on real kernels (the developer's machine, and the CI runner on every push). Does not match specific flaws yet (that comes with the shield lifecycle) |
| BPF engine | In progress. Guard programs on `socket_create`, `userns_create`, `kernel_module_request`, `kernel_read_file` (module loads) and `bprm_check_security` (execs by the kernel's usermode helper), each at T1 and T1b, with per-hook rules, a canary self-test, and automatic tier selection (T1 first, T1b if T1 never fires). Verified by the lab, which passes the self-test, audits, denies and respects scope at every working tier, on: Linux 7.3.5 (T1 and T1b); Ubuntu 24.04 without the BPF LSM active (T1b); and in VMs on upstream 5.15, 6.1, 6.6 and 6.12 (T1b without the BPF LSM, T1 once `bpf` is in `lsm=`). On 5.15, `userns_create` does not exist and is skipped. Events carry the identity facts allowlists will use: the executable key (stat device, inode, generation), the effective uid and the cgroup id. Their kernel and userspace values are verified to agree on 5.15 to 7.3, on btrfs (including colliding inodes across subvolumes) and ext4. Exposed through `posture --verify`. No daemon yet |
| Allowlist | Working in the lab, not yet driven by a daemon. Allow rules in the kernel, indexed by operation, match an executable together with a service (cgroup) or a user (effective uid); a rule naming only the executable is refused, since anyone can launch it and inject code into it. Rules are written with paths and systemd units in a TOML policy and resolved to kernel facts: only root-owned files in root-owned directories are accepted, and delegated cgroups are refused. A directory watcher re-resolves rules after package upgrades and unit restarts; a process still running the old file keeps its rule until it exits. Verified in VMs on 5.15, 6.1, 6.6, 6.12 and 7.3, from ext4 and from a btrfs subvolume |
| `speculor learn`: learning mode | Working in the lab. Audits, never denies, what a shield could cut (rare socket families, user namespaces, module autoload), records which program, service and user did each, and writes candidate allow rules for review. Rules are proposed in the strongest form the facts support; coarse ones are written disabled. Module requests also record their origin: user process with or without `CAP_SYS_MODULE`, or kernel thread (by the kernel function it runs, flagging functions that act on behalf of user requests), with the kernel call chain. Verified end to end in VMs on 5.15 to 7.3: learn, then enforce the learned policy, which allows what was learned and denies a byte-identical copy, another user and an unidentifiable (tmpfs) program |
| Module autoload controls | Working in the lab, not yet driven by a daemon. Three authorizations. **Request:** a decision matrix by origin (user process with or without `CAP_SYS_MODULE`, kernel thread by the kernel function it runs, with functions that act on behalf of user requests never trusted as internal) and by module class (risky or other). **Load:** an integrity gate (the module file and every directory above it owned by root, writable by no one else, inside `/lib/modules`) and shield blocks by module name, compressed modules included. **Executor:** the kernel's usermode helper may only run root-owned files, which defeats the `modprobe_path` overwrite. Verified in VMs on 5.15, 6.1, 6.6, 6.12 and 7.3 |
| `speculor enforce`: foreground enforcement | Working in the lab. Applies a policy file: its `[cut]` (rare socket families, user namespaces, the module-autoload matrix, module integrity and shield blocks, the usermode-helper gate) is denied unless an allow rule or an approved kernel pair matches. Proves every hook with its self-test, keeps rules current across upgrades and restarts, reports one line per decision, and detaches everything on exit (nothing pinned). `--observe` rehearses a policy without denying. Verified in VMs on 5.15 to 7.3: learn, rehearse, enforce on every process, including a planted `modprobe_path` that never runs |
| Shield format, lifecycle | Not started |
| Fleet server | Not started |

A component is listed as working only when a test exercises it on a real
kernel. This repository supersedes the legacy prototype.

## Building

You need Linux and the Rust toolchain pinned in `rust-toolchain.toml`, which
rustup installs automatically.

```sh
cargo test --workspace
cargo run -p speculor-agent -- posture          # human-readable
cargo run -p speculor-agent -- posture --json   # machine-readable
sudo ./target/debug/speculor posture --verify   # confirm tiers live (root)
sudo ./target/debug/speculor learn --duration 3600   # propose allow rules (root)
./target/debug/speculor policy check speculor-learned.toml
sudo ./target/debug/speculor enforce --observe --policy speculor-learned.toml   # rehearse
sudo ./target/debug/speculor enforce --policy speculor-learned.toml             # deny
```

`posture` changes nothing on the host. Run it as root for complete results;
without root, other users' processes are invisible. `--verify` briefly loads
each guard program with no rules and runs its canary self-test, so it changes
no verdict either. `learn` audits only and writes candidates; nothing it
proposes is enforced. `enforce` does deny, on every process, until it exits;
review the policy and rehearse it with `--observe` first.

Building the BPF programs needs clang, libelf, zlib and pkg-config. The
compiled programs use CO-RE, so they run on kernels other than the one
`vmlinux.h` was generated from (`scripts/gen-vmlinux.sh`).

The lab experiment forces every hook at every tier and checks that it passes
the self-test, audits, denies and respects its scope. It then runs the
engine's automatic tier selection. It needs root and only ever affects its own
process and its direct children:

```sh
cargo build -p speculor-bpf --example lab
sudo ./target/debug/examples/lab
```

To run it on other kernels without root on the host, use a VM (needs qemu,
virtme-ng and `/dev/kvm`). Upstream kernels are downloaded from the Ubuntu
mainline archive the first time:

```sh
scripts/vm-lab.sh            # the host kernel
scripts/vm-lab.sh v6.1.100   # an upstream 6.1 kernel
scripts/vm-lab.sh v6.6.30 "lsm=lockdown,capability,landlock,yama,apparmor,bpf"
scripts/vm-identity.sh       # identity facts, kernel vs userspace
scripts/vm-allowlist.sh      # allow rules, upgrades and restarts
scripts/vm-learn.sh          # learn, rehearse, then enforce the learned policy
scripts/vm-matrix.sh         # autoload matrix, load and executor stages (VM only)
```

## Layout

```
crates/speculor-agent  the agent and the `speculor` CLI (posture, learn, policy)
crates/speculor-bpf    BPF programs (C, CO-RE) and their loader
crates/speculor-core   shared userspace plumbing
scripts                developer tooling (vmlinux.h generation)
```

Design decisions (ADRs) are kept outside this repository. Code comments refer
to them by number, for example "ADR 0003".

## License

Proprietary. All rights reserved. The licensing model is under evaluation.
