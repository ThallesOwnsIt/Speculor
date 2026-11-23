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

Pre-alpha. **Nothing in this repository blocks anything yet.**

| Component | State |
|---|---|
| `speculor-core`: strict config loading, durable spool, retry backoff, file digests | Ported from the legacy prototype with defects fixed. Unit-tested, not yet wired into an agent |
| `speculor posture`: host exposure report, no BPF required | Working, read-only. Reports enforcement tiers, kernel attack surface, fixes not yet running, and exposed services. With `--verify` (root), it confirms the tier of each guard hook live through the engine's self-test instead of inferring it. Tested on fake host trees and on real kernels (the developer's machine, and the CI runner on every push). Does not match specific flaws yet (that comes with the shield lifecycle) |
| BPF engine | In progress. Guard programs on `socket_create`, `userns_create` and `kernel_module_request`, each at T1 and T1b, with per-hook rules, a canary self-test, and automatic tier selection (T1 first, T1b if T1 never fires). Verified by the lab, which passes the self-test, audits, denies and respects scope at every working tier, on: Linux 7.3.5 (T1 and T1b); Ubuntu 24.04 without the BPF LSM active (T1b); and in VMs on upstream 5.15, 6.1, 6.6 and 6.12 (T1b without the BPF LSM, T1 once `bpf` is in `lsm=`). On 5.15, `userns_create` does not exist and is skipped. Events carry the identity facts allowlists will use: the executable key (stat device, inode, generation), the effective uid and the cgroup id. Their kernel and userspace values are verified to agree on 5.15 to 7.3, on btrfs (including colliding inodes across subvolumes) and ext4. Exposed through `posture --verify`; no allowlist or daemon yet |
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
```

`posture` changes nothing on the host. Run it as root for complete results;
without root, other users' processes are invisible. `--verify` briefly loads
each guard program with no rules and runs its canary self-test, so it changes
no verdict either.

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
```

## Layout

```
crates/speculor-agent  the agent and the `speculor` CLI (posture so far)
crates/speculor-bpf    BPF programs (C, CO-RE) and their loader
crates/speculor-core   shared userspace plumbing
scripts                developer tooling (vmlinux.h generation)
```

Design decisions (ADRs) are kept outside this repository. Code comments refer
to them by number, for example "ADR 0003".

## License

Proprietary. All rights reserved. The licensing model is under evaluation.
