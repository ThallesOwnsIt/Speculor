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
| `speculor posture`: host exposure report, no BPF required | Working, read-only. Reports enforcement tiers, kernel attack surface, fixes not yet running, and exposed services. Tested on fake host trees and on real kernels (the developer's machine, and the CI runner on every push). Does not match specific flaws yet (that comes with the shield lifecycle) |
| BPF engine | In progress. Guard programs on `socket_create`, `userns_create` and `kernel_module_request`, each at T1 and T1b, with per-hook rules, a canary self-test, and automatic tier selection (T1 first, T1b if T1 never fires). Verified in the lab on Linux 7.3.5: all three hooks audit, deny and respect their scope at T1 and at T1b, the self-test passes, and selection picks T1 there. `socket_create` at T1b is also verified on Ubuntu 24.04 without the BPF LSM active; the other two hooks there are next. Not yet wired into the agent |
| Shield format, lifecycle | Not started |
| Fleet server | Not started |

A component is listed as working only when a test exercises it on a real
kernel. This repository supersedes the legacy prototype; see
[ADR 0001](docs/adr/0001-fresh-workspace-selective-port.md).

## Building

You need Linux and the Rust toolchain pinned in `rust-toolchain.toml`, which
rustup installs automatically.

```sh
cargo test --workspace
cargo run -p speculor-agent -- posture          # human-readable
cargo run -p speculor-agent -- posture --json   # machine-readable
```

`posture` changes nothing on the host. Run it as root for complete results;
without root, other users' processes are invisible.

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

## Layout

```
crates/speculor-agent  the agent and the `speculor` CLI (posture so far)
crates/speculor-bpf    BPF programs (C, CO-RE) and their loader
crates/speculor-core   shared userspace plumbing
docs/adr               architecture decision records
scripts                developer tooling (vmlinux.h generation)
```

## Decisions

- [0001 Fresh workspace, selective port from the legacy repository](docs/adr/0001-fresh-workspace-selective-port.md)
- [0002 Licensing (deferred)](docs/adr/0002-licensing.md)
- [0003 Enforcement model](docs/adr/0003-enforcement-model.md)

## License

Proprietary. All rights reserved. The licensing model is under evaluation; see
[ADR 0002](docs/adr/0002-licensing.md).
