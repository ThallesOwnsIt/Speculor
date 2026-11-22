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
| `speculor posture` (host exposure report, no BPF required) | Not started. Next milestone |
| BPF engine, shield format, lifecycle | Not started |
| Fleet server | Not started |

A component is listed as working only when a test exercises it on a real
kernel. This repository supersedes the legacy prototype; see
[ADR 0001](docs/adr/0001-fresh-workspace-selective-port.md).

## Building

You need Linux and the Rust toolchain pinned in `rust-toolchain.toml`, which
rustup installs automatically.

```sh
cargo test --workspace
```

BPF work will also need clang, bpftool, and a kernel with BTF and the BPF LSM
active. To check for the BPF LSM, look for `bpf` in `/sys/kernel/security/lsm`.

## Layout

```
crates/speculor-core   shared userspace plumbing
docs/adr               architecture decision records
```

## Decisions

- [0001 Fresh workspace, selective port from the legacy repository](docs/adr/0001-fresh-workspace-selective-port.md)
- [0002 Licensing (deferred)](docs/adr/0002-licensing.md)
- [0003 Enforcement model](docs/adr/0003-enforcement-model.md)

## License

Proprietary. All rights reserved. The licensing model is under evaluation; see
[ADR 0002](docs/adr/0002-licensing.md).
