# Speculor

> Patch when you can. Speculor until then.

Speculor is an open-source agent for Linux servers. It shields hosts from
actively exploited vulnerabilities during the window before a fix is
*running*, and indefinitely on systems that will never be patched.

Shields are signed, declarative policies. A small, fixed set of BPF-LSM
programs enforces them. Each shield is scoped to one vulnerable component and
retires itself once the host is no longer vulnerable.

## Status

Pre-alpha. **Nothing in this repository enforces anything yet.**

| Component | State |
|---|---|
| `speculor-core`: strict config loading, durable spool, retry backoff, file digests | Ported from the legacy prototype with defects fixed. Unit-tested, not yet wired into an agent |
| `speculor posture` (host exposure report, no BPF required) | Not started. Next milestone |
| BPF-LSM engine, shield format, lifecycle | Not started |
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
- [0002 Licensing](docs/adr/0002-licensing.md)
- [0003 Enforcement model](docs/adr/0003-enforcement-model.md)

## License

The Rust code is Apache-2.0 ([LICENSE](LICENSE)). BPF programs, once added,
will be `GPL-2.0 OR BSD-2-Clause`, and the fleet server will be AGPL-3.0. See
[ADR 0002](docs/adr/0002-licensing.md).
