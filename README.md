English · [Português](README.pt-BR.md)

# speculor

**Speculor learns which parts of the kernel your Linux server actually uses,
and cuts the rest. Live, no reboot.**

*patch when you can, speculor until then.*

[![ci](https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml)

- **See it live:** [speculor.pro/demo](https://speculor.pro/demo/). A real
  server running speculor: press a button to try a cut path and see the
  kernel's answer. No login.
- **Why it matters:** [speculor.pro](https://speculor.pro/#why)
- **How it works:** [speculor.pro/#how](https://speculor.pro/#how) ·
  [Architecture](ARCHITECTURE.md)
- **Install** (Ubuntu 22.04+, Debian 12+, amd64):
  [speculor.pro/docs/install](https://speculor.pro/docs/install/)
- **Run it yourself, in a VM:**
  [speculor.pro/docs/run-it-yourself](https://speculor.pro/docs/run-it-yourself/)
- **Documentation:** [speculor.pro/docs](https://speculor.pro/docs/)
- **Video (3 min):** [speculor.pro/#video](https://speculor.pro/#video)

Status: pre-alpha, [latest release](https://github.com/ThallesOwnsIt/Speculor/releases/latest).
What works, and the test behind each part:
[speculor.pro/docs/status](https://speculor.pro/docs/status/).

Speculor does not patch the kernel, and nothing can promise protection against
every unknown flaw. It shrinks what an attacker can reach. Keep updating your
kernel.

## Contributing and security

Bugs, fixes and suggestions: [CONTRIBUTING.md](CONTRIBUTING.md). Contributions
are accepted under the [CLA](CLA.md).

Security problems in speculor: **security@speculor.pro**, never a public issue
([SECURITY.md](SECURITY.md)).

## License

Speculor is free software under the GNU Affero General Public License,
version 3 only (AGPL-3.0-only): see [LICENSE](LICENSE). Copyright (c) 2026
Thalles Luan. To use it in proprietary software without the AGPL's
obligations, write to licensing@speculor.pro.

The BPF programs that run inside the kernel (`crates/speculor-bpf/src/bpf/`)
are dual-licensed GPL-2.0 or BSD-2-Clause, as the kernel requires of BPF
programs that use its GPL-only helpers. `vmlinux.h` is generated from the
kernel's own type information.
