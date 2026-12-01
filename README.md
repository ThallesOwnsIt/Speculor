<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img src=".github/logo-light.png" alt="speculor" width="460">
  </picture>
</p>

<p align="center">
  <b>Cut the parts of the Linux kernel your server does not use. Live, no reboot.</b><br>
  <i>patch when you can, speculor until then.</i>
</p>

<p align="center">
  <a href="https://speculor.pro">Website</a> •
  <a href="https://speculor.pro/demo/">Live demo</a> •
  <a href="https://speculor.pro/docs/">Documentation</a> •
  <a href="https://speculor.pro/docs/install/">Install</a> •
  <a href="ARCHITECTURE.md">Architecture</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SECURITY.md">Security</a><br>
  [<a href="README.pt-BR.md">Português</a>]
</p>

<p align="center">
  <a href="https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml"><img src="https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml/badge.svg?branch=main" alt="ci"></a>
  <a href="https://github.com/ThallesOwnsIt/Speculor/releases/latest"><img src="https://img.shields.io/github/v/release/ThallesOwnsIt/Speculor?label=release" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="license"></a>
</p>

## The problem

A Linux server ships with a kernel full of features it never touches: rare socket types, user
namespaces, module autoloading, old terminal protocols. A flaw in any of them can be reached by any
process on the machine, and it stays reachable until the kernel is updated and the machine reboots.

New kernel flaws keep coming, several with public exploits (Copy Fail, CVE-2026-31431, is one from
2026). For hosting companies, SaaS and any server that cannot stop, rebooting waits for the next
maintenance window, and keeping up with every disclosure is close to impossible.

## The solution

Speculor learns which parts of the kernel your server actually uses, and cuts the rest, live. Each cut
is a small BPF program at one of the kernel's own security checkpoints (LSM hooks): no kernel module, no
reboot.

It does not need to know a flaw to block it. What the server never uses is already cut, whether anyone
has found a bug there yet or not.

- **Learned, not guessed.** It watches first and denies nothing. The policy it proposes comes from what
  the server did, and you review it.
- **Rehearsed before enforced.** The policy runs first without denying anything, so you see what would
  break before anything does.
- **Proven.** Every check tests itself when it starts and again every 5 minutes. A check that does not
  catch its test call does not count as working.
- **Explained.** Every denial names what was cut, which program asked, and how to allow it.
- **Shields.** When a flaw lands in code the server does use, a signed shield cuts the narrow path to it
  until the kernel has the fix, also without a reboot.

Speculor does not patch the kernel, and nothing can promise protection against every unknown flaw. It
shrinks what an attacker can reach. Keep updating your kernel.

## See it working

**[speculor.pro/demo](https://speculor.pro/demo/)** is a real Ubuntu server running speculor. Each button
makes its kernel answer one fixed attempt on a cut path, next to a control that must keep working. No
login.

What a cut looks like, as an ordinary user on a server where it is in force:

```console
$ python3 -c 'import socket; socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET)'
PermissionError: [Errno 1] Operation not permitted
```

and the line speculor writes to the journal at the same moment:

```
DENY  socket_create AF_ALG (38)  /usr/bin/python3.12 uid 996 (speculor-demo) pid 73288  [no allow rule]
```

On that server, speculor learned that 5 of the 45 socket families Linux defines are in use (unix, IPv4,
IPv6 and netlink for everyone; packet only for Docker), and it cuts all the others.

A real exploit against a cut path: the public exploit for CVE-2024-1086, a flaw in the kernel's
firewall used in real attacks, stopped at its first call to the firewall, on a vulnerable kernel with
speculor running.
The logs, the policy and the kernel are published in [the evidence](https://speculor.pro/docs/evidence/).

## How it works

| Step | What happens | Command |
|---|---|---|
| Observe | Installed, it only watches: which programs, services and users use each part of the kernel it could cut | `sudo speculor status` |
| Propose | What it saw becomes a candidate policy: the default cut for this host, and an allow rule for each thing it uses | `sudo speculor review` |
| Rehearse | The policy runs without denying; what it would deny is logged as `AUDIT` | `journalctl -u speculor -f` |
| Apply | The policy denies: the call fails with `EPERM` and a `DENY` line says what, who, and how to allow it | `sudo systemctl restart speculor` |

Each thing a server uses becomes a rule that names the program **and** its service or user, never the
program alone:

```toml
[[allow]]
hook = "socket_create"
family = 17                  # AF_PACKET
exe = "/usr/bin/dockerd"
unit = "docker.service"
```

More: [how it works](https://speculor.pro/docs/how-it-works/) · [architecture](ARCHITECTURE.md).

## Quick start

Ubuntu 22.04 or newer, or Debian 12 or newer, on amd64, with a kernel that has BTF
(`ls /sys/kernel/btf/vmlinux`).

**1. Download, check the signature, install.** The release's `SHA256SUMS` is signed with the
maintainer's SSH signing key, the one GitHub publishes:

```sh
v=0.1.0
base=https://github.com/ThallesOwnsIt/Speculor/releases/download/v$v
curl -fL -O $base/speculor_${v}-1_amd64.deb -O $base/SHA256SUMS -O $base/SHA256SUMS.sig
curl -fsS https://api.github.com/users/ThallesOwnsIt/ssh_signing_keys \
  | grep -o '"key": *"[^"]*"' | cut -d'"' -f4 | sed 's/^/speculor-release /' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I speculor-release -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS
sudo apt install ./speculor_${v}-1_amd64.deb
```

**2. Let it learn.** Right after install it only watches and denies nothing:

```sh
sudo speculor status          # mode: learning only; every check and when it last tested itself
```

Let it see the server work: a reboot, a package upgrade, your usual jobs.

**3. Choose, rehearse, enforce.**

```sh
sudo speculor review                                              # what it saw, with boxes to allow
journalctl -u speculor -f                                         # rehearsal: AUDIT lines
sudo sed -i 's/^SPECULOR_ARGS=.*/SPECULOR_ARGS=/' /etc/speculor/speculor.env
sudo systemctl restart speculor                                   # enforcing: DENY lines
```

`sudo systemctl stop speculor` detaches everything at once, and `sudo apt remove speculor` removes it.
The full path, and what to do when something breaks: [first steps](https://speculor.pro/docs/first-steps/).

**Try it in a throwaway VM first:** [run it yourself](https://speculor.pro/docs/run-it-yourself/) walks
through install, learning, rehearsal and enforcement in a few minutes, and shows the kernel saying no.

## Build from source

You need Linux, the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it), clang, libelf,
zlib and pkg-config.

```sh
git clone https://github.com/ThallesOwnsIt/Speculor && cd Speculor
cargo test --workspace
cargo run -p speculor-agent -- posture            # read-only report of what this host exposes
sudo ./target/debug/speculor posture --verify     # check every hook live (root)
scripts/install.sh                                # install the service from the tree (asks for sudo)
```

The BPF lab, the VM labs on kernels 5.15 to 7.3, and how to send a change:
[CONTRIBUTING.md](CONTRIBUTING.md).

## Project layout

```
crates/speculor-bpf      the engine: BPF programs (C, CO-RE) and their loader, allow rules, self-tests
crates/speculor-agent    the `speculor` command and the service: learning, policy, review, status, shields
crates/speculor-shield   the signed shield feed: roles, signatures, verification; `speculor-sign`
crates/speculor-core     shared plumbing
packaging                systemd units, .deb scripts, the root of trust for shields
scripts                  install script, VM labs, package build and tests, release signing
```

## Status

Pre-alpha, [latest release](https://github.com/ThallesOwnsIt/Speculor/releases/latest). Tested on Linux
5.15, 6.1, 6.6, 6.12 and 7.3, and installed from the package on Ubuntu 22.04, Ubuntu 24.04 and
Debian 12. On every push, CI runs each check's deny test as root on a real Ubuntu kernel. What works,
and the test behind each part: [status](https://speculor.pro/docs/status/).

## Contributing and security

Bugs, fixes, suggestions and features go through GitHub: see [CONTRIBUTING.md](CONTRIBUTING.md) or the
[contributing page](https://speculor.pro/docs/contributing/). Contributions are accepted under the
[CLA](CLA.md).

Security problems in speculor go to **security@speculor.pro**, never to a public issue
([SECURITY.md](SECURITY.md)).

## License

Speculor is free software under the GNU Affero General Public License, version 3 only (AGPL-3.0-only):
see [LICENSE](LICENSE). Copyright (c) 2026 Thalles Luan. To use it in proprietary software without the
AGPL's obligations, write to licensing@speculor.pro.

The BPF programs that run inside the kernel (`crates/speculor-bpf/src/bpf/`) are dual-licensed GPL-2.0 or
BSD-2-Clause, as the kernel requires of BPF programs that use its GPL-only helpers. `vmlinux.h` is
generated from the kernel's own type information.
