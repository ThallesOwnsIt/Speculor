# speculor

> Cut the kernel attack surface your server does not use. No reboot.

speculor learns which parts of the Linux kernel a server actually uses
(socket families and transports, user namespaces and what runs inside them,
module autoload, terminal line disciplines) and cuts the rest, with BPF
security hooks that prove they work. A flaw in code the server can no longer
reach cannot be exploited through it, whether anyone knows about that flaw
yet or not.

- **Learned, not guessed.** It watches first and denies nothing; the policy
  it proposes comes from what the host does, and it is rehearsed before
  anything is enforced.
- **Live.** No reboot and no kernel module. A crash, restart or upgrade of
  the service leaves no gap.
- **Explained.** Every denial names the surface, who uses it and how to
  allow it. Decision lines name surfaces, never CVEs.
- **Shields.** Signed updates of the cuts, sent to hosts: mostly surfaces
  the risk model points at, sometimes a narrow cut for a disclosed flaw until
  the kernel has the fix.

What it is not: it does not patch the kernel, and nothing can promise
protection against every unknown flaw. It shrinks what an attacker can
reach. Keep updating your kernel.

## Status

Pre-alpha. Installed from the .deb, the `speculor` service only learns until
a policy exists: nothing is denied before that. `speculor enforce` runs the
same engine in the foreground. As a service, its programs are held by
systemd across a crash, restart or upgrade, with no gap; stopping the service
detaches everything. Run by hand, exiting detaches everything.

| Component | State |
|---|---|
| `speculor-core`: strict config loading, durable spool, retry backoff, file digests | Ported from the legacy prototype with defects fixed. Unit-tested, not yet wired into an agent |
| `speculor posture`: host exposure report, no BPF required | Working, read-only. Reports enforcement tiers, kernel settings that open attack surface, fixes not yet running, exposed services, and the attack surfaces of a catalogue (`crates/speculor-agent/data/surfaces.toml`) ranked by who on the host can reach each one and by how many bugs the kernel's continuous fuzzer, syzbot, found in it (a dated snapshot ships with the agent, written by `scripts/syzbot-snapshot.py`; nothing is fetched at run time). With `--verify` (root), it confirms the tier of each guard hook live through the engine's self-test instead of inferring it. Tested on fake host trees and on real kernels (the developer's machine, and the CI runner on every push). Does not match specific flaws yet (that comes with the shield lifecycle) |
| BPF engine | In progress. Guard programs on `socket_create`, `userns_create`, `kernel_module_request`, `kernel_read_file` (module loads), `bprm_check_security` (execs by the kernel's usermode helper), `socket_setsockopt` (x_tables options, TCP upper-layer protocols), `fs_context_parse_param` (mount parameters), `netlink_send` (traffic control messages) and `file_ioctl` (setting a terminal's line discipline; also on the 32-bit ioctl hook where the kernel has one), each at T1 and T1b, with per-hook rules, a canary self-test, and automatic tier selection (T1 first, T1b if T1 never fires). Verified by the lab, which passes the self-test, audits, denies and respects scope at every working tier, on: Linux 7.3.5 (T1 and T1b); Ubuntu 24.04 without the BPF LSM active (T1b); and in VMs on upstream 5.15, 6.1, 6.6 and 6.12 (T1b without the BPF LSM, T1 once `bpf` is in `lsm=`). On 5.15, `userns_create` does not exist and is skipped. Events carry the identity facts allowlists will use: the executable key (stat device, inode, generation), the effective uid and the cgroup id. Their kernel and userspace values are verified to agree on 5.15 to 7.3, on btrfs (including colliding inodes across subvolumes) and ext4. Exposed through `posture --verify`. |
| Allowlist | Working, in the daemon. Allow rules in the kernel, indexed by operation, match an executable together with a service (cgroup) or a user (effective uid); a rule naming only the executable is refused, since anyone can launch it and inject code into it. Rules are written with paths and systemd units in a TOML policy and resolved to kernel facts: only root-owned files in root-owned directories are accepted, and delegated cgroups are refused. A directory watcher re-resolves rules after package upgrades and unit restarts; a process still running the old file keeps its rule until it exits. Verified in VMs on 5.15, 6.1, 6.6, 6.12 and 7.3, from ext4 and from a btrfs subvolume. `speculor review` shows them in the terminal with what learning saw each program do and what each surface is, with boxes to allow; it writes the policy (the old one kept beside it) only after showing what changes, and reloads the daemon. Verified driven through a terminal in an Ubuntu 24.04 VM |
| Default cut | Working in the lab. Socket families in three tiers: everyday ones (unix, inet, inet6, netlink) are never cut; specialized ones (packet, vsock, xdp and others) are cut and allowed per program where a host uses them; every other family is cut. Inside the open IPv4 and IPv6 families, the SCTP and DCCP transports are cut for everyone, also when their module is already loaded, and also when asked for without naming the protocol (`SOCK_SEQPACKET`). Setting a terminal's line discipline (HDLC, GSM 07.10, SLIP, CAN and the others) is cut for everyone whatever discipline is asked for, because the kernel reads the number only after the check; programs that need it (pppd, slattach, btattach) get allow rules, and `tty_ldisc = false` removes the hook and its cost on every ioctl. User namespaces are cut two ways: creating them, and, on networks a user namespace owns, the operations an unprivileged user reaches only that way: by default netfilter configuration over both of its channels, the nf_tables netlink socket and the x_tables socket options (iptables, ip6tables, arptables, ebtables), IPsec configuration (the XFRM netlink socket) and traffic control configuration (rtnetlink qdiscs, classes, filters and actions; addresses, routes and links stay open), checked across every message of a netlink batch. The test is the socket's network, not the caller, so a socket handed out of the namespace is caught too; root inside a namespace is caught, host firewalls are left alone. Mounts set up from a user namespace are cut too, in both mount APIs, before the filesystem parses a parameter: every filesystem only the host can mount (the mount could never succeed there, so nothing legitimate breaks) and cgroup v1 by default, and overlay where learning saw no rootless container mount one. TCP upper-layer protocols (kTLS, ESP over TCP, SMC; `setsockopt(TCP_ULP)`) are cut for everyone and allowed per program where a host uses them. A live CVE-2024-1086 exploit is stopped by the inside cut alone, with creation left open. Verified in VMs on 5.15 (inside cut only: the creation hook does not exist there), 6.1, 6.6, 6.12 and 7.3 |
| `speculor learn`: learning mode | Working in the lab. Writes the default cut for the host: creating user namespaces is cut only if nothing created one and no process lived in one (containers started earlier); otherwise creation stays open and the inside cut protects. The file warns, before the policy, about programs the policy would break and about what a short learning window cannot see. With `--state` it accumulates across restarts and reboots. As a service it runs inside `speculor daemon`, all the time. Audits, never denies, what a shield could cut (rare socket families, user namespaces, module autoload), records which program, service and user did each, and writes candidate allow rules for review. Rules are proposed in the strongest form the facts support; coarse ones are written disabled. Module requests also record their origin: user process with or without `CAP_SYS_MODULE`, or kernel thread (by the kernel function it runs, flagging functions that act on behalf of user requests), with the kernel call chain. Verified end to end in VMs on 5.15 to 7.3: learn, then enforce the learned policy, which allows what was learned and denies a byte-identical copy, another user and an unidentifiable (tmpfs) program |
| Module autoload controls | Working in the lab and in the daemon. Unprivileged programs cannot make the kernel load any module; each request is named with what it opens (`net-pf-2-proto-132-type-1 for SCTP`), with who uses it, what the kernel's fuzzer found in it and how to allow it. Three authorizations. **Request:** a decision matrix by origin (user process with or without `CAP_SYS_MODULE`, kernel thread by the kernel function it runs, with functions that act on behalf of user requests never trusted as internal) and by module class (risky or other). **Load:** an integrity gate (the module file and every directory above it owned by root, writable by no one else, inside `/lib/modules`) and shield blocks by module name, compressed modules included. **Executor:** the kernel's usermode helper may only run root-owned files, which defeats the `modprobe_path` overwrite. Verified in VMs on 5.15, 6.1, 6.6, 6.12 and 7.3 |
| `speculor daemon`: the service | Working in the lab. One service that applies the policy when there is one and learns in the background all the time: what the policy does not cut is audited and recorded, and denials never become candidates; without a policy file it only learns. `speculor status` shows the mode, the policy, every hook and its last self-test, decisions, learning and health; `speculor ctl reload / relax / restore / snapshot / canary` steers it, over a control socket only root may use (owner-only, peer credentials checked). Under systemd every decision is a journal entry with searchable fields (`journalctl -u speculor SPECULOR_VERDICT=DENY`); `--log-format json` writes JSON lines. Every hook proves itself again every 5 minutes; one that stops (a live patch over a hooked function, for instance) makes the service exit so systemd restarts it, the programs systemd holds staying attached meanwhile; run by hand it stays up and reports itself degraded. Starts early at every boot. Verified in VMs on 5.15 to 7.3, the restart path with a stand-in for systemd |
| `speculor enforce`: enforcement | Working in the lab, in the foreground, and inside the daemon. Each denial names the surface and why; the first one per program adds the commands to undo it. While running: reload the policy (SIGHUP; a file that does not parse leaves the current policy in force), stop cutting user namespace creation at once while the inside cut stays (SIGUSR1), cut it again (SIGUSR2). Allow rules naming a service that starts later (at boot) take effect when its cgroup appears. Repeated decisions are counted in the kernel and reported once per 10 seconds, so a flood cannot fill the log. As a service it hands its programs to systemd's descriptor store: a new process attaches and proves its own before the old ones go, so a crash, restart or upgrade leaves no gap; verified with a stand-in for systemd in VMs on 5.15 to 7.3. Applies a policy file: its `[cut]` (rare socket families, user namespaces, socket options, the module-autoload matrix, module integrity and shield blocks, the usermode-helper gate) is denied unless an allow rule or an approved kernel pair matches. Proves every hook with its self-test, keeps rules current across upgrades and restarts, reports one line per decision, and detaches everything on exit (nothing pinned). `--observe` rehearses a policy without denying. Verified in VMs on 5.15 to 7.3: learn, rehearse, enforce on every process, including a planted `modprobe_path` that never runs |
| Shields: signed feed, format, lifecycle | Working in the lab. A signed feed in three roles, TUF-style: an offline root that says which keys hold each role and rotates only with the old and the new root's signatures; a shields key that signs the feed (every shield's hash and status, active or withdrawn, each version naming the previous one's hash); an online timestamp with a short validity, so a host kept on an old feed notices. DSSE envelopes, Ed25519 verified strictly; versions only grow (rollback and equivocation refused); a stale feed keeps the shields in force and reports it. `speculor-sign` is the publisher's tool (hardware tokens through an external signing command). A shield cuts with the policy's vocabulary only. Two kinds: a class shield, the default, is a signed update of the baseline cuts with no tie to a flaw (it brings a newer default, such as traffic control inside user namespaces, to hosts whose policy predates it), for every kernel unless restricted; a flaw shield, the exception, answers one disclosed flaw the baseline does not cover, applies to the kernels its sources name (Debian/Ubuntu package versions read from dpkg, upstream stable branches), retires when the running kernel is fixed, and may carry a fallback cut for hosts where its narrow cut cannot work. Allow hints become allow rules for programs present on the host, each logged with how to refuse it. Status says when the host's policy already covers a shield. On a host it arrives in audit and enforces by itself after its audit time if nothing outside the allow rules would have been denied, otherwise it is held and names what it would break; after 7 days of learning with nothing outside the allow rules using what it cuts, it enforces at once; the operator can disable, enforce or keep all in audit (`[shields]`). `speculor shield import` checks a bundle and the daemon applies it. Verified in VMs on 5.15 to 7.3 with a development root; the production root waits for the key ceremony. The first flaw shield (Copy Fail) was checked against the public exploit in a VM before review |
| `speculor report` | Working. Writes one file with what is needed to look into a problem: the host, the service, its status, posture, policy and recent journal (the candidate policy only on request). Nothing is sent anywhere; the operator reads it before sending it |
| Packaging | Working. A .deb for Ubuntu 22.04 and newer and Debian 12 and newer, built on Ubuntu 22.04 with libbpf, libelf and zlib linked in. It carries the root of trust, starts the service learning (it denies nothing until a policy exists), restarts it on upgrade without a gap, moves an install from the source tree aside safely, and leaves nothing attached on removal. Verified in VMs from the official cloud images of Ubuntu 22.04, Ubuntu 24.04 and Debian 12 |
| Fleet server | Not started |

A component is listed as working only when a test exercises it on a real
kernel. This repository supersedes the legacy prototype.

## Install

Ubuntu 22.04 or newer, or Debian 12 or newer (amd64), on a kernel with BTF
(`/sys/kernel/btf/vmlinux`). Download the `.deb` from the
[latest release](https://github.com/ThallesOwnsIt/Speculor/releases/latest),
check its signature as the release notes show, then:

```sh
sudo apt install ./speculor_*_amd64.deb     # starts learning; denies nothing yet
sudo speculor status
```

Let it see the host work, a reboot and a package upgrade at least, then
choose what stays allowed:

```sh
sudo speculor review          # what it saw, with boxes to allow; writes the policy, reloads
journalctl -u speculor -f     # it rehearses first (--observe): AUDIT lines, what would be denied
# to enforce: empty SPECULOR_ARGS in /etc/speculor/speculor.env, then
sudo systemctl restart speculor
```

The policy is a file too, `/etc/speculor/policy.toml`: after editing it by
hand, `sudo speculor policy check /etc/speculor/policy.toml`, then
`sudo systemctl reload speculor`. The candidates learning proposes are in
`/var/lib/speculor/learned.toml`, rewritten every minute.

Controls while it runs: `sudo speculor status`; `sudo speculor ctl relax`
stops cutting user namespace creation at once (the operations cut inside them
stay cut); `ctl restore` cuts it again; `ctl snapshot` writes what was learned
now; `sudo systemctl stop speculor` detaches everything. Learning goes on
while it enforces. Read the warnings at the top of the learned file. To
report a problem, `sudo speculor report` writes one file with what is
needed. `sudo apt remove speculor` detaches everything and keeps the policy
and what was learned; `purge` removes them too.

From this repository instead, on any systemd host with BTF: `scripts/install.sh`
as your user (it asks sudo for the install), then the same steps;
`scripts/install.sh --uninstall` removes it and keeps the policy and what was
learned.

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
scripts/vm-userns.sh         # user namespace cuts and the operator's controls
scripts/vm-daemon.sh         # the daemon: learning, control socket, journal, self-tests
scripts/vm-shield.sh         # shields: import, audit then enforce, held, withdrawn, rollback, stale, fallback and hints, class shields
scripts/shield-sign-e2e.sh   # the publisher's signing flow, rotation included (no VM)
scripts/vm-persist.sh        # learning across two boots (learn --state)
scripts/vm-fdstore.sh        # continuity: crash, takeover with no gap, stop (systemd stand-in)
scripts/vm-matrix.sh         # autoload matrix, load and executor stages (VM only)
```

## Layout

```
crates/speculor-agent  the agent and the `speculor` CLI (posture, learn, policy)
crates/speculor-bpf    BPF programs (C, CO-RE) and their loader
crates/speculor-core   shared userspace plumbing
packaging              systemd units and the service's settings
scripts                install script and developer tooling (VM labs, vmlinux.h)
```


## License

speculor is free software under the GNU Affero General Public License,
version 3 only (AGPL-3.0-only): see [LICENSE](LICENSE). Copyright (c) 2026
Thalles Luan.

The BPF programs that run inside the kernel (`crates/speculor-bpf/src/bpf/`)
are dual-licensed GPL-2.0 or BSD-2-Clause, as the kernel requires of BPF
programs that use its GPL-only helpers. `vmlinux.h` is generated from the
kernel's own type information.
