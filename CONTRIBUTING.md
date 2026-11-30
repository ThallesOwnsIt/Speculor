# Contributing

[English](#english) · [Português](#português)

## English

Bugs, fixes, suggestions, feature requests and questions go through GitHub. Security problems in
speculor do not: email **security@speculor.pro** (see [SECURITY.md](SECURITY.md)).
Issues and pull requests can be written in English or Portuguese; code and code
comments are in English.

### Reporting a bug

Open an issue with the *Bug report* template. Include `speculor --version`, the
distribution, `uname -r`, and what you expected against what happened. On a host
running the service, `sudo speculor report` writes one file with the status,
posture, policy and recent journal; read it before attaching it, since it names
programs, services and users of that host.

If a cut broke something legitimate, say which program and quote the `DENY`
line: it names the surface and how to allow it.

### Suggestions and features

Open an issue with the *Suggestion or feature* template: an idea, a feature you
miss, a surface you think should be cut, or something that could work better.
Say what you want to do, why, and what you do today instead.

### Sending a fix

1. For anything larger than a small fix, open an issue first so we can agree
   on the approach.
2. Keep the change focused, with tests. Run:
   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   ```
3. If you touched BPF code (`crates/speculor-bpf`), run the lab, and the VM labs
   that cover what you changed (below).
4. Your first pull request asks you to sign the [Contributor License Agreement](CLA.md).
   In short: you keep your copyright; the maintainer may also license your
   contribution commercially; it always stays available under the AGPL-3.0.

The documentation website lives in its own repository; to fix a page there,
open an issue here naming the page.

### Building and testing

You need Linux and the Rust toolchain pinned in `rust-toolchain.toml`
(rustup installs it). Building the BPF programs needs clang, libelf, zlib and
pkg-config. The programs use CO-RE, so they run on kernels other than the one
`vmlinux.h` was generated from (`scripts/gen-vmlinux.sh`).

```sh
cargo test --workspace
cargo run -p speculor-agent -- posture          # read-only host report
sudo ./target/debug/speculor posture --verify   # confirm hook tiers live (root)
```

The lab forces every hook at every tier and checks that it passes its
self-test, audits, denies and respects its scope. It needs root and only ever
affects its own process and its direct children:

```sh
cargo build -p speculor-bpf --example lab
sudo ./target/debug/examples/lab
```

On other kernels, without root on your machine, use a VM (qemu, virtme-ng,
`/dev/kvm`; upstream kernels are downloaded from the Ubuntu mainline archive
the first time). Do not compile while a VM lab runs: the labs use the binaries
from your tree.

```sh
scripts/vm-lab.sh            # the host kernel
scripts/vm-lab.sh v6.1.100   # an upstream kernel
scripts/vm-identity.sh       # identity facts, kernel against userspace
scripts/vm-allowlist.sh      # allow rules across upgrades and restarts
scripts/vm-learn.sh          # learn, rehearse, then enforce the learned policy
scripts/vm-userns.sh         # user namespace cuts and the operator's controls
scripts/vm-daemon.sh         # the daemon: learning, control socket, journal, self-tests
scripts/vm-shield.sh         # shields: import, audit then enforce, held, withdrawn, rollback
scripts/vm-persist.sh        # learning across two boots
scripts/vm-fdstore.sh        # continuity across crash and restart
scripts/vm-matrix.sh         # module autoload: request, load and executor
scripts/vm-review.sh         # `speculor review`, driven through a terminal
scripts/vm-deb-test.sh       # the package on Ubuntu 22.04/24.04 and Debian 12
```

A component is called working only when a test exercises it on a real kernel.

## Português

Bugs, correções, sugestões, pedidos de funcionalidade e dúvidas passam pelo GitHub. Problemas de segurança
no speculor não: mande e-mail para **security@speculor.pro** (veja o
[SECURITY.md](SECURITY.md)). Issues e pull requests podem ser escritos em
português ou inglês; o código e os comentários do código ficam em inglês.

### Relatar um bug

Abra uma issue com o modelo *Bug report*. Inclua `speculor --version`, a
distribuição, `uname -r` e o que você esperava contra o que aconteceu. Num host
com o serviço rodando, `sudo speculor report` gera um arquivo com status,
posture, política e journal recente; leia antes de anexar, porque ele cita
programas, serviços e usuários desse host.

Se um corte quebrou algo legítimo, diga qual programa e copie a linha `DENY`:
ela nomeia a superfície e como liberar.

### Sugestões e funcionalidades

Abra uma issue com o modelo *Suggestion or feature*: uma ideia, uma
funcionalidade que falta, uma superfície que você acha que deveria ser cortada,
ou algo que poderia funcionar melhor. Diga o que você quer fazer, por quê, e o
que você faz hoje no lugar.

### Mandar uma correção

1. Para algo maior que uma correção pequena, abra uma issue antes para
   combinarmos o caminho.
2. Mantenha a mudança focada, com testes. Rode:
   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   ```
3. Se mexeu em código BPF (`crates/speculor-bpf`), rode o lab e os labs em VM
   que cobrem o que mudou (lista na seção em inglês, acima).
4. O seu primeiro pull request pede a assinatura do
   [Contributor License Agreement](CLA.md). Em resumo: você mantém seus
   direitos autorais; o mantenedor pode também licenciar a sua contribuição
   comercialmente; ela continua sempre disponível sob a AGPL-3.0.

O site da documentação fica em outro repositório; para corrigir uma página de
lá, abra uma issue aqui dizendo qual.

### Compilar e testar

Você precisa de Linux e do toolchain Rust fixado em `rust-toolchain.toml` (o
rustup instala). Os programas BPF precisam de clang, libelf, zlib e
pkg-config. Os comandos, o lab e os labs em VM estão na seção em inglês,
acima. Não compile enquanto um lab em VM roda: os labs usam os binários da sua
árvore.

Um componente só é chamado de funcionando quando um teste o exercita num kernel
real.
