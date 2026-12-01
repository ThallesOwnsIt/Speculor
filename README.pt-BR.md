<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img src=".github/logo-light.png" alt="speculor" width="460">
  </picture>
</p>

<p align="center">
  <b>Corte as partes do kernel Linux que o seu servidor não usa. Ao vivo, sem reboot.</b><br>
  <i>patch when you can, speculor until then.</i>
</p>

<p align="center">
  <a href="https://speculor.pro/pt/">Site</a> •
  <a href="https://speculor.pro/pt/demo/">Demo ao vivo</a> •
  <a href="https://speculor.pro/pt/docs/">Documentação</a> •
  <a href="https://speculor.pro/pt/docs/install/">Instalar</a> •
  <a href="ARCHITECTURE.pt-BR.md">Arquitetura</a> •
  <a href="CONTRIBUTING.md#português">Contribuir</a> •
  <a href="SECURITY.md#português">Segurança</a><br>
  [<a href="README.md">English</a>]
</p>

<p align="center">
  <a href="https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml"><img src="https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml/badge.svg?branch=main" alt="ci"></a>
  <a href="https://github.com/ThallesOwnsIt/Speculor/releases/latest"><img src="https://img.shields.io/github/v/release/ThallesOwnsIt/Speculor?label=release" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="license"></a>
</p>

## O problema

Um servidor Linux vem com um kernel cheio de recursos que ele nunca usa: tipos de socket raros, user
namespaces, carga automática de módulos, protocolos antigos de terminal. Uma falha em qualquer um deles
pode ser alcançada por qualquer processo da máquina, e continua alcançável até o kernel ser atualizado e
a máquina reiniciar.

Falhas novas no kernel não param de aparecer, várias com exploit público (o Copy Fail,
CVE-2026-31431, é uma de 2026). Para empresas de hospedagem, SaaS e qualquer servidor que não pode
parar, o reboot espera a próxima janela de manutenção, e acompanhar cada falha divulgada é quase
impossível.

## A solução

O speculor aprende o que o seu servidor realmente usa do kernel e corta o resto, ao vivo. Cada corte é
um pequeno programa BPF num dos pontos de checagem de segurança do próprio kernel (hooks LSM): sem módulo
de kernel e sem reboot.

Ele não precisa conhecer uma falha para bloqueá-la. O que o servidor nunca usa já está cortado, tenha ou
não alguém achado um bug ali.

- **Aprendido, não adivinhado.** Primeiro ele observa e não nega nada. A política que ele propõe vem do
  que o servidor fez, e você revisa.
- **Ensaiado antes de aplicado.** A política roda primeiro sem negar nada, para você ver o que quebraria
  antes de qualquer coisa quebrar.
- **Provado.** Cada checagem se testa ao ligar e de novo a cada 5 minutos. Uma checagem que não pega a
  chamada de teste não conta como funcionando.
- **Explicado.** Cada negação diz o que foi cortado, qual programa pediu e como liberar.
- **Escudos.** Quando uma falha cai em código que o servidor usa, um escudo assinado corta o caminho
  estreito até ela, até o kernel ter a correção, também sem reboot.

O speculor não corrige o kernel, e nada pode prometer proteção contra toda falha desconhecida. Ele
diminui o que um atacante alcança. Continue atualizando o seu kernel.

## Veja funcionando

**[speculor.pro/pt/demo](https://speculor.pro/pt/demo/)** é um servidor Ubuntu de verdade rodando o
speculor. Cada botão faz o kernel dele responder a uma tentativa fixa num caminho cortado, ao lado de um
controle que tem que continuar funcionando. Sem login.

Como um corte aparece, para um usuário comum, num servidor onde ele está valendo:

```console
$ python3 -c 'import socket; socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET)'
PermissionError: [Errno 1] Operation not permitted
```

e a linha que o speculor escreve no journal no mesmo instante:

```
DENY  socket_create AF_ALG (38)  /usr/bin/python3.12 uid 996 (speculor-demo) pid 73288  [no allow rule]
```

Nesse servidor, o speculor aprendeu que 5 das 45 famílias de socket que o Linux define estão em uso
(unix, IPv4, IPv6 e netlink para todos; packet só para o Docker), e corta todas as outras.

Um exploit real contra um caminho cortado: o exploit público do CVE-2024-1086, uma falha no firewall do
kernel usada em ataques reais, parou na primeira chamada ao firewall, num kernel vulnerável com o
speculor rodando. Os logs, a política e o kernel estão publicados nas
[evidências](https://speculor.pro/pt/docs/evidence/).

## Como funciona

| Passo | O que acontece | Comando |
|---|---|---|
| Observar | Instalado, ele só observa: quais programas, serviços e usuários usam cada parte do kernel que ele poderia cortar | `sudo speculor status` |
| Propor | O que ele viu vira uma política candidata: o corte padrão deste host e uma regra de permissão para cada coisa que ele usa | `sudo speculor review` |
| Ensaiar | A política roda sem negar; o que ela negaria é registrado como `AUDIT` | `journalctl -u speculor -f` |
| Aplicar | A política nega: a chamada falha com `EPERM` e uma linha `DENY` diz o quê, quem e como liberar | `sudo systemctl restart speculor` |

Cada coisa que o servidor usa vira uma regra que nomeia o programa **e** o serviço ou usuário dele,
nunca o programa sozinho:

```toml
[[allow]]
hook = "socket_create"
family = 17                  # AF_PACKET
exe = "/usr/bin/dockerd"
unit = "docker.service"
```

Mais: [como funciona](https://speculor.pro/pt/docs/how-it-works/) · [arquitetura](ARCHITECTURE.pt-BR.md).

## Começo rápido

Ubuntu 22.04 ou mais novo, ou Debian 12 ou mais novo, em amd64, com um kernel que tenha BTF
(`ls /sys/kernel/btf/vmlinux`).

**1. Baixe, confira a assinatura, instale.** O `SHA256SUMS` do release é assinado com a chave SSH de
assinatura do mantenedor, a que o GitHub publica:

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

**2. Deixe aprender.** Logo depois da instalação ele só observa e não nega nada:

```sh
sudo speculor status          # mode: learning only; cada checagem e quando ela se testou
```

Deixe ele ver o servidor trabalhar: um reboot, uma atualização de pacotes, as tarefas de sempre.

**3. Escolha, ensaie, aplique.**

```sh
sudo speculor review                                              # o que ele viu, com caixas para liberar
journalctl -u speculor -f                                         # ensaio: linhas AUDIT
sudo sed -i 's/^SPECULOR_ARGS=.*/SPECULOR_ARGS=/' /etc/speculor/speculor.env
sudo systemctl restart speculor                                   # aplicando: linhas DENY
```

`sudo systemctl stop speculor` solta tudo na hora, e `sudo apt remove speculor` remove. O caminho
completo, e o que fazer quando algo quebra: [primeiros passos](https://speculor.pro/pt/docs/first-steps/).

**Teste antes numa VM descartável:** o guia [rode você mesmo](https://speculor.pro/pt/docs/run-it-yourself/)
passa por instalação, aprendizado, ensaio e aplicação em poucos minutos, e mostra o kernel dizendo não.

## Compilar a partir do código

Você precisa de Linux, do toolchain Rust fixado em `rust-toolchain.toml` (o rustup instala), clang,
libelf, zlib e pkg-config.

```sh
git clone https://github.com/ThallesOwnsIt/Speculor && cd Speculor
cargo test --workspace
cargo run -p speculor-agent -- posture            # relatório do que este host expõe (só leitura)
sudo ./target/debug/speculor posture --verify     # confere cada hook ao vivo (root)
scripts/install.sh                                # instala o serviço a partir da árvore (pede sudo)
```

O lab de BPF, os labs em VM nos kernels 5.15 a 7.3, e como mandar uma mudança:
[CONTRIBUTING.md](CONTRIBUTING.md#português).

## Organização do código

```
crates/speculor-bpf      o motor: programas BPF (C, CO-RE) e o carregador, regras de permissão, autotestes
crates/speculor-agent    o comando `speculor` e o serviço: aprendizado, política, review, status, escudos
crates/speculor-shield   o feed assinado dos escudos: papéis, assinaturas, verificação; `speculor-sign`
crates/speculor-core     peças compartilhadas
packaging                unidades systemd, scripts do .deb, a raiz de confiança dos escudos
scripts                  script de instalação, labs em VM, build e testes do pacote, assinatura de release
```

## Estado

Pré-alfa, [versão mais recente](https://github.com/ThallesOwnsIt/Speculor/releases/latest). Testado nos
kernels Linux 5.15, 6.1, 6.6, 6.12 e 7.3, e instalado pelo pacote no Ubuntu 22.04, no Ubuntu 24.04 e no
Debian 12. A cada push, o CI roda o teste de negação de cada checagem, como root, num kernel Ubuntu
real. O que funciona, e o teste por trás de cada parte: [estado](https://speculor.pro/pt/docs/status/).

## Contribuir e segurança

Bugs, correções, sugestões e funcionalidades passam pelo GitHub: veja o
[CONTRIBUTING.md](CONTRIBUTING.md#português) ou a [página de contribuição](https://speculor.pro/pt/docs/contributing/).
As contribuições são aceitas sob a [CLA](CLA.md#tradução-para-o-português).

Problemas de segurança no speculor vão para **security@speculor.pro**, nunca para uma issue pública
([SECURITY.md](SECURITY.md#português)).

## Licença

O speculor é software livre sob a GNU Affero General Public License, versão 3 apenas (AGPL-3.0-only):
veja o [LICENSE](LICENSE). Copyright (c) 2026 Thalles Luan. Para usá-lo em software proprietário sem as
obrigações da AGPL, escreva para licensing@speculor.pro.

Os programas BPF que rodam dentro do kernel (`crates/speculor-bpf/src/bpf/`) têm licença dupla GPL-2.0 ou
BSD-2-Clause, como o kernel exige de programas BPF que usam os helpers exclusivos da GPL. O `vmlinux.h` é
gerado a partir das informações de tipo do próprio kernel.
