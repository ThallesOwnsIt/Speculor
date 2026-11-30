[English](README.md) · Português

# speculor

**O speculor aprende o que o seu servidor Linux realmente usa do kernel e
corta o resto, ao vivo, sem reboot.**

*patch when you can, speculor until then.*

[![ci](https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ThallesOwnsIt/Speculor/actions/workflows/ci.yml)

- **Veja ao vivo:** [speculor.pro/pt/demo](https://speculor.pro/pt/demo/). Um
  servidor de verdade rodando o speculor: aperte um botão para tentar um
  caminho cortado e veja a resposta do kernel. Sem login.
- **Por que importa:** [speculor.pro/pt](https://speculor.pro/pt/#why)
- **Como funciona:** [speculor.pro/pt/#how](https://speculor.pro/pt/#how) ·
  [Arquitetura](ARCHITECTURE.pt-BR.md)
- **Instalar** (Ubuntu 22.04+, Debian 12+, amd64):
  [speculor.pro/pt/docs/install](https://speculor.pro/pt/docs/install/)
- **Rode você mesmo, numa VM:**
  [speculor.pro/pt/docs/run-it-yourself](https://speculor.pro/pt/docs/run-it-yourself/)
- **Documentação:** [speculor.pro/pt/docs](https://speculor.pro/pt/docs/)
- **Vídeo (3 min):** [speculor.pro/pt/#video](https://speculor.pro/pt/#video)

Estado: pré-alfa, [versão mais recente](https://github.com/ThallesOwnsIt/Speculor/releases/latest).
O que funciona, e o teste por trás de cada parte:
[speculor.pro/pt/docs/status](https://speculor.pro/pt/docs/status/).

O speculor não corrige o kernel, e nada pode prometer proteção contra toda
falha desconhecida. Ele diminui o que um atacante alcança. Continue
atualizando o seu kernel.

## Contribuir e segurança

Bugs, correções e sugestões: [CONTRIBUTING.md](CONTRIBUTING.md#português). As
contribuições são aceitas sob a [CLA](CLA.md#tradução-para-o-português).

Problemas de segurança no speculor: **security@speculor.pro**, nunca em issue
pública ([SECURITY.md](SECURITY.md#português)).

## Licença

O speculor é software livre sob a GNU Affero General Public License, versão 3
apenas (AGPL-3.0-only): veja o [LICENSE](LICENSE). Copyright (c) 2026 Thalles
Luan. Para usá-lo em software proprietário sem as obrigações da AGPL, escreva
para licensing@speculor.pro.

Os programas BPF que rodam dentro do kernel (`crates/speculor-bpf/src/bpf/`)
têm licença dupla GPL-2.0 ou BSD-2-Clause, como o kernel exige de programas BPF
que usam os helpers exclusivos da GPL. O `vmlinux.h` é gerado a partir das
informações de tipo do próprio kernel.
