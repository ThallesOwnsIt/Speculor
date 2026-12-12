# Arquitetura

> Como o speculor é construído: o que roda no kernel, o que roda no espaço de usuário, como uma decisão é tomada e como cada parte prova que funciona.

[English](ARCHITECTURE.md)

O speculor descobre quais partes do kernel um servidor usa e corta o resto.
Um corte é um programa BPF num hook de segurança do kernel (LSM: um ponto em que o kernel pergunta se uma operação é permitida) que devolve
"operação não permitida" para uma operação de que o servidor nunca precisou.
Nada no kernel é corrigido, nenhum módulo de kernel é carregado e não é
preciso reboot.

## Num desenho

```
       espaço de usuário                                        kernel
 ┌──────────────────────────────────────┐        ┌────────────────────────────────────┐
 │ serviço do speculor (systemd)        │        │ hooks de segurança do kernel (LSM) │
 │                                      │        │                                    │
 │  carga e autoteste  ── carrega ──────┼───────>│  programas BPF do speculor         │
 │  política e regras  ── regras ───────┼───────>│  mapas: cortes e regras            │
 │  aprendizado  <── eventos ───────────┼────────│  buffer de eventos                 │
 │  journal: uma linha por decisão      │        └────────────────────────────────────┘
 │  socket de controle (só root)        │
 │  verificação dos escudos             │        o systemd mantém os programas ligados
 └──────────────────────────────────────┘        enquanto o serviço reinicia (sem buraco)

 comandos: speculor status · review · ctl · report · posture · learn · enforce · policy check
```

## O ciclo

| Passo | O que acontece | Onde |
|---|---|---|
| Observar | O serviço registra quais programas, serviços e usuários usam cada superfície. Nada é negado | `speculor daemon` sem política, ou `speculor learn` |
| Propor | O que foi aprendido vira uma política candidata: o corte padrão deste host e regras de permissão para o que ele usa | `/var/lib/speculor/learned.toml`, `speculor review` |
| Ensaiar | A política roda sem negar: toda operação que ela negaria é registrada como `AUDIT` | `--observe` |
| Aplicar | A política nega: a operação falha com `EPERM` e uma linha `DENY` diz qual superfície, qual programa e como liberar | o serviço, ou `speculor enforce` |

O aprendizado continua enquanto a política está aplicada. O que a política
não corta segue sendo registrado; uma negação nunca vira candidata.

## Como uma decisão é tomada

1. Um processo faz uma chamada de sistema, por exemplo `socket(AF_ALG, …)`.
2. O kernel chega ao hook de segurança por trás dela
   (`security_socket_create`).
3. O programa de guarda lê os fatos de que precisa: a operação (família e
   protocolo do socket, nome do módulo, ioctl, sistema de arquivos…), quem
   pede (chave do executável, uid efetivo, cgroup) e se quem chama está
   dentro de um user namespace.
4. Ele confere se a operação está cortada. Se estiver, procura uma regra de
   permissão indexada por essa operação.
5. Veredito: permitido, ou `-EPERM`. Com `--observe`, nada é negado e a
   negação que aconteceria é registrada.
6. A primeira decisão de cada chave sobe para o espaço de usuário por um ring
   buffer. As repetições são contadas num mapa do kernel e informadas uma vez
   a cada 10 segundos, para que uma enxurrada não encha o log.
7. O daemon escreve a linha, nomeia a superfície e, na primeira negação de
   cada programa, acrescenta os comandos para desfazê-la:

```
DENY  socket_create AF_ALG (38)  /usr/bin/python3.14 uid 65534 (nobody) pid 306  [no allow rule]
```

As linhas de decisão nomeiam superfícies, nunca CVEs.

## Os hooks e o que cada um corta

| Hook | O que corta |
|---|---|
| `socket_create` | Famílias de socket raras e especializadas (cortar as do dia a dia, unix, inet, inet6 e netlink, está fora do escopo da versão atual); os transportes SCTP e DCCP dentro de IPv4/IPv6; configuração de netfilter e IPsec por netlink de dentro de um user namespace |
| `userns_create` | Criar user namespaces, onde o host não os usa |
| `kernel_module_request` | Um programa sem o privilégio de carregar módulos fazendo o kernel carregar um por ele |
| `kernel_read_file` | Carregar um módulo cujo arquivo não é de root dentro de `/lib/modules`, ou um que um escudo bloqueia |
| `bprm_check_security` | O usermode helper do kernel executar um arquivo que não é de root (a sobrescrita do `modprobe_path`) |
| `socket_setsockopt` | Opções do iptables (x_tables) numa rede de um user namespace; protocolos de camada superior do TCP (kTLS, ESP sobre TCP, SMC) para programas que não os usam |
| `fs_context_parse_param` | Montagens feitas de dentro de um user namespace: sistemas de arquivos que só o host monta, cgroup v1 e overlay onde não é usado |
| `netlink_send` | Configuração de controle de tráfego (qdiscs, classes, filtros, ações) numa rede de um user namespace |
| `file_ioctl` | Transformar um terminal num link de rede trocando a disciplina de linha dele (`TIOCSETD`: PPP, SLIP, HDLC e outras); também no hook de ioctl de 32 bits, onde o kernel tem um |
| `io_uring` | Criar um io_uring, menos para os programas com regra de permissão; antes do 6.15, a recusa é no inode anônimo do anel |

Os cortes dentro de user namespaces testam a rede a que o socket pertence,
não quem chama. Assim, um socket entregue para fora do namespace continua
pego. Root dentro de um namespace é pego; o firewall do próprio host não é
tocado.

Todos os programas de guarda ficam num único objeto BPF,
`crates/speculor-bpf/src/bpf/guard.bpf.c` (C, CO-RE: compilado uma vez, roda
em kernels diferentes daquele em que foi compilado).

## Degraus: T1 e T1b

Cada hook tem duas implementações, e as duas são BPF:

| Degrau | Mecanismo | Precisa de |
|---|---|---|
| T1 | Programa BPF LSM no hook | `bpf` na lista de LSMs ativos do kernel (incluir pode custar um reboot) |
| T1b | Programa `fmod_ret` na função `security_*` por trás do mesmo hook | Kernel 5.7+ com BTF e trampolins BPF; sem reboot |

**Ligar não prova nada.** Onde `bpf` não está na lista de LSMs ativos, um
programa T1 se liga sem erro e nunca roda. Por isso, depois de ligar, cada
hook executa uma operação canária inofensiva no próprio escopo e precisa ver
o próprio evento antes de contar como funcionando. O motor fica com o
primeiro degrau que passa, T1 antes de T1b. No Ubuntu 24.04, onde `bpf`
normalmente não está ativo, ele escolhe o T1b sozinho.

O autoteste se repete a cada 5 minutos. Um hook que deixa de se provar (um
live patch sobre uma função ligada, por exemplo) faz o serviço sair para o
systemd reiniciá-lo, enquanto o systemd mantém os programas antigos ligados.
Rodando à mão, ele continua no ar e se declara degradado. O
`speculor status` mostra cada hook, seu degrau e seu último autoteste.

## Quem uma regra de permissão alcança

Uma regra casa **o que** roda junto com **onde** (o cgroup de uma unidade
systemd) ou **quem** (um uid efetivo). Uma regra que nomeia só o executável
é recusada: qualquer um poderia iniciar esse executável e injetar código
nele.

- **O que** é a chave do executável: o dispositivo que o `stat` mostra, o
  inode e a geração do inode. No btrfs, o dispositivo é o do subvolume,
  porque números de inode se repetem entre subvolumes. Os valores do kernel e
  do espaço de usuário foram verificados iguais em ext4 e btrfs.
- As regras são escritas com caminhos e nomes de unidade em
  `/etc/speculor/policy.toml` e resolvidas em fatos do kernel. Só arquivos de
  root em diretórios de root são aceitos; cgroups delegados são recusados. O
  que não pode ser identificado (um programa em tmpfs, por exemplo) não casa
  com regra nenhuma.
- Um observador de diretórios resolve as regras de novo depois de
  atualizações de pacote e de reinícios de unidade. Um processo que ainda
  roda o arquivo antigo mantém sua regra até sair.

## Aprendizado

O aprendizado registra, para toda superfície que um corte poderia alcançar,
qual programa, serviço e usuário a usou, e propõe regras de permissão na
forma mais forte que os fatos sustentam. Regras grossas vêm desativadas.

User namespaces são tratados em duas camadas. Criá-los só é cortado se nada
criou um durante o aprendizado e nenhum processo vivia num deles no começo ou
no fim do aprendizado. O corte dentro dos namespaces (netfilter, IPsec,
controle de tráfego, montagens só do host) fica ligado nos dois casos. O
arquivo aprendido abre com avisos: o que a política quebraria e o que uma
janela curta de aprendizado não consegue ver. Com `--state`, o aprendizado
acumula entre reinícios e reboots; dentro do serviço, ele nunca para.

Criar um io_uring é cortado, com uma regra de permissão para cada programa
visto criando um. A exceção é quando algum programa tinha um anel aberto no
começo ou no fim do aprendizado sem ter sido visto criando um: um serviço
iniciado antes do aprendizado quebraria no próximo reinício. Um anel já aberto
continua funcionando.

## Carga automática de módulos: três autorizações

- **Pedido:** uma matriz por origem (processo de usuário com ou sem
  `CAP_SYS_MODULE`, thread do kernel pela função do kernel que ela executa,
  com as funções que agem a pedido de usuários nunca tratadas como internas) e
  por classe de módulo. Programas sem privilégio não conseguem fazer o kernel
  carregar módulo nenhum.
- **Carga:** uma porta de integridade (o arquivo do módulo e todos os
  diretórios acima dele são de root e ninguém mais escreve neles, dentro de
  `/lib/modules`), mais bloqueios de escudo por nome de módulo, inclusive
  módulos comprimidos.
- **Executor:** o usermode helper só executa arquivos de root.

## Continuidade

Como serviço, os programas são entregues ao armazenamento de descritores do
systemd (fd store). Um processo novo liga e prova os próprios programas antes
de os antigos serem soltos, então uma queda, um reinício ou uma atualização
não deixa buraco. `systemctl stop` e a remoção do pacote soltam tudo. Rodando
à mão, sair solta tudo. Nada fica fixado no sistema de arquivos do BPF, então
nada fica para trás.

## Escudos

Um escudo é uma atualização assinada dos cortes, enviada aos hosts. Ele usa
só o vocabulário da política; não consegue executar código.

- **Confiança**, em três papéis, no estilo TUF:
  - uma raiz offline diz quais chaves ocupam cada papel e só é trocada com as
    assinaturas da raiz antiga e da nova;
  - uma chave de escudos assina o feed, e cada versão cita o hash da
    anterior;
  - um carimbo de tempo online tem validade curta, para que um host preso
    num feed antigo perceba.

  Os envelopes são DSSE com Ed25519, verificados com rigor. As versões só
  crescem, então um retrocesso é recusado. Um feed vencido mantém os escudos
  em vigor e avisa.
- **Dois tipos:**
  - um *escudo de classe* (o padrão) atualiza os cortes de base, sem ligação
    com falha nenhuma;
  - um *escudo de falha* (a exceção) corta de forma estreita para uma falha
    divulgada que a base não cobre, vale só para os kernels afetados e se
    aposenta quando o kernel em execução tem a correção.
- **Num host:** um escudo chega em auditoria e passa a negar sozinho depois
  do tempo de auditoria, se nada fora das regras de permissão teria sido
  negado. Senão, ele fica retido e diz o que quebraria. Um timer busca o feed
  uma vez por dia.

## Mapa do código

```
crates/speculor-bpf      o motor
  src/bpf/guard.bpf.c      todos os programas de guarda, nos dois degraus
  src/guard.rs             carga, escolha de degrau, autotestes canários
  src/allowlist.rs         regras de permissão: caminhos e unidades resolvidos em fatos do kernel
  src/identity.rs          chaves de executável
  src/watch.rs             nova resolução depois de atualizações e reinícios
  src/ksyms.rs             nomes de funções do kernel para a origem de pedidos de módulo
crates/speculor-agent    o comando `speculor` e o daemon
  src/enforce.rs           aplicar uma política; o laço do daemon
  src/learn/               aprendizado e política candidata
  src/policy.rs            o arquivo de política
  src/review/              `speculor review`, a allowlist no terminal
  src/posture/             relatório de exposição do host, checagem de degrau ao vivo, modelo de risco
  src/control.rs           socket de controle (status, reload, relax, restore, snapshot)
  src/journal.rs           linhas de decisão (campos do journal, ou JSON)
  src/shield.rs, fetch.rs  escudos no host; busca do feed
  src/report.rs            `speculor report`
crates/speculor-shield   o feed assinado: papéis, DSSE, verificação; `speculor-sign`
crates/speculor-core     peças compartilhadas (config, spool, backoff, digests)
packaging                unidades systemd, scripts do .deb, a raiz de confiança
scripts                  labs em VM, build e testes do pacote, assinatura de release e de escudos
```

## Regras que o código mantém

- Um hook só conta como funcionando depois do autoteste, e de novo a cada 5
  minutos.
- Uma regra nunca nomeia só o executável.
- Nenhuma negação relaxa nada. Só root relaxa, pelo socket de controle.
- O aprendizado nunca transforma uma negação em candidata.
- Um arquivo de política que não é lido mantém a política atual em vigor.
- Parar solta tudo; nada fica fixado.
- As linhas de decisão nomeiam superfícies, não CVEs.

## Como é testado

- **A cada push (CI):**
  - formatação, lints (`clippy -D warnings`) e os testes de unidade;
  - `posture --verify` e o lab de BPF, como root, no kernel Ubuntu real do
    runner. O lab força cada hook em cada degrau e confere que ele passa no
    autoteste, audita, nega e respeita o escopo.
- **Labs em VM** (`scripts/vm-*.sh`) nos kernels upstream 5.15, 6.1, 6.6,
  6.12 e 7.3. Eles cobrem regras de permissão entre atualizações e reinícios,
  aprender → ensaiar → aplicar, os cortes de user namespace, a matriz de
  carga de módulos, o daemon, a continuidade, os escudos e o aprendizado
  entre reboots.
- **O pacote** é instalado, executado e removido nas imagens oficiais de
  nuvem do Ubuntu 22.04, do Ubuntu 24.04 e do Debian 12.

## Escopo

O speculor reduz a superfície de ataque do kernel ao que o servidor realmente
usa. Para falhas em código que o servidor usa, os escudos de falha cortam o
caminho estreito até o kernel ter a correção. O pacote é feito para amd64.
