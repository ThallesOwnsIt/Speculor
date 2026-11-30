# Security policy

[English](#english) · [Português](#português)

## English

### Reporting a vulnerability in speculor

Email **security@speculor.pro**. Do not open a public issue, pull request or
discussion for it. You can also use GitHub's private vulnerability reporting
("Report a vulnerability" in this repository's Security tab).

Please include:

- what you found and what an attacker gains from it;
- the steps or a proof of concept that reproduces it;
- the speculor version (`speculor --version`), the distribution and the kernel
  (`uname -r`);
- if the problem is on a host running the service, the file written by
  `sudo speculor report` (read it first: it names programs, services and users
  of that host).

### What counts

- A way past a cut: an operation the policy cuts that still succeeds, on a
  kernel and tier `speculor status` reports as working.
- A way to make a hook look working when it is not (defeating the self-test).
- Flaws in shield verification: accepting a feed, a shield or a root rotation
  that is not validly signed, rollback, or freeze.
- Privilege escalation or policy changes through the daemon, its control
  socket, its files, or the package scripts.
- An allow rule matching a program it should not (identity confusion).

A flaw in the Linux kernel itself goes to the kernel's security team
(security@kernel.org), not to us. If speculor's cuts block or mitigate it, we
are glad to hear about that too.

### What happens next

- We confirm receipt within **3 business days**.
- We give a first assessment within **10 business days**.
- We agree on a disclosure date with you. Our default is to publish the fix and
  an advisory within **90 days** of the report, sooner when a fix is ready.
- We credit you in the advisory unless you prefer not to be named.

There is no bug bounty. Speculor is maintained by one person; these times are
what can be promised and kept.

### Supported versions

Only the latest release receives security fixes.

## Português

### Como relatar uma vulnerabilidade no speculor

Mande um e-mail para **security@speculor.pro**. Não abra issue, pull request
ou discussão pública sobre isso. Você também pode usar o relato privado de
vulnerabilidade do GitHub ("Report a vulnerability", na aba Security deste
repositório).

Inclua, por favor:

- o que você encontrou e o que um atacante ganha com isso;
- os passos ou uma prova de conceito que reproduz o problema;
- a versão do speculor (`speculor --version`), a distribuição e o kernel
  (`uname -r`);
- se o problema for num host com o serviço rodando, o arquivo gerado por
  `sudo speculor report` (leia antes: ele cita programas, serviços e usuários
  desse host).

### O que conta

- Um jeito de passar por um corte: uma operação que a política corta e que
  mesmo assim funciona, num kernel e degrau que o `speculor status` informa
  como funcionando.
- Um jeito de fazer um hook parecer funcionando sem estar (driblar o
  autoteste).
- Falhas na verificação dos escudos: aceitar um feed, um escudo ou uma troca
  de raiz sem assinatura válida, retrocesso de versão ou congelamento.
- Escalada de privilégio ou mudança de política pelo daemon, pelo socket de
  controle, pelos arquivos dele ou pelos scripts do pacote.
- Uma regra de permissão alcançando um programa que não deveria (confusão de
  identidade).

Uma falha no próprio kernel Linux vai para a equipe de segurança do kernel
(security@kernel.org), não para nós. Se os cortes do speculor a bloqueiam ou
atenuam, também queremos saber.

### O que acontece depois

- Confirmamos o recebimento em até **3 dias úteis**.
- Damos uma primeira avaliação em até **10 dias úteis**.
- Combinamos com você a data de divulgação. O padrão é publicar a correção e
  um aviso em até **90 dias** a partir do relato, antes se a correção ficar
  pronta.
- Damos o crédito no aviso, a menos que você prefira não ser citado.

Não há programa de recompensa. O speculor é mantido por uma pessoa; esses
prazos são o que dá para prometer e cumprir.

### Versões com suporte

Só a versão mais recente recebe correções de segurança.
