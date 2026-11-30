#!/usr/bin/env bash
# Learning mode end to end, as root inside a virtme-ng VM: learn while test
# programs use rare sockets, user namespaces and module autoload; rehearse
# the learned policy with `speculor enforce --observe`; enforce it with
# `speculor enforce` on every process and check what it allows and denies,
# including a planted modprobe_path.
#
# Usage:
#   scripts/vm-learn.sh            # the host kernel
#   scripts/vm-learn.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  app_src="$repo/target/debug/examples/allowlist"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-learn; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  mkdir mt && mount -t tmpfs none mt
  chmod 0755 me mt
  cp "$app_src" me/app; cp "$app_src" me/other; cp "$app_src" mt/app
  svc=/sys/fs/cgroup/system.slice/learn-test.service
  mkdir -p "$svc"
  nobody="setpriv --reuid=65534 --regid=65534 --clear-groups"
  in_svc() { sh -c "echo \$\$ > $svc/cgroup.procs && exec $*"; }

  "$speculor" learn --duration 25 --out "$w/learned.toml" > "$w/learn.txt" 2> "$w/learn.err" &
  learner=$!
  for _ in $(seq 1 120); do grep -q 'auditing now' "$w/learn.err" 2>/dev/null && break; sleep 0.25; done
  cat "$w/learn.err"

  # Activity while learning.
  $nobody "$w/me/app" --child-alg          # what + who
  $nobody "$w/me/app" --child-userns       # what + who (6.1+)
  # nf_tables configuration inside a user namespace: learned with
  # its protocol, proposed disabled (the user could inject into the program).
  $nobody "$w/me/app" --child-userns-socket 16 3 12
  $nobody "$w/me/app" --child-userns-xtables      # x_tables, same cut (setsockopt)
  in_svc "$w/me/app" --child-alg           # what + where
  $nobody "$w/mt/app" --child-alg          # tmpfs: coarse, disabled
  $nobody "$w/me/app" --child-socket 19    # AF_ECONET + module net-pf-19
  # Handoff: an unprivileged AF_ALG bind to a template that is
  # not loaded makes a kernel thread (cryptomgr_probe) request the module.
  # Some kernels restrict which algorithms unprivileged binds may use, so
  # try templates until one binds.
  alg=""
  for t in "hctr2 skcipher hctr2(aes)" "ccm aead ccm(aes)" "gcm aead gcm(aes)" "lrw skcipher lrw(aes)" "xts skcipher xts(aes)" "pcbc skcipher pcbc(aes)"; do
    set -- $t
    f=$(modinfo -F filename "$1" 2>/dev/null)
    [[ -n "$f" && "$f" != "(builtin)" ]] && ! grep -q "^$1 " /proc/modules || continue
    if $nobody "$w/me/app" --child-alg-bind "$2" "$3" 2>/dev/null; then
      alg="$2 $3"; echo "AF_ALG bind as nobody: $alg (module $1 was not loaded)"; break
    fi
  done
  [[ -n "$alg" ]] || echo "no unprivileged AF_ALG bind loaded a template module; handoff case skipped"
  in_svc "$w/me/app" --child-socket 19     # privileged requester (root, CAP_SYS_MODULE)

  sleep 1
  kill -INT "$learner"; wait "$learner"
  echo "== learn summary"; cat "$w/learn.txt"
  echo "== candidates"; cat "$w/learned.toml"
  echo "== origin checks"
  grep -q 'through ' "$w/learn.txt" && echo "  PASS  call chains captured" || echo "  FAIL  call chains captured"
  if [[ -n "$alg" ]]; then
    grep -q 'kernel thread running cryptomgr_probe' "$w/learn.txt" \
      && echo "  PASS  handoff request seen from cryptomgr_probe" \
      || echo "  FAIL  handoff request seen from cryptomgr_probe"
  fi
  grep -q 'holds CAP_SYS_MODULE' "$w/learned.toml" \
    && echo "  PASS  privileged requester recognised" || echo "  FAIL  privileged requester recognised"
  echo "== policy check"; "$speculor" policy check "$w/learned.toml"; echo "(exit $?)"

  echo "== speculor enforce --observe (rehearsal: reports, denies nothing)"
  "$speculor" enforce --observe --policy "$w/learned.toml" --duration 6 > "$w/observe.log" 2>&1 &
  observer=$!
  for _ in $(seq 1 120); do grep -q 'speculor: observing' "$w/observe.log" 2>/dev/null && break; sleep 0.25; done
  $nobody "$w/me/other" --child-alg >/dev/null 2>&1; obs_code=$?
  wait "$observer"
  fails=0
  if [[ $obs_code == 0 ]] && grep -q 'AUDIT socket_create AF_ALG' "$w/observe.log" && grep -q ' 0 denied' "$w/observe.log"; then
    echo "  PASS  observe: unlearned AF_ALG reported, not denied"
  else
    echo "  FAIL  observe: unlearned AF_ALG reported, not denied (exit $obs_code)"; fails=$((fails+1))
  fi

  echo "== speculor enforce (the learned policy, every process)"
  "$speculor" enforce --policy "$w/learned.toml" > "$w/enforce.log" 2>&1 &
  enforcer=$!
  for _ in $(seq 1 120); do grep -q 'speculor: enforcing' "$w/enforce.log" 2>/dev/null && break; sleep 0.25; done
  expect() {
    local want=$1; shift
    "$@" >/dev/null 2>&1; local code=$?
    case "$want:$code" in
      allow:0|deny:1) echo "  PASS  $want: $*" ;;
      *) echo "  FAIL  $want: $* (exit $code)"; fails=$((fails+1)) ;;
    esac
  }
  expect allow $nobody "$w/me/app" --child-alg
  expect deny "$w/me/app" --child-alg
  expect allow in_svc "$w/me/app" --child-alg
  expect deny $nobody "$w/mt/app" --child-alg
  expect deny $nobody "$w/me/other" --child-alg
  # A user namespace was created while learning, so creating
  # them stays open, and nf_tables configuration is cut inside them.
  if grep -q '^userns = false' "$w/learned.toml" \
     && grep -q '^userns_inside = \["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-cgroup", "fs-overlay"\]' "$w/learned.toml"; then
    echo "  PASS  learned cut: creation open, netfilter cut inside user namespaces"
  else
    echo "  FAIL  learned cut: creation open, netfilter cut inside user namespaces"; fails=$((fails+1))
  fi
  if grep -q '^# protocol = 12' "$w/learned.toml"; then
    echo "  PASS  inside-namespace rule proposed with its protocol, written disabled"
  else
    echo "  FAIL  inside-namespace rule proposed with its protocol, written disabled"; fails=$((fails+1))
  fi
  expect allow $nobody "$w/me/other" --child-userns
  expect deny $nobody "$w/me/app" --child-userns-socket 16 3 12
  expect deny $nobody "$w/me/other" --child-userns-socket 16 3 12
  expect allow $nobody "$w/me/other" --child-userns-socket 16 3 0
  expect deny $nobody "$w/me/other" --child-userns-xtables
  # Module autoload by a program nobody learned. Rare families never get
  # that far (the socket cut denies them first), so use SCTP over IPv4: an
  # everyday family whose protocol module is autoloaded.
  sctp_free=no
  f=$(modinfo -F filename sctp 2>/dev/null)
  [[ -n "$f" && "$f" != "(builtin)" ]] && ! grep -q '^sctp ' /proc/modules && sctp_free=yes
  $nobody "$w/me/other" --child-socket 2 1 132 >/dev/null 2>&1
  # The modprobe_path overwrite: the kernel must not run the planted file.
  mkdir -p "$w/evil" && printf '#!/bin/sh\ntouch %s/evil/ran\n' "$w" > "$w/evil/x" \
    && chmod 0755 "$w/evil/x" && chown 65534:65534 "$w/evil/x"
  saved=$(cat /proc/sys/kernel/modprobe)
  echo "$w/evil/x" > /proc/sys/kernel/modprobe
  # The learned program in its service may open family 19, so the kernel
  # gets as far as requesting net-pf-19 and running the helper.
  in_svc "$w/me/app" --child-socket 19 >/dev/null 2>&1
  sleep 0.5
  echo "$saved" > /proc/sys/kernel/modprobe
  if [[ ! -e "$w/evil/ran" ]] && grep -q 'DENY  usermode-helper exec' "$w/enforce.log"; then
    echo "  PASS  planted modprobe_path never ran (kernel.modprobe restored to $saved)"
  else
    echo "  FAIL  planted modprobe_path never ran"; fails=$((fails+1))
  fi
  sleep 0.5
  kill -INT "$enforcer"; wait "$enforcer"
  # The learned policy cuts SCTP itself (socket_protocols), so an unlearned
  # program is stopped at the socket, before any module request; without
  # that cut the autoload matrix would stop the module request.
  if [[ $sctp_free != yes ]]; then
    echo "  SKIP  unlearned SCTP stopped (no unloaded sctp module)"
  elif { grep -q 'DENY  socket_create AF_INET/IPPROTO_SCTP (2/132)' "$w/enforce.log" \
         || grep -q 'DENY  kernel_module_request net-pf-2-proto-132.*unprivileged' "$w/enforce.log"; } \
       && ! grep -q '^sctp ' /proc/modules; then
    echo "  PASS  unlearned SCTP stopped, and its module never loaded"
  else
    echo "  FAIL  unlearned SCTP stopped, and its module never loaded"; fails=$((fails+1))
  fi
  grep -q 'speculor: detached' "$w/enforce.log" && echo "  PASS  detached on Ctrl-C" \
    || { echo "  FAIL  detached on Ctrl-C"; fails=$((fails+1)); }
  echo "== enforce log"
  sed 's/^/  | /' "$w/enforce.log" | tail -25
  echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
  rmdir "$svc" 2>/dev/null
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-agent --bin speculor
cargo build -q -p speculor-bpf --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-learn.sh --in-guest"
