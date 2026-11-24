#!/usr/bin/env bash
# Learning mode end to end, as root inside a virtme-ng VM: learn while test
# programs use rare sockets, user namespaces and module autoload; then
# enforce the learned policy and check what it allows and denies.
#
# Usage:
#   scripts/vm-learn.sh            # the host kernel
#   scripts/vm-learn.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  enforce="$repo/target/debug/examples/enforce"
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
  in_svc "$w/me/app" --child-alg           # what + where
  $nobody "$w/mt/app" --child-alg          # tmpfs: coarse, disabled
  $nobody "$w/me/app" --child-socket 19    # AF_ECONET + module net-pf-19
  # ADR 0005, origin H: an unprivileged AF_ALG bind to a template that is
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
  echo "== origin checks (ADR 0005)"
  grep -q 'through ' "$w/learn.txt" && echo "  PASS  call chains captured" || echo "  FAIL  call chains captured"
  if [[ -n "$alg" ]]; then
    grep -q 'kernel thread running cryptomgr_probe' "$w/learn.txt" \
      && echo "  PASS  handoff request seen from cryptomgr_probe" \
      || echo "  FAIL  handoff request seen from cryptomgr_probe"
  fi
  grep -q 'holds CAP_SYS_MODULE' "$w/learned.toml" \
    && echo "  PASS  privileged requester recognised" || echo "  FAIL  privileged requester recognised"
  echo "== policy check"; "$speculor" policy check "$w/learned.toml"; echo "(exit $?)"

  echo "== enforce the learned policy"
  cases=(
    "allow:$nobody $w/me/app --child-alg"
    "deny:$w/me/app --child-alg"
    "allow:sh -c 'echo \$\$ > $svc/cgroup.procs && exec $w/me/app --child-alg'"
    "deny:$nobody $w/mt/app --child-alg"
    "deny:$nobody $w/me/other --child-alg"
  )
  if grep -q '"userns_create"' "$w/learned.toml"; then
    cases+=("allow:$nobody $w/me/app --child-userns" "deny:$nobody $w/me/other --child-userns")
  fi
  "$enforce" "$w/learned.toml" "${cases[@]}"
  rmdir "$svc" 2>/dev/null
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-agent --bin speculor --example enforce
cargo build -q -p speculor-bpf --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-learn.sh --in-guest"
