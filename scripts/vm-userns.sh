#!/usr/bin/env bash
# P9 (ADR 0006), as root inside a virtme-ng VM: the cut on creating user
# namespaces, the operations cut inside them, and the operator's controls:
# SIGUSR1 (stop cutting creation, keep the operations inside cut), SIGUSR2
# (cut creation again), SIGHUP (reload; a file that does not parse leaves
# the current policy in force).
#
# Usage:
#   scripts/vm-userns.sh            # the host kernel
#   scripts/vm-userns.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  app_src="$repo/target/debug/examples/allowlist"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-userns; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  chmod 0755 me
  cp "$app_src" me/app; cp "$app_src" me/other
  nobody="setpriv --reuid=65534 --regid=65534 --clear-groups"
  fails=0
  # Child exit codes: 0 created, 1 denied (EPERM), 3 the user namespace
  # itself was refused, 2 anything else.
  expect() {
    local want=$1; shift
    "$@" >/dev/null 2>&1; local code=$?
    case "$want:$code" in
      allow:0|deny:1|refused:3) echo "  PASS  $want: $*" ;;
      *) echo "  FAIL  $want: $* (exit $code)"; fails=$((fails+1)) ;;
    esac
  }
  check() {
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi
  }
  log="$w/enforce.log"
  settle() { sleep 0.7; }

  echo "== kernel $(uname -r), before speculor"
  $nobody me/app --child-userns-socket 16 3 12 >/dev/null 2>&1
  if [[ $? != 0 ]]; then
    echo "  SKIP  this kernel does not let an unprivileged user create user and network"
    echo "        namespaces and a netfilter socket in them; nothing to cut here"
    exit 0
  fi
  echo "  ok    nobody can enter a user+network namespace and open NETLINK_NETFILTER"

  cat > "$w/policy.toml" <<EOF
[cut]
userns = true
userns_inside = ["netlink-netfilter"]
EOF
  "$speculor" enforce --policy "$w/policy.toml" > "$log" 2>&1 &
  sp=$!
  for _ in $(seq 1 160); do grep -q 'speculor: enforcing' "$log" 2>/dev/null && break; sleep 0.25; done
  grep -q 'speculor: enforcing' "$log" || { echo "  FAIL  enforce did not start"; cat "$log"; exit 1; }
  creation=yes
  grep -q 'cannot enforce user namespace creation' "$log" && creation=no

  if [[ $creation == yes ]]; then
    echo "== creation cut (userns = true)"
    check "banner tells how to relax at once" grep -q "kill -USR1 $sp (operations inside them stay cut)" "$log"
    expect deny $nobody me/app --child-userns
    expect refused $nobody me/app --child-userns-socket 16 3 12
    settle
    check "denial explains itself" grep -q 'DENY  userns_create .*creating user namespaces is cut, no allow rule' "$log"
    check "hint names the program and the command" grep -q "hint: $w/me/app needs a user namespace.*kill -USR1 $sp" "$log"

    echo "== SIGUSR1: stop cutting creation; inside stays cut"
    kill -USR1 "$sp"; settle
    check "relax is logged with what stays cut" grep -q 'SIGUSR1: creating user namespaces is no longer cut. Still cut inside them: AF_NETLINK/NETLINK_NETFILTER (16/12)' "$log"
  else
    echo "== creation cut: userns_create hook absent on this kernel (before 6.1); inside gate only"
  fi
  expect allow $nobody me/app --child-userns
  expect deny  $nobody me/app --child-userns-socket 16 3 12
  expect allow $nobody me/app --child-userns-socket 16 3 0
  expect deny  me/app --child-userns-socket 16 3 12
  expect allow me/app --child-socket 16 3 12
  expect allow $nobody me/app --child-socket 16 3 12
  settle
  check "inside denial explains itself" grep -q 'DENY  socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace .*cut inside user namespaces, no allow rule' "$log"
  check "inside hint says how to allow" grep -q "hint: $w/me/app asked for AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace.*userns_inside" "$log"
  check "hints are not repeated" test "$(grep -c "hint: $w/me/app asked for" "$log")" = 1

  if [[ $creation == yes ]]; then
    echo "== SIGUSR2: cut creation again"
    kill -USR2 "$sp"; settle
    check "restore is logged" grep -q 'SIGUSR2: creating user namespaces is cut again' "$log"
    expect deny $nobody me/app --child-userns
  fi

  echo "== SIGHUP: reload (creation open, one program allowed for netfilter only)"
  cat > "$w/policy.toml" <<EOF
[cut]
userns = false
userns_inside = ["netlink-netfilter", "netlink-xfrm"]

[[allow]]
hook = "socket_create"
family = 16
protocol = 12
exe = "$w/me/app"
euid = 65534
EOF
  kill -HUP "$sp"; settle
  check "reload is logged" grep -q 'policy reloaded: 1 allow rules' "$log"
  expect allow $nobody me/app --child-userns
  expect allow $nobody me/app --child-userns-socket 16 3 12
  expect deny  $nobody me/other --child-userns-socket 16 3 12
  expect deny  $nobody me/app --child-userns-socket 16 3 6
  settle
  check "allowed by the rule, and said so" grep -q 'ALLOW socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace  '"$w"'/me/app uid 65534.*allow rule' "$log"

  echo "== SIGHUP with a broken file: the current policy stays"
  echo 'this is [[ not toml' > "$w/policy.toml"
  kill -HUP "$sp"; settle
  check "bad reload is refused, and says so first" grep -q 'reload refused, the current policy stays in force. .*policy.toml: TOML parse error' "$log"
  expect allow $nobody me/app --child-userns-socket 16 3 12
  expect deny  $nobody me/other --child-userns-socket 16 3 12

  kill -INT "$sp"; wait "$sp"
  check "detached on Ctrl-C" grep -q 'speculor: detached' "$log"
  echo "== after detaching, nothing is left behind"
  expect allow $nobody me/other --child-userns-socket 16 3 12

  # learn: a session of a few seconds; $1 names the run, the rest runs during it.
  learn() {
    local name=$1; shift
    "$speculor" learn --duration 30 --out "$w/$name.toml" > "$w/$name.txt" 2> "$w/$name.err" &
    local l=$!
    for _ in $(seq 1 160); do grep -q 'auditing now' "$w/$name.err" 2>/dev/null && break; sleep 0.25; done
    "$@" >/dev/null 2>&1
    sleep 1; kill -INT "$l"; wait "$l"
  }
  if [[ $creation == yes ]]; then
    echo "== learn on a quiet host: creation cut, with the warning"
    learn quiet true
    check "quiet: userns = true" grep -q '^userns = true' "$w/quiet.toml"
    check "quiet: explicit warning in the file" grep -q 'WARNING: CREATING USER NAMESPACES WILL BE DENIED' "$w/quiet.toml"
    check "quiet: warning in the summary" grep -q 'CUTS creating them' "$w/quiet.txt"

    echo "== learn with a user namespace created before the session"
    $nobody unshare --user sleep 120 & sleeper=$!
    sleep 0.5
    learn before true
    kill "$sleeper" 2>/dev/null; wait "$sleeper" 2>/dev/null
    check "before: userns = false" grep -q '^userns = false' "$w/before.toml"
    check "before: the namespace and its program are listed" grep -q 'user:\[[0-9]*\]: /usr/bin/sleep (uid 65534' "$w/before.toml"
    check "before: no creation warning" bash -c "! grep -q 'WILL BE DENIED' '$w/before.toml'"
  fi

  echo "== learn with a program configuring netfilter inside a user namespace"
  learn breaks $nobody me/app --child-userns-socket 16 3 12
  check "breaks: warning in the file, before the policy" bash -c \
    "awk '/WILL BREAK THESE PROGRAMS/{w=NR} /^\[cut\]/{c=NR} END{exit !(w && c && w < c)}' '$w/breaks.toml'"
  check "breaks: the program is named" grep -q "  $w/me/app for uid 65534 (nobody): socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace" "$w/breaks.toml"
  check "breaks: its rule is written disabled" grep -q '^# protocol = 12' "$w/breaks.toml"
  check "breaks: warning in the summary" grep -q 'WILL BREAK THESE PROGRAMS' "$w/breaks.txt"
  echo "== learned file with the warnings (excerpt)"
  sed -n '/==== What/,/^\[cut\]/p' "$w/breaks.toml" | sed 's/^/  | /'
  echo "== enforce log"
  sed 's/^/  | /' "$log" | tail -40
  echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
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
exec vng "${args[@]}" --exec "scripts/vm-userns.sh --in-guest"
