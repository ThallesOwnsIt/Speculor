#!/usr/bin/env bash
# The daemon (D23, D24), as root inside a virtme-ng VM: learning only
# without a policy; the control socket (status, ctl, root only); reloading
# a policy, which then cuts while learning goes on (denials never become
# candidates); relax and restore; structured entries for the journal and
# JSON lines; the periodic self-test, and a failing one: degraded and up
# when run by hand, exit 3 and a gapless restart under (a stand-in for)
# systemd.
#
# Usage:
#   scripts/vm-daemon.sh            # the host kernel
#   scripts/vm-daemon.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  app_src="$repo/target/debug/examples/allowlist"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-daemon; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  chmod 0755 me
  cp "$app_src" me/app; cp "$app_src" me/other
  nobody="setpriv --reuid=65534 --regid=65534 --clear-groups"
  ctl="$w/ctl.sock"
  fails=0
  expect() {
    local want=$1; shift
    "$@" >/dev/null 2>&1; local code=$?
    case "$want:$code" in
      allow:0|deny:1) echo "  PASS  $want: $*" ;;
      *) echo "  FAIL  $want: $* (exit $code)"; fails=$((fails+1)) ;;
    esac
  }
  check() {
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi
  }
  wait_for() { # file pattern
    for _ in $(seq 1 200); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.25; done; return 1
  }
  daemon() { # log, then daemon arguments
    local log=$1; shift
    "$speculor" daemon --policy "$w/policy.toml" --learned "$w/learned.toml" \
      --state "$w/state.json" --control "$ctl" "$@" > "$log" 2>&1 &
  }
  log="$w/daemon.log"

  echo "== kernel $(uname -r): learning only (no policy file)"
  daemon "$log" --canary-every 3
  sp=$!
  wait_for "$log" 'speculor: learning only: no policy at' \
    || { echo "  FAIL  daemon did not start"; cat "$log"; exit 1; }
  "$speculor" status --control "$ctl" > "$w/status1.txt" 2>&1
  sed 's/^/  | /' "$w/status1.txt"
  check "status: learning only, no policy file" grep -q 'mode: learning only' "$w/status1.txt"
  check "status: health ok, hooks proved" bash -c "grep -q 'health: ok' '$w/status1.txt' && grep -q 'socket_create .* ok' '$w/status1.txt'"
  check "status --json is JSON" bash -c "'$speculor' status --json --control '$ctl' | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d[\"mode\"]==\"learning only\"'"
  expect allow $nobody me/app --child-alg
  sleep 0.5
  check "learning audits quietly: no decision line" bash -c "! grep -q 'AUDIT  socket_create AF_ALG' '$log'"
  check "ctl snapshot writes what was learned" bash -c "'$speculor' ctl snapshot --control '$ctl' | grep -q 'wrote $w/learned.toml'"
  check "the program that used AF_ALG is a candidate" grep -q "exe = \"$w/me/app\"" "$w/learned.toml"
  check "the socket is root's only (0600)" test "$(stat -c %a "$ctl")" = 600
  check "a user cannot connect" bash -c "! $nobody '$speculor' status --control '$ctl' 2>&1 | grep -q mode; $nobody '$speculor' status --control '$ctl' 2>&1 | grep -q 'permission denied'"
  chmod 0666 "$ctl"
  check "a user who can connect is refused by credentials" bash -c "$nobody '$speculor' ctl reload --control '$ctl' 2>&1 | grep -q 'only root may control speculor'"
  chmod 0600 "$ctl"
  first=$("$speculor" status --json --control "$ctl" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hooks"][0]["last_canary"])')
  sleep 4
  second=$("$speculor" status --json --control "$ctl" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hooks"][0]["last_canary"])')
  check "the periodic self-test ran again ($first -> $second)" test "$first" != "$second"
  check "ctl canary proves every hook now" bash -c "'$speculor' ctl canary --control '$ctl' | grep -q 'hooks proved themselves'"

  echo "== a policy appears: reload, cut, and learning goes on"
  cat > "$w/policy.toml" <<EOF
[cut]
socket_families = [38]
userns = true

[[allow]]
hook = "socket_create"
family = 38
exe = "$w/me/app"
euid = 65534
EOF
  check "ctl reload applies it" bash -c "'$speculor' ctl reload --control '$ctl' | grep -q 'policy reloaded: 1 allow rules'"
  expect deny  $nobody me/other --child-alg
  expect allow $nobody me/app --child-alg
  $nobody me/app --child-socket 30 >/dev/null 2>&1
  sleep 0.7
  check "the denial is reported" grep -q 'DENY  socket_create AF_ALG (38)  '"$w"'/me/other' "$log"
  check "what the policy does not cut is still not reported" bash -c "! grep -q 'socket_create AF_TIPC' '$log'"
  "$speculor" ctl snapshot --control "$ctl" >/dev/null
  check "learning went on: AF_TIPC is a candidate now" grep -q '^family = 30' "$w/learned.toml"
  check "a denied program never becomes a candidate" bash -c "! grep -q 'me/other' '$w/learned.toml'"
  "$speculor" status --control "$ctl" > "$w/status2.txt" 2>&1
  check "status: enforcing, one rule, a denial counted" bash -c "grep -q 'mode: enforcing' '$w/status2.txt' && grep -q '1 allow rules' '$w/status2.txt' && grep -q 'decisions: [1-9][0-9]* denied' '$w/status2.txt'"
  if grep -q 'userns_create .* ok' "$w/status2.txt"; then
    echo "== relax and restore over the control socket"
    expect deny $nobody me/app --child-userns
    check "ctl relax" bash -c "'$speculor' ctl relax --control '$ctl' | grep -q 'creating user namespaces is no longer cut'"
    expect allow $nobody me/app --child-userns
    check "status says relaxed" bash -c "'$speculor' status --control '$ctl' | grep -q 'user namespace creation: relaxed'"
    check "ctl restore" bash -c "'$speculor' ctl restore --control '$ctl' | grep -q 'cut again'"
    expect deny $nobody me/app --child-userns
    check "a second restore says there is nothing to restore" bash -c "! '$speculor' ctl restore --control '$ctl' 2>&1 | grep -qv 'nothing to restore'"
  else
    echo "  (userns_create does not exist on this kernel: relax and restore skipped)"
  fi
  check "an unknown command is refused" bash -c "! '$speculor' ctl bogus --control '$ctl' 2>/dev/null"
  kill -TERM "$sp"; wait "$sp"; code=$?
  check "stops cleanly (exit $code), writing what was learned" test "$code" = 0
  check "the control socket is gone" test ! -e "$ctl"
  check "learning state kept for the next start" test -s "$w/state.json"

  echo "== journal entries with fields (a stand-in for journald)"
  cat > "$w/journald.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sys.argv[1])
with open(sys.argv[2], "ab", buffering=0) as f:
    while True:
        data = s.recv(65536)
        f.write(data + b"\n----\n")
PY
  python3 -I "$w/journald.py" "$w/journal.sock" "$w/journal.txt" &
  jp=$!
  sleep 0.3
  jlog="$w/journal-stdout.log"; : > "$jlog"
  export SPECULOR_JOURNAL_SOCKET="$w/journal.sock"
  export JOURNAL_STREAM="$(stat -c '%d:%i' "$jlog")"
  daemon "$jlog" --canary-every 0
  sp=$!
  unset SPECULOR_JOURNAL_SOCKET JOURNAL_STREAM
  for _ in $(seq 1 200); do grep -aq 'speculor: enforcing' "$w/journal.txt" 2>/dev/null && break; sleep 0.25; done
  expect deny $nobody me/other --child-alg
  sleep 0.7
  kill -TERM "$sp"; wait "$sp"
  kill "$jp" 2>/dev/null; wait "$jp" 2>/dev/null
  # Multi-line values are length-prefixed binary: read the file as text anyway.
  check "the denial reached the journal with its fields" bash -c "grep -aq 'SPECULOR_VERDICT=DENY' '$w/journal.txt' && grep -aq 'SPECULOR_HOOK=socket_create' '$w/journal.txt' && grep -aq 'SPECULOR_PROGRAM=$w/me/other' '$w/journal.txt' && grep -aq 'SPECULOR_UID=65534' '$w/journal.txt'"
  check "as a warning, under the speculor identifier" bash -c "grep -a -B3 -A8 'SPECULOR_VERDICT=DENY' '$w/journal.txt' | grep -aq 'PRIORITY=4' && grep -aq 'SYSLOG_IDENTIFIER=speculor' '$w/journal.txt'"
  check "and not twice on stdout" bash -c "! grep -q 'DENY  socket_create' '$jlog'"

  echo "== JSON lines"
  daemon "$w/json.log" --canary-every 0 --log-format json
  sp=$!
  wait_for "$w/json.log" 'speculor: enforcing'
  expect deny $nobody me/other --child-alg
  sleep 0.7
  kill -TERM "$sp"; wait "$sp"
  check "a denial is one JSON object with its fields" python3 -I -c "
import json, sys
found = False
for line in open('$w/json.log'):
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if d.get('verdict') == 'DENY' and d.get('hook') == 'socket_create' and d.get('uid') == 65534:
        found = True
sys.exit(0 if found else 1)"

  echo "== a hook stops proving itself, run by hand: degraded, still up"
  SPECULOR_TEST_CANARY_FAIL=socket_create daemon "$w/sabotage.log" --canary-every 2
  sp=$!
  wait_for "$w/sabotage.log" 'CANARY FAILED: socket_create'
  check "it says so, loudly" grep -q 'CANARY FAILED: socket_create at T1b\?.* stopped proving it works' "$w/sabotage.log"
  check "not under systemd: it stays up" kill -0 "$sp"
  check "status says degraded" bash -c "'$speculor' status --control '$ctl' | grep -q 'health: DEGRADED'"
  expect deny $nobody me/other --child-alg
  kill -TERM "$sp"; wait "$sp"

  echo "== under (a stand-in for) systemd: exit 3, the cut holds, the restart takes over"
  printf '[cut]\nsocket_families = [38]\n' > "$w/policy.toml"
  FAKE_SYSTEMD_SCENARIO=canary python3 -I "$repo/scripts/fake-systemd.py" "$speculor" "$w/policy.toml" \
    $nobody "$w/me/other" --child-alg | tee "$w/fake.txt"
  check "the systemd scenario passed" grep -q 'Summary: all checks passed' "$w/fake.txt"

  echo "== daemon log (excerpt)"
  sed 's/^/  | /' "$log" | head -30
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
exec vng "${args[@]}" --exec "scripts/vm-daemon.sh --in-guest"
