#!/usr/bin/env bash
# Shields end to end (ADR 0010, D25, D26), as root inside a virtme-ng VM,
# with bundles signed by a development root (never shipped): import; a
# shield for a kernel that is already fixed stays off; one that proves
# itself in audit enforces by itself; one that would have denied something
# is held until the operator enforces it; disabled locally; withdrawn by
# the feed; rollback and tampering refused; a stale feed keeps the shields
# in force and says so; what a shield does survives a restart.
#
# Usage:
#   scripts/vm-shield.sh            # the host kernel
#   scripts/vm-shield.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  sign="$repo/target/debug/speculor-sign"
  app_src="$repo/target/debug/examples/allowlist"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-shield; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  chmod 0755 me
  cp "$app_src" me/app; cp "$app_src" me/other
  nobody="setpriv --reuid=65534 --regid=65534 --clear-groups"
  ctl="$w/ctl.sock"
  fails=0
  expect() { # allow: created; deny: EPERM; pass: anything but EPERM (the family may be missing)
    local want=$1; shift
    "$@" >/dev/null 2>&1; local code=$?
    case "$want:$code" in
      allow:0|deny:1|pass:0|pass:2) echo "  PASS  $want: $*" ;;
      *) echo "  FAIL  $want: $* (exit $code)"; fails=$((fails+1)) ;;
    esac
  }
  check() {
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi
  }
  status() { "$speculor" status --control "$ctl"; }
  import() { "$speculor" shield import "$1" --store "$w/store" --anchor "$w/root.1.json" --control "$ctl"; }

  echo "== kernel $(uname -r): a development root and three shields"
  for k in root shields ts; do "$sign" keygen "$k.key" >/dev/null; done
  "$sign" root --out root.1.json --version 1 --root-key root.key.pub --shields-key shields.key.pub \
    --timestamp-key ts.key.pub --sign root.key >/dev/null
  branch=$(uname -r | grep -oE '^[0-9]+\.[0-9]+')
  mkdir src
  shield() { # id family fixed audit_hours
    cat > "src/$1" <<EOF
id = "$1"
kind = "flaw"
title = "lab shield $1"
threat = ["lab"]
severity = "disclosed"
expires = "$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"

[applies]
kernel = [ { upstream = true, fixed = ["$3"] } ]

[cut]
socket_families = [$2]

[rollout]
audit_hours = $4
EOF
  }
  shield lab-alg 38 "$branch.9999" 0.005      # affected; nothing will use AF_ALG while it audits
  shield lab-tipc 30 "$branch.9999" 0.005     # affected; something will use AF_TIPC while it audits
  shield lab-fixed 21 "$branch.0" 0.005       # this kernel is already fixed
  mkdir bundle
  "$sign" feed --bundle bundle --version 1 --shields src --sign shields.key >/dev/null
  "$sign" timestamp --bundle bundle --version 1 --sign ts.key
  cp -r bundle bundle-v1

  "$speculor" daemon --policy "$w/policy.toml" --learned "$w/learned.toml" --state "$w/state.json" \
    --control "$ctl" --canary-every 0 --shields-store "$w/store" --trust-anchor "$w/root.1.json" \
    > "$w/daemon.log" 2>&1 &
  sp=$!
  for _ in $(seq 1 200); do grep -q 'speculor: learning only' "$w/daemon.log" && break; sleep 0.25; done
  import bundle > import1.txt 2>&1; sed 's/^/  | /' import1.txt
  check "imported, and the daemon reloaded" bash -c "grep -q 'imported feed 1: 3 active' import1.txt && grep -q 'daemon reloaded' import1.txt"
  status > s1.txt; sed -n '/^shields:/,$p' s1.txt | sed 's/^/  | /'
  check "a shield for this kernel starts in audit" grep -q 'lab-alg  *audit' s1.txt
  check "a shield for a fixed kernel stays off, and says why" bash -c "grep -A1 'lab-fixed' s1.txt | grep -q 'retired: .* has the fix'"
  echo "== while in audit, something uses AF_TIPC"
  $nobody me/app --child-socket 30 >/dev/null 2>&1
  sleep 0.7
  check "the would-be denial is reported, with the shield" grep -q 'AUDIT socket_create AF_TIPC (30)  '"$w"'/me/app .*shield lab-tipc (audit)' "$w/daemon.log"
  echo "== after the audit time (18 s)"
  sleep 22
  status > s2.txt; sed -n '/^shields:/,$p' s2.txt | sed 's/^/  | /'
  check "nothing would have broken: lab-alg enforces by itself" grep -q 'lab-alg  *enforcing' s2.txt
  check "something would have: lab-tipc is held, naming the program" bash -c "grep -q 'lab-tipc  *held in audit' s2.txt && grep -A1 'lab-tipc' s2.txt | grep -q '$w/me/app'"
  check "the change is logged" grep -q 'shield lab-alg: enforcing' "$w/daemon.log"
  expect deny $nobody me/other --child-alg
  sleep 0.5
  check "the denial names the shield" grep -q 'DENY  socket_create AF_ALG (38)  '"$w"'/me/other .*shield lab-alg (enforcing)' "$w/daemon.log"
  check "the hint says how to disable it" grep -q 'hint: .*me/other was denied by shield lab-alg.*disabled = \["lab-alg"\]' "$w/daemon.log"
  expect pass $nobody me/app --child-socket 30

  echo "== the operator enforces the held shield, then disables one"
  printf '[shields]\nenforce = ["lab-tipc"]\n' > policy.toml
  "$speculor" ctl reload --control "$ctl" >/dev/null
  expect deny $nobody me/app --child-socket 30
  printf '[shields]\nenforce = ["lab-tipc"]\ndisabled = ["lab-alg"]\n' > policy.toml
  "$speculor" ctl reload --control "$ctl" >/dev/null
  expect allow $nobody me/other --child-alg
  printf '[shields]\nenforce = ["lab-tipc"]\n' > policy.toml
  "$speculor" ctl reload --control "$ctl" >/dev/null
  expect deny $nobody me/other --child-alg

  echo "== the feed withdraws lab-alg"
  "$sign" feed --bundle bundle --version 2 --shields src --withdraw 'lab-alg=broke the lab' --sign shields.key >/dev/null
  "$sign" timestamp --bundle bundle --version 2 --sign ts.key
  import bundle > import2.txt 2>&1
  check "imported feed 2 with the withdrawal" grep -q 'imported feed 2: 2 active.*1 withdrawn (lab-alg)' import2.txt
  expect allow $nobody me/other --child-alg
  check "status lists it as withdrawn, with the reason" bash -c "'$speculor' status --control '$ctl' | grep -q 'lab-alg  *withdrawn  *broke the lab'"

  echo "== refused: an older bundle, a tampered one"
  import bundle-v1 > imp-old.txt 2>&1
  check "rollback to feed 1 is refused" grep -q 'refused, nothing changed: .*rollback' imp-old.txt
  expect allow $nobody me/other --child-alg
  cp -r bundle bundle-bad; echo 'socket_families = [1]' >> bundle-bad/shields/lab-tipc
  import bundle-bad > imp-bad.txt 2>&1
  check "a tampered shield is refused" grep -q 'refused, nothing changed: .*hash' imp-bad.txt
  expect deny $nobody me/app --child-socket 30

  echo "== a feed that goes stale keeps the shields in force"
  "$sign" feed --bundle bundle --version 3 --shields src --withdraw 'lab-alg=broke the lab' --sign shields.key >/dev/null
  "$sign" timestamp --bundle bundle --version 3 --sign ts.key --expires "$(date -u -d '+12 sec' +%Y-%m-%dT%H:%M:%SZ)"
  import bundle > imp3.txt 2>&1
  check "imported feed 3" grep -q 'imported feed 3' imp3.txt
  sleep 14
  "$speculor" ctl reload --control "$ctl" >/dev/null
  expect deny $nobody me/app --child-socket 30
  check "status says the feed is stale and degraded" bash -c "'$speculor' status --control '$ctl' | grep -q 'shield feed stale: timestamp expired'"
  import bundle > imp-stale.txt 2>&1
  check "a new import with an expired timestamp is refused" grep -q 'refused, nothing changed: timestamp expired' imp-stale.txt

  echo "== what each shield does survives a restart"
  kill -TERM "$sp"; wait "$sp"
  "$speculor" daemon --policy "$w/policy.toml" --learned "$w/learned.toml" --state "$w/state.json" \
    --control "$ctl" --canary-every 0 --shields-store "$w/store" --trust-anchor "$w/root.1.json" \
    > "$w/daemon2.log" 2>&1 &
  sp=$!
  for _ in $(seq 1 200); do grep -q 'speculor: learning only' "$w/daemon2.log" && break; sleep 0.25; done
  expect deny $nobody me/app --child-socket 30
  expect allow $nobody me/other --child-alg
  kill -TERM "$sp"; wait "$sp"

  echo "== narrow cut plus fallback, with an allow hint (the Copy Fail shape, D29)"
  rmmod algif_aead 2>/dev/null || true
  if grep -q '^algif_aead ' /proc/modules || grep -q '/algif_aead.ko' "/lib/modules/$(uname -r)/modules.builtin" 2>/dev/null; then
    echo "  SKIP  algif_aead is built into this kernel: the fallback is always on here"
  else
    mkdir src2
    cat > src2/lab-aead <<EOF
id = "lab-aead"
kind = "flaw"
title = "lab: AEAD over AF_ALG"
threat = ["lab"]
severity = "exploited"
expires = "$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"

[applies]
kernel = [ { upstream = true, fixed = ["$branch.9999"] } ]

[cut]
blocked_modules = ["algif_aead"]

[fallback]
when_loaded = ["algif_aead"]
socket_families = [38]

[[allow_hint]]
name = "app"
euid = 65534
exe = ["$w/me/app", "/nonexistent/app"]

[rollout]
audit_hours = 0
EOF
    mkdir bundle2
    "$sign" feed --bundle bundle2 --version 1 --shields src2 --sign shields.key >/dev/null
    "$sign" timestamp --bundle bundle2 --version 1 --sign ts.key
    modprobe algif_aead && echo "  ok    algif_aead loaded before the shield arrives"
    "$speculor" daemon --policy "$w/none.toml" --learned "$w/learned2.toml" --state "$w/state2.json" \
      --control "$ctl" --canary-every 0 --shields-store "$w/store2" --trust-anchor "$w/root.1.json" \
      > "$w/daemon3.log" 2>&1 &
    sp=$!
    for _ in $(seq 1 200); do grep -q 'speculor: learning only' "$w/daemon3.log" && break; sleep 0.25; done
    # Another host's store: this bundle starts its own feed chain.
    "$speculor" shield import bundle2 --store "$w/store2" --anchor "$w/root.1.json" --control "$ctl" > imp4.txt 2>&1
    check "imported the AEAD shield" grep -q 'imported feed 1: 1 active (lab-aead)' imp4.txt
    status > s4.txt; sed -n '/^shields:/,$p' s4.txt | sed 's/^/  | /'
    check "already loaded: the fallback joins (logged)" grep -q 'algif_aead is already in the kernel, so its narrow cut cannot work here' "$w/daemon3.log"
    check "the hint became a rule, logged with how to refuse it" grep -q 'shield lab-aead: allowing app ('"$w"'/me/app, uid 65534) for socket_create AF_ALG (38).*refuse_hints = \["lab-aead:app"\]' "$w/daemon3.log"
    expect deny  $nobody me/other --child-alg
    expect allow $nobody me/app --child-alg
    sleep 0.5
    check "the allowed line names the hint" grep -q 'ALLOW socket_create AF_ALG (38)  '"$w"'/me/app .*allowed by its hint for app' "$w/daemon3.log"
    rmmod algif_aead
    sleep 6
    check "unloaded: the fallback is no longer needed" grep -q 'shield lab-aead: its fallback cut is no longer needed' "$w/daemon3.log"
    expect allow $nobody me/other --child-alg
    check "and the narrow cut stops it from loading again" bash -c "! modprobe algif_aead 2>/dev/null && ! grep -q '^algif_aead ' /proc/modules"
    kill -TERM "$sp"; wait "$sp"
  fi

  echo "== a class shield brings a newer default cut to an older policy (D30)"
  # A policy learned before net-sched was a default.
  cat > old-policy.toml <<EOF
[cut]
userns_inside = ["netlink-netfilter", "netlink-xfrm", "xtables", "fs-host-only", "fs-cgroup", "fs-overlay"]
EOF
  mkdir src3 bundle3
  cat > src3/lab-class <<EOF
id = "lab-class"
kind = "class"
title = "lab: traffic control inside user namespaces"
rationale = "lab: the risk model's net/sched evidence"
expires = "$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"

[applies]
all = true

[cut]
userns_inside = ["net-sched"]

[rollout]
audit_hours = 0
EOF
  "$sign" feed --bundle bundle3 --version 1 --shields src3 --sign shields.key >/dev/null
  "$sign" timestamp --bundle bundle3 --version 1 --sign ts.key
  "$speculor" daemon --policy "$w/old-policy.toml" --learned "$w/learned3.toml" --state "$w/state3.json" \
    --control "$ctl" --canary-every 0 --shields-store "$w/store3" --trust-anchor "$w/root.1.json" \
    > "$w/daemon4.log" 2>&1 &
  sp=$!
  for _ in $(seq 1 200); do grep -q 'speculor: enforcing' "$w/daemon4.log" && break; sleep 0.25; done
  expect allow $nobody me/app --child-userns-tc
  "$speculor" shield import bundle3 --store "$w/store3" --anchor "$w/root.1.json" --control "$ctl" > imp5.txt 2>&1
  check "imported the class shield" grep -q 'imported feed 1: 1 active (lab-class)' imp5.txt
  sleep 1
  status > s5.txt; sed -n '/^shields:/,$p' s5.txt | sed 's/^/  | /'
  check "a class shield, for every kernel, enforcing" grep -q 'lab-class  *enforcing .*(class shield)' s5.txt
  check "not covered by the older policy" bash -c "! grep -q 'already covered' s5.txt"
  expect deny $nobody me/app --child-userns-tc
  sleep 0.5
  check "the denial names the class shield" grep -q 'DENY .*'"$w"'/me/app .*shield lab-class (enforcing)' "$w/daemon4.log"
  sed -i 's/"xtables", /"xtables", "net-sched", /' old-policy.toml
  "$speculor" ctl reload --control "$ctl" >/dev/null
  status > s6.txt
  check "a policy with the cut: status says it adds nothing here" bash -c "grep -A2 'lab-class' s6.txt | grep -q 'already covered by this host.s policy'"
  expect deny $nobody me/app --child-userns-tc
  kill -TERM "$sp"; wait "$sp"

  echo "== daemon log (shield lines)"
  grep -E 'shield' "$w/daemon.log" | head -20 | sed 's/^/  | /'
  echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-agent --bin speculor
cargo build -q -p speculor-shield --bin speculor-sign
cargo build -q -p speculor-bpf --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-shield.sh --in-guest"
