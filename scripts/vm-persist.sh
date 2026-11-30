#!/usr/bin/env bash
# Learning across reboots (`speculor learn --state`), as root in two
# virtme-ng boots that share a state file on the host (target/vm-persist):
# each boot sees something different, and the candidates written by the
# second boot must hold both.
#
# Usage:
#   scripts/vm-persist.sh            # the host kernel
#   scripts/vm-persist.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."
d="$(pwd)/target/vm-persist"

if [[ "${1:-}" == "--in-guest" ]]; then
  phase=$2
  speculor="$(pwd)/target/debug/speculor"
  app="$(pwd)/target/debug/examples/allowlist"
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  "$speculor" learn --duration 30 --state "$d/state.json" --out "$d/learned.toml" \
    > "$d/learn-$phase.txt" 2> "$d/learn-$phase.err" &
  l=$!
  for _ in $(seq 1 160); do grep -q 'auditing now' "$d/learn-$phase.err" 2>/dev/null && break; sleep 0.25; done
  case $phase in
    1) "$app" --child-socket 19 ;;    # AF_ECONET, first boot only
    2) "$app" --child-socket 38 5 ;;  # AF_ALG, second boot only
  esac
  sleep 1; kill -INT "$l"; wait "$l"
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-agent --bin speculor
cargo build -q -p speculor-bpf --example allowlist
rm -rf "$d"; mkdir -p "$d"
args=(--force-9p --user root --memory 2G --rwdir="$d")
if [[ -n "$kernel" ]]; then args+=(--run "$kernel"); else args+=(--run); fi
for phase in 1 2; do
  vng "${args[@]}" --exec "scripts/vm-persist.sh --in-guest $phase" > "$d/vm-$phase.log" 2>&1 || true
done
set +e
fails=0
check() {
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi
}
echo "== learning across two boots"
check "the second boot continued the first" grep -q 'continuing the learning recorded in' "$d/learn-2.err"
check "header: two sessions over two boots" grep -q '^# observed in 2 sessions over 2 boots' "$d/learned.toml"
check "first boot's AF_ECONET kept" grep -q '^# ==== socket_create AF_ECONET (19)' "$d/learned.toml"
check "second boot's AF_ALG added" grep -q '^# ==== socket_create AF_ALG (38)' "$d/learned.toml"
check "state records both sessions and boots" python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); assert len(s["sessions"])==2 and len({x["boot_id"] for x in s["sessions"]})==2' "$d/state.json"
check "state and candidates are owner-only" test "$(stat -c %a "$d/state.json")$(stat -c %a "$d/learned.toml")" = 600600
check "summary counts the sessions" grep -q 'over 2 sessions and 2 boots' "$d/learn-2.txt"
echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
