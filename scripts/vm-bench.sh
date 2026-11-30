#!/usr/bin/env bash
# Cost of the guard's hooks on operations that pass, as root inside a
# virtme-ng VM: the same micro-benchmark without Speculor and with it
# enforcing the default cuts (examples/bench.rs). VM timings are noisy; the
# point is the order of magnitude of the difference.
#
# Usage:
#   scripts/vm-bench.sh            # the host kernel
#   scripts/vm-bench.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/release/speculor"
  bench="$repo/target/release/examples/bench"
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-bench; rm -rf "$w"; mkdir -p "$w"
  cat > "$w/policy.toml" <<EOF
[cut]
socket_families = "rare"
userns = true
userns_inside = ["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-cgroup", "fs-overlay"]
socket_options = ["tcp-ulp"]
socket_protocols = ["sctp", "dccp"]
tty_ldisc = true
module_autoload = true
module_integrity = true
executor = true
EOF
  echo "== kernel $(uname -r), $(nproc) CPUs"
  echo "== without Speculor"
  "$bench" | tee "$w/off.txt"
  "$speculor" enforce --policy "$w/policy.toml" > "$w/enforce.log" 2>&1 &
  sp=$!
  for _ in $(seq 1 200); do grep -q 'speculor: enforcing' "$w/enforce.log" 2>/dev/null && break; sleep 0.25; done
  echo "== with Speculor enforcing ($(grep -o 'socket_create T1b\?' "$w/enforce.log" | head -1))"
  "$bench" | tee "$w/on.txt"
  kill -INT "$sp"; wait "$sp"
  echo "== difference per call"
  python3 -I - "$w/off.txt" "$w/on.txt" <<'PY'
import re, sys
def read(p):
    return {m.group(1).strip(): float(m.group(2)) for m in re.finditer(r"^(.*?)\s+([0-9.]+) ns$", open(p).read(), re.M)}
off, on = read(sys.argv[1]), read(sys.argv[2])
for k in off:
    d = on[k] - off[k]
    print(f"  {k:<35} {off[k]:8.1f} -> {on[k]:8.1f} ns  ({d:+7.1f} ns, {100*d/off[k]:+6.1f}%)")
PY
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q --release -p speculor-agent --bin speculor
cargo build -q --release -p speculor-bpf --example bench
args=(--force-9p --user root --memory 2G --cpus 2)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-bench.sh --in-guest"
