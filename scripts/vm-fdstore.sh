#!/usr/bin/env bash
# The systemd descriptor store, as root inside a virtme-ng VM: the cut holds
# while the agent crashes, holds without a gap while a new agent takes over,
# and goes away when the service stops. virtme-ng boots no systemd, so
# scripts/fake-systemd.py plays its part.
#
# Usage:
#   scripts/vm-fdstore.sh            # the host kernel
#   scripts/vm-fdstore.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-fdstore-lab; rm -rf "$w"; mkdir -p "$w"
  cp "$repo/target/debug/examples/allowlist" "$w/app"; chmod 0755 "$w" "$w/app"
  printf '[cut]\nsocket_families = "rare"\n' > "$w/policy.toml"
  echo "== kernel $(uname -r)"
  python3 -I scripts/fake-systemd.py "$repo/target/debug/speculor" "$w/policy.toml" \
    setpriv --reuid=65534 --regid=65534 --clear-groups "$w/app" --child-alg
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
exec vng "${args[@]}" --exec "scripts/vm-fdstore.sh --in-guest"
