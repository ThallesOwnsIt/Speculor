#!/usr/bin/env bash
# Checks allow rules (ADR 0004) as root inside a virtme-ng VM, from an ext4
# filesystem and from a btrfs subvolume. No root is needed on the host.
#
# Usage:
#   scripts/vm-allowlist.sh            # the host kernel
#   scripts/vm-allowlist.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  bin="$(realpath "$2")"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-allowlist; rm -rf "$w"; mkdir -p "$w"; cd "$w"

  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  # No block-group-tree: kernels before 6.1 cannot mount it.
  truncate -s 300M btrfs.img && mkfs.btrfs -q -O ^block-group-tree btrfs.img \
    && mkdir mb && mount -o loop btrfs.img mb && btrfs -q subvolume create mb/system
  chmod 0755 me mb mb/system

  for dir in "$w/me" "$w/mb/system"; do
    echo "== $dir"
    "$bin" "$dir" || echo "  (exit $?)"
    echo
  done
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-bpf --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-allowlist.sh --in-guest target/debug/examples/allowlist"
