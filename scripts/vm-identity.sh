#!/usr/bin/env bash
# Checks the identity facts of ADR 0004 as root inside a virtme-ng VM: the
# executable key the kernel reports must equal the one userspace computes,
# and the effective uid and cgroup id must be right. The identity example is
# copied to btrfs (two subvolumes, same inode numbers), ext4 and tmpfs, and
# run from each copy. No root is needed on the host.
#
# Usage:
#   scripts/vm-identity.sh            # the host kernel
#   scripts/vm-identity.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  bin="$(realpath "$2")"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-identity; rm -rf "$w"; mkdir -p "$w"; cd "$w"

  # No block-group-tree: kernels before 6.1 cannot mount it.
  truncate -s 300M btrfs.img && mkfs.btrfs -q -O ^block-group-tree btrfs.img \
    && mkdir mb && mount -o loop btrfs.img mb
  btrfs -q subvolume create mb/system && btrfs -q subvolume create mb/home
  cp "$bin" mb/system/identity && cp "$bin" mb/home/identity

  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  cp "$bin" me/identity

  mkdir mt && mount -t tmpfs none mt && cp "$bin" mt/identity
  sync

  for exe in "$bin" mb/system/identity mb/home/identity me/identity mt/identity; do
    echo "== $exe"
    "$exe" || echo "  (exit $?)"
  done
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-bpf --example identity
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-identity.sh --in-guest target/debug/examples/identity"
