#!/usr/bin/env bash
# Runs the guard lab as root inside a virtme-ng VM. No root is needed on the
# host: the VM is an unprivileged QEMU process with its own kernel.
#
# Usage:
#   scripts/vm-lab.sh                     # the host's own kernel
#   scripts/vm-lab.sh v6.6.30             # Ubuntu mainline build, downloaded once
#   scripts/vm-lab.sh v6.6.30 "lsm=lockdown,capability,landlock,yama,apparmor,bpf"
#   scripts/vm-lab.sh path/to/bzImage
#
# Requires qemu, virtme-ng and /dev/kvm. The guest sees the host filesystem
# read-only (writes go to a throwaway overlay), so nothing on the host
# changes. 9p is forced because virtiofsd did not start on the development
# machine; it is slower but sufficient.
set -euo pipefail

cd "$(dirname "$0")/.."
kernel="${1:-}"
append="${2:-}"

cargo build -q -p speculor-bpf --example lab

args=(--force-9p --user root --memory 2G)
if [[ -n "$append" ]]; then
  args+=(--append "$append")
fi
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi

exec vng "${args[@]}" --exec "./target/debug/examples/lab"
