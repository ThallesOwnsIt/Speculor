#!/usr/bin/env bash
# Module autoload lab: request matrix, load stage and executor stage, as root
# inside a virtme-ng VM. Never run the guest part on a real host: it applies
# rules to every process and repoints kernel.modprobe for a moment.
#
# Usage:
#   scripts/vm-matrix.sh            # the host kernel
#   scripts/vm-matrix.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  modprobe loop 2>/dev/null || true
  w=/tmp/speculor-matrix; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  chmod 0755 me
  cp "$repo/target/debug/examples/allowlist" me/app
  # Crypto templates whose modules exist and are not loaded, one per
  # kernel-thread case.
  templates=()
  # Ordered by how widely AF_ALG accepts them (7.3 refuses gcm and lrw).
  for t in "ccm:aead:ccm(aes)" "hctr2:skcipher:hctr2(aes)" "chacha20poly1305:aead:rfc7539(chacha20,poly1305)" \
           "gcm:aead:gcm(aes)" "lrw:skcipher:lrw(aes)" "pcbc:skcipher:pcbc(aes)"; do
    m=${t%%:*}
    f=$(modinfo -F filename "$m" 2>/dev/null)
    [[ -n "$f" && "$f" != "(builtin)" ]] && ! grep -q "^$m " /proc/modules && templates+=("$t")
  done
  echo "templates: ${templates[*]}"
  "$repo/target/debug/examples/matrix" "$w/me/app" "${templates[@]}"
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-bpf --example matrix --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-matrix.sh --in-guest"
