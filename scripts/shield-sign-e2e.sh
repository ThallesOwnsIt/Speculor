#!/usr/bin/env bash
# The publisher's flow for the signed shield feed (D25), end to end, with
# file keys and one key behind an external signer (how a hardware token is
# used): first root, feed and timestamp; a root rotation that moves the
# shields role to a new key, signed by the old root and co-signed by the new
# one; a withdrawal; and the revoked shields key refused. No root, no VM.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p speculor-shield --bin speculor-sign
sign="$(pwd)/target/debug/speculor-sign"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT; cd "$w"
fails=0
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi; }

for k in root1 shields1 ts root2 shields2; do "$sign" keygen "$k.key" >/dev/null; done
mkdir shields bundle
echo 'cut = "af_alg"' > shields/copy-fail
"$sign" root --out root.1.json --version 1 --root-key root1.key.pub --shields-key shields1.key.pub \
  --timestamp-key ts.key.pub --sign root1.key >/dev/null
"$sign" feed --bundle bundle --version 1 --shields shields --sign shields1.key >/dev/null
"$sign" timestamp --bundle bundle --version 1 --sign ts.key
check "first bundle verifies against the first root" "$sign" verify --anchor root.1.json --bundle bundle
check "the key files are owner-only" test "$(stat -c %a root1.key)" = 600

# Root 2: root2 replaces root1, shields2 replaces shields1. The old root
# signs; the new root co-signs through an external command (a token).
"$sign" root --out bundle/root.2.json --version 2 --root-key root2.key.pub --shields-key shields2.key.pub \
  --timestamp-key ts.key.pub --sign root1.key
check "a root signed by the old root alone does not verify yet" bash -c "! '$sign' verify --anchor root.1.json --bundle bundle"
"$sign" cosign bundle/root.2.json --external-pub root2.key.pub --external-cmd "'$sign' raw-sign --key root2.key"
check "a bad external signer is caught" bash -c "! '$sign' cosign bundle/root.2.json --external-pub root2.key.pub --external-cmd 'head -c 64 /dev/zero'"
echo 'cut = "tipc"' > shields/tipc
rm shields/copy-fail
"$sign" feed --bundle bundle --version 2 --shields shields --withdraw 'copy-fail=broke iwd' --sign shields2.key >/dev/null
"$sign" timestamp --bundle bundle --version 2 --sign ts.key
"$sign" verify --anchor root.1.json --bundle bundle | tee verify.txt | sed 's/^/  | /'
check "after the rotation: root 2, feed 2" grep -q 'ok: root 2' verify.txt
check "the withdrawal and its reason are listed" grep -q 'copy-fail withdrawn: broke iwd' verify.txt
check "the new shield is active" grep -q 'tipc active' verify.txt
cp bundle/feed.json feed2.json
"$sign" feed --bundle bundle --version 3 --shields shields --sign shields1.key >/dev/null
"$sign" timestamp --bundle bundle --version 3 --sign ts.key
check "the revoked shields key is refused" bash -c "! '$sign' verify --anchor root.1.json --bundle bundle 2>&1 | grep -q '^ok'"
"$sign" verify --anchor root.1.json --bundle bundle 2>&1 | sed 's/^/  | /' || true
echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
