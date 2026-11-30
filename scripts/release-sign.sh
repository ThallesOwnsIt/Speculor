#!/usr/bin/env bash
# Signs a draft release the release workflow opened (a tag vX.Y.Z pushed):
# downloads its .deb and SHA256SUMS, checks one against the other, signs
# SHA256SUMS with your SSH signing key, checks the signature exactly as a
# user will (against the signing keys GitHub publishes for you), uploads
# SHA256SUMS.sig.
# Publishing stays a separate, deliberate step (printed at the end).
#
#   scripts/release-sign.sh vX.Y.Z [~/.ssh/speculor-release]
#
# Needs gh (logged in), ssh-keygen, curl, sha256sum. The key must be one of
# your SSH *signing* keys on GitHub (Settings, SSH and GPG keys, key type
# Signing; it gives no access to your repositories), or nobody could verify
# the signature.
set -euo pipefail
tag=${1:?usage: $0 vX.Y.Z [ssh-private-key]}
key=${2:-$HOME/.ssh/speculor-release}
repo=${SPECULOR_RELEASE_REPO:-ThallesOwnsIt/Speculor}
owner=${repo%%/*}
for c in gh ssh-keygen curl sha256sum; do command -v "$c" >/dev/null || { echo "missing $c"; exit 1; }; done
[[ -f "$key" && -f "$key.pub" ]] || { echo "need $key and $key.pub"; exit 1; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

echo "== $tag: downloading the draft's files"
gh release view "$tag" -R "$repo" --json isDraft -q .isDraft | grep -qx true \
  || { echo "$tag is not a draft (already published?): nothing done"; exit 1; }
gh release download "$tag" -R "$repo" -D "$work" -p SHA256SUMS -p '*.deb'
(cd "$work" && sha256sum -c SHA256SUMS)

echo "== the key is a signing key GitHub publishes for $owner"
keys_url="https://api.github.com/users/$owner/ssh_signing_keys"
curl -fsS "$keys_url" > "$work/keys.json"
# No signing key yet: an empty list (grep finds nothing; that is not an error here).
{ grep -o '"key": *"[^"]*"' "$work/keys.json" || true; } | cut -d'"' -f4 > "$work/keys"
read -r ktype kblob _ < "$key.pub"
grep -qF "$ktype $kblob" "$work/keys" \
  || { echo "$key.pub is not among your signing keys ($keys_url): add it on GitHub as a Signing key first"; exit 1; }

echo "== signing SHA256SUMS (your key's passphrase)"
ssh-keygen -Y sign -f "$key" -n file "$work/SHA256SUMS"

echo "== checking it as a user will"
sed 's/^/speculor-release /' "$work/keys" > "$work/allowed_signers"
ssh-keygen -Y verify -f "$work/allowed_signers" -I speculor-release -n file \
  -s "$work/SHA256SUMS.sig" < "$work/SHA256SUMS"

gh release upload "$tag" -R "$repo" "$work/SHA256SUMS.sig"
echo
echo "Signed. Look at the draft, then publish it:"
echo "  gh release view $tag -R $repo --web"
echo "  gh release edit $tag -R $repo --draft=false"
