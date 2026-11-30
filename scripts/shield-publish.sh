#!/usr/bin/env bash
# Publishes shields with the production keys made by scripts/root-ceremony.sh:
# the keys stay encrypted; gpg decrypts each into a pipe
# only while it signs. Only shields approved in review go in.
#
#   scripts/shield-publish.sh feed DIR        # a new feed from the shield files in DIR
#                                             # (withdrawals: --withdraw NAME=reason, repeatable),
#                                             # then a timestamp for it
#   scripts/shield-publish.sh refresh         # only a new timestamp (the feed unchanged)
#
# Options: --keys DIR (default ~/.speculor-publish), --bundle DIR (default
# KEYS/bundle), --timestamp-days N (default 30: bundles go to hosts by hand
# in the MVP), --feed-days N (default 90), --repo DIR (default: the
# repository's shields/, where hosts fetch it from).
# Each run asks for the PUBLICATION passphrase once per signature.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
keys="$HOME/.speculor-publish" bundle="" ts_days=30 feed_days=90 repo_out="$repo/shields"
cmd="${1:-}"; shift || true
shields="" withdraw=()
if [[ "$cmd" == feed ]]; then shields="${1:-}"; shift || true; fi
while [[ $# -gt 0 ]]; do
  case $1 in
    --keys) keys=$2; shift 2 ;;
    --bundle) bundle=$2; shift 2 ;;
    --timestamp-days) ts_days=$2; shift 2 ;;
    --feed-days) feed_days=$2; shift 2 ;;
    --withdraw) withdraw+=(--withdraw "$2"); shift 2 ;;
    --repo) repo_out=$2; shift 2 ;;
    *) echo "unknown argument $1"; exit 2 ;;
  esac
done
case "$cmd" in
  feed) [[ -d "$shields" ]] || { echo "usage: $0 feed DIR [options]"; exit 2; } ;;
  refresh) ;;
  *) echo "usage: $0 feed DIR | refresh  [--keys DIR] [--bundle DIR] [--timestamp-days N]"; exit 2 ;;
esac
bundle="${bundle:-$keys/bundle}"
for f in shields.key.asc timestamp.key.asc shields.key.pub timestamp.key.pub root.1.json; do
  [[ -f "$keys/$f" ]] || { echo "missing $keys/$f (see the ceremony runbook)"; exit 1; }
done
cargo build -q --release --offline -p speculor-shield --bin speculor-sign
sign="$repo/target/release/speculor-sign"
[[ -t 0 ]] && { GPG_TTY=$(tty); export GPG_TTY; }
signer() { # key-name
  printf '%s' "bash -c '\"$sign\" raw-sign --key <(gpg --quiet --no-symkey-cache ${SPECULOR_PUBLISH_GPG:-} --decrypt \"$keys/$1.key.asc\")'"
}
# The current versions, read from the bundle (0 when it has none).
version_of() {
  [[ -f "$1" ]] || { echo 0; return; }
  python3 -I -c 'import base64,json,sys; print(json.loads(base64.b64decode(json.load(open(sys.argv[1]))["payload"]))["version"])' "$1"
}
mkdir -p "$bundle"
feed_v=$(version_of "$bundle/feed.json")
ts_v=$(version_of "$bundle/timestamp.json")
if [[ "$cmd" == feed ]]; then
  feed_v=$((feed_v + 1))
  echo "== feed $feed_v from $shields (shields key: PUBLICATION passphrase)"
  "$sign" feed --bundle "$bundle" --version "$feed_v" --expires "+${feed_days}d" --shields "$shields" \
    "${withdraw[@]}" --external-pub "$keys/shields.key.pub" --external-cmd "$(signer shields)"
else
  [[ $feed_v -gt 0 ]] || { echo "the bundle has no feed yet: publish one with '$0 feed DIR'"; exit 1; }
fi
ts_v=$((ts_v + 1))
echo "== timestamp $ts_v for feed $feed_v, valid $ts_days days (timestamp key: PUBLICATION passphrase)"
"$sign" timestamp --bundle "$bundle" --version "$ts_v" --expires "+${ts_days}d" \
  --external-pub "$keys/timestamp.key.pub" --external-cmd "$(signer timestamp)"
echo "== checking the bundle as a host would"
"$sign" verify --anchor "$keys/root.1.json" --bundle "$bundle"
# Hosts fetch it from the repository (speculor shield update): copy it
# there, exactly, so it goes out with the next push.
mkdir -p "$repo_out"
rsync -a --delete "$bundle/" "$repo_out/"
echo
echo "Bundle ready: $bundle"
echo "Copied to $repo_out: commit and push it, and every host fetches it within a day"
echo "(or at once: sudo speculor shield update). By hand: sudo speculor shield import <copy>"
