#!/usr/bin/env bash
# The production root ceremony without hardware tokens (ADR 0010, D27).
# The owner runs it in a terminal of their own: it asks for passphrases.
#
# What it does, with the network down:
#   1. makes the three keys (root, shields, timestamp) in memory (/dev/shm);
#   2. encrypts each secret key with gpg (AES-256, passphrase; the root's
#      passphrase should differ from the publication one) into --out;
#   3. wipes the plaintext keys; from here on a secret key exists only in
#      memory, decrypted by gpg into a pipe, while it signs;
#   4. signs root.1.json with the encrypted root key (proves the passphrase);
#   5. signs a throwaway feed and timestamp with the other two and checks
#      the result as a host would (proves both passphrases), then deletes it;
#   6. writes the key ids and what to do next.
#
# Usage:
#   scripts/root-ceremony.sh --out /run/media/$USER/USB1/speculor-root
#   scripts/root-ceremony.sh --out DIR --rehearsal   # network allowed; passphrases
#                                                    # from SPECULOR_REHEARSAL_PASS
#                                                    # (a dry run, never for real keys)
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
out="" rehearsal=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --rehearsal) rehearsal=1; shift ;;
    *) echo "unknown argument $1"; exit 2 ;;
  esac
done
[[ -n "$out" ]] || { echo "usage: $0 --out DIR [--rehearsal]"; exit 2; }
[[ -e "$out" && -n "$(ls -A "$out" 2>/dev/null)" ]] && { echo "$out is not empty: refusing to overwrite keys"; exit 1; }
command -v gpg >/dev/null || { echo "gpg not found"; exit 1; }

echo "== building speculor-sign from this source (offline)"
cargo build -q --release --offline -p speculor-shield --bin speculor-sign
sign="$repo/target/release/speculor-sign"
echo "   $(sha256sum "$sign" | cut -c1-16)…  $sign"

if [[ $rehearsal == 0 ]]; then
  if [[ -n "$(ip -4 route show default 2>/dev/null)$(ip -6 route show default 2>/dev/null)" ]]; then
    echo "The network is up (a default route exists). Take it down first, e.g."
    echo "  nmcli networking off      (or unplug the cable / turn off Wi-Fi)"
    echo "and run this again. Bring it back only after the ceremony."
    exit 1
  fi
  echo "== network down: ok"
  GPG_TTY=$(tty); export GPG_TTY
else
  [[ -n "${SPECULOR_REHEARSAL_PASS:-}" ]] || { echo "rehearsal: set SPECULOR_REHEARSAL_PASS"; exit 2; }
  echo "== REHEARSAL: network not checked, passphrases from the environment; never use these keys"
fi

umask 077
ram=$(mktemp -d /dev/shm/speculor-ceremony.XXXXXX)
export GNUPGHOME="$ram/gnupg"; mkdir -m 0700 "$GNUPGHOME"
wipe() {
  gpgconf --kill gpg-agent 2>/dev/null || true
  find "$ram" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$ram"
}
trap wipe EXIT
mkdir -p "$out"; chmod 0700 "$out" 2>/dev/null || true   # a FAT pen drive has no modes

gpg_opts=(--quiet --no-symkey-cache --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712)
pass_opts=()
if [[ $rehearsal == 1 ]]; then
  pass_opts=(--batch --pinentry-mode loopback --passphrase-fd 3)
fi
encrypt() { # key-name label
  echo
  echo "== encrypting the $1 key: the $2 passphrase (asked twice)"
  if [[ $rehearsal == 1 ]]; then
    gpg "${gpg_opts[@]}" "${pass_opts[@]}" --armor --symmetric --output "$out/$1.key.asc" "$ram/$1.key" 3<<<"$SPECULOR_REHEARSAL_PASS"
  else
    gpg "${gpg_opts[@]}" --armor --symmetric --output "$out/$1.key.asc" "$ram/$1.key"
  fi
  cp "$ram/$1.key.pub" "$out/$1.key.pub"
}
# The external signer: gpg decrypts the key into a pipe, raw-sign reads it
# from there and signs stdin. The signature is checked against the public
# key before speculor-sign uses it.
signer() { # key-name
  local pass=""
  [[ $rehearsal == 1 ]] && pass="--batch --pinentry-mode loopback --passphrase \"\$SPECULOR_REHEARSAL_PASS\""
  printf '%s' "bash -c '\"$sign\" raw-sign --key <(gpg --quiet --no-symkey-cache $pass --decrypt \"$out/$1.key.asc\")'"
}

echo "== making the keys in memory ($ram)"
for k in root shields timestamp; do "$sign" keygen "$ram/$k.key" >/dev/null; done
encrypt root "ROOT"
encrypt shields "PUBLICATION"
encrypt timestamp "PUBLICATION"
for k in root shields timestamp; do shred -u "$ram/$k.key"; done
echo
echo "== plaintext keys wiped; signing root.1.json with the encrypted root key (ROOT passphrase)"
"$sign" root --out "$out/root.1.json" --version 1 --expires +365d \
  --root-key "$out/root.key.pub" --shields-key "$out/shields.key.pub" --timestamp-key "$out/timestamp.key.pub" \
  --external-pub "$out/root.key.pub" --external-cmd "$(signer root)"
echo
echo "== proving the publication keys on a throwaway bundle (PUBLICATION passphrase, twice)"
mkdir "$ram/empty" "$ram/bundle"
"$sign" feed --bundle "$ram/bundle" --version 1 --shields "$ram/empty" \
  --external-pub "$out/shields.key.pub" --external-cmd "$(signer shields)" >/dev/null
"$sign" timestamp --bundle "$ram/bundle" --version 1 \
  --external-pub "$out/timestamp.key.pub" --external-cmd "$(signer timestamp)" >/dev/null
"$sign" verify --anchor "$out/root.1.json" --bundle "$ram/bundle"

python3 -I - "$out" > "$out/KEYS.txt" <<'PY'
import base64, hashlib, json, sys
out = sys.argv[1]
root = json.loads(base64.b64decode(json.load(open(f"{out}/root.1.json"))["payload"]))
print(f"Speculor production root, version {root['version']}, expires {root['expires']}")
for role, r in root["roles"].items():
    print(f"  {role:<10} threshold {r['threshold']}  key id {', '.join(r['keyids'])}")
digest = hashlib.sha256(open(f"{out}/root.1.json", "rb").read()).hexdigest()
print(f"  root.1.json sha256 {digest}")
PY
echo
cat "$out/KEYS.txt"
cat <<EOF

Done. In $out:
  root.key.asc        ROOT secret key, encrypted: only on the two USB sticks and on paper
  shields.key.asc     publication keys, encrypted: on the machine that publishes
  timestamp.key.asc
  *.key.pub           public keys
  root.1.json         the trust anchor: goes into packaging/trust/root.json (public)
  KEYS.txt            key ids: print it with the paper backup

Next (see the runbook):
  1. copy $out to the second USB stick and check both copies (sha256sum);
  2. print root.key.asc and KEYS.txt (paper backup); store it apart from the passphrases;
  3. copy shields.key.asc, timestamp.key.asc, the .pub files and root.1.json to
     ~/.speculor-publish/ (scripts/shield-publish.sh reads them there);
  4. install -D -m 0644 root.1.json packaging/trust/root.json   (then the .deb carries it);
  5. bring the network back.
EOF
