#!/usr/bin/env bash
# Builds speculor and installs it with its systemd units.
#
# Usage (from the repository; as root, or as your user and it asks sudo):
#   scripts/install.sh               # build, install, print the next steps
#   scripts/install.sh --uninstall   # remove the binary and the units, keep
#                                    # /etc/speculor and /var/lib/speculor
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=/usr/local/sbin/speculor
UNITS=/etc/systemd/system
CONF=/etc/speculor
STATE=/var/lib/speculor

as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }

if [[ "${1:-}" == "--uninstall" ]]; then
  as_root systemctl disable --now speculor.service speculor-learn.service 2>/dev/null || true
  as_root rm -f "$BIN" "$UNITS/speculor.service" "$UNITS/speculor-learn.service"
  as_root systemctl daemon-reload
  echo "Removed the binary and the units. Kept $CONF (your policy) and $STATE (what was learned)."
  exit 0
fi

# Under sudo, cargo is usually not on PATH: then install what was built.
if command -v cargo >/dev/null 2>&1; then
  cargo build --release -p speculor-agent --bin speculor
elif [[ ! -x target/release/speculor ]]; then
  echo "Build first: cargo build --release -p speculor-agent --bin speculor" >&2
  exit 1
fi

as_root install -D -m0755 target/release/speculor "$BIN"
as_root install -D -m0644 packaging/systemd/speculor.service "$UNITS/speculor.service"
# Learning moved into speculor.service (D23); it keeps the same state file.
if [[ -e "$UNITS/speculor-learn.service" ]]; then
  as_root systemctl disable --now speculor-learn.service 2>/dev/null || true
  as_root rm -f "$UNITS/speculor-learn.service"
  echo "Removed speculor-learn.service: speculor.service learns now, continuing from $STATE."
fi
# The root of trust shields are checked against (ADR 0010), once the key
# ceremony has made one; until then no shield can be imported.
if [[ -f packaging/trust/root.json ]]; then
  as_root install -D -m0644 packaging/trust/root.json /usr/share/speculor/root.json
fi
as_root install -d -m0755 "$CONF"
as_root test -e "$CONF/speculor.env" || as_root install -m0644 packaging/speculor.env "$CONF/speculor.env"
as_root install -d -m0700 "$STATE"
as_root systemctl daemon-reload
echo "Installed $("$BIN" --version)."
cat <<STEPS

Next steps:
  1. Start it. Without a policy it only learns (audits; denies nothing); it
     starts early at every boot and keeps learning while it enforces later:
       sudo systemctl enable --now speculor
       sudo speculor status
       sudo less $STATE/learned.toml          # candidates, rewritten every minute
     Let it see a reboot and an upgrade before step 2.
  2. Review the candidates, make them the policy and reload; it rehearses
     first (--observe in $CONF/speculor.env):
       sudo cp $STATE/learned.toml $CONF/policy.toml
       sudo speculor policy check $CONF/policy.toml
       sudo systemctl reload speculor
       journalctl -u speculor -f              # AUDIT lines: what would be denied
       journalctl -u speculor SPECULOR_VERDICT=AUDIT
  3. Enforce: empty SPECULOR_ARGS in $CONF/speculor.env, then
       sudo systemctl restart speculor
Controls: sudo speculor status; sudo systemctl reload speculor (after editing
          the policy); sudo speculor ctl relax (stop cutting user namespace
          creation at once; operations inside stay cut), ctl restore (cut it
          again), ctl snapshot (write what was learned now), ctl canary (prove
          every hook now); sudo systemctl stop speculor (detaches everything).
STEPS
