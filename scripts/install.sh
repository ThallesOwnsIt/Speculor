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
as_root install -D -m0644 packaging/systemd/speculor-learn.service "$UNITS/speculor-learn.service"
as_root install -d -m0755 "$CONF"
as_root test -e "$CONF/speculor.env" || as_root install -m0644 packaging/speculor.env "$CONF/speculor.env"
as_root install -d -m0700 "$STATE"
as_root systemctl daemon-reload
echo "Installed $("$BIN" --version)."
cat <<STEPS

Next steps:
  1. Learn (audit only; survives reboots; let it see a reboot and an upgrade):
       sudo systemctl enable --now speculor-learn
       journalctl -u speculor-learn -f
       sudo less $STATE/learned.toml          # candidates, rewritten every minute
  2. Review the candidates, then make them the policy:
       sudo cp $STATE/learned.toml $CONF/policy.toml
       sudo speculor policy check $CONF/policy.toml
  3. Rehearse (the service starts in --observe, see $CONF/speculor.env):
       sudo systemctl enable --now speculor
       journalctl -u speculor -f              # AUDIT lines: what would be denied
  4. Enforce: empty SPECULOR_ARGS in $CONF/speculor.env, then
       sudo systemctl restart speculor
Controls: sudo systemctl reload speculor (after editing the policy);
          sudo systemctl kill -s USR1 speculor (stop cutting user namespace
          creation at once; operations inside stay cut), -s USR2 (cut again);
          sudo systemctl stop speculor (detaches everything).
STEPS
