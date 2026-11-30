#!/usr/bin/env bash
# Installs the .deb on real distributions, each in a fresh VM from its
# official cloud image (scripts/vm-cloud.sh), and checks the package and the
# product there: the service starts and learns; the hook tiers on that
# distribution's own kernel; a policy rehearsed, then enforced; a shield
# bundle imported (development root, never shipped) and judged against the
# kernel package by the trackers' lines; how modprobe loads modules
# (finit_module or init_module with a buffer, ADR 0005); upgrade with the
# service running; a reboot; removal detaches everything; purge.
#
#   scripts/vm-deb-test.sh target/deb/speculor_*.deb [ubuntu-22.04 ubuntu-24.04 debian-12 ...]
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
deb=$(realpath "${1:?usage: $0 PACKAGE.deb [image ...]}"); shift
targets=("$@"); [[ ${#targets[@]} -gt 0 ]] || targets=(ubuntu-22.04 ubuntu-24.04 debian-12)
images="${SPECULOR_VM_DIR:-$HOME/.cache/speculor-vm}"
mkdir -p "$images"
# shellcheck source=scripts/vm-cloud.sh
. scripts/vm-cloud.sh

echo "== a development root and a bundle: the Copy Fail shield and a class shield"
cargo build -q -p speculor-shield --bin speculor-sign
sign="$repo/target/debug/speculor-sign"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
(
  cd "$work"
  for k in root shields ts; do "$sign" keygen "$k.key" >/dev/null; done
  "$sign" root --out root.1.json --version 1 --root-key root.key.pub --shields-key shields.key.pub \
    --timestamp-key ts.key.pub --sign root.key >/dev/null
  mkdir src bundle
  cp "$repo/docs/shields/SPEC-2026-0001.toml" src/SPEC-2026-0001
  cat > src/lab-class <<EOF
id = "lab-class"
kind = "class"
title = "lab: traffic control inside user namespaces"
rationale = "lab"
expires = "$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"
[applies]
all = true
[cut]
userns_inside = ["net-sched"]
[rollout]
audit_hours = 72
EOF
  "$sign" feed --bundle bundle --version 1 --shields src --sign shields.key >/dev/null
  "$sign" timestamp --bundle bundle --version 1 --sign ts.key
  tar -czf payload.tgz root.1.json bundle
)

guest_test() { # runs in the VM as the cloud user, with sudo
  cat <<'EOF'
set -u
fails=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; fails=$((fails+1)); fi; }
nobody="sudo setpriv --reuid=65534 --regid=65534 --clear-groups"
# AF_ALG as nobody: prints ok or the error's name.
alg() { $nobody python3 -c 'import socket
try:
    socket.socket(38, 5, 0); print("ok")
except OSError as e:
    print(type(e).__name__)' 2>&1; }
expect_alg() { # want name
  local got; got=$(alg)
  if [[ "$got" == "$1" ]]; then echo "  PASS  $2"; else echo "  FAIL  $2 (got $got)"; fails=$((fails+1)); fi
}
. /etc/os-release
echo "== $PRETTY_NAME, kernel $(uname -r)"
echo "   lsm: $(cat /sys/kernel/security/lsm)"
cd ~
tar -xzf payload.tgz
export DEBIAN_FRONTEND=noninteractive
sudo apt-get install -y -q ./speculor.deb > install.log 2>&1
tail -8 install.log | sed 's/^/  | /'
check "the package installed" dpkg -s speculor
for _ in $(seq 1 40); do systemctl is-active -q speculor && break; sleep 0.5; done
check "the service is active after install" systemctl is-active speculor
sleep 2
sudo speculor status > s1.txt 2>&1; sed 's/^/  | /' s1.txt | head -30
check "it only learns (no policy)" grep -q 'learning only' s1.txt
check "health ok" grep -q 'health: ok' s1.txt
check "posture runs" sudo speculor posture

echo "== how modprobe loads a module here"
sudo apt-get install -y -q strace > /dev/null 2>&1
ls "/lib/modules/$(uname -r)/kernel/net/ipv4/" | grep -m1 tcp_vegas | sed 's/^/   file: /'
sudo strace -f -e trace=init_module,finit_module modprobe tcp_vegas 2>&1 | grep -E 'init_module\(' | sed 's/^/   /'
sudo modprobe -r tcp_vegas 2>/dev/null || true

echo "== a policy: AF_ALG cut, rehearsed, then enforced"
expect_alg ok "AF_ALG works before a policy"
printf '[cut]\nsocket_families = [38]\n' | sudo tee /etc/speculor/policy.toml >/dev/null
sudo systemctl reload speculor; sleep 2
check "observing (the package rehearses first)" sudo bash -c "speculor status | grep -q observing"
expect_alg ok "observing: still allowed"
for _ in $(seq 1 12); do sudo journalctl -u speculor --no-pager | grep -q 'AUDIT.*AF_ALG (38)' && break; sleep 1; done
check "the would-be denial is reported" sudo bash -c "journalctl -u speculor --no-pager | grep -q 'AUDIT.*AF_ALG (38)'"
sudo journalctl -u speculor --no-pager | grep -m1 'AF_ALG (38)' | cut -c1-200 | sed 's/^/  | /'
sudo sed -i 's/^SPECULOR_ARGS=.*/SPECULOR_ARGS=/' /etc/speculor/speculor.env
sudo systemctl restart speculor; sleep 3
check "enforcing" sudo bash -c "speculor status | grep -q enforcing"
expect_alg PermissionError "enforcing: AF_ALG denied (EPERM)"
sleep 1
sudo journalctl -u speculor --no-pager | grep -m1 'DENY.*AF_ALG (38)' | cut -c1-200 | sed 's/^/  | /'

if [[ "${HAS_ANCHOR:-0}" == 1 ]]; then
  echo "== shields: the package's production anchor"
  sudo speculor status > s2.txt; sed -n '/^shields:/,/^health/p' s2.txt | sed 's/^/  | /'
  check "the daemon uses the production anchor" grep -q 'trust anchor /usr/share/speculor/root.json' s2.txt
  sha256sum /usr/share/speculor/root.json | sed 's/^/  | /'
  check "a bundle from another root is refused" bash -c "! sudo speculor shield import bundle"
else
  echo "== shields (development root)"
  sudo install -D -m 0644 root.1.json /usr/share/speculor/root.json
  sudo speculor shield import bundle > imp.txt 2>&1; sed 's/^/  | /' imp.txt
  check "imported, the daemon reloaded" grep -q 'daemon reloaded' imp.txt
  sleep 1
  sudo speculor status > s2.txt; sed -n '/^shields:/,/^health/p' s2.txt | sed 's/^/  | /'
  sudo speculor shield check bundle/shields/SPEC-2026-0001 | tail -3 | sed 's/^/  | /'
  check "the class shield is in audit, for every kernel" grep -q 'lab-class  *audit' s2.txt
fi

echo "== upgrade with the service running"
pid1=$(systemctl show -p MainPID --value speculor)
sudo dpkg -i speculor.deb > up.log 2>&1
sleep 3
pid2=$(systemctl show -p MainPID --value speculor)
check "restarted by the upgrade" test "$pid1" != "$pid2"
expect_alg PermissionError "still enforcing after it"
if [[ "${HAS_ANCHOR:-0}" == 1 ]]; then
  check "the policy was kept" sudo test -f /etc/speculor/policy.toml
else
  check "the policy and the shields were kept" sudo bash -c "test -f /etc/speculor/policy.toml && speculor status | grep -q SPEC-2026-0001"
fi
echo "Summary-before-reboot: $fails"
EOF
}

guest_after_reboot() {
  cat <<'EOF'
set -u
fails=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; fails=$((fails+1)); fi; }
nobody="sudo setpriv --reuid=65534 --regid=65534 --clear-groups"
# AF_ALG as nobody: prints ok or the error's name.
alg() { $nobody python3 -c 'import socket
try:
    socket.socket(38, 5, 0); print("ok")
except OSError as e:
    print(type(e).__name__)' 2>&1; }
expect_alg() { # want name
  local got; got=$(alg)
  if [[ "$got" == "$1" ]]; then echo "  PASS  $2"; else echo "  FAIL  $2 (got $got)"; fails=$((fails+1)); fi
}
echo "== after a reboot"
check "active at boot" systemctl is-active speculor
expect_alg PermissionError "still enforcing"
sudo speculor status | grep -E 'learn|boot|session' | head -3 | sed 's/^/  | /'
echo "== removal and purge"
sudo apt-get remove -y -q speculor > rm.log 2>&1
check "removed: the service is gone" bash -c "! systemctl is-active -q speculor"
check "removed: systemd holds none of its programs" test "$(systemctl show -p NFileDescriptorStore --value speculor 2>/dev/null || echo 0)" = 0
expect_alg ok "removed: AF_ALG works again (everything detached)"
check "removed: what was learned and the policy are kept" sudo test -f /etc/speculor/policy.toml -a -d /var/lib/speculor
sudo apt-get purge -y -q speculor > purge.log 2>&1
check "purged: state and configuration deleted" bash -c "! sudo test -e /var/lib/speculor -o -e /etc/speculor"
echo "Summary-after-reboot: $fails"
EOF
}

total=0
# A package with the production anchor: the development bundle must be refused.
has_anchor=$(dpkg-deb -c "$deb" | grep -c 'usr/share/speculor/root.json$' || true)
for t in "${targets[@]}"; do
  cloud_image "$t"
  disk="$images/test-$t.qcow2"
  rm -f "$disk"; qemu-img create -q -f qcow2 -F qcow2 -b "$CLOUD_IMG" "$disk" 12G
  cloud_boot "$disk" "speculor-test-$t" 2 2048
  vm_scp_to "$deb" speculor.deb
  vm_scp_to "$work/payload.tgz" payload.tgz
  out=$(vm_ssh "HAS_ANCHOR=$has_anchor bash -s" < <(guest_test) 2>&1) || true
  echo "$out"
  vm_ssh 'sudo systemctl reboot' 2>/dev/null || true
  sleep 10
  for _ in $(seq 1 60); do vm_ssh -o ConnectTimeout=3 true 2>/dev/null && break; sleep 2; done
  out2=$(vm_ssh bash -s < <(guest_after_reboot) 2>&1) || true
  echo "$out2"
  cloud_stop
  rm -f "$disk"
  n=$(( $(grep -c '  FAIL  ' <<<"$out$out2" || true) ))
  echo "== $t: $([[ $n == 0 ]] && echo 'all checks passed' || echo "$n check(s) failed")"
  total=$((total + n))
done
echo "Summary: $([[ $total == 0 ]] && echo 'all checks passed' || echo "$total check(s) failed")"
