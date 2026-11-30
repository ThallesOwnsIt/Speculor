#!/usr/bin/env bash
# Installs the .deb on real distributions, each in a fresh VM from its
# official cloud image (scripts/vm-cloud.sh), and checks the package and the
# product there: the service starts and learns; the hook tiers on that
# distribution's own kernel; a policy rehearsed, then enforced; a shield
# bundle imported (development root, never shipped) and judged against the
# kernel package by the trackers' lines; how modprobe loads modules
# (finit_module or init_module with a buffer); upgrade with the
# service running; a reboot; removal detaches everything; purge.
#
#   scripts/vm-deb-test.sh target/deb/speculor_*.deb [ubuntu-22.04 ubuntu-24.04 debian-12 ...]
#   An image name ending in +manual starts from an install made from the source
#   tree (scripts/install.sh) running, which the package must move aside safely.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
deb=$(realpath "${1:?usage: $0 PACKAGE.deb [image ...]}"); shift
targets=("$@"); [[ ${#targets[@]} -gt 0 ]] || targets=(ubuntu-22.04 ubuntu-24.04 debian-12)
images="${SPECULOR_VM_DIR:-$HOME/.cache/speculor-vm}"
mkdir -p "$images"
# shellcheck source=scripts/vm-cloud.sh
. scripts/vm-cloud.sh

echo "== a development root and a bundle: a flaw shield (for a flaw every kernel here has fixed) and a class shield"
cargo build -q -p speculor-shield --bin speculor-sign
sign="$repo/target/debug/speculor-sign"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
(
  cd "$work"
  for k in root shields ts; do "$sign" keygen "$k.key" >/dev/null; done
  "$sign" root --out root.1.json --version 1 --root-key root.key.pub --shields-key shields.key.pub \
    --timestamp-key ts.key.pub --sign root.key >/dev/null
  mkdir src bundle
  cat > src/lab-flaw <<EOF
id = "lab-flaw"
kind = "flaw"
title = "lab: a flaw every kernel here has fixed"
threat = ["lab"]
severity = "disclosed"
expires = "$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"
[applies]
kernel = [ { upstream = true, introduced = "2.6", fixed = ["3.0"] } ]
[cut]
socket_families = [38]
EOF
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
if [[ "${MANUAL:-0}" == 1 ]]; then
  echo "== an install from the source tree runs first (unit in /etc, binary in /usr/local/sbin)"
  mkdir -p manual && dpkg-deb -x speculor.deb manual
  sudo install -m 0755 manual/usr/sbin/speculor /usr/local/sbin/speculor
  sed 's|/usr/sbin/speculor|/usr/local/sbin/speculor|' manual/usr/lib/systemd/system/speculor.service \
    | sudo tee /etc/systemd/system/speculor.service >/dev/null
  sudo install -D -m 0644 manual/etc/speculor/speculor.env /etc/speculor/speculor.env
  sudo systemctl daemon-reload && sudo systemctl enable --now speculor >/dev/null 2>&1
  sleep 4
  check "the manual install runs, holding its programs in systemd" test "$(systemctl show -p NFileDescriptorStore --value speculor)" -gt 0
fi
sudo apt-get install -y -q ./speculor.deb > install.log 2>&1
if [[ "${MANUAL:-0}" == 1 ]]; then
  grep -i 'moved an earlier install' install.log | sed 's/^/  | /'
  check "systemd is still answering" systemctl --version
  check "systemd did not freeze or crash" bash -c "! sudo journalctl -b --no-pager | grep -qiE 'Caught <ABRT>|Freezing execution'"
  check "the manual unit and binary were moved aside" test -f /etc/systemd/system/speculor.service.manual-install.bak -a -f /usr/local/sbin/speculor.manual-install.bak -a ! -e /etc/systemd/system/speculor.service -a ! -e /usr/local/sbin/speculor
  check "the package's unit is the one in use" bash -c "systemctl show -p FragmentPath --value speculor | grep -q /usr/lib/systemd/system/speculor.service"
fi
tail -8 install.log | sed 's/^/  | /'
check "the package installed" dpkg -s speculor
for _ in $(seq 1 40); do systemctl is-active -q speculor && break; sleep 0.5; done
check "the service is active after install" systemctl is-active speculor
sleep 2
sudo speculor status > s1.txt 2>&1; sed 's/^/  | /' s1.txt | head -30
check "it only learns (no policy)" grep -q 'learning only' s1.txt
check "health ok" grep -q 'health: ok' s1.txt
check "posture runs" sudo speculor posture
check "the shield update timer is on" systemctl is-enabled speculor-shield-update.timer
check "speculor fetch shows the host at a glance" bash -c "/usr/sbin/speculor fetch < /dev/null | grep -q 'speculor@'"
up=$(dpkg-query -W -f='${Version}' speculor); up=${up%-*}     # the package's upstream version
check "outside a terminal, --version is the plain line scripts read" test "$(/usr/sbin/speculor --version < /dev/null)" = "speculor $up"
# script reads stdin, which carries this very script: give it /dev/null.
script -qc "/usr/sbin/speculor --version" /dev/null > ver.txt 2>&1 < /dev/null
check "in a terminal, --version shows the mark and what speculor is" grep -q 'cuts the kernel attack surface' ver.txt
script -qc "sudo speculor status" /dev/null > st-tty.txt 2>&1 < /dev/null
check "in a terminal, status shows the mark beside the version" grep -q "speculor.*$up" st-tty.txt

echo "== how modprobe loads a module here"
sudo apt-get install -y -q strace > /dev/null 2>&1
ls "/lib/modules/$(uname -r)/kernel/net/ipv4/" | grep -m1 tcp_vegas | sed 's/^/   file: /'
sudo strace -f -e trace=init_module,finit_module modprobe tcp_vegas 2>&1 | grep -E 'init_module\(' | sed 's/^/   /'
sudo modprobe -r tcp_vegas 2>/dev/null || true

echo "== a policy: AF_ALG cut, rehearsed, then enforced"
expect_alg ok "AF_ALG works before a policy"
# Rules naming services make the daemon run systemctl to resolve them; one
# names a service that does not exist, so it keeps trying.
sudo tee /etc/speculor/policy.toml >/dev/null <<'POLICY'
[cut]
socket_families = [38]

[[allow]]
hook = "socket_create"
family = 38
exe = "/usr/sbin/sshd"
unit = "ssh.service"

[[allow]]
hook = "socket_create"
family = 38
exe = "/usr/bin/true"
unit = "speculor-test-missing.service"
POLICY
pid_l=$(systemctl show -p MainPID --value speculor)
sudo systemctl reload speculor
# Learning only, file_ioctl was attached; this policy leaves line disciplines
# open, so speculor restarts without it. Wait for it to answer again.
: > timeline.txt
for _ in $(seq 1 60); do
  echo "$(date +%T.%N | cut -c1-12) $(systemctl show -p SubState,MainPID,NRestarts,Result,Job speculor | tr '\n' ' ')" >> timeline.txt
  # The old process answers "observing" for the moment before it exits:
  # wait for the new one.
  [[ "$(systemctl show -p MainPID --value speculor)" != "$pid_l" ]] \
    && sudo speculor status 2>/dev/null | grep -q observing && break
  sleep 0.5
done
check "observing (the package rehearses first)" sudo bash -c "speculor status | grep -q observing"
check "a first policy without tty_ldisc restarted speculor to drop the hook" test "$(systemctl show -p MainPID --value speculor)" != "$pid_l"
if ! sudo speculor status 2>/dev/null | grep -q observing; then
  sed -n '1,8p;$p' timeline.txt | sed 's/^/  | timeline /'
  systemctl list-jobs --no-pager | head -8 | sed 's/^/  | jobs /'
  echo "  | diagnosis: $(systemctl show -p ActiveState,SubState,MainPID,NRestarts,Result speculor | tr '\n' ' ')"
  sudo journalctl -u speculor --no-pager -n 30 | cut -c1-220 | sed 's/^/  | /'
fi
expect_alg ok "observing: still allowed"
for _ in $(seq 1 12); do sudo journalctl -u speculor --no-pager | grep -q 'AUDIT.*AF_ALG (38)' && break; sleep 1; done
check "the would-be denial is reported" sudo bash -c "journalctl -u speculor --no-pager | grep -q 'AUDIT.*AF_ALG (38)'"
sudo journalctl -u speculor --no-pager | grep -m1 'AF_ALG (38)' | cut -c1-200 | sed 's/^/  | /'
sudo sed -i 's/^SPECULOR_ARGS=.*/SPECULOR_ARGS=/' /etc/speculor/speculor.env
sudo systemctl restart speculor; sleep 3
check "enforcing" sudo bash -c "speculor status | grep -q enforcing"
expect_alg PermissionError "enforcing: AF_ALG denied (EPERM)"
sleep 8
check "no child of speculor sends systemd notifications" bash -c "! sudo journalctl -b --no-pager | grep -q 'Got notification message from PID'"

echo "== line disciplines: no hook while tty_ldisc = false, attached after a reload"
ldisc() { $nobody python3 -c 'import fcntl, os, struct
fd = os.open("/dev/ptmx", os.O_RDWR | os.O_NOCTTY)
try:
    fcntl.ioctl(fd, 0x5423, struct.pack("i", 0)); print("ok")
except OSError as e:
    print(type(e).__name__)' 2>&1; }
sudo speculor status > s3.txt
check "this policy leaves line disciplines open: file_ioctl not attached" grep -q 'file_ioctl  *off  tty_ldisc = false' s3.txt
[[ "$(ldisc)" == ok ]] && echo "  PASS  a line discipline can be set" || { echo "  FAIL  a line discipline can be set"; fails=$((fails+1)); }
pid_a=$(systemctl show -p MainPID --value speculor)
sudo sed -i 's/^socket_families = \[38\]$/socket_families = [38]\ntty_ldisc = true/' /etc/speculor/policy.toml
sudo systemctl reload speculor
gap=no
for _ in $(seq 1 60); do
  p=$(systemctl show -p MainPID --value speculor)
  [[ "$p" != "$pid_a" && "$p" != 0 ]] && systemctl is-active -q speculor && break
  [[ "$(alg)" == PermissionError ]] || gap=yes
  sleep 0.5
done
sleep 3
check "AF_ALG stayed denied while speculor restarted" test "$gap" = no
check "the reload restarted speculor with the new set of hooks" test "$(systemctl show -p MainPID --value speculor)" != "$pid_a"
check "file_ioctl is attached and proven" sudo bash -c "speculor status | grep -q 'file_ioctl .* ok'"
[[ "$(ldisc)" == PermissionError ]] && echo "  PASS  setting a line discipline is now denied" || { echo "  FAIL  setting a line discipline is now denied"; fails=$((fails+1)); }
expect_alg PermissionError "AF_ALG still denied after the restart"
sudo journalctl -u speculor --no-pager | grep -m1 'file_ioctl hook must be attached' | cut -c1-200 | sed 's/^/  | /'
sleep 1
sudo journalctl -u speculor --no-pager | grep -m1 'DENY.*AF_ALG (38)' | cut -c1-200 | sed 's/^/  | /'

if [[ "${HAS_ANCHOR:-0}" == 1 ]]; then
  echo "== shields: the package's production anchor"
  sudo speculor status > s2.txt; sed -n '/^shields:/,/^health/p' s2.txt | sed 's/^/  | /'
  check "the daemon uses the production anchor" grep -q 'trust anchor /usr/share/speculor/root.json' s2.txt
  sha256sum /usr/share/speculor/root.json | sed 's/^/  | /'
  check "a bundle from another root is refused" bash -c "! sudo speculor shield import bundle"
  check "shield update refuses it too, from a mirror" bash -c "! sudo speculor shield update --url file://$HOME/bundle"
else
  echo "== shields (development root)"
  sudo install -D -m 0644 root.1.json /usr/share/speculor/root.json
  sudo speculor shield import bundle > imp.txt 2>&1; sed 's/^/  | /' imp.txt
  check "imported, the daemon reloaded" grep -q 'daemon reloaded' imp.txt
  sleep 1
  sudo speculor status > s2.txt; sed -n '/^shields:/,/^health/p' s2.txt | sed 's/^/  | /'
  sudo speculor shield check bundle/shields/lab-flaw | tail -3 | sed 's/^/  | /'
  check "the class shield is in audit, for every kernel" grep -q 'lab-class  *audit' s2.txt
  check "shield update from a mirror: up to date" bash -c "sudo speculor shield update --url file://$HOME/bundle | grep -q 'up to date'"
fi

echo "== speculor report"
sudo speculor report --out ~/report.txt > rep.log 2>&1; sed 's/^/  | /' rep.log
check "the report was written, owner-only, readable by the user who ran sudo" bash -c "test -O ~/report.txt && test \"\$(stat -c %a ~/report.txt)\" = 600"
check "it has the status, posture, policy and journal" bash -c "grep -q '===== status =====' ~/report.txt && grep -q '===== posture =====' ~/report.txt && grep -q 'socket_families = \\[38\\]' ~/report.txt && grep -q 'DENY  socket_create AF_ALG' ~/report.txt"
check "the candidate policy only when asked" bash -c "! grep -q '===== candidate policy' ~/report.txt"
check "a second report never replaces the first" bash -c "! sudo speculor report --out ~/report.txt 2>/dev/null"

echo "== upgrade with the service running"
pid1=$(systemctl show -p MainPID --value speculor)
fds1=$(systemctl show -p NFileDescriptorStore --value speculor)
sudo dpkg -i speculor.deb > up.log 2>&1
sleep 3
pid2=$(systemctl show -p MainPID --value speculor)
check "restarted by the upgrade" test "$pid1" != "$pid2"
fds2=$(systemctl show -p NFileDescriptorStore --value speculor)
echo "  | programs held by systemd: $fds1 before the upgrade, $fds2 after"
check "systemd holds only the new process's programs after the upgrade" test "$fds1" = "$fds2"
expect_alg PermissionError "still enforcing after it"
if [[ "${HAS_ANCHOR:-0}" == 1 ]]; then
  check "the policy was kept" sudo test -f /etc/speculor/policy.toml
else
  check "the policy and the shields were kept" sudo bash -c "test -f /etc/speculor/policy.toml && speculor status | grep -q lab-flaw"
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
check "removed: the shield update timer is off" bash -c "! systemctl is-enabled -q speculor-shield-update.timer"
check "removed: systemd holds none of its programs" test "$(systemctl show -p NFileDescriptorStore --value speculor 2>/dev/null || echo 0)" = 0
expect_alg ok "removed: AF_ALG works again (everything detached)"
if [[ "$(alg)" != ok ]]; then
  echo "  | diagnosis: processes holding BPF links after removal:"
  sudo bash -c 'for f in /proc/[0-9]*/fdinfo/*; do grep -q "^link_type:" "$f" 2>/dev/null && echo "${f#/proc/}"; done' | cut -d/ -f1 | sort | uniq -c | while read n p; do echo "  |   pid $p ($n links): $(tr "\0" " " < /proc/$p/cmdline 2>/dev/null | cut -c1-120)"; done
  sudo journalctl -b --no-pager | grep -E 'speculor' | tail -12 | cut -c1-200 | sed 's/^/  | /'
fi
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
  manual=0; img=$t
  [[ $t == *+manual ]] && { manual=1; img=${t%+manual}; }
  cloud_image "$img"
  disk="$images/test-$img.qcow2"
  rm -f "$disk"; qemu-img create -q -f qcow2 -F qcow2 -b "$CLOUD_IMG" "$disk" 12G
  cloud_boot "$disk" "speculor-test-$img" 2 2048
  vm_scp_to "$deb" speculor.deb
  vm_scp_to "$work/payload.tgz" payload.tgz
  out=$(vm_ssh "HAS_ANCHOR=$has_anchor MANUAL=$manual bash -s" < <(guest_test) 2>&1) || true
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
