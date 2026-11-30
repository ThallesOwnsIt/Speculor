#!/usr/bin/env bash
# `speculor review` end to end, in a fresh VM from an official cloud image
# (scripts/vm-cloud.sh): the package installed and learning, a program seen
# using AF_ALG, then the screen driven through a pseudo-terminal with the
# keys a person would press. Checks the policy it writes (created from the
# candidate file, then a rule taken out), the backup, the reload, and that
# the rules do what the boxes said once speculor enforces.
#
#   scripts/vm-review.sh target/deb/speculor_*.deb [ubuntu-24.04|ubuntu-22.04|debian-12]
set -euo pipefail
cd "$(dirname "$0")/.."
deb=$(realpath "${1:?usage: $0 PACKAGE.deb [image]}")
image=${2:-ubuntu-24.04}
images="${SPECULOR_VM_DIR:-$HOME/.cache/speculor-vm}"
mkdir -p "$images"
# shellcheck source=scripts/vm-cloud.sh
. scripts/vm-cloud.sh
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

# Runs `speculor review` on a pseudo-terminal of 120x32, sends each argument
# as keys (down, up, enter, esc, space, or the text itself), half a second
# apart, and prints what the screen showed (escape sequences removed), then
# "EXIT <code>".
cat > "$work/drive.py" <<'EOF'
import os, pty, re, select, struct, sys, time, fcntl, termios
pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
    os.environ.update(TERM="xterm-256color", LANG="C.UTF-8")
    os.execvp("speculor", ["speculor", "review"])
out = b""
def pump(t):
    global out
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                b = os.read(fd, 65536)
            except OSError:
                return False
            if not b:
                return False
            out += b
    return True
pump(2)
named = {"down": "\x1b[B", "up": "\x1b[A", "enter": "\r", "esc": "\x1b", "space": " "}
for k in sys.argv[1:]:
    os.write(fd, named.get(k, k).encode())
    if not pump(0.5):
        break
status = None
end = time.time() + 15
while time.time() < end:
    pump(0.2)
    p, st = os.waitpid(pid, os.WNOHANG)
    if p:
        status = os.waitstatus_to_exitcode(st)
        break
if status is None:
    os.kill(pid, 9)
    status = "killed (still running)"
pump(0.3)
print(re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b[=>]", b"", out).decode("utf-8", "replace"))
print(f"EXIT {status}")
EOF

cat > "$work/test.sh" <<'EOF'
set -u
export DEBIAN_FRONTEND=noninteractive
fails=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; fails=$((fails+1)); fi; }
nobody="sudo setpriv --reuid=65534 --regid=65534 --clear-groups"
alg_py() { $nobody python3 -c 'import socket
try:
    socket.socket(38, 5, 0); print("ok")
except OSError as e:
    print(type(e).__name__)' 2>&1; }
alg_perl() { $nobody perl -e 'socket(my $s, 38, 5, 0) ? print "ok\n" : print "denied\n"' 2>&1; }
review() { sudo python3 drive.py "$@" > screen.txt 2>&1; cat screen.txt >> screens.log; }
policy=/etc/speculor/policy.toml

echo "== install; a program uses AF_ALG while speculor learns"
sudo -E apt-get install -y -q ./speculor.deb >/dev/null 2>&1
for _ in $(seq 1 30); do systemctl is-active -q speculor && break; sleep 1; done
sleep 3
for _ in 1 2 3; do alg_py >/dev/null; done
sleep 2
sudo speculor ctl snapshot >/dev/null
check "no policy yet" test ! -e $policy
check "the candidate file proposes python3 for AF_ALG" sudo grep -q 'python3' /var/lib/speculor/learned.toml

echo "== without a terminal it says so"
out=$(sudo speculor review </dev/null 2>&1); code=$?
check "exit 2" test $code = 2
check "names the way without one" grep -q 'needs a terminal' <<<"$out"

echo "== no policy: the screen starts from the candidate file; written as it is"
review "?" "x" "w" "y"
check "the screen showed the review" grep -q 'speculor review' screen.txt
check "says there is no policy yet" grep -q 'no policy yet' screen.txt
check "shows the AF_ALG operation" grep -q 'AF_ALG (38)' screen.txt
check "the keys overlay opened" grep -q 'allow every rule of the operation' screen.txt
check "the confirmation warned it creates the policy" grep -q 'There is no policy yet' screen.txt
check "exit 0" grep -q '^EXIT 0' screen.txt
check "wrote the policy" grep -q "wrote $policy" screen.txt
check "speculor reloaded it" sudo test -s $policy
check "the policy allows python3 for AF_ALG" sudo grep -q 'python3' $policy
check "and cuts the rare families" sudo grep -q 'socket_families' $policy
check "speculor checks the file it wrote" sudo speculor policy check $policy
check "speculor runs it (observing)" bash -c 'sudo speculor status | grep -q observing'

echo "== enforcing: the boxes decide"
sudo sed -i 's/^SPECULOR_ARGS=.*/SPECULOR_ARGS=/' /etc/speculor/speculor.env
sudo systemctl restart speculor; sleep 5
check "speculor enforces" bash -c 'sudo speculor status | grep -q enforcing'
check "python3 (checked) opens AF_ALG" test "$(alg_py)" = ok
check "perl (no rule) is denied" test "$(alg_perl)" = denied

echo "== nothing changed: q leaves without writing"
sum=$(sudo sha256sum $policy)
review "q"
check "says nothing was written" grep -q 'nothing written' screen.txt
check "the policy is untouched" test "$(sudo sha256sum $policy)" = "$sum"

echo "== a change, then q: it asks; y leaves without writing"
review "/" "socket_create AF_ALG" "enter" "down" "space" "q" "y"
check "asked before leaving" grep -q 'Leave without writing the changes' screen.txt
check "the policy is untouched" test "$(sudo sha256sum $policy)" = "$sum"

echo "== python3 unchecked and written: the old policy is kept, the rule goes"
review "/" "socket_create AF_ALG" "enter" "down" "space" "w" "y"
check "the confirmation listed the removal" grep -q 'no longer /usr/bin/python3' screen.txt
check "wrote it, naming the backup" grep -q 'the previous one: /etc/speculor/policy.toml\..*\.bak' screen.txt
check "the backup is the old policy" bash -c "sudo sha256sum /etc/speculor/policy.toml.*.bak | grep -q ${sum%% *}"
check "python3's AF_ALG rule is gone (its module request rule stays)" bash -c "! sudo speculor policy check $policy | grep -q 'socket_create, family 38, exe /usr/bin/python3'"
check "everything else stays" sudo grep -q 'socket_families' $policy
check "speculor took both" bash -c '[ "$(sudo journalctl -u speculor -b --no-pager | grep -c "policy reloaded")" -ge 2 ]'
check "python3 is now denied" test "$(alg_py)" = PermissionError

echo "== the screen of the last run (as text):"
tail -40 screen.txt | sed 's/^/    | /'
echo "fails: $fails"
exit $(( fails > 0 ))
EOF

disk="$images/review-$image.qcow2"
cloud_image "$image"
rm -f "$disk"; qemu-img create -q -f qcow2 -F qcow2 -b "$CLOUD_IMG" "$disk" 12G
cloud_boot "$disk" speculor-review 2 2048
vm_scp_to "$deb" speculor.deb
vm_scp_to "$work/drive.py" drive.py
echo "== $image: $(basename "$deb")"
set +e
vm_ssh "bash -s" < "$work/test.sh"; rc=$?
vm_scp_from screens.log "$work" >/dev/null 2>&1 && cp "$work/screens.log" "target/vm-review-$image.screens.log"
set -e
cloud_stop; rm -f "$disk"
echo "screens: target/vm-review-$image.screens.log"
exit $rc
