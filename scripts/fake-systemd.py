#!/usr/bin/env python3
"""A stand-in for systemd's descriptor store, for the VM lab (scripts/vm-fdstore.sh).

virtme-ng does not boot systemd, so this plays the part of it the speculor
service relies on: a notification socket (READY=1, FDSTORE=1 with
SCM_RIGHTS, FDSTOREREMOVE=1) and passing stored descriptors to the next
process (LISTEN_PID, LISTEN_FDS, LISTEN_FDNAMES). It then checks that a cut
holds while the agent crashes, while a new agent takes over, and that it
goes away when the service stops.

Usage (root, in the VM): fake-systemd.py <speculor> <policy> <probe...>
The probe is a command that exits 1 when the cut denies it, 0 when not.

FAKE_SYSTEMD_SCENARIO=canary runs `speculor daemon` instead, with its
periodic self-test made to fail (debug builds only): the daemon must exit
with status 3, the cut must hold while no process runs, and the restarted
daemon must take over without a gap (D24, scripts/vm-daemon.sh).
"""

import os
import select
import signal
import socket
import subprocess
import sys
import time

SPECULOR, POLICY, PROBE = sys.argv[1], sys.argv[2], sys.argv[3:]
WORK = "/tmp/speculor-fdstore"
os.makedirs(WORK, exist_ok=True)
NOTIFY = f"{WORK}/notify"
if os.path.exists(NOTIFY):
    os.unlink(NOTIFY)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.bind(NOTIFY)
store = {}  # name -> [fd]
ready = set()  # pids that said READY=1
fails = 0


def check(name, ok, detail=""):
    global fails
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f" ({detail})" if detail else ""), flush=True)
    if not ok:
        fails += 1


def pump(timeout):
    """Reads notifications for up to `timeout` seconds."""
    end = time.monotonic() + timeout
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return
        r, _, _ = select.select([sock], [], [], left)
        if not r:
            return
        msg, fds, _, _ = socket.recv_fds(sock, 4096, 64)
        fields = dict(
            line.split("=", 1) for line in msg.decode().splitlines() if "=" in line
        )
        if fields.get("FDSTORE") == "1":
            store.setdefault(fields.get("FDNAME", "stored"), []).extend(fds)
        else:
            for fd in fds:
                os.close(fd)
        if fields.get("FDSTOREREMOVE") == "1":
            for fd in store.pop(fields.get("FDNAME", ""), []):
                os.close(fd)
        if fields.get("READY") == "1":
            ready.add(fields.get("STATUS", "ready"))
            ready.add("any")


def probe():
    return subprocess.run(PROBE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def spawn(log, daemon=False, sabotage=None):
    """Starts speculor like systemd would: stored descriptors at 3.."""
    names, fds = [], []
    for name, lst in store.items():
        for fd in lst:
            names.append(name)
            fds.append(fd)
    pid = os.fork()
    if pid == 0:
        try:
            out = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.dup2(out, 1)
            os.dup2(out, 2)
            os.close(out)
            high = []
            for i, fd in enumerate(fds):
                os.dup2(fd, 200 + i)
                high.append(200 + i)
            for i, fd in enumerate(high):
                os.dup2(fd, 3 + i)
            os.closerange(3 + len(fds), 400)
            env = {
                "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
                "NOTIFY_SOCKET": NOTIFY,
                "LISTEN_PID": str(os.getpid()),
                "LISTEN_FDS": str(len(fds)),
                "LISTEN_FDNAMES": ":".join(names),
            }
            if not fds:
                for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
                    del env[k]
            if sabotage:
                env["SPECULOR_TEST_CANARY_FAIL"] = sabotage
            if daemon:
                argv = [SPECULOR, "daemon", "--policy", POLICY,
                        "--learned", f"{WORK}/learned.toml", "--state", f"{WORK}/state.json",
                        "--control", f"{WORK}/ctl.sock", "--canary-every", "2"]
            else:
                argv = [SPECULOR, "enforce", "--policy", POLICY]
            os.execve(SPECULOR, argv, env)
        finally:
            os._exit(127)
    return pid


def wait_ready(pid, timeout, probe_every=None):
    """Waits for READY=1 from a new process; probes meanwhile if asked.
    Returns the number of probes the cut let through."""
    ready.clear()
    leaked = 0
    end = time.monotonic() + timeout
    while time.monotonic() < end and "any" not in ready:
        pump(probe_every or 0.25)
        if probe_every and probe() == 0:
            leaked += 1
        if os.waitpid(pid, os.WNOHANG) != (0, 0):
            break
    return leaked


def canary_scenario():
    print("== daemon A, whose periodic self-test is made to fail", flush=True)
    a = spawn(f"{WORK}/a.log", daemon=True, sabotage="socket_create")
    wait_ready(a, 60)
    check("A is ready", "any" in ready)
    check("cut holds under A", probe() == 1)
    status = None
    end = time.monotonic() + 20
    while time.monotonic() < end:
        pump(0.25)
        done, st = os.waitpid(a, os.WNOHANG)
        if done:
            status = os.waitstatus_to_exitcode(st)
            break
    log_a = open(f"{WORK}/a.log").read()
    check("A exits with status 3 when a hook stops proving itself", status == 3, f"status {status}")
    check("A says why and that systemd keeps the programs", "CANARY FAILED: socket_create" in log_a
          and "programs systemd holds stay attached meanwhile" in log_a)
    check("cut still holds while no process runs", probe() == 1)
    print("== systemd restarts it: daemon B takes over (probing all along)", flush=True)
    b = spawn(f"{WORK}/b.log", daemon=True)
    leaked = wait_ready(b, 60, probe_every=0.1)
    check("B is ready", "any" in ready)
    check("no probe got through while B started", leaked == 0, f"{leaked} got through")
    pump(0.5)
    check("only B's programs are stored now", list(store) == [f"speculor-{b}"], str(list(store)))
    check("B says it took over", "took over from the previous process" in open(f"{WORK}/b.log").read())
    time.sleep(3)
    check("B's own self-tests pass (it stays up)", os.waitpid(b, os.WNOHANG) == (0, 0))
    os.kill(b, signal.SIGTERM)
    os.waitpid(b, 0)
    for lst in store.values():
        for fd in lst:
            os.close(fd)
    store.clear()
    time.sleep(0.5)
    check("nothing is left once the store is closed", probe() == 0)
    for name in ("a", "b"):
        for line in open(f"{WORK}/{name}.log").read().splitlines()[:10]:
            print(f"  | {name}: {line}")
    print(f"Summary: {'all checks passed' if fails == 0 else f'{fails} check(s) failed'}")
    sys.exit(0)


if os.environ.get("FAKE_SYSTEMD_SCENARIO") == "canary":
    canary_scenario()

print("== start A (no stored programs)", flush=True)
a = spawn(f"{WORK}/a.log")
wait_ready(a, 60)
check("A is ready", "any" in ready)
check("A handed its programs to systemd", any(n == f"speculor-{a}" for n in store), str(list(store)))
check("cut holds under A", probe() == 1)

print("== A crashes (SIGKILL)", flush=True)
os.kill(a, signal.SIGKILL)
os.waitpid(a, 0)
check("no speculor process is running", subprocess.run(["pgrep", "-x", "speculor"], stdout=subprocess.DEVNULL).returncode != 0)
check("cut still holds while systemd holds the programs", probe() == 1)

print("== B starts and takes over (probing all along)", flush=True)
b = spawn(f"{WORK}/b.log")
leaked = wait_ready(b, 60, probe_every=0.1)
check("B is ready", "any" in ready)
check("no probe got through while B started", leaked == 0, f"{leaked} got through")
pump(0.5)
check("only B's programs are stored now", list(store) == [f"speculor-{b}"], str(list(store)))
check("B says it took over", "took over from the previous process" in open(f"{WORK}/b.log").read())
check("cut holds under B", probe() == 1)

print("== stop: B exits, systemd closes the store", flush=True)
os.kill(b, signal.SIGTERM)
os.waitpid(b, 0)
log_b = open(f"{WORK}/b.log").read()
check("B says systemd holds the programs", "systemd holds the programs" in log_b)
check("cut still holds until systemd closes the store", probe() == 1)
for lst in store.values():
    for fd in lst:
        os.close(fd)
store.clear()
time.sleep(0.5)
check("nothing is left once the store is closed", probe() == 0)

print("== logs", flush=True)
for name in ("a", "b"):
    for line in open(f"{WORK}/{name}.log").read().splitlines()[:8]:
        print(f"  | {name}: {line}")
print(f"Summary: {'all checks passed' if fails == 0 else f'{fails} check(s) failed'}")
