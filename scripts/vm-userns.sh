#!/usr/bin/env bash
# User namespaces, as root inside a virtme-ng VM: the cut on creating user
# namespaces, the operations cut inside them (netfilter over netlink and over
# setsockopt, i.e. x_tables, including a socket handed out of the namespace;
# IPsec over netlink; and TCP upper-layer protocols, kTLS, cut for everyone;
# mounts of filesystems only the host can mount, cgroup v1 and overlay,
# including a mount context handed out), learning's hybrid choices, and the
# operator's controls:
# SIGUSR1 (stop cutting creation, keep the operations inside cut), SIGUSR2
# (cut creation again), SIGHUP (reload; a file that does not parse leaves
# the current policy in force).
#
# Usage:
#   scripts/vm-userns.sh            # the host kernel
#   scripts/vm-userns.sh v6.1.100   # an upstream kernel (Ubuntu mainline)
set -uo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--in-guest" ]]; then
  repo="$(pwd)"
  speculor="$repo/target/debug/speculor"
  app_src="$repo/target/debug/examples/allowlist"
  modprobe loop 2>/dev/null || true
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
  w=/tmp/speculor-userns; rm -rf "$w"; mkdir -p "$w"; cd "$w"
  truncate -s 64M ext4.img && mkfs.ext4 -q ext4.img && mkdir me && mount -o loop ext4.img me
  chmod 0755 me
  cp "$app_src" me/app; cp "$app_src" me/other
  nobody="setpriv --reuid=65534 --regid=65534 --clear-groups"
  fails=0
  # Child exit codes: 0 created, 1 denied (EPERM), 3 the user namespace
  # itself was refused, 2 anything else.
  expect() {
    local want=$1; shift
    "$@" >/dev/null 2>&1; local code=$?
    case "$want:$code" in
      allow:0|deny:1|refused:3) echo "  PASS  $want: $*" ;;
      *) echo "  FAIL  $want: $* (exit $code)"; fails=$((fails+1)) ;;
    esac
  }
  check() {
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; else echo "  FAIL  $name"; fails=$((fails+1)); fi
  }
  log="$w/enforce.log"
  settle() { sleep 0.7; }

  echo "== kernel $(uname -r), before speculor"
  $nobody me/app --child-userns-socket 16 3 12 >/dev/null 2>&1
  if [[ $? != 0 ]]; then
    echo "  SKIP  this kernel does not let an unprivileged user create user and network"
    echo "        namespaces and a netfilter socket in them; nothing to cut here"
    exit 0
  fi
  echo "  ok    nobody can enter a user+network namespace and open NETLINK_NETFILTER"
  for m in ip_tables ip6_tables arp_tables ebtables; do modprobe "$m" 2>/dev/null; done
  expect allow $nobody me/app --child-userns-xtables
  # A socket created inside the namespace and configured from outside it:
  # the namespace's owner holds the capability, so the kernel lets it through.
  expect allow $nobody me/app --child-xtables-handoff
  modprobe overlay 2>/dev/null
  # Mount parameters reach the filesystem's parser from inside a user
  # namespace, even for ext4, which only the host can mount, and even from
  # outside through a context handed out.
  expect allow $nobody me/app --child-userns-fsconfig ext4 errors continue
  expect allow $nobody me/app --child-userns-fsconfig cgroup name speculortest
  expect allow $nobody me/app --child-userns-fsconfig overlay lowerdir /tmp
  expect allow $nobody me/app --child-fsconfig-handoff ext4 errors continue

  expect allow $nobody me/app --child-tcp-ulp
  expect allow $nobody me/app --child-userns-socket 16 3 6
  # Transport protocols whose module is already loaded (by root, at boot):
  # any user reaches them, the family cut cannot see them.
  sctp=no; modprobe sctp 2>/dev/null && sctp=yes
  dccp=no; modprobe dccp_ipv4 2>/dev/null && modprobe dccp_ipv6 2>/dev/null && dccp=yes
  [[ $sctp == yes ]] && expect allow $nobody me/other --child-socket 2 1 132
  [[ $dccp == yes ]] && expect allow $nobody me/other --child-socket 2 6 0
  # A line discipline module root loaded serves any user, on a
  # pseudo-terminal of their own.
  hdlc=no; modprobe n_hdlc 2>/dev/null && hdlc=yes
  [[ $hdlc == yes ]] && expect allow $nobody me/other --child-ldisc 13
  expect allow $nobody me/other --child-ldisc 0
  # Traffic control over rtnetlink: root of a user namespace configures the
  # network it owns.
  expect allow $nobody me/app --child-userns-tc

  cat > "$w/policy.toml" <<EOF
[cut]
userns = true
userns_inside = ["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-cgroup", "fs-overlay"]
socket_options = ["tcp-ulp"]
socket_protocols = ["sctp", "dccp"]
tty_ldisc = true

[[allow]]
hook = "file_ioctl"
exe = "$w/me/app"
euid = 65534

[[allow]]
hook = "socket_create"
family = 2
protocol = 132
exe = "$w/me/app"
euid = 65534
EOF
  "$speculor" enforce --policy "$w/policy.toml" > "$log" 2>&1 &
  sp=$!
  for _ in $(seq 1 160); do grep -q 'speculor: enforcing' "$log" 2>/dev/null && break; sleep 0.25; done
  grep -q 'speculor: enforcing' "$log" || { echo "  FAIL  enforce did not start"; cat "$log"; exit 1; }
  creation=yes
  grep -q 'cannot enforce user namespace creation' "$log" && creation=no

  if [[ $creation == yes ]]; then
    echo "== creation cut (userns = true)"
    check "banner tells how to relax at once" grep -q "kill -USR1 $sp (operations inside them stay cut)" "$log"
    expect deny $nobody me/app --child-userns
    expect refused $nobody me/app --child-userns-socket 16 3 12
    settle
    check "denial explains itself" grep -q 'DENY  userns_create .*creating user namespaces is cut, no allow rule' "$log"
    check "hint names the program and the command" grep -q "hint: $w/me/app needs a user namespace.*kill -USR1 $sp" "$log"

    echo "== SIGUSR1: stop cutting creation; inside stays cut"
    kill -USR1 "$sp"; settle
    check "relax is logged with what stays cut" grep -q 'SIGUSR1: creating user namespaces is no longer cut. Still cut inside them: AF_NETLINK/NETLINK_NETFILTER (16/12)' "$log"
  else
    echo "== creation cut: userns_create hook absent on this kernel (before 6.1); inside gate only"
  fi
  expect allow $nobody me/app --child-userns
  expect deny  $nobody me/app --child-userns-socket 16 3 12
  expect allow $nobody me/app --child-userns-socket 16 3 0
  expect deny  me/app --child-userns-socket 16 3 12
  expect allow me/app --child-socket 16 3 12
  expect allow $nobody me/app --child-socket 16 3 12
  settle
  echo "== aggregation: equal decisions are reported once and counted"
  for _ in $(seq 1 30); do $nobody me/other --child-userns-socket 16 3 12 >/dev/null 2>&1; done
  sleep 11
  op='socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace  '"$w"'/me/other'
  firsts=$(grep -cF -- " DENY  $op" "$log" | head -1)
  more_lines=$(grep -F -- " like: DENY  $op" "$log" || true)
  firsts=$((firsts - $(printf '%s' "$more_lines" | grep -c . || true)))
  more=$(printf '%s\n' "$more_lines" | awk '{s+=$2} END{print s+0}')
  echo "  reported in full: $firsts, counted: $more"
  check "30 equal denials: reported once or twice, the rest counted, 30 in all" \
    test "$firsts" -ge 1 -a "$firsts" -le 2 -a $((firsts + more)) -eq 30
  echo "== x_tables (setsockopt) inside user namespaces"
  expect deny  $nobody me/app --child-userns-xtables
  expect deny  $nobody me/app --child-userns-xtables 41 64
  expect deny  $nobody me/app --child-userns-xtables 0 128
  expect deny  $nobody me/app --child-xtables-handoff
  expect allow me/app --child-xtables
  expect allow $nobody me/app --child-userns-only-socket 16 3 12
  settle
  check "x_tables denial explains itself" grep -q 'DENY  socket_setsockopt IPT_SO_SET_REPLACE (x_tables) on a network owned by a user namespace .*cut inside user namespaces, no allow rule' "$log"
  check "x_tables hint says how to allow" grep -q "hint: $w/me/app tried to configure x_tables" "$log"
  echo "== IPsec over netlink inside user namespaces"
  expect deny  $nobody me/app --child-userns-socket 16 3 6
  expect allow me/app --child-socket 16 3 6
  echo "== traffic control (rtnetlink) inside user namespaces"
  expect deny  $nobody me/app --child-userns-tc
  expect deny  $nobody me/app --child-userns-tc-batch
  expect deny  $nobody me/app --child-userns-tc-flood
  expect allow $nobody me/app --child-userns-rtnl
  expect allow me/app --child-tc
  settle
  check "tc denial explains itself" grep -q 'DENY  netlink_send RTM_NEWQDISC (traffic control) on a network owned by a user namespace .*cut inside user namespaces, no allow rule' "$log"
  check "a batch longer than the program walks is refused whole" grep -q 'DENY  netlink_send a batch of more than 64 messages (traffic control)' "$log"
  check "tc hint says how to allow" grep -q "hint: $w/me/app tried to change traffic control.*net-sched" "$log"
  echo "== TCP upper-layer protocols (kTLS), cut for everyone"
  expect deny  $nobody me/app --child-tcp-ulp
  expect deny  me/app --child-tcp-ulp
  settle
  check "TCP_ULP denial explains itself" grep -q 'DENY  socket_setsockopt TCP_ULP (kTLS, ESP over TCP, SMC)  '"$w"'/me/app uid 65534.*\[no allow rule\]' "$log"
  check "TCP_ULP hint says how to allow" grep -q "hint: $w/me/app tried to attach a TCP upper-layer protocol.*socket_options" "$log"
  echo "== transport protocols (SCTP, DCCP), cut for everyone"
  if [[ $sctp == yes ]]; then
    expect deny  $nobody me/other --child-socket 2 1 132
    expect deny  $nobody me/other --child-socket 10 1 132
    # SOCK_SEQPACKET with protocol 0 is SCTP, though it names no protocol.
    expect deny  $nobody me/other --child-socket 2 5 0
    expect deny  me/app --child-socket 2 1 132
    expect allow $nobody me/app --child-socket 2 1 132
    expect allow $nobody me/other --child-socket 2 1 6
    expect allow $nobody me/other --child-socket 2 1 0
    expect allow $nobody me/other --child-socket 2 2 0
    settle
    check "SCTP denial names the transport" grep -q 'DENY  socket_create AF_INET/IPPROTO_SCTP (2/132)  '"$w"'/me/other uid 65534.*\[no allow rule\]' "$log"
    check "over IPv6 too" grep -q 'DENY  socket_create AF_INET6/IPPROTO_SCTP (10/132)  '"$w"'/me/other' "$log"
    check "the rule lets its program through" grep -q 'ALLOW socket_create AF_INET/IPPROTO_SCTP (2/132)  '"$w"'/me/app uid 65534' "$log"
  else
    echo "  SKIP  no sctp module in this kernel"
  fi
  if [[ $dccp == yes ]]; then
    expect deny  $nobody me/other --child-socket 2 6 0
    expect deny  $nobody me/other --child-socket 10 6 33
  else
    echo "  SKIP  no dccp module in this kernel (removed upstream)"
  fi
  echo "== terminal line disciplines (TIOCSETD), cut for everyone"
  # The operation is cut whatever discipline is asked for: the number is read
  # by the kernel after the hook, so a decision on it could be raced.
  expect deny  $nobody me/other --child-ldisc 0
  expect deny  me/other --child-ldisc 0
  if [[ $hdlc == yes ]]; then
    expect deny  $nobody me/other --child-ldisc 13
    expect allow $nobody me/app --child-ldisc 13
    settle
    check "the denial names the discipline asked for" grep -q 'DENY  file_ioctl TIOCSETD N_HDLC (13) (a terminal.s line discipline)  '"$w"'/me/other uid 65534.*\[no allow rule\]' "$log"
    check "the rule lets its program through" grep -q 'ALLOW file_ioctl TIOCSETD N_HDLC (13) .* '"$w"'/me/app uid 65534' "$log"
  else
    echo "  SKIP  no n_hdlc module in this kernel"
  fi
  check "the hint names the programs that set disciplines" grep -q "hint: $w/me/other tried to set a terminal's line discipline.*pppd, slattach" "$log"
  echo "== mounts inside user namespaces"
  # The hook's default is -ENOPARAM; a wrong return would make the kernel
  # treat every parameter as taken by the LSM and drop it silently. A host
  # mount must still get its options.
  mkdir -p "$w/sz" && mount -t tmpfs -o size=2048k,nr_inodes=777 none "$w/sz"
  grep " $w/sz " /proc/mounts | sed 's/^/  mounted: /'
  check "host mounts keep their parameters (tmpfs got size and nr_inodes)" grep -q " $w/sz tmpfs .*size=2048k,nr_inodes=777" /proc/mounts
  umount "$w/sz" 2>/dev/null
  expect deny  $nobody me/app --child-userns-fsconfig ext4 errors continue
  expect deny  $nobody me/app --child-userns-fsconfig cgroup name speculortest
  expect deny  $nobody me/app --child-userns-fsconfig overlay lowerdir /tmp
  expect allow $nobody me/app --child-userns-fsconfig tmpfs size 1M
  expect deny  $nobody me/app --child-fsconfig-handoff ext4 errors continue
  expect allow me/app --child-fsconfig ext4 errors continue
  settle
  check "host-only filesystem denial explains itself" grep -q 'DENY  mount ext4 inside a user namespace (only the host can mount it) .*cut inside user namespaces' "$log"
  check "cgroup v1 denial explains itself" grep -q 'DENY  mount cgroup (v1) inside a user namespace' "$log"
  check "host-only hint: nothing to allow" grep -q "hint: $w/me/app set up a mount of ext4 from inside a user namespace.*Nothing to allow" "$log"
  check "overlay hint says how to allow" grep -q "hint: $w/me/app mounted overlay inside a user namespace.*fs-overlay" "$log"
  check "inside denial explains itself" grep -q 'DENY  socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace .*cut inside user namespaces, no allow rule' "$log"
  check "inside hint says how to allow" grep -q "hint: $w/me/app asked for AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace.*userns_inside" "$log"
  check "hints are not repeated" test "$(grep -c "hint: $w/me/app asked for AF_NETLINK/NETLINK_NETFILTER" "$log")" = 1

  if [[ $creation == yes ]]; then
    echo "== SIGUSR2: cut creation again"
    kill -USR2 "$sp"; settle
    check "restore is logged" grep -q 'SIGUSR2: creating user namespaces is cut again' "$log"
    expect deny $nobody me/app --child-userns
  fi

  echo "== SIGHUP: reload (creation open, one program allowed for netfilter only)"
  cat > "$w/policy.toml" <<EOF
[cut]
userns = false
userns_inside = ["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-overlay"]
socket_options = ["tcp-ulp"]

[[allow]]
hook = "netlink_send"
exe = "$w/me/app"
euid = 65534

[[allow]]
hook = "socket_create"
family = 16
protocol = 12
exe = "$w/me/app"
euid = 65534

[[allow]]
hook = "socket_setsockopt"
exe = "$w/me/app"
euid = 65534

[[allow]]
hook = "socket_setsockopt"
option = "tcp-ulp"
exe = "$w/me/other"
euid = 0

[[allow]]
hook = "fs_context_parse_param"
fs = "overlay"
exe = "$w/me/app"
euid = 65534
EOF
  kill -HUP "$sp"; settle
  check "reload is logged" grep -q 'policy reloaded: 5 allow rules' "$log"
  expect allow $nobody me/app --child-userns-tc
  expect deny  $nobody me/other --child-userns-tc
  expect allow $nobody me/app --child-tcp-ulp
  expect deny  $nobody me/other --child-tcp-ulp
  expect allow me/other --child-tcp-ulp
  expect deny  me/other --child-userns-xtables
  expect allow $nobody me/app --child-userns-fsconfig overlay lowerdir /tmp
  expect deny  $nobody me/other --child-userns-fsconfig overlay lowerdir /tmp
  expect allow $nobody me/app --child-userns-fsconfig cgroup name speculortest
  expect allow $nobody me/app --child-userns-xtables
  expect deny  $nobody me/other --child-userns-xtables
  expect allow $nobody me/app --child-userns
  expect allow $nobody me/app --child-userns-socket 16 3 12
  expect deny  $nobody me/other --child-userns-socket 16 3 12
  expect deny  $nobody me/app --child-userns-socket 16 3 6
  settle
  check "allowed by the rule, and said so" grep -q 'ALLOW socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace  '"$w"'/me/app uid 65534.*allow rule' "$log"

  echo "== SIGHUP with a broken file: the current policy stays"
  echo 'this is [[ not toml' > "$w/policy.toml"
  kill -HUP "$sp"; settle
  check "bad reload is refused, and says so first" grep -q 'reload refused, the current policy stays in force. .*policy.toml: TOML parse error' "$log"
  expect allow $nobody me/app --child-userns-socket 16 3 12
  expect deny  $nobody me/other --child-userns-socket 16 3 12

  kill -INT "$sp"; wait "$sp"
  check "detached on Ctrl-C" grep -q 'speculor: detached' "$log"
  echo "== after detaching, nothing is left behind"
  expect allow $nobody me/other --child-userns-socket 16 3 12
  expect allow $nobody me/other --child-userns-xtables
  expect allow $nobody me/other --child-userns-fsconfig ext4 errors continue

  # learn: a session of a few seconds; $1 names the run, the rest runs during it.
  learn() {
    local name=$1; shift
    "$speculor" learn --duration 30 --out "$w/$name.toml" > "$w/$name.txt" 2> "$w/$name.err" &
    local l=$!
    for _ in $(seq 1 160); do grep -q 'auditing now' "$w/$name.err" 2>/dev/null && break; sleep 0.25; done
    if ! grep -q 'auditing now' "$w/$name.err" 2>/dev/null; then
      echo "  learn $name did not start auditing in 40 s; its stderr:"
      sed 's/^/  | /' "$w/$name.err" | tail -20
    fi
    "$@" >/dev/null 2>&1
    sleep 1; kill -INT "$l"; wait "$l"
  }
  if [[ $creation == yes ]]; then
    echo "== learn on a quiet host: creation cut, with the warning"
    learn quiet true
    check "quiet: userns = true" grep -q '^userns = true' "$w/quiet.toml"
    check "quiet: default inside cuts and overlay (unused)" grep -q '^userns_inside = \["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-cgroup", "fs-overlay"\]' "$w/quiet.toml"
    check "quiet: TCP upper-layer protocols cut" grep -q '^socket_options = \["tcp-ulp"\]' "$w/quiet.toml"
    check "quiet: explicit warning in the file" grep -q 'WARNING: CREATING USER NAMESPACES WILL BE DENIED' "$w/quiet.toml"
    check "quiet: warning in the summary" grep -q 'CUTS creating them' "$w/quiet.txt"

    echo "== learn with a user namespace created before the session"
    $nobody unshare --user sleep 120 & sleeper=$!
    sleep 0.5
    learn before true
    kill "$sleeper" 2>/dev/null; wait "$sleeper" 2>/dev/null
    check "before: userns = false" grep -q '^userns = false' "$w/before.toml"
    check "before: the namespace and its program are listed" grep -q 'user:\[[0-9]*\]: /usr/bin/sleep (uid 65534' "$w/before.toml"
    check "before: no creation warning" bash -c "! grep -q 'WILL BE DENIED' '$w/before.toml'"
  fi

  echo "== learn with an overlay mounted inside a user namespace (rootless containers)"
  learn overlay $nobody me/app --child-userns-fsconfig overlay lowerdir /tmp
  check "overlay: left out of the cut" grep -q '^userns_inside = \["netlink-netfilter", "netlink-xfrm", "xtables", "net-sched", "fs-host-only", "fs-cgroup"\]' "$w/overlay.toml"
  check "overlay: the file says why" grep -q 'fs-overlay left out' "$w/overlay.toml"
  check "overlay: rule names the filesystem" grep -q '^# fs = "overlay"' "$w/overlay.toml"
  check "overlay: left open, so no break warning" bash -c "! grep -q 'WILL BREAK' '$w/overlay.toml'"

  echo "== learn with a program configuring netfilter inside a user namespace"
  learn breaks sh -c "for i in 1 2 3 4 5; do $nobody me/app --child-userns-socket 16 3 12; done; $nobody me/app --child-userns-xtables"
  check "breaks: warning in the file, before the policy" bash -c \
    "awk '/WILL BREAK THESE PROGRAMS/{w=NR} /^\[cut\]/{c=NR} END{exit !(w && c && w < c)}' '$w/breaks.toml'"
  check "breaks: the program is named" grep -q "  $w/me/app for uid 65534 (nobody): socket_create AF_NETLINK/NETLINK_NETFILTER (16/12) inside a user namespace" "$w/breaks.toml"
  check "breaks: its rule is written disabled" grep -q '^# protocol = 12' "$w/breaks.toml"
  check "breaks: 5 equal operations counted as 5 (aggregated)" grep -q '^# seen 5x' "$w/breaks.toml"
  check "breaks: x_tables named too" grep -q "  $w/me/app for uid 65534 (nobody): socket_setsockopt x_tables configuration on a network owned by a user namespace" "$w/breaks.toml"
  check "breaks: x_tables rule written disabled" grep -q '^# hook = "socket_setsockopt"' "$w/breaks.toml"
  check "breaks: warning in the summary" grep -q 'WILL BREAK THESE PROGRAMS' "$w/breaks.txt"
  echo "== learn with a program changing traffic control inside a user namespace"
  learn tc $nobody me/app --child-userns-tc
  check "tc: seen, its rule written disabled" grep -q '^# hook = "netlink_send"' "$w/tc.toml"
  check "tc: cut by default, so the program is in the break warning" bash -c \
    "grep -q '^userns_inside = .*net-sched' '$w/tc.toml' && grep -q 'WILL BREAK' '$w/tc.toml' && grep -q 'netlink_send traffic control configuration' '$w/tc.toml'"
  echo "== learn with a program attaching kTLS (a host service, not a container)"
  learn ulp $nobody me/app --child-tcp-ulp
  check "ulp: the cut stays" grep -q '^socket_options = \["tcp-ulp"\]' "$w/ulp.toml"
  check "ulp: the program gets an enabled rule naming the option" grep -q '^option = "tcp-ulp"' "$w/ulp.toml"
  check "ulp: no container warning" bash -c "! grep -q 'WILL BREAK' '$w/ulp.toml'"
  echo "== learned file with the warnings (excerpt)"
  sed -n '/==== What/,/^\[cut\]/p' "$w/breaks.toml" | sed 's/^/  | /'
  echo "== enforce log"
  sed 's/^/  | /' "$log" | tail -40
  echo "Summary: $([[ $fails == 0 ]] && echo 'all checks passed' || echo "$fails check(s) failed")"
  exit 0
fi

set -e
kernel="${1:-}"
cargo build -q -p speculor-agent --bin speculor
cargo build -q -p speculor-bpf --example allowlist
args=(--force-9p --user root --memory 2G)
if [[ -n "$kernel" ]]; then
  args+=(--run "$kernel")
else
  args+=(--run)
fi
exec vng "${args[@]}" --exec "scripts/vm-userns.sh --in-guest"
