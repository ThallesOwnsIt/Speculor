# Helpers for VMs from official cloud images (sourced, not run): download
# and check the image, boot it with cloud-init fed over HTTP on the
# loopback (no root and no ISO tools needed), ssh into it.
#
# Needs: $images (a directory for images and disks), qemu-system-x86_64,
# qemu-img, python3, ssh, gpg, curl.

# Ubuntu signs its checksum lists (fingerprint pinned here); Debian's cloud
# images publish checksums only, checked over HTTPS.
UBUNTU_CLOUD_KEY=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81   # UEC Image Automatic Signing Key

# cloud_image <ubuntu-22.04|ubuntu-24.04|debian-12|debian-13>: sets CLOUD_IMG.
cloud_image() {
  local name=$1 base file sums sig keys
  case $name in
    ubuntu-22.04|ubuntu-24.04)
      base="https://cloud-images.ubuntu.com/releases/${name#ubuntu-}/release"
      file="$name-server-cloudimg-amd64.img"; sums=SHA256SUMS; sig=SHA256SUMS.gpg
      keys=("$UBUNTU_CLOUD_KEY") ;;
    debian-12|debian-13)
      local code; code=$([[ $name == debian-12 ]] && echo bookworm || echo trixie)
      base="https://cloud.debian.org/images/cloud/$code/latest"
      file="$name-genericcloud-amd64.qcow2"; sums=SHA512SUMS; sig=""
      keys=() ;;
    *) echo "unknown image $name" >&2; return 1 ;;
  esac
  local dir="$images/$name"
  mkdir -p "$dir"
  CLOUD_IMG="$dir/$file"
  [[ -f "$dir/.verified" && -f "$CLOUD_IMG" ]] && return 0
  echo "== fetching and checking $name" >&2
  curl -fsSL -o "$dir/$sums" "$base/$sums"
  [[ -n "$sig" ]] && curl -fsSL -o "$dir/$sig" "$base/$sig"
  if [[ ! -f "$CLOUD_IMG" ]]; then
    curl -fsSL -o "$CLOUD_IMG.part" "$base/$file" && mv "$CLOUD_IMG.part" "$CLOUD_IMG"
  fi
  if [[ -n "$sig" ]]; then
    local g; g=$(mktemp -d)
    curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${keys[0]}" | gpg --homedir "$g" --quiet --import
    gpg --homedir "$g" --status-fd 1 --verify "$dir/$sig" "$dir/$sums" 2>/dev/null | grep -q "VALIDSIG ${keys[0]}" \
      || { gpgconf --homedir "$g" --kill gpg-agent; rm -rf "$g"; echo "$name: bad signature on $sums" >&2; return 1; }
    gpgconf --homedir "$g" --kill gpg-agent; rm -rf "$g"
  fi
  (cd "$dir" && grep -E "[ *]$file\$" "$sums" | sed "s| \*\?.*$file\$|  $file|" | sha${sums:3:3}sum -c --quiet -) \
    || { echo "$name: checksum mismatch" >&2; return 1; }
  touch "$dir/.verified"
}

# cloud_boot <disk> <hostname> <cpus> <mem-MB>: boots it in the background,
# waits for ssh. Sets VM_PORT, VM_KEY, VM_PID.
cloud_boot() {
  local disk=$1 host=$2 cpus=$3 mem=$4
  local run="$images/run-$host"
  mkdir -p "$run/seed"
  VM_KEY="$images/vm-key"
  [[ -f "$VM_KEY" ]] || ssh-keygen -q -t ed25519 -N '' -C speculor-vm -f "$VM_KEY"
  cat > "$run/seed/user-data" <<EOF
#cloud-config
users:
  - name: speculor
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: [$(cat "$VM_KEY.pub")]
ssh_pwauth: false
EOF
  printf 'instance-id: %s\nlocal-hostname: %s\n' "$host-$(basename "$disk")" "$host" > "$run/seed/meta-data"
  : > "$run/seed/vendor-data"
  local http; http=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  VM_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  python3 -m http.server --bind 127.0.0.1 --directory "$run/seed" "$http" >/dev/null 2>&1 &
  VM_HTTP_PID=$!
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$cpus" -m "$mem" \
    -drive "file=$disk,if=virtio" \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$VM_PORT-:22" \
    -smbios "type=1,serial=ds=nocloud-net;s=http://10.0.2.2:$http/" \
    -display none -serial "file:$run/console.log" -pidfile "$run/qemu.pid" -daemonize
  VM_PID=$(cat "$run/qemu.pid")
  # If memory runs out, the VM goes first, not the desktop around it.
  echo 1000 > "/proc/$VM_PID/oom_score_adj" 2>/dev/null || true
  trap cloud_stop EXIT
  echo "== booting $host (console: $run/console.log)" >&2
  for _ in $(seq 1 120); do
    vm_ssh -o ConnectTimeout=3 true 2>/dev/null && break
    sleep 2
  done
  vm_ssh true || { echo "$host: no ssh after 4 minutes; see $run/console.log" >&2; return 1; }
  vm_ssh 'cloud-init status --wait >/dev/null 2>&1 || true'
}

vm_ssh() {
  ssh -q -i "$VM_KEY" -p "$VM_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR speculor@127.0.0.1 "$@"
}

vm_scp_from() { # remote-glob local-dir
  scp -q -i "$VM_KEY" -P "$VM_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "speculor@127.0.0.1:$1" "$2"
}

vm_scp_to() { # local-file remote-path
  scp -q -i "$VM_KEY" -P "$VM_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$1" "speculor@127.0.0.1:$2"
}

cloud_stop() {
  if [[ -n "${VM_PID:-}" ]] && kill -0 "$VM_PID" 2>/dev/null; then
    vm_ssh 'sudo systemctl poweroff' 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$VM_PID" 2>/dev/null || break; sleep 1; done
    kill "$VM_PID" 2>/dev/null || true
  fi
  [[ -n "${VM_HTTP_PID:-}" ]] && kill "$VM_HTTP_PID" 2>/dev/null || true
  VM_PID="" VM_HTTP_PID=""
}
