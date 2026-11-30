#!/usr/bin/env bash
# Builds the .deb (scripts/build-deb.sh) in an Ubuntu 22.04 VM, the oldest
# distribution it installs on (D31). No root needed on this machine: qemu
# with KVM, the official cloud image (its signature checked), cloud-init
# fed over HTTP on the loopback, ssh into the VM.
#
#   scripts/vm-build-deb.sh [build-deb.sh options, e.g. --no-anchor]
#   scripts/vm-build-deb.sh --provision-only   # prepare the VM's disk, build nothing
#
# The VM's disk is kept in $SPECULOR_VM_DIR (default ~/.cache/speculor-vm)
# so the next build skips the provisioning (packages, Rust, clang). The .deb
# lands in target/deb/.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
images="${SPECULOR_VM_DIR:-$HOME/.cache/speculor-vm}"
mkdir -p "$images"
# shellcheck source=scripts/vm-cloud.sh
. scripts/vm-cloud.sh

cloud_image ubuntu-22.04
disk="$images/build-ubuntu-22.04.qcow2"
[[ -f "$disk" ]] || qemu-img create -q -f qcow2 -F qcow2 -b "$CLOUD_IMG" "$disk" 40G
# 1.5 GB, plus swap inside for the peak of the LTO link: this machine's
# memory is shared with a desktop session.
cloud_boot "$disk" speculor-build 2 1536

echo "== provisioning (once per disk)"
vm_ssh 'test -e ~/.provisioned' 2>/dev/null || vm_ssh bash -s <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo -E dpkg --configure -a          # an earlier run cut short
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  sudo swapon /swapfile
fi
sudo apt-get update -q
sudo -E apt-get install -y -q build-essential pkg-config libelf-dev zlib1g-dev curl ca-certificates gnupg
# clang from apt.llvm.org: the BPF build passes flags only recent clang knows.
curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o /tmp/llvm.asc
gpg --show-keys --with-colons /tmp/llvm.asc | grep -q '^fpr:::::::::6084F3CF814B57C1CF12EFD515CF4D18AF4F7421:' \
  || { echo "apt.llvm.org key fingerprint mismatch"; exit 1; }
sudo install -m 0644 /tmp/llvm.asc /etc/apt/trusted.gpg.d/apt.llvm.org.asc
echo "deb http://apt.llvm.org/jammy/ llvm-toolchain-jammy-23 main" | sudo tee /etc/apt/sources.list.d/llvm.list >/dev/null
sudo apt-get update -q
sudo -E apt-get install -y -q clang-23
sudo ln -sf /usr/bin/clang-23 /usr/local/bin/clang
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup.sh
sh /tmp/rustup.sh -y -q --profile minimal --default-toolchain none
touch ~/.provisioned
EOF

if [[ "${1:-}" == --provision-only ]]; then
  cloud_stop
  echo "provisioned: $disk"
  exit 0
fi

vm_ssh 'swapon --show | grep -q /swapfile || sudo swapon /swapfile'
echo "== copying the source tree"
vm_ssh 'rm -rf ~/speculor && mkdir ~/speculor'
tar -C "$repo" -c --exclude=./target --exclude=./docs --exclude=./.git \
  --exclude=./Speculor-Historico.md --exclude='./speculor-learned.toml*' . | vm_ssh 'tar -x -C ~/speculor'

echo "== building"
args=""
[[ $# -gt 0 ]] && args=$(printf ' %q' "$@")
# The build directory stays in the VM between builds (incremental, less
# memory); two jobs keep the peak low.
vm_ssh "source ~/.cargo/env && cd ~/speculor && rm -rf ~/deb && CARGO_TARGET_DIR=~/target CARGO_BUILD_JOBS=2 scripts/build-deb.sh --out ~/deb$args"
mkdir -p target/deb
vm_scp_from '~/deb/*.deb' target/deb/
cloud_stop
ls -la target/deb/
