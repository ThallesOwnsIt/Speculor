#!/usr/bin/env bash
# Builds the speculor .deb. Run it on the oldest distribution it must
# install on: the binary needs the glibc it was built against or newer
# (Ubuntu 22.04 -> glibc 2.35: Ubuntu 22.04+, Debian 12+).
# scripts/vm-build-deb.sh runs it in an Ubuntu 22.04 VM.
#
#   scripts/build-deb.sh [--out DIR] [--revision N] [--no-anchor]
#
# Every package handed to a host needs a higher --revision than the last one
# (or a new version): apt keeps an installed package of the same version and
# silently skips the new file.
#
# libbpf, libelf and zlib are linked in (feature speculor-bpf/static), so
# the package depends on libc6 alone. It carries the trust anchor
# packaging/trust/root.json (the production root, from the key ceremony);
# --no-anchor builds without it, for tests: such a host imports no shields.
set -euo pipefail
umask 022                  # the files' modes in the package do not depend on the builder's
cd "$(dirname "$0")/.."
repo="$(pwd)"
out="$repo/target/deb" revision=1 anchor=1
while [[ $# -gt 0 ]]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --revision) revision=$2; shift 2 ;;
    --no-anchor) anchor=0; shift ;;
    *) echo "unknown argument $1"; exit 2 ;;
  esac
done
if [[ $anchor == 1 && ! -f packaging/trust/root.json ]]; then
  echo "packaging/trust/root.json is missing: run the key ceremony first, or --no-anchor for a test build"
  exit 1
fi
command -v dpkg-deb >/dev/null || { echo "dpkg-deb not found"; exit 1; }

# libelf.a and libz.a (libelf-dev, zlib1g-dev) live in the multiarch
# directory, where libbpf-sys looks only when told.
multiarch=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
for a in libelf.a libz.a; do
  [[ -f "/usr/lib/$multiarch/$a" ]] || { echo "missing /usr/lib/$multiarch/$a (libelf-dev, zlib1g-dev)"; exit 1; }
done
LIBBPF_SYS_LIBRARY_PATH="/usr/lib/$multiarch" \
  cargo build --release --locked -p speculor-agent --bin speculor --features speculor-bpf/static
bin="${CARGO_TARGET_DIR:-target}/release/speculor"

# Only the C library may stay dynamic.
needed=$(objdump -p "$bin" | awk '/NEEDED/ {print $2}' | sort)
for lib in $needed; do
  case $lib in
    libc.so.6|libgcc_s.so.1|libm.so.6|ld-linux-x86-64.so.2|ld-linux-aarch64.so.1) ;;
    *) echo "unexpected dynamic library $lib (the static build should link it in)"; exit 1 ;;
  esac
done
glibc=$(objdump -T "$bin" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sed 's/GLIBC_//' | sort -Vu | tail -1)
depends="libc6 (>= $glibc), curl"
grep -qx 'libgcc_s.so.1' <<<"$needed" && depends="$depends, libgcc-s1"

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)-$revision"
arch=$(dpkg --print-architecture)
maintainer="${SPECULOR_MAINTAINER:-Thalles Luan <https://github.com/ThallesOwnsIt>}"

tree=$(mktemp -d)
chmod 0755 "$tree"
trap 'rm -rf "$tree"' EXIT
install -D -m 0755 "$bin" "$tree/usr/sbin/speculor"
strip --strip-unneeded "$tree/usr/sbin/speculor"
install -d "$tree/usr/lib/systemd/system"
sed 's|^ExecStart=/usr/local/sbin/speculor |ExecStart=/usr/sbin/speculor |' packaging/systemd/speculor.service \
  > "$tree/usr/lib/systemd/system/speculor.service"
install -m 0644 packaging/systemd/speculor-shield-update.service packaging/systemd/speculor-shield-update.timer \
  "$tree/usr/lib/systemd/system/"
grep -q '^ExecStart=/usr/sbin/speculor daemon' "$tree/usr/lib/systemd/system/speculor.service" \
  || { echo "could not point the unit at /usr/sbin/speculor"; exit 1; }
install -D -m 0644 packaging/speculor.env "$tree/etc/speculor/speculor.env"
[[ $anchor == 1 ]] && install -D -m 0644 packaging/trust/root.json "$tree/usr/share/speculor/root.json"
install -D -m 0644 packaging/deb/copyright "$tree/usr/share/doc/speculor/copyright"
install -m 0644 LICENSE "$tree/usr/share/doc/speculor/LICENSE"
install -d "$tree/DEBIAN"
install -m 0755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$tree/DEBIAN/"
echo /etc/speculor/speculor.env > "$tree/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$tree" | cut -f1)
sed -e "s|@VERSION@|$version|" -e "s|@ARCH@|$arch|" -e "s|@MAINTAINER@|$maintainer|" \
    -e "s|@DEPENDS@|$depends|" -e "s|@SIZE@|$size|" packaging/deb/control.in > "$tree/DEBIAN/control"

mkdir -p "$out"
deb="$out/speculor_${version}_${arch}.deb"
dpkg-deb --root-owner-group -Zxz --build "$tree" "$deb" >/dev/null
echo "built $deb"
dpkg-deb -f "$deb" Package Version Architecture Depends
dpkg-deb -c "$deb" | awk '{print "  " $1, $6}'
sha256sum "$deb"
