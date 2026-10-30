#!/usr/bin/env bash
# The collision experiment in a real kernel: probe.ko prints what full_name_hash()
# returns inside the kernel and finds two names of the same length with the same
# hash; the init then creates a directory with one name's bytes, publishes the
# other as a hidden name, and asks for the directory as a tagged caller.
#
# The hash vector the probe prints is compared, value for value, with the host
# harness's implementation (scripts/dir_collide_test.c), so a collision the host
# constructs is a collision the kernel sees.  That pair is the wide-key assertion:
# the colliding name must now be visible (its head8/tail8 differ) while the hidden
# name must answer ENOENT even though a directory with its bytes exists.  The same
# init then builds the mix-key assertion: len 20/32/64 hidden names, 30 candidates
# each that keep both edges and change only the middle, all visible.
#
# Usage: scripts/run-collide-qemu.sh [kmi] [clang-dir]
#   default: android14-6.1 clang-r487747c
set -eu
cd "$(dirname "$0")/.."

kmi=${1:-android14-6.1}
clang=${2:-clang-r487747c}
ddk=${DDK_ROOT:-/opt/ddk}
cc=${ARM_CC:-aarch64-linux-gnu-gcc}
qemu=${ARM_QEMU_SYS:-qemu-system-aarch64}
objcopy=${ARM_OBJCOPY:-aarch64-linux-gnu-objcopy}
clang_bin="$ddk/clang/$clang/bin"

ko=build/ko/${kmi}_arm64_tosya.ko
[ -f "$ko" ] || { echo "no $ko -- build the module first" >&2; exit 1; }
[ -x "$clang_bin/clang" ] || { echo "missing $clang_bin/clang" >&2; exit 1; }

root=build/collide-qemu
stage=build/collide-stage
mkdir -p "$root/root" "$stage"

echo "== probe.ko ($kmi)"
ln -sfn "$PWD/scripts/collide/probe.c" "$stage/probe.c"
ln -sfn "$PWD/scripts/collide/Makefile" "$stage/Makefile"
PATH="$clang_bin:$PATH" make -s -C "$ddk/kdir/$kmi" ARCH=arm64 LLVM=1 \
  CROSS_COMPILE=aarch64-linux-gnu- M="$PWD/$stage" modules
cp "$stage/probe.ko" "$root/root/probe.ko"

echo "== initramfs"
"$cc" -static -O1 -g -std=gnu2x -DCOLLIDE_PROBE -o "$root/root/init" scripts/qemu/init.c
cp "$ko" "$root/root/tosya.ko"
( cd "$root/root" && find . | cpio -o -H newc --quiet > "../initramfs.cpio" )
"$objcopy" -O binary "$ddk/kdir/$kmi/vmlinux" "$root/Image"

img=build/qemu/apks.img
if [ ! -f "$img" ]; then
  truncate -s 64M "$img"
  sgdisk -Z -n 1:2048:0 -c 1:userdata -t 1:8300 "$img" >/dev/null
  mke2fs -q -t ext4 -O ^orphan_file,^metadata_csum_seed,^64bit,^metadata_csum -I 256 -b 4096 \
    -E offset=$((2048 * 512)) -F "$img" 12288
fi

echo "== qemu $kmi"
set +e
timeout 900 "$qemu" -M virt,gic-version=3,iommu=none -cpu max -smp 8 -m 2048 \
  -kernel "$root/Image" -initrd "$root/initramfs.cpio" \
  -device pcie-root-port,id=pcie_port1,chassis=1,slot=1 \
  -device nvme,id=nvme_ctrl0,serial=nvme-123456,bus=pcie_port1 \
  -drive file="$img",if=none,id=hd_user,format=raw,file.locking=off \
  -device nvme-ns,drive=hd_user,bus=nvme_ctrl0,nsid=1,uuid=12345678-1234-1234-1234-123456789abc,nguid=12345678123412341234123412341234,eui64=0x0011223344556677 \
  -append "console=ttyAMA0,115200 rdinit=/init loglevel=7 ${TOSYA_CMDLINE:-}" \
  -nographic -no-reboot > "$root/qemu.log" 2>&1
rc=$?
set -e
echo "qemu exit $rc (124 = the 900 s timeout)"

salt=$(sed -n 's/.*collide: parent=.* salt=\(0x[0-9a-f]*\).*/\1/p' "$root/qemu.log" | head -1)
echo
echo "== the kernel's salt and hash vector"
grep -E 'collide: parent=|collide: hash ' "$root/qemu.log" || true
echo
echo "== the host harness, same salt"
if [ -n "$salt" ]; then
  python3 -B scripts/extract_dir.py > /dev/null
  build/dir_collide_test hash-vector --salt "$salt" | grep '^hash,'
else
  echo "no salt in the log: the probe module did not load"
fi
echo
echo "== comparison"
if [ -n "$salt" ]; then
  grep -o 'collide: hash name=[^ ]* len=[0-9]* hash=0x[0-9a-f]*' "$root/qemu.log" |
    sed 's/collide: hash //' | sed 's/ /,/g' | sort > "$root/kernel.txt"
  build/dir_collide_test hash-vector --salt "$salt" | grep '^hash,' |
    sed 's/^hash,//' | sort > "$root/host.txt"
  if diff -q "$root/kernel.txt" "$root/host.txt" > /dev/null; then
    echo "the kernel and the host harness compute the same hashes ($(wc -l < "$root/host.txt") names)"
  else
    echo "MISMATCH between the kernel and the host harness" >&2
    diff "$root/kernel.txt" "$root/host.txt" >&2 || true
  fi
fi
echo
echo "== the collision and the wide-key assertion"
grep -E 'collide: pair|init: collide:' "$root/qemu.log" || true
if grep -q 'init: collide: wide-key assertion ok' "$root/qemu.log"; then
  echo "wide-key: PASS (candidate visible, hidden name ENOENT)"
else
  echo "wide-key: FAIL (no 'wide-key assertion ok' in $root/qemu.log)" >&2
  exit 1
fi
echo
echo "== the mix-key assertion"
grep -E 'init: mixkey:' "$root/qemu.log" || true
if grep -q 'init: mixkey: assertion ok' "$root/qemu.log"; then
  echo "mix-key: PASS (same len and both edges, middle changed: visible)"
else
  echo "mix-key: FAIL (no 'mixkey assertion ok' in $root/qemu.log)" >&2
  exit 1
fi
