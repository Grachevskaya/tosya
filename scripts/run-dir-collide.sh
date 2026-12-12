#!/usr/bin/env bash
# Adversarial review of the directory guard: collisions, false negatives, lifetime.
#
# scripts/dir_collide_test.c drives the block scripts/extract_dir.py lifts out of
# src/dir_hook.c -- the same source the kernel runs -- with the kernel's own
# full_name_hash() and a filesystem model that answers by name bytes.  Everything is
# built into build/ only; src/ is not touched.
#
# The wide-key and mix-key scenarios are the acceptance run for the 128-bit key:
# the old same-hash/same-len construction must stay visible, a candidate that keeps
# len/head8/tail8 and changes only the middle must stay visible, the four values
# are checked one at a time, and every real hidden name at len 1..255 still hides.
# The perfect scenario is the acceptance run for the table: four shapes up to 8192
# pairs, every pair hidden, and exactly one slot read per hidden query.
#
# Usage: scripts/run-dir-collide.sh [--quick] [--threads N]
#   --quick skips the 2^32 collision search and the RCU/lifetime scenarios.
set -eu
cd "$(dirname "$0")/.."
system_path=$(command -p getconf PATH)
export PATH="$system_path:$PATH"
mkdir -p build
export TMPDIR="$PWD/build"

quick=0
threads=8
while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick) quick=1 ;;
    --threads) shift; threads=${1:-8} ;;
    *) echo "usage: $0 [--quick] [--threads N]" >&2; exit 2 ;;
  esac
  shift
done

python3 -B scripts/extract_dir.py || exit 1

plain=build/dir_collide_test
asan=build/dir_collide_asan

cc_common=(-std=c23 -O2 -g -Wall -Wextra -Wno-unused-parameter
  -Wno-unused-function -Wno-unused-but-set-variable -I build -pthread)
clang "${cc_common[@]}" -o "$plain" scripts/dir_collide_test.c
clang -fsanitize=address,undefined -fno-omit-frame-pointer -O1 "${cc_common[@]:3}" \
  -I build -pthread -o "$asan" scripts/dir_collide_test.c

scenarios=$("$plain" list)

echo "== the kernel hash the harness uses, against the kernel's own =="
echo "(scripts/collide/probe.c prints what the running kernel computes; see"
echo " scripts/run-collide-qemu.sh -- its output is compared with this table)"
"$plain" salt-per-parent | grep '^csv,'

echo
echo "== scenarios (plain build) =="
fail=0
for sc in $scenarios; do
  case "$sc" in
    collide-*|wide-key) [ "$quick" = 1 ] && continue ;;
    rcu-republish|lifecycle) [ "$quick" = 1 ] && continue ;;
  esac
  set +e
  out=$("$plain" "$sc" --threads "$threads" 2>&1)
  rc=$?
  set -e
  printf '%s\n' "$out" | sed "s/^/$sc /"
  [ "$rc" = 0 ] || { echo "FAIL $sc (exit $rc)" >&2; fail=1; }
done
[ "$fail" = 0 ] || exit 1

echo
echo "== the concurrency scenarios under TSan (a race is the point) =="
tsan=build/dir_collide_tsan
clang "${cc_common[@]}" -fsanitize=thread -fno-omit-frame-pointer -O1 -I build -pthread \
  -o "$tsan" scripts/dir_collide_test.c
for sc in rcu-republish lifecycle shared-iop leak leak-device flood perfect; do
  set +e
  out=$(TSAN_OPTIONS="suppressions=$PWD/scripts/tsan.supp" timeout 600 "$tsan" "$sc" --threads "$threads" 2>&1)
  rc=$?
  set -e
  if [ "$rc" = 0 ]; then
    echo "tsan,$sc,clean"
  else
    echo "tsan,$sc,rc=$rc"
    printf '%s\n' "$out" | grep -E 'WARNING: ThreadSanitizer|#[0-9]+ .*(dir_block|dir_hook)' | head -8 | sed "s/^/  $sc /"
    fail=1
  fi
done
[ "$fail" = 0 ] || exit 1

echo
echo "== the same scenarios under ASan/UBSan (memory faults are the point) =="
for sc in $scenarios; do
  case "$sc" in
    # wide-key's collision search is the same one the plain build ran above; under
    # ASan it would only add minutes, and the wide key reads no memory it owns.
    wide-key) continue ;;
    collide-*) [ "$quick" = 1 ] && continue ;;
  esac
  set +e
  out=$("$asan" "$sc" --threads "$threads" 2>&1)
  rc=$?
  set -e
  if [ "$rc" = 0 ]; then
    echo "asan,$sc,clean"
  else
    echo "asan,$sc,rc=$rc"
    printf '%s\n' "$out" | grep -E 'ERROR: AddressSanitizer|runtime error|#[0-9]+ .*(dir_block|dir_hook)|freed by|allocated by' | head -8 | sed "s/^/  $sc /"
    fail=1
  fi
done
[ "$fail" = 0 ] || exit 1
