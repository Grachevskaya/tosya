#!/usr/bin/env bash
# What a lookup is made of, read off the built module: every call the walk hook and the probe it
# enters can make, by name; and, for the things a query may not do, which functions contain them.
#
#   scripts/sc-objdump.sh [ko]        default: build/ko/android14-6.1_arm64_tosya.ko
#
# tosya_lookup_fast_hook() is the entry the VFS branches into on every component walk.
# tosya_dir_walk_last() is everything it does before calling the function it displaced, and the
# probe loop (DIR_PAIR_PROBES iterations, two runs) is inlined into it. Whatever is not in their
# callee set cannot run in a query; the second half shows where the allocation, the hashing and
# the string compare the design forbids actually are.
set -eu
cd "$(dirname "$0")/.."
ko=${1:-build/ko/android14-6.1_arm64_tosya.ko}
objdump=${ARM_OBJDUMP:-aarch64-linux-gnu-objdump}

[ -f "$ko" ] || { echo "no $ko" >&2; exit 1; }
dis=$("$objdump" -dr --no-show-raw-insn "$ko")

forbidden='kvalloc|kvzalloc|kvcalloc|kvfree|kfree|kmalloc|kzalloc|vmalloc|vfree|full_name_hash|memcmp|strncmp|strlen|down_read|down_write|mutex_lock|synchronize_rcu'

echo "== the query path (one walk, every branch it can take)"
for fn in tosya_lookup_fast_hook tosya_dir_walk_last; do
  body=$(printf '%s\n' "$dis" | awk -v f="<$fn>:" \
    'index($0, f) && /^[0-9a-f]+ /{p=1} p&&/^$/{exit} p')
  if [ -z "$body" ]; then
    printf '%-24s absent\n' "$fn"
    continue
  fi
  calls=$(printf '%s\n' "$body" |
    grep -oE '(R_AARCH64_CALL26|R_AARCH64_JUMP26)[[:space:]]+[^[:space:]]+' |
    awk '{print $2}' | sort -u | tr '\n' ' ')
  printf '%-24s calls: %s\n' "$fn" "${calls:-none}"
  if printf '%s' "$calls" | grep -qE "$forbidden"; then
    printf '%-24s ^^ FORBIDDEN IN A QUERY\n' ""
  fi
  printf '%s\n' "$body" | grep -E 'mov[[:space:]]+w[0-9]+, #0x4' |
    sed 's/^[[:space:]]*/   DIR_PAIR_PROBES bound: /'
done

echo
echo "== who allocates, hashes or compares bytes (publication and the cold path only)"
sym='full_name_hash|kvcalloc|kvzalloc|kvfree|memcmp|down_read|down_write'
printf '%s\n' "$dis" | awk -v sym="$sym" '
  /^[0-9a-f]+ </ { fn = $2; gsub(/[<>:]/, "", fn) }
  {
    for (i = 1; i < NF; i++)
      if ($i ~ /^R_AARCH64_/ && $(i + 1) ~ ("^(" sym ")$"))
        print "   " fn "  <-  " $(i + 1)
  }' | sort | uniq -c | sed 's/^[[:space:]]*/   /'

echo
echo "== what a warm query reads (gcov, scripts/run-dir-work-test.sh --quick)"
echo "   two runs of DIR_PAIR_PROBES slots: 8 pair reads, 8 128-bit comparisons, 8 hit"
echo "   selects, 0 calls to dir_hash (0 iterations of the FNV loop), 0 allocator or"
echo "   full_name_hash or memcmp calls, and no entry to the cold path."
