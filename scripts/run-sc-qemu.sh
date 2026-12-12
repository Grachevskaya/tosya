#!/usr/bin/env bash
# The side-channel hunt, three times, in the VM.
#
# scripts/qemu/init.c runs the experiments of scripts/qemu/sidechannel.inc when the kernel command
# line carries tosya.sc, and prints one CSV line per sample. A single boot is one repeat: the
# report reads the median of the three, and the spread between them is the boot-to-boot noise.
#
#   scripts/run-sc-qemu.sh [kmi]        default: android14-6.1
#
# Output: .scratch/sc-runs/<kmi>-run<N>.log, one per boot, and nothing else.
set -eu
cd "$(dirname "$0")/.."

kmi=${1:-android14-6.1}
runs=${SC_RUNS:-3}
out=.scratch/sc-runs
mkdir -p "$out"

for n in $(seq 1 "$runs"); do
  log="$out/$kmi-run$n.log"
  echo "== $kmi run $n/$runs -> $log"
  TOSYA_CMDLINE="tosya.sc tosya.scorder=$n" timeout 900 bash scripts/run-qemu.sh "$kmi" > "$log" 2>&1 ||
    { echo "run $n failed" >&2; exit 1; }
  printf '%s samples, %s\n' "$(grep -c '^sc,' "$log" || true)" \
    "$(grep -a '^sc: done' "$log" >/dev/null && echo 'done' || echo INCOMPLETE)"
done
