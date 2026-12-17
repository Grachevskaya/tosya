#!/system/bin/sh
umask 022
MODDIR=${0%/*}
LOG="$MODDIR/state/sync.log"
mkdir -p "$MODDIR/state"
. "$MODDIR/load.sh"

echo "========================================"
echo " Tosya Status & HMA Sync"
echo " Kernel: $(uname -r)"
[ -f "$MODDIR/state/selected_kmi" ] && echo " Selected KMI: $(cat "$MODDIR/state/selected_kmi")"
echo "========================================"

if ! tosya_load "$MODDIR" manual; then
  echo "[FAIL] Module load failed; recent kernel log:"
  dmesg | grep -i 'tosya' | tail -n 20
  exit 1
fi

echo ""
echo "--- Running immediate HMA sync ---"
"$MODDIR/bin/tosya-sync" \
  --once \
  --state-dir "$MODDIR/state" \
  --log "$LOG" \
  --status-prop "$MODDIR/module.prop"
rc=$?

# Ensure background daemon is running (single-instance lock protects duplicates;
# ignore SIGHUP and detach stdio so closing APatch/KSU Action UI does not kill it).
(
  trap '' HUP
  exec "$MODDIR/bin/tosya-sync" \
    --quiet \
    --state-dir "$MODDIR/state" \
    --log "$LOG" \
    --status-prop "$MODDIR/module.prop"
) </dev/null >/dev/null 2>&1 &

echo ""
echo "--- Kernel Status ---"
"$MODDIR/bin/tosya-sync" status

if [ -f "$LOG" ]; then
  echo ""
  echo "--- Recent sync.log ---"
  tail -n 15 "$LOG"
fi
exit $rc
