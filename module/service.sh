#!/system/bin/sh
umask 022
MODDIR=${0%/*}
mkdir -p "$MODDIR/state"
. "$MODDIR/load.sh"

tosya_load "$MODDIR" manual >>"$MODDIR/state/sync.log" 2>&1

if [ -x "$MODDIR/bin/tosya-sync" ]; then
  (
    trap '' HUP
    exec "$MODDIR/bin/tosya-sync" \
      --quiet \
      --state-dir "$MODDIR/state" \
      --log "$MODDIR/state/sync.log" \
      --status-prop "$MODDIR/module.prop"
  ) </dev/null >/dev/null 2>&1 &
fi

# Fallback crash-guard cleanup for root managers without boot-completed.sh.
(
  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 90 ]; do
    sleep 1
    i=$((i + 1))
  done
  rm -f "$MODDIR/state/booting"
) >/dev/null 2>&1 &
