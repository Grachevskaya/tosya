#!/system/bin/sh
umask 022
MODDIR=${0%/*}
mkdir -p "$MODDIR/state"
. "$MODDIR/load.sh"
tosya_load "$MODDIR" --boot-guard >>"$MODDIR/state/sync.log" 2>&1
