#!/system/bin/sh
SKIPUNZIP=0

ui_print "- Tosya (kernel module + tosya-sync)"

_arch="$(uname -m)"
[ "$_arch" = "aarch64" ] || abort "! Unsupported architecture: $_arch (arm64 only)"

# 6.1.138-android14-11-g0c3559bcd85-ab14529422 -> android14-6.1
kmi_from_uname() {
  _r="$(uname -r)"
  _branch="$(echo "$_r" | grep -oE 'android[0-9]+' | head -n1)"
  _ver="$(echo "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"

  if [ -n "$_branch" ]; then
    echo "${_branch}-${_ver}"
    return
  fi

  _cands=""
  for _c in $(ls "$MODPATH/ko" 2>/dev/null | sed 's/_arm64_tosya\.ko$//' | sort -u); do
    [ "${_c#*-}" = "$_ver" ] && _cands="$_cands $_c"
  done
  _cands="${_cands# }"
  [ "$(echo "$_cands" | wc -w)" -gt 1 ] && ui_print "! $(uname -r) fits $_cands; taking the first"
  echo "${_cands%% *}"
}

mkdir -p "$MODPATH/state"
KMI="$(kmi_from_uname)"
SRC=""
[ -n "$KMI" ] && [ -f "$MODPATH/ko/${KMI}_arm64_tosya.ko" ] && SRC="$MODPATH/ko/${KMI}_arm64_tosya.ko"

if [ -n "$SRC" ]; then
  cp -f "$SRC" "$MODPATH/ko/tosya.ko"
  echo "$KMI" > "$MODPATH/state/selected_kmi"
  for f in "$MODPATH"/ko/*_arm64_tosya.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  ui_print "- Matched $(uname -r) -> ${KMI}_arm64_tosya.ko"
else
  _want_ver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  for _f in "$MODPATH"/ko/*-"$_want_ver"_arm64_tosya.ko; do
    [ -e "$_f" ] || continue
    cp -f "$_f" "$MODPATH/ko/tosya.ko.try"
    break
  done
  ui_print "! No exact KMI match for $(uname -r) (parsed: ${KMI:-unknown})"
  ui_print "! Available KMIs: $(ls "$MODPATH/ko" | tr '\n' ' ')"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh; do
  [ -f "$f" ] && chmod 0755 "$f"
done
[ -d "$MODPATH/bin" ] && chmod 0755 "$MODPATH"/bin/*
[ -f "$MODPATH/ko/tosya.ko" ] && chmod 0644 "$MODPATH/ko/tosya.ko"

_apd=""
[ -x /data/adb/apd ] && _apd="/data/adb/apd"
[ -z "$_apd" ] && [ -x /data/adb/ap/bin/apd ] && _apd="/data/adb/ap/bin/apd"
_ksud=""
[ -x /data/adb/ksud ] && _ksud="/data/adb/ksud"
[ -z "$_ksud" ] && [ -x /data/adb/ksu/bin/ksud ] && _ksud="/data/adb/ksu/bin/ksud"

if [ "${APATCH:-}" = "true" ]; then
  _mgr="APatch"
elif [ "${KSU:-}" = "true" ]; then
  _mgr="KernelSU"
elif [ -n "$_ksud" ]; then
  _mgr="KernelSU"
elif [ -n "$_apd" ]; then
  _mgr="APatch"
else
  _mgr="Magisk"
fi

if [ "$_mgr" = "APatch" ]; then
  if [ -n "$_apd" ] && "$_apd" insmod --help >/dev/null 2>&1; then
    _loader_name="apd insmod"
  else
    abort "! This APatch build lacks 'apd insmod'; upgrade APatch first"
  fi
elif [ "$_mgr" = "KernelSU" ]; then
  _loader_name="ksud insmod"
else
  _loader_name="insmod"
  ui_print "! Note: plain insmod has no kallsyms/vermagic relocation; KernelSU or APatch is recommended."
fi
ui_print "- Root manager: $_mgr (loader: $_loader_name)"

if [ -d /data/adb/modules/hma-uidfake ] && [ ! -f /data/adb/modules/hma-uidfake/disable ]; then
  ui_print "! Note: legacy hma-uidfake is still enabled; disable it before rebooting."
fi

if [ -x "$MODPATH/bin/tosya-sync" ] && "$MODPATH/bin/tosya-sync" ping >/dev/null 2>&1; then
  if [ "$_mgr" = "KernelSU" ] && [ -f "$MODPATH/ko/tosya.ko" ] && \
     [ -f "/data/adb/modules/tosya/ko/tosya.ko" ] && \
     cmp -s "$MODPATH/ko/tosya.ko" "/data/adb/modules/tosya/ko/tosya.ko"; then
    MODULE_HOT_INSTALL_REQUEST=true
    ui_print "- Kernel tosya.ko unchanged; hot-updating userspace sync daemon."
  else
    ui_print "! Existing tosya kernel module is active in RAM."
    ui_print "! Please REBOOT once so the newly flashed tosya.ko replaces it."
  fi
elif [ "$_mgr" = "KernelSU" ]; then
  MODULE_HOT_INSTALL_REQUEST=true
  ui_print "- Reboot to auto-load at post-fs-data (protected by 1-boot crash guard),"
  ui_print "  or tap [Action] to load and sync immediately."
else
  ui_print "- Reboot to auto-load via $_loader_name at post-fs-data (protected by 1-boot crash guard)."
fi
