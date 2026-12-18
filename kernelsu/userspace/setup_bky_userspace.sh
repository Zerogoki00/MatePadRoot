#!/system/bin/sh
# Deploy the BKY-W09 /data/adb userspace layout for the ported KernelSU LKM.
# Run as root (e.g. from the dumpstate root shell). Inputs are staged in
# /data/local/tmp: ksu_ksud_real (libksud.so), ksu_ksud_wrapper, ksu_su.
set -e
BASE=/data/adb
K="$BASE/ksu"
SRC=/data/local/tmp

mkdir -p "$K/bin" "$K/lib" "$K/log" "$K/module_configs" "$K/profile/selinux" "$K/profile/templates" "$BASE/modules"
cp -f "$SRC/ksu_ksud_real" "$K/bin/ksud.real"
cp -f "$SRC/ksu_ksud_wrapper" "$K/bin/ksud"
cp -f "$SRC/ksu_su" "$K/bin/su"
cp -f "$SRC/ksu_su" "$BASE/su"
chmod 755 "$K/bin/ksud" "$K/bin/ksud.real" "$K/bin/su" "$BASE/su"
chown 0:0 "$BASE" "$K" "$K/bin" "$K/bin/ksud" "$K/bin/ksud.real" "$K/bin/su" "$BASE/su"
chmod 0711 "$BASE"
chmod 0700 "$K" "$BASE/modules"
ln -sf "$K/bin/ksud" "$BASE/ksud"
chmod 0600 /dev/ksu_hbn 2>/dev/null || true
chcon u:object_r:system_data_file:s0 "$BASE" 2>/dev/null || true
chcon u:object_r:system_file:s0 "$BASE/su" 2>/dev/null || true
echo "BKY_KSU_USERSPACE_OK"
