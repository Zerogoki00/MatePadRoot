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
# The KernelSU Manager runs as untrusted_app and overwrites /data/adb/ksud with
# a real binary when it first initializes; keep the wrapper symlink in place
# (move any physical Manager copy into the 0700 directory, as HBN does).
if [ -e "$BASE/ksud" ] && [ ! -L "$BASE/ksud" ]; then
	mv -f "$BASE/ksud" "$K/bin/ksud.mgr_bak" 2>/dev/null || rm -f "$BASE/ksud"
	chmod 0600 "$K/bin/ksud.mgr_bak" 2>/dev/null || true
fi
rm -f "$BASE/ksud"
ln -sf "$K/bin/ksud" "$BASE/ksud"
chmod 0600 /dev/ksu_hbn 2>/dev/null || true
# BKY-W09 policy note: appdomain has directory search on system_file, but only
# getattr on system_data_file.  The KernelSU Manager's app-domain "su" fallback
# must traverse /data/adb and execute /data/adb/su, so label /data/adb itself
# system_file (0711) rather than HBN's system_data_file.
chcon u:object_r:system_file:s0 "$BASE" 2>/dev/null || true
chcon -h u:object_r:system_file:s0 "$BASE/ksud" 2>/dev/null || true
chcon u:object_r:system_file:s0 "$BASE/su" 2>/dev/null || true
echo "BKY_KSU_USERSPACE_OK"
