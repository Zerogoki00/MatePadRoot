/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * KernelSU uapi 6/7 compatibility layer header file
 * Based on official KernelSU APK (me.weishu.kernelsu, v3.3.2 / 32767, uapi: 7)
 * Embedded lib/arm64-v8a/libkernelsu.so and lib/arm64-v8a/libksud.so static disassembly empirical extraction.
 */

#ifndef _KSU_UAPI_V6_H
#define _KSU_UAPI_V6_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u8 ksu_u8_t;
typedef __u16 ksu_u16_t;
typedef __u32 ksu_u32_t;
typedef __s32 ksu_s32_t;
typedef __u64 ksu_u64_t;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t ksu_u8_t;
typedef uint16_t ksu_u16_t;
typedef uint32_t ksu_u32_t;
typedef int32_t ksu_s32_t;
typedef uint64_t ksu_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * UAPI version and kernel driver version constants
 * in accordance with:
 * - libkernelsu.so: Java_me_weishu_kernelsu_Natives_getManagerUAPIVersion @ 0x54f0: mov w0, #0x6
 * - libksud.so: .rodata version string "3.3.1-61-g339c2ac7 (uapi: 6)" @ 0x2a000+
 * - libkernelsu.so: Java_me_weishu_kernelsu_Natives_getVersion @ 0x5484: cmp w0, #0x0; b.gt (requires version > 0)
 */
#define KSU_UAPI_VERSION		7U
#define KSU_KERNEL_VER_CODE		32767U

/*
 * Anonymous inode driver file descriptor name
 * in accordance with:
 * - libkernelsu.so: .rodata @ 0x1338 constant string "[ksu_driver]"
 * - libkernelsu.so: @ 0x66ec..0x67c0 Traverse /proc/self/fd and identify it with strstr(readlink_buf, "[ksu_driver]")
 * - libksud.so: .rodata @ 0x2be42a constant string "anon_inode:[ksu_driver]"
 */
#define KSU_DRIVER_ANON_NAME		"[ksu_driver]"

/*
 * Flag bits returned by GET_INFO (struct ksu_get_info_cmd.flags)
 * Basis: libkernelsu.so spells [sp,#0x18] (version) and [sp,#0x1c] (flags) as 64-bit and returns:
 * - Natives_isLkmMode      @ 0x5590: ubfx x0, x0, #32, #1 -> bit 0
 * - Natives_isManager      @ 0x55e0: ubfx x0, x0, #33, #1 -> bit 1
 * - Natives_isLateLoadMode @ 0x55c0: ubfx x8, x0, #34, #1 -> bit 2
 * - Natives_isPrBuild      @ 0x5604: ubfx x8, x0, #35, #1 -> bit 3
 * - Natives_isLkmBundled   @ 0x55a4: mov x8, #0x1100000000; bics -> bit 4 | bit 0
 */
#define KSU_GET_INFO_FLAG_LKM		(1U << 0)
#define KSU_GET_INFO_FLAG_MANAGER	(1U << 1)
#define KSU_GET_INFO_FLAG_LATE_LOAD	(1U << 2)
#define KSU_GET_INFO_FLAG_PR_BUILD	(1U << 3)
#define KSU_GET_INFO_FLAG_LKM_BUNDLED	(1U << 4)

/*
 * Feature ID enumeration (KSU_IOCTL_GET_FEATURE / KSU_IOCTL_SET_FEATURE)
 * in accordance with:
 * - libkernelsu.so: Natives_isSuEnabled / setSuEnabled @ 0x62d8..0x6330 -> id=0 (su_compat)
 * - libkernelsu.so: Natives_isKernelUmountEnabled / setKernelUmountEnabled @ 0x6344..0x63a0 -> id=1
 * - libkernelsu.so: Natives_isSelinuxHideEnabled / setSelinuxHideEnabled @ 0x63ac..0x6420 -> id=4
 * - libksud.so: .rodata @ 0x2b517f feature table: "su_compat", "kernel_umount", "sulog", "selinux_hide", "shell_su_adb_only"
 */
#define KSU_FEATURE_SU_COMPAT		0U
#define KSU_FEATURE_KERNEL_UMOUNT	1U
#define KSU_FEATURE_ENHANCED_SECURITY	2U
#define KSU_FEATURE_SULOG		3U
#define KSU_FEATURE_SELINUX_HIDE	4U
#define KSU_FEATURE_SHELL_SU_ADB_ONLY	5U

/*
 * Incident reporting ID (KSU_IOCTL_REPORT_EVENT)
 * Based on: libksud.so @ 0x377b98 (mov w8, #0x4; bl 0x36283c) and @ 0x395900 event reporting branch
 */
#define KSU_EVENT_POST_FS_DATA		1U
#define KSU_EVENT_BOOT_COMPLETED	2U
#define KSU_EVENT_MODULE_MOUNTED	3U
#define KSU_EVENT_LATE_LOAD		4U

/*
 * App Profile Constants
 * in accordance with:
 * - libkernelsu.so: getAppProfile @ 0x5694: mov w8, #0x4 (version=4)
 * - libkernelsu.so: getAppProfile @ 0x56a0: mov w2, #0x100 (key/template length 256)
 * - libkernelsu.so: getAppProfile @ 0x59d8..0x5bb4: groups up to 32 items, selinux_domain 64 bytes
 */
#define KSU_APP_PROFILE_VER		4U
#define KSU_MAX_PACKAGE_NAME		256U
#define KSU_MAX_GROUPS			32U
#define KSU_SELINUX_DOMAIN		64U

/*
 * 1. GET_INFO (0x80104b02 / compatible with old version 0x80004b02)
 * in accordance with:
 * - libksud.so @ 0x37ddd4..0x37dde8: w1=0x80104b02 (_IOR('K', 2, 16)), 16 bytes are cleared and passed in
 * - libksud.so @ 0x37ddfc..0x37de14: fallback on failure w1=0x80004b02 (old version 12 bytes: version/flags/features)
 * - libkernelsu.so @ 0x54dc..0x54e8 & 0x6674..0x66a0: Also try 0x80104b02 first, fall back to 0x80004b02
 */
struct ksu_get_info_cmd {
	ksu_u32_t version;
	ksu_u32_t flags;
	ksu_u32_t features;
	ksu_u32_t uapi_version;
};

/*
 * 2. REPORT_EVENT (0x40004b03)
 * Based on: libksud.so @ 0x36285c (mov w1, #0x4b03; bl 0x49cfd0 -> movk w1, #0x4000, lsl #16)
 *       and @ 0x377b98 / 0x39590c: str w0, [sp, #0xc] incoming u32 event
 */
struct ksu_report_event_cmd {
	ksu_u32_t event;
};

/*
 * 3. SET_SEPOLICY (0xc0004b04)
 * Based on: libksud.so @ 0x396a78..0x396ac0:
 *       mov w1, #0x4b04; bl 0x4a1018 (movk w1, #0xc000, lsl #16), passing in {u64 len, u64 ptr} (16B)
 */
struct ksu_set_sepolicy_cmd {
	ksu_u64_t data_len;
	ksu_u64_t data_ptr;
};

/*
 * 4. CHECK_SAFEMODE (0x80004b05)
 * in accordance with:
 * - libkernelsu.so: isSafeMode @ 0x555c: mov w1, #0x4b05; movk w1, #0x8000, lsl #16; ldrb w8,[sp,#0xc]
 * - libksud.so @ 0x38a9b8..0x38a9cc: mov w1, #0x4b05; movk w1, #0x8000, lsl #16; ldurb w8,[x29,#-0x24]
 */
struct ksu_check_safemode_cmd {
	ksu_u8_t in_safe_mode;
};

/*
 * 5. NEW_GET_ALLOW_LIST / NEW_GET_DENY_LIST header (0xc0044b06 / 0xc0044b07; compatible with 0xc0004b06 / 0xc0004b07)
 * Based on: libkernelsu.so: Natives_getSuperuserCount @ 0x5504..0x5528:
 *       str wzr, [sp,#0xc]; mov w1, #0x4b06; movk w1, #0xc004, lsl #16; ldrh w8, [sp,#0xe]
 *       The description header 4 bytes are: [0..1] u16 count (input buffer capacity/actual number of output items), [2..3] u16 total_count,
 *       Followed by count u32 uids (to avoid C++ flexible array compatibility issues, define a 4-byte fixed header separately)
 */
struct ksu_new_get_allow_list_hdr {
	ksu_u16_t count;
	ksu_u16_t total_count;
};

/*
 * 6. UID_GRANTED_ROOT (0xc0004b08) and UID_SHOULD_UMOUNT (0xc0004b09)
 * Based on: libkernelsu.so: Natives_uidShouldUmount @ 0x629c..0x62c4:
 *       str xzr, [sp,#0x8]; str w2, [sp,#0x8]; mov w1, #0x4b09; movk w1, #0xc000; ldrb w8, [sp,#0xc]
 *       That is, an 8-byte structure: offset 0 is u32 uid, offset 4 is u8, and the result is a Boolean value
 */
struct ksu_uid_granted_root_cmd {
	ksu_u32_t uid;
	ksu_u8_t granted;
	ksu_u8_t _pad[3];
};

struct ksu_uid_should_umount_cmd {
	ksu_u32_t uid;
	ksu_u8_t should_umount;
	ksu_u8_t _pad[3];
};

/*
 * 7. GET_MANAGER_APPID (0xc0004b0a)
 * Basis: KernelSU uapi 6 command table number 10 (0x0a), read and write 4 bytes u32 appid
 */
struct ksu_get_manager_appid_cmd {
	ksu_u32_t appid;
};

/*
 * 8. GET_APP_PROFILE (0xc0004b0b) & SET_APP_PROFILE (0x40004b0c)
 * Based on: libkernelsu.so: Natives_getAppProfile @ 0x5688..0x5bf0 and Natives_setAppProfile @ 0x5f0c..0x622c:
 * - Total size 0x310 (784B): mov w2, #0x310
 * - +0x000: u32 version (4)
 * - +0x004: char key[256]
 * - +0x104: s32 current_uid (str w20, [sp,#0x164]; 0x164-0x60=0x104)
 * - +0x108: u8 allow_su (ldrb w9, [sp,#0x168]; 0x168-0x60=0x108)
 * - +0x110: rp_config.use_default / nrp_config.use_default (ldrb w3, [sp,#0x170]; 0x170-0x60=0x110)
 * - +0x111: rp_config.template_name[256] / nrp_config.profile.umount_modules (0x171-0x60=0x111)
 * - +0x218: rp_config.profile (struct ksu_root_profile, 0xf8 = 248B):
 *     +0x00 (0x218): s32 uid (0x278-0x60)
 *     +0x04 (0x21c): s32 gid (0x27c-0x60)
 *     +0x08 (0x220): s32 groups_count (0x280-0x60)
 *     +0x0c (0x224): s32 groups[32] (128B)
 *     +0x90 (0x2a8): capabilities { u64 effective, permitted, inheritable } (24B)
 *     +0xa8 (0x2c0): char selinux_domain[64] (add x1, x9, #0x2c0)
 *     +0xe8 (0x300): s32 namespaces (0x360-0x60)
 *     +0xf0 (0x308): u64 flags (0x368-0x60)
 */
struct ksu_root_profile {
	ksu_s32_t uid;
	ksu_s32_t gid;
	ksu_s32_t groups_count;
	ksu_s32_t groups[KSU_MAX_GROUPS];
	ksu_u32_t _pad_cap;
	struct {
		ksu_u64_t effective;
		ksu_u64_t permitted;
		ksu_u64_t inheritable;
	} capabilities;
	char selinux_domain[KSU_SELINUX_DOMAIN];
	ksu_s32_t namespaces;
	ksu_u32_t _pad_ns;
	ksu_u64_t flags;
};

struct ksu_non_root_profile {
	ksu_u8_t umount_modules;
};

struct ksu_app_profile {
	ksu_u32_t version;
	char key[KSU_MAX_PACKAGE_NAME];
	ksu_s32_t current_uid;
	ksu_u8_t allow_su;
	ksu_u8_t _pad0[7];
	union {
		struct {
			ksu_u8_t use_default;
			char template_name[KSU_MAX_PACKAGE_NAME];
			ksu_u8_t _pad1[7];
			struct ksu_root_profile profile;
		} rp_config;
		struct {
			ksu_u8_t use_default;
			struct ksu_non_root_profile profile;
		} nrp_config;
	};
};

/*
 * 9. GET_FEATURE (0xc0004b0d) & SET_FEATURE (0x40004b0e)
 * Based on: libkernelsu.so @ 0x6864..0x694c and libksud.so @ 0x395770..0x395880:
 * - GET_FEATURE: w1=0xc0004b0d, +0x00 u32 id, +0x08 u64 value, +0x10 u8 supported (24B)
 * - SET_FEATURE: w1=0x40004b0e, +0x00 u32 id, +0x08 u64 value (16B)
 */
struct ksu_get_feature_cmd {
	ksu_u32_t id;
	ksu_u32_t _pad0;
	ksu_u64_t value;
	ksu_u8_t supported;
	ksu_u8_t _pad1[7];
};

struct ksu_set_feature_cmd {
	ksu_u32_t id;
	ksu_u32_t _pad0;
	ksu_u64_t value;
};

/*
 * 10. GET_WRAPPER_FD (0x40004b0f)
 * Based on: libksud.so @ 0x37c934..0x37c99c:
 *       stp w0, wzr, [x29, #-0x10]; mov w1, #0x4b0f; bl 0x49cfd0 (movk #0x4000) -> return new fd
 */
struct ksu_get_wrapper_fd_cmd {
	ksu_s32_t fd;
	ksu_u32_t flags;
};

/*
 * 11. MANAGE_MARK (0xc0004b10)
 * Based on: libksud.so @ 0x3627d8 & @ 0x497f40..0x497f4c:
 *       str w8, [sp,#0x5b0] (op), str w19, [sp,#0x5b4] (pid), str wzr, [sp,#0x5b8] (result)
 */
struct ksu_manage_mark_cmd {
	ksu_u32_t operation;
	ksu_s32_t pid;
	ksu_u32_t result;
};

/*
 * 12. NUKE_EXT4_SYSFS (0x40004b11)
 * Based on: libksud.so @ 0x37e13c..0x37e160: str x22, [sp,#0xc50]; mov w1, #0x4b11; movk #0x4000
 */
struct ksu_nuke_ext4_sysfs_cmd {
	ksu_u64_t arg;
};

/*
 * 13. ADD_TRY_UMOUNT (0x40004b12)
 * Based on: libksud.so @ 0x37f464..0x37f478:
 *       str x21, [sp,#0x2e0] (arg), str w19, [sp,#0x2e8] (flags), strb w8, [sp,#0x2ec] (mode)
 */
struct ksu_add_try_umount_cmd {
	ksu_u64_t arg;
	ksu_u32_t flags;
	ksu_u8_t mode;
	ksu_u8_t _pad[3];
};

/*
 * 14. SET_INIT_PGRP (0x00004b13) / LATE_LOAD_COMPLETE (0x00004b15)
 * Basis: libksud.so @ 0x38ad4c & @ 0x37bc6c: both call parameterless package 0x362944 (mov x2, xzr)
 *
 * 15. GET_SULOG_FD (0x40044b14)
 * Based on: libksud.so @ 0x387b08..0x387b28: str wzr, [sp,#0xb90]; w1 = 0x40044b14 (_IOW('K', 0x14, 4))
 *
 * 16. COMPAT_BATCH / V6_EXT_0x16 (0x40184b16)
 * Based on: libksud.so @ 0x37e554..0x37e584: w1 = 0x40184b16 (_IOW('K', 0x16, 24)), 24-byte structure
 */
struct ksu_get_sulog_fd_cmd {
	ksu_u32_t flags;
};

struct ksu_batch_cmd_v16 {
	ksu_u64_t arg0;
	ksu_u64_t arg1;
	ksu_u32_t count;
	ksu_u32_t flags;
};

/*
 * 17. CHECK_FASTBOOTD_RESCUE (0x80004b17)
 * Based on: v3.3.2 (32767) libksud.so: mov w1, #0x4b17; movk w1, #0x8000, lsl #16; ldrb w8, [sp, #0x4]
 */
struct ksu_check_fastbootd_cmd {
	ksu_u8_t in_fastbootd_rescue;
};

/* ioctl command number definition (corresponds to libkernelsu.so / libksud.so disassembly instruction words one by one) */
#define KSU_IOCTL_MAGIC			'K'

#define KSU_IOCTL_GRANT_ROOT		_IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x01, 0)
#define KSU_IOCTL_GET_INFO		_IOR(KSU_IOCTL_MAGIC, 0x02, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_INFO_LEGACY	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x02, 0)
#define KSU_IOCTL_REPORT_EVENT		_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x03, 0)
#define KSU_IOCTL_SET_SEPOLICY		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x04, 0)
#define KSU_IOCTL_CHECK_SAFEMODE	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x05, 0)
#define KSU_IOCTL_NEW_GET_ALLOW_LIST	_IOWR(KSU_IOCTL_MAGIC, 0x06, struct ksu_new_get_allow_list_hdr)
#define KSU_IOCTL_GET_ALLOW_LIST_LEGACY	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x06, 0)
#define KSU_IOCTL_NEW_GET_DENY_LIST	_IOWR(KSU_IOCTL_MAGIC, 0x07, struct ksu_new_get_allow_list_hdr)
#define KSU_IOCTL_GET_DENY_LIST_LEGACY	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x07, 0)
#define KSU_IOCTL_UID_GRANTED_ROOT	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x08, 0)
#define KSU_IOCTL_UID_SHOULD_UMOUNT	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x09, 0)
#define KSU_IOCTL_GET_MANAGER_APPID	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0a, 0)
#define KSU_IOCTL_GET_APP_PROFILE	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0b, 0)
#define KSU_IOCTL_SET_APP_PROFILE	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0c, 0)
#define KSU_IOCTL_GET_FEATURE		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0d, 0)
#define KSU_IOCTL_SET_FEATURE		_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0e, 0)
#define KSU_IOCTL_GET_WRAPPER_FD	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0f, 0)
#define KSU_IOCTL_MANAGE_MARK		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x10, 0)
#define KSU_IOCTL_NUKE_EXT4_SYSFS	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x11, 0)
#define KSU_IOCTL_ADD_TRY_UMOUNT	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x12, 0)
#define KSU_IOCTL_SET_INIT_PGRP		_IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x13, 0)
#define KSU_IOCTL_GET_SULOG_FD		_IOW(KSU_IOCTL_MAGIC, 0x14, struct ksu_get_sulog_fd_cmd)
#define KSU_IOCTL_LATE_LOAD_COMPLETE	_IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x15, 0)
#define KSU_IOCTL_COMPAT_BATCH_V16	_IOW(KSU_IOCTL_MAGIC, 0x16, struct ksu_batch_cmd_v16)
#define KSU_IOCTL_CHECK_FASTBOOTD_RESCUE	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x17, 0)

#ifdef __cplusplus
}
#endif

#endif /* _KSU_UAPI_V6_H */
