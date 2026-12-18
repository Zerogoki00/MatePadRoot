// SPDX-License-Identifier: GPL-2.0
/*
 * KernelSU uapi 6 compatibility layer implementation (anon_inode:[ksu_driver])
 *
 * Strictly constrained:
 * 1. Do not register kprobe/ftrace and do not rewrite syscall table;
 * 2. Do not call any SELinux policy writing or reloading interface; SET_SEPOLICY only does safe no-op and returns 0;
 * 3. Only use the exported symbols of the real machine (anon_inode_getfd, __kmalloc, kfree, mutex_*, copy_*_user, etc.);
 * 4. The unlocked_ioctl context can sleep throughout the entire process. The memory status is only updated in the mutex critical section. Spin lock sleep is strictly prohibited.
 */

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_hbn_internal.h"
#include "ksu_uapi_v6.h"

/* Compilation time verification of all key structure sizes and field offsets of uapi 6 (aligned APK reverse results) */
static_assert(sizeof(struct ksu_get_info_cmd) == 16,
	      "ksu_get_info_cmd size must be 16 bytes");
static_assert(offsetof(struct ksu_get_info_cmd, flags) == 4,
	      "ksu_get_info_cmd.flags offset must be 4");
static_assert(offsetof(struct ksu_get_info_cmd, uapi_version) == 12,
	      "ksu_get_info_cmd.uapi_version offset must be 12");
static_assert(sizeof(struct ksu_new_get_allow_list_hdr) == 4,
	      "ksu_new_get_allow_list_hdr size must be 4 bytes");
static_assert(sizeof(struct ksu_uid_granted_root_cmd) == 8,
	      "ksu_uid_granted_root_cmd size must be 8 bytes");
static_assert(sizeof(struct ksu_uid_should_umount_cmd) == 8,
	      "ksu_uid_should_umount_cmd size must be 8 bytes");
static_assert(sizeof(struct ksu_root_profile) == 0xf8,
	      "ksu_root_profile size must be 0xf8 bytes");
static_assert(sizeof(struct ksu_app_profile) == 0x310,
	      "ksu_app_profile size must be 0x310 bytes");
static_assert(offsetof(struct ksu_app_profile, current_uid) == 0x104,
	      "ksu_app_profile.current_uid offset must be 0x104");
static_assert(offsetof(struct ksu_app_profile, allow_su) == 0x108,
	      "ksu_app_profile.allow_su offset must be 0x108");
static_assert(offsetof(struct ksu_app_profile, rp_config.use_default) == 0x110,
	      "ksu_app_profile.rp_config.use_default offset must be 0x110");
static_assert(offsetof(struct ksu_app_profile, rp_config.template_name) == 0x111,
	      "ksu_app_profile.rp_config.template_name offset must be 0x111");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.uid) == 0x218,
	      "ksu_app_profile.rp_config.profile.uid offset must be 0x218");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.capabilities) == 0x2a8,
	      "ksu_app_profile.rp_config.profile.capabilities offset must be 0x2a8");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.selinux_domain) == 0x2c0,
	      "ksu_app_profile.rp_config.profile.selinux_domain offset must be 0x2c0");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.namespaces) == 0x300,
	      "ksu_app_profile.rp_config.profile.namespaces offset must be 0x300");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.flags) == 0x308,
	      "ksu_app_profile.rp_config.profile.flags offset must be 0x308");
static_assert(sizeof(struct ksu_get_feature_cmd) == 24,
	      "ksu_get_feature_cmd size must be 24 bytes");
static_assert(sizeof(struct ksu_set_feature_cmd) == 16,
	      "ksu_set_feature_cmd size must be 16 bytes");
static_assert(sizeof(struct ksu_get_wrapper_fd_cmd) == 8,
	      "ksu_get_wrapper_fd_cmd size must be 8 bytes");
static_assert(sizeof(struct ksu_manage_mark_cmd) == 12,
	      "ksu_manage_mark_cmd size must be 12 bytes");
static_assert(sizeof(struct ksu_add_try_umount_cmd) == 16,
	      "ksu_add_try_umount_cmd size must be 16 bytes");
static_assert(sizeof(struct ksu_batch_cmd_v16) == 24,
	      "ksu_batch_cmd_v16 size must be 24 bytes");
static_assert(sizeof(struct ksu_check_fastbootd_cmd) == 1,
	      "ksu_check_fastbootd_cmd size must be 1 byte");

#define KSU_V6_MAX_PROFILES	64U

static DEFINE_MUTEX(ksu_v6_lock);
static struct ksu_app_profile ksu_v6_profiles[KSU_V6_MAX_PROFILES];
static u32 ksu_v6_profile_count;

static u64 ksu_feature_su_compat = 1ULL;
static u64 ksu_feature_kernel_umount;
static u64 ksu_feature_adb_root;
static u32 ksu_event_flags;
static bool ksu_services_started;
static u32 ksu_manager_appid;
static atomic_t ksu_fast_mgr_uid = ATOMIC_INIT(0);
static u32 ksu_matepad_appid;
static atomic_t ksu_fast_matepad_uid = ATOMIC_INIT(0);
static atomic_t ksu_fast_su_compat = ATOMIC_INIT(1);
static atomic_t ksu_fast_adb_root = ATOMIC_INIT(0);

void ksu_v6_set_manager_appid(u32 uid)
{
	mutex_lock(&ksu_v6_lock);
	ksu_manager_appid = uid;
	atomic_set(&ksu_fast_mgr_uid, (int)uid);
	mutex_unlock(&ksu_v6_lock);
}

/*
 * Resolve the installed KernelSU Manager UID from its device-protected data
 * directory before userspace makes its first supercall.  The Manager creates
 * KsuCli.SHELL during Application.onCreate, before its first JNI call binds
 * the manager UID, and the libksud child's reboot install syscall is blocked
 * by untrusted_app seccomp before the sys_enter tracepoint runs.  Binding the
 * real package UID at module load lets the su fallback grant root on the very
 * first Manager launch.
 */
void ksu_v6_resolve_manager_appid_from_fs(void)
{
	static const char *const paths[] = {
		"/data/user_de/0/me.weishu.kernelsu",
		"/data/user/0/me.weishu.kernelsu",
	};
	size_t i;
	u32 uid = 0U;

	for (i = 0U; i < ARRAY_SIZE(paths); i++) {
		struct path path;
		struct inode *inode;

		if (kern_path(paths[i], LOOKUP_FOLLOW, &path) != 0)
			continue;
		inode = path.dentry->d_inode;
		if (inode) {
			u32 cand = from_kuid(&init_user_ns, inode->i_uid);

			if (cand >= 10000U && cand < 100000U)
				uid = cand;
		}
		path_put(&path);
		if (uid != 0U)
			break;
	}

	if (uid == 0U)
		return;

	mutex_lock(&ksu_v6_lock);
	if (ksu_manager_appid == 0U) {
		ksu_manager_appid = uid;
		atomic_set(&ksu_fast_mgr_uid, (int)uid);
		pr_info("kernelsu: manager appid resolved from fs: %u\n", uid);
	}
	mutex_unlock(&ksu_v6_lock);
}

/*
 * Only first binding of real manager application UID (>= 10000) from unknown state (0) is allowed;
 * Once locked, deny other non-root processes from preempting the manager identity by forging argv[0] overrides.
 */
bool ksu_v6_try_bind_manager_appid(u32 uid)
{
	bool bound = false;

	if (uid < 10000U)
		return false;

	mutex_lock(&ksu_v6_lock);
	if (ksu_manager_appid == 0U) {
		ksu_manager_appid = uid;
		atomic_set(&ksu_fast_mgr_uid, (int)uid);
		bound = true;
	} else if (ksu_manager_appid == uid) {
		bound = true;
	}
	mutex_unlock(&ksu_v6_lock);
	return bound;
}

u32 ksu_v6_get_manager_appid(void)
{
	u32 uid;

	mutex_lock(&ksu_v6_lock);
	uid = ksu_manager_appid;
	mutex_unlock(&ksu_v6_lock);
	return uid;
}

u32 ksu_v6_get_manager_appid_atomic(void)
{
	return (u32)atomic_read(&ksu_fast_mgr_uid);
}

/*
 * MatePadRoot app UID binding for the native exploit's root bridge.  The
 * exploit calls prctl(KSU_PRCTL_OPTION, KSU_PRCTL_CMD_GRANT_ROOT, ...) from
 * its libmatepadroot.so process so the app can run `su` after the exploit to
 * apply KernelSU preferences.  Like the manager identity, bind only the first
 * matching app UID (>= 10000).
 */
bool ksu_v6_try_bind_matepad_appid(u32 uid)
{
	bool bound = false;

	if (uid < 10000U)
		return false;

	mutex_lock(&ksu_v6_lock);
	if (ksu_matepad_appid == 0U) {
		ksu_matepad_appid = uid;
		atomic_set(&ksu_fast_matepad_uid, (int)uid);
		bound = true;
	} else if (ksu_matepad_appid == uid) {
		bound = true;
	}
	mutex_unlock(&ksu_v6_lock);
	return bound;
}

u32 ksu_v6_get_matepad_appid_atomic(void)
{
	return (u32)atomic_read(&ksu_fast_matepad_uid);
}

bool ksu_v6_su_compat_enabled_atomic(void)
{
	return atomic_read(&ksu_fast_su_compat) != 0;
}

bool ksu_v6_adb_root_enabled_atomic(void)
{
	return atomic_read(&ksu_fast_adb_root) != 0;
}

bool ksu_v6_is_privileged_uid(u32 uid)
{
	bool allowed;
	u32 mgr;

	if (uid == 0U)
		return true;

	mutex_lock(&ksu_v6_lock);
	mgr = ksu_manager_appid;
	if (mgr != 0U && uid == mgr) {
		mutex_unlock(&ksu_v6_lock);
		return true;
	}
	if (ksu_matepad_appid != 0U && uid == ksu_matepad_appid) {
		mutex_unlock(&ksu_v6_lock);
		return true;
	}
	mutex_unlock(&ksu_v6_lock);

	mutex_lock(&ksu_allow_lock);
	allowed = ksu_uid_allowed_locked(uid);
	mutex_unlock(&ksu_allow_lock);
	return allowed;
}

bool ksu_v6_get_su_enabled(void)
{
	bool enabled;

	mutex_lock(&ksu_v6_lock);
	enabled = ksu_feature_su_compat != 0ULL;
	mutex_unlock(&ksu_v6_lock);
	return enabled;
}

void ksu_v6_set_su_enabled(bool enabled)
{
	mutex_lock(&ksu_v6_lock);
	ksu_feature_su_compat = enabled ? 1ULL : 0ULL;
	atomic_set(&ksu_fast_su_compat, enabled ? 1 : 0);
	mutex_unlock(&ksu_v6_lock);
}

u32 ksu_v6_copy_allow_uids(u32 *buf, u32 max_cnt)
{
	u32 total;

	mutex_lock(&ksu_allow_lock);
	total = ksu_allow_count;
	if (total > max_cnt)
		total = max_cnt;
	if (total > 0U)
		memcpy(buf, ksu_allow_uids, total * sizeof(u32));
	mutex_unlock(&ksu_allow_lock);
	return total;
}

u32 ksu_v6_copy_deny_uids(u32 *buf, u32 max_cnt)
{
	u32 total = 0U;
	u32 i;

	mutex_lock(&ksu_v6_lock);
	for (i = 0; i < ksu_v6_profile_count && total < max_cnt; i++) {
		if (!ksu_v6_profiles[i].allow_su)
			buf[total++] = (u32)ksu_v6_profiles[i].current_uid;
	}
	mutex_unlock(&ksu_v6_lock);
	return total;
}

bool ksu_v6_uid_should_umount(u32 uid)
{
	bool allowed;
	bool umount = false;
	u32 i;

	mutex_lock(&ksu_allow_lock);
	allowed = ksu_uid_allowed_locked(uid);
	mutex_unlock(&ksu_allow_lock);

	if (allowed)
		return false;

	mutex_lock(&ksu_v6_lock);
	if (ksu_feature_kernel_umount)
		umount = true;
	for (i = 0; i < ksu_v6_profile_count; i++) {
		if ((u32)ksu_v6_profiles[i].current_uid == uid &&
		    !ksu_v6_profiles[i].allow_su) {
			umount = ksu_v6_profiles[i].nrp_config.profile.umount_modules != 0U;
			break;
		}
	}
	mutex_unlock(&ksu_v6_lock);
	return umount;
}

static bool ksu_v6_caller_is_privileged(void)
{
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());

	if (uid == 0U || euid == 0U)
		return true;
	return ksu_v6_is_privileged_uid(uid);
}

bool ksu_v6_caller_is_admin(void)
{
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());
	u32 mgr;

	if (uid == 0U || euid == 0U)
		return true;

	mutex_lock(&ksu_v6_lock);
	mgr = ksu_manager_appid;
	mutex_unlock(&ksu_v6_lock);
	return (mgr != 0U && uid == mgr);
}

static struct ksu_app_profile *ksu_find_profile_locked(const char *key)
{
	u32 i;

	for (i = 0; i < ksu_v6_profile_count; i++) {
		if (strncmp(ksu_v6_profiles[i].key, key,
			    KSU_MAX_PACKAGE_NAME) == 0)
			return &ksu_v6_profiles[i];
	}
	return NULL;
}

static int ksu_handle_get_info(void __user *uarg, bool legacy_12b)
{
	struct ksu_get_info_cmd info;
	size_t copy_sz = legacy_12b ? 12U : sizeof(info);

	memset(&info, 0, sizeof(info));
	info.version = KSU_KERNEL_VER_CODE;
	info.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
	if (ksu_v6_caller_is_admin())
		info.flags |= KSU_GET_INFO_FLAG_MANAGER;
	info.features = 0U;
	info.uapi_version = KSU_UAPI_VERSION;

	if (copy_to_user(uarg, &info, copy_sz))
		return -EFAULT;
	return 0;
}

static int ksu_handle_get_allow_list(void __user *uarg, bool allow_mode)
{
	struct ksu_new_get_allow_list_hdr hdr;
	u32 tmp_uids[KSU_HBN_MAX_ALLOW_UIDS];
	u32 total;
	u16 to_copy;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	if (copy_from_user(&hdr, uarg, sizeof(hdr)))
		return -EFAULT;

	if (allow_mode)
		total = ksu_v6_copy_allow_uids(tmp_uids, KSU_HBN_MAX_ALLOW_UIDS);
	else
		total = ksu_v6_copy_deny_uids(tmp_uids, KSU_HBN_MAX_ALLOW_UIDS);

	to_copy = hdr.count;
	if (to_copy > total)
		to_copy = (u16)total;
	if (to_copy > 0U &&
	    copy_to_user((u8 __user *)uarg + sizeof(hdr), tmp_uids,
			 to_copy * sizeof(u32)))
		return -EFAULT;

	hdr.count = to_copy;
	hdr.total_count = (u16)total;

	if (copy_to_user(uarg, &hdr, sizeof(hdr)))
		return -EFAULT;
	return 0;
}

int ksu_v6_handle_get_app_profile_user(void __user *uarg)
{
	struct ksu_app_profile *req;
	struct ksu_app_profile *found;
	int ret = 0;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, uarg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}

	if (!memchr(req->key, '\0', sizeof(req->key))) {
		kfree(req);
		return -EINVAL;
	}

	mutex_lock(&ksu_v6_lock);
	found = ksu_find_profile_locked(req->key);
	if (found) {
		memcpy(req, found, sizeof(*req));
	} else {
		ret = -ENOENT;
	}
	mutex_unlock(&ksu_v6_lock);

	if (ret == 0 && copy_to_user(uarg, req, sizeof(*req)))
		ret = -EFAULT;

	kfree(req);
	return ret;
}

int ksu_v6_handle_set_app_profile_user(void __user *uarg)
{
	struct ksu_app_profile *req;
	struct ksu_app_profile *slot;
	int ret = 0;

	if (!ksu_v6_caller_is_admin())
		return -EPERM;

	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, uarg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}

	if (req->version != KSU_APP_PROFILE_VER ||
	    !memchr(req->key, '\0', sizeof(req->key))) {
		kfree(req);
		return -EINVAL;
	}

	mutex_lock(&ksu_v6_lock);
	slot = ksu_find_profile_locked(req->key);
	if (!slot) {
		if (ksu_v6_profile_count >= KSU_V6_MAX_PROFILES) {
			mutex_unlock(&ksu_v6_lock);
			kfree(req);
			return -ENOSPC;
		}
		slot = &ksu_v6_profiles[ksu_v6_profile_count++];
	}
	memcpy(slot, req, sizeof(*slot));
	mutex_unlock(&ksu_v6_lock);

	/* Synchronously update the underlying whitelist to ensure that the su / privilege escalation interface is consistent with the manager authorization status */
	if (req->current_uid > 0) {
		mutex_lock(&ksu_allow_lock);
		if (req->allow_su)
			ret = ksu_add_uid_locked((u32)req->current_uid);
		else
			ksu_del_uid_locked((u32)req->current_uid);
		mutex_unlock(&ksu_allow_lock);
	}

	kfree(req);
	return ret;
}

static int ksu_handle_get_feature(void __user *uarg)
{
	struct ksu_get_feature_cmd cmd;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;

	mutex_lock(&ksu_v6_lock);
	switch (cmd.id) {
	case KSU_FEATURE_SU_COMPAT:
		cmd.value = ksu_feature_su_compat;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_KERNEL_UMOUNT:
		cmd.value = ksu_feature_kernel_umount;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_ADB_ROOT:
		cmd.value = ksu_feature_adb_root;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_SULOG:
	case KSU_FEATURE_SELINUX_HIDE:
	case KSU_FEATURE_SHELL_SU_ADB_ONLY:
	default:
		/* These features are not implemented on this HKIP/HarmonyOS port. */
		cmd.value = 0ULL;
		cmd.supported = 0U;
		break;
	}
	mutex_unlock(&ksu_v6_lock);

	if (copy_to_user(uarg, &cmd, sizeof(cmd)))
		return -EFAULT;
	return 0;
}

static int ksu_handle_set_feature(void __user *uarg)
{
	struct ksu_set_feature_cmd cmd;
	int ret = 0;

	if (!ksu_v6_caller_is_admin())
		return -EPERM;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;

	mutex_lock(&ksu_v6_lock);
	switch (cmd.id) {
	case KSU_FEATURE_SU_COMPAT:
		ksu_feature_su_compat = cmd.value ? 1ULL : 0ULL;
		atomic_set(&ksu_fast_su_compat, cmd.value ? 1 : 0);
		break;
	case KSU_FEATURE_KERNEL_UMOUNT:
		ksu_feature_kernel_umount = cmd.value ? 1ULL : 0ULL;
		break;
	case KSU_FEATURE_ADB_ROOT:
		ksu_feature_adb_root = cmd.value ? 1ULL : 0ULL;
		atomic_set(&ksu_fast_adb_root, cmd.value ? 1 : 0);
		pr_info("kernelsu: adb_root: set to %d\n", cmd.value != 0);
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}
	mutex_unlock(&ksu_v6_lock);
	return ret;
}

static long ksu_drv_unlocked_ioctl(struct file *file, unsigned int cmd,
				   unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_IOCTL_GRANT_ROOT:
		if (!ksu_v6_caller_is_privileged())
			return -EPERM;
		return ksu_grant_current_root();
	case KSU_IOCTL_GET_INFO:
		return ksu_handle_get_info(uarg, false);
	case KSU_IOCTL_GET_INFO_LEGACY:
		return ksu_handle_get_info(uarg, true);
	case KSU_IOCTL_REPORT_EVENT: {
		struct ksu_report_event_cmd ev;
		int ret = 0;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&ev, uarg, sizeof(ev)))
			return -EFAULT;
		mutex_lock(&ksu_v6_lock);
		if (ev.event > 0U && ev.event < 32U)
			ksu_event_flags |= (1U << ev.event);
		switch (ev.event) {
		case KSU_EVENT_POST_FS_DATA:
			/* Reset for emulated soft reboot so service.sh runs again. */
			ksu_services_started = false;
			break;
		case KSU_EVENT_SERVICES:
			/*
			 * ksud executes module service.sh scripts only when
			 * report_services() returns true (ioctl result 1).
			 * Return 1 on the first report after each post-fs-data
			 * stage and 0 for duplicate reports, matching upstream.
			 */
			if (!ksu_services_started) {
				ksu_services_started = true;
				ret = 1;
			}
			break;
		default:
			break;
		}
		mutex_unlock(&ksu_v6_lock);
		return ret;
	}
	case KSU_IOCTL_SET_SEPOLICY: {
		struct ksu_set_sepolicy_cmd sep;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&sep, uarg, sizeof(sep)))
			return -EFAULT;
		/*
		 * Security no-op: Target model enables CONFIG_HKIP_SELINUX_PROT=y,
		 * It is strictly prohibited to modify or reload the SELinux policydb. Returning 0 directly means no policy changes.
		 */
		return 0;
	}
	case KSU_IOCTL_CHECK_SAFEMODE: {
		struct ksu_check_safemode_cmd sm;

		sm.in_safe_mode = 0U;
		if (copy_to_user(uarg, &sm, sizeof(sm)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_CHECK_FASTBOOTD_RESCUE: {
		struct ksu_check_fastbootd_cmd fb;

		fb.in_fastbootd_rescue = 0U;
		if (copy_to_user(uarg, &fb, sizeof(fb)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_NEW_GET_ALLOW_LIST:
	case KSU_IOCTL_GET_ALLOW_LIST_LEGACY:
		return ksu_handle_get_allow_list(uarg, true);
	case KSU_IOCTL_NEW_GET_DENY_LIST:
	case KSU_IOCTL_GET_DENY_LIST_LEGACY:
		return ksu_handle_get_allow_list(uarg, false);
	case KSU_IOCTL_UID_GRANTED_ROOT: {
		struct ksu_uid_granted_root_cmd req;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		mutex_lock(&ksu_allow_lock);
		allowed = ksu_uid_allowed_locked(req.uid);
		mutex_unlock(&ksu_allow_lock);
		req.granted = allowed ? 1U : 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_UID_SHOULD_UMOUNT: {
		struct ksu_uid_should_umount_cmd req;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;

		req.should_umount = ksu_v6_uid_should_umount(req.uid) ? 1U : 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_GET_MANAGER_APPID: {
		struct ksu_get_manager_appid_cmd req;

		req.appid = ksu_v6_get_manager_appid();
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_GET_APP_PROFILE:
		return ksu_v6_handle_get_app_profile_user(uarg);
	case KSU_IOCTL_SET_APP_PROFILE:
		return ksu_v6_handle_set_app_profile_user(uarg);
	case KSU_IOCTL_GET_FEATURE:
		return ksu_handle_get_feature(uarg);
	case KSU_IOCTL_SET_FEATURE:
		return ksu_handle_set_feature(uarg);
	case KSU_IOCTL_GET_WRAPPER_FD:
	case KSU_IOCTL_GET_SULOG_FD:
		/* No kernel wrapper/sulog requirement, return -EOPNOTSUPP to make ksud skip safely */
		return -EOPNOTSUPP;
	case KSU_IOCTL_MANAGE_MARK: {
		struct ksu_manage_mark_cmd req;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		req.result = 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_SET_INIT_PGRP:
		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		/*
		 * Do not pretend success: the module does not call change_pid() to
		 * move the caller into init's process group.  ksud's daemonize path
		 * treats success as "already detached" and skips setpgid(0, 0), so
		 * the soft-reboot daemon stays in the Manager root-shell process
		 * group and is killed when the shell closes (leaving zygote stopped
		 * at the boot animation).  Returning EOPNOTSUPP makes ksud fall back
		 * to setpgid(0, 0), giving the daemon its own process group.
		 */
		return -EOPNOTSUPP;
	case KSU_IOCTL_NUKE_EXT4_SYSFS:
	case KSU_IOCTL_ADD_TRY_UMOUNT:
	case KSU_IOCTL_LATE_LOAD_COMPLETE:
	case KSU_IOCTL_COMPAT_BATCH_V16:
		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		return 0;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ksu_drv_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= ksu_drv_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= ksu_drv_unlocked_ioctl,
#endif
};

const struct file_operations *ksu_uapi_v6_get_driver_fops(void)
{
	return &ksu_drv_fops;
}

/*
 * Create an anonymous inode fd named [ksu_driver] for user mode to read /proc/self/fd/N
 * Get "anon_inode:[ksu_driver]" and pass it across exec to ksud/manager.
 */
int ksu_uapi_v6_get_driver_fd(u32 flags)
{
	int fd_flags = O_RDWR;

	if (flags & 1U)
		fd_flags |= O_CLOEXEC;

	return anon_inode_getfd(KSU_DRIVER_ANON_NAME, &ksu_drv_fops, NULL,
				fd_flags);
}

/*
 * Preallocate unmounted fd with anonymous file object for ioctl path after copy_to_user succeeds
 * Then execute fd_install atomically to avoid leaking the exposed fd to the process when the copy fails.
 */
int ksu_uapi_v6_prepare_driver_fd(u32 flags, struct file **out_file)
{
	int fd_flags = O_RDWR;
	struct file *filp;
	int fd;

	if (!out_file)
		return -EINVAL;
	*out_file = NULL;

	if (flags & 1U)
		fd_flags |= O_CLOEXEC;

	fd = get_unused_fd_flags(fd_flags);
	if (fd < 0)
		return fd;

	filp = anon_inode_getfile(KSU_DRIVER_ANON_NAME, &ksu_drv_fops, NULL,
				  fd_flags);
	if (IS_ERR(filp)) {
		put_unused_fd(fd);
		return PTR_ERR(filp);
	}

	*out_file = filp;
	return fd;
}
