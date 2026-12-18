// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI BKY-W09 (5.10.43) KernelSU-style privilege escalation core kernel module (kernelsu.ko)
 * Ported from the HBN-AL10 LKM; offsets/ABI re-verified for BKY-W09.
 *
 * Design points:
 * 1. The target kernel has CONFIG_KPROBES / CONFIG_FUNCTION_TRACER disabled and enables
 *    CONFIG_HKIP_SELINUX_PROT=y, CONFIG_CFI_CLANG=y and CONFIG_HKIP_CFI_HARDEN=y;
 * 2. The syscall table is never modified and the SELinux policy is never reloaded/written;
 * 3. The /dev/ksu_hbn miscdevice private interface is preserved, with KSU_HBN_IOC_GET_DRIVER_FD
 *    issuing an anon_inode:[ksu_driver] fd to the wrapper for official KernelSU uapi 6/7;
 * 4. Only exported kernel APIs with verified CRCs are called (prepare_creds / commit_creds, etc.).
 */

#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_hbn_internal.h"
#include "ksu_hbn_uapi.h"
#include "ksu_policy_store.h"

/* Compile-time verification of BKY-W09 structure offsets to catch header/config drift */
static_assert(offsetof(struct module, safe_cfi_area) == 0xf0,
	      "struct module.safe_cfi_area offset mismatch");
static_assert(offsetof(struct module, init) == 0x178,
	      "struct module.init offset mismatch");
static_assert(offsetof(struct module, core_layout) == 0x180,
	      "struct module.core_layout offset mismatch");
static_assert(offsetof(struct module, init_layout) == 0x1d0,
	      "struct module.init_layout offset mismatch");
static_assert(offsetof(struct module, kallsyms) == 0x280,
	      "struct module.kallsyms offset mismatch");

static_assert(offsetof(struct task_struct, policy) == 0x6b0,
	      "struct task_struct.policy offset mismatch");
static_assert(offsetof(struct task_struct, tasks) == 0x748,
	      "struct task_struct.tasks offset mismatch");
static_assert(offsetof(struct task_struct, active_mm) == 0x7a0,
	      "struct task_struct.active_mm offset mismatch");
static_assert(offsetof(struct task_struct, pid) == 0x850,
	      "struct task_struct.pid offset mismatch");
static_assert(offsetof(struct task_struct, tgid) == 0x854,
	      "struct task_struct.tgid offset mismatch");
static_assert(offsetof(struct task_struct, real_cred) == 0xa28,
	      "struct task_struct.real_cred offset mismatch");
static_assert(offsetof(struct task_struct, cred) == 0xa30,
	      "struct task_struct.cred offset mismatch");
static_assert(offsetof(struct task_struct, comm) == 0xa40,
	      "struct task_struct.comm offset mismatch");
static_assert(offsetof(struct task_struct, signal) == 0xa78,
	      "struct task_struct.signal offset mismatch");
static_assert(offsetof(struct task_struct, pi_lock) == 0xb20,
	      "struct task_struct.pi_lock offset mismatch");
static_assert(offsetof(struct task_struct, thread_info) == 0x0,
	      "struct task_struct.thread_info offset mismatch");
static_assert(offsetof(struct thread_info, flags) == 0x0,
	      "struct thread_info.flags offset mismatch");
static_assert(offsetof(struct task_struct, atomic_flags) == 0x818,
	      "struct task_struct.atomic_flags offset mismatch");
static_assert(offsetof(struct task_struct, sighand) == 0xa80,
	      "struct task_struct.sighand offset mismatch");
static_assert(offsetof(struct task_struct, seccomp) == 0xae8,
	      "struct task_struct.seccomp offset mismatch");
static_assert(offsetof(struct seccomp, mode) == 0x0,
	      "struct seccomp.mode offset mismatch");
static_assert(offsetof(struct seccomp, filter_count) == 0x4,
	      "struct seccomp.filter_count offset mismatch");
static_assert(offsetof(struct seccomp, filter) == 0x8,
	      "struct seccomp.filter offset mismatch");
static_assert(offsetof(struct sighand_struct, siglock) == 0x0,
	      "struct sighand_struct.siglock offset mismatch");
static_assert(TIF_SECCOMP == 11,
	      "TIF_SECCOMP bit offset mismatch");
static_assert(PFA_NO_NEW_PRIVS == 0,
	      "PFA_NO_NEW_PRIVS bit offset mismatch");
static_assert(SECCOMP_MODE_DISABLED == 0,
	      "SECCOMP_MODE_DISABLED enumeration value does not match");

static_assert(offsetof(struct cred, uid) == 0x04,
	      "struct cred.uid offset mismatch");
static_assert(offsetof(struct cred, gid) == 0x08,
	      "struct cred.gid offset mismatch");
static_assert(offsetof(struct cred, suid) == 0x0c,
	      "struct cred.suid offset mismatch");
static_assert(offsetof(struct cred, sgid) == 0x10,
	      "struct cred.sgid offset mismatch");
static_assert(offsetof(struct cred, euid) == 0x14,
	      "struct cred.euid offset mismatch");
static_assert(offsetof(struct cred, egid) == 0x18,
	      "struct cred.egid offset mismatch");
static_assert(offsetof(struct cred, fsuid) == 0x1c,
	      "struct cred.fsuid offset mismatch");
static_assert(offsetof(struct cred, fsgid) == 0x20,
	      "struct cred.fsgid offset mismatch");
static_assert(offsetof(struct cred, securebits) == 0x24,
	      "struct cred.securebits offset mismatch");
static_assert(offsetof(struct cred, cap_inheritable) == 0x28,
	      "struct cred.cap_inheritable offset mismatch");
static_assert(offsetof(struct cred, cap_permitted) == 0x30,
	      "struct cred.cap_permitted offset mismatch");
static_assert(offsetof(struct cred, cap_effective) == 0x38,
	      "struct cred.cap_effective offset mismatch");
static_assert(offsetof(struct cred, cap_bset) == 0x40,
	      "struct cred.cap_bset offset mismatch");
static_assert(offsetof(struct cred, cap_ambient) == 0x48,
	      "struct cred.cap_ambient offset mismatch");
static_assert(offsetof(struct cred, security) == 0x78,
	      "struct cred.security offset mismatch");

static_assert(sizeof(struct file_operations) == 0x108,
	      "struct file_operations size mismatch");
static_assert(offsetof(struct miscdevice, fops) == 0x10,
	      "struct miscdevice.fops offset mismatch");

/* Use a sleep mutex to protect the UID whitelist; synchronize a spinlock snapshot for sys_enter atomic context query */
/* The default whitelist only includes ADB shell (2000); uid=0 is directly released by the kernel release logic and no longer occupies the whitelist count. */
DEFINE_MUTEX(ksu_allow_lock);
u32 ksu_allow_uids[KSU_HBN_MAX_ALLOW_UIDS] = { 2000U };
u32 ksu_allow_count = 1U;

static DEFINE_SPINLOCK(ksu_fast_allow_lock);
static u32 ksu_fast_allow_uids[KSU_HBN_MAX_ALLOW_UIDS] = { 2000U };
static u32 ksu_fast_allow_count = 1U;

static void ksu_sync_fast_allowlist_locked(void)
{
	unsigned long flags;
	u32 cnt = ksu_allow_count;

	if (cnt > KSU_HBN_MAX_ALLOW_UIDS)
		cnt = KSU_HBN_MAX_ALLOW_UIDS;

	spin_lock_irqsave(&ksu_fast_allow_lock, flags);
	ksu_fast_allow_count = cnt;
	if (cnt > 0U)
		memcpy(ksu_fast_allow_uids, ksu_allow_uids, cnt * sizeof(u32));
	spin_unlock_irqrestore(&ksu_fast_allow_lock, flags);
}

bool ksu_uid_allowed_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return true;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid)
			return true;
	}
	return false;
}

bool ksu_uid_allowed_atomic(u32 uid)
{
	unsigned long flags;
	bool found = false;
	u32 mgr;
	u32 i;

	if (uid == 0U)
		return true;

	mgr = ksu_v6_get_manager_appid_atomic();
	if (mgr != 0U && uid == mgr)
		return true;

	spin_lock_irqsave(&ksu_fast_allow_lock, flags);
	for (i = 0; i < ksu_fast_allow_count; i++) {
		if (ksu_fast_allow_uids[i] == uid) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ksu_fast_allow_lock, flags);
	return found;
}

int ksu_add_uid_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return 0;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid)
			return 0;
	}
	if (ksu_allow_count >= KSU_HBN_MAX_ALLOW_UIDS)
		return -ENOSPC;

	ksu_allow_uids[ksu_allow_count++] = uid;
	ksu_sync_fast_allowlist_locked();
	return 0;
}

int ksu_del_uid_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return -EINVAL;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid) {
			ksu_allow_uids[i] = ksu_allow_uids[ksu_allow_count - 1];
			ksu_allow_uids[ksu_allow_count - 1] = 0U;
			ksu_allow_count--;
			ksu_sync_fast_allowlist_locked();
			return 0;
		}
	}
	return -ENOENT;
}

/*
 * Clean up Seccomp filters inherited by the current process from Zygote with the NO_NEW_PRIVS flag:
 * Dereference TIF_SECCOMP, seccomp.mode and filter under siglock using only exported spinlock symbols,
 * Avoid triggering SIGSYS (SYS_SECCOMP) when the child process calls mount/setgid/bpf/setns after privilege escalation;
 * Calling unexported seccomp_filter_release to circumvent KCFI exceptions is strictly prohibited.
 */
static void ksu_disable_seccomp(void)
{
	struct sighand_struct *sighand;
	unsigned long flags;

	clear_bit(PFA_NO_NEW_PRIVS, &current->atomic_flags);

	if (!test_tsk_thread_flag(current, TIF_SECCOMP) &&
	    current->seccomp.mode == SECCOMP_MODE_DISABLED &&
	    current->seccomp.filter == NULL)
		return;

	sighand = current->sighand;
	if (likely(sighand)) {
		spin_lock_irqsave(&sighand->siglock, flags);
		clear_tsk_thread_flag(current, TIF_SECCOMP);
		smp_wmb();
		current->seccomp.mode = SECCOMP_MODE_DISABLED;
		atomic_set(&current->seccomp.filter_count, 0);
		current->seccomp.filter = NULL;
		spin_unlock_irqrestore(&sighand->siglock, flags);
	} else {
		clear_tsk_thread_flag(current, TIF_SECCOMP);
		smp_wmb();
		current->seccomp.mode = SECCOMP_MODE_DISABLED;
		atomic_set(&current->seccomp.filter_count, 0);
		current->seccomp.filter = NULL;
	}
}

/*
 * Elevate the current process credentials to root and grant full Capabilities (including ambient caps),
 * And switch the new credential copy to the stock Enforcing built-in domain as configured or a single explicit override, never modifying the stock policydb.
 */
int ksu_grant_current_root_ctx(const char *ctx_override)
{
	struct cred *new_cred;
	u32 caller_uid = from_kuid(&init_user_ns, current_uid());
	int ret;

	new_cred = prepare_creds();
	if (!new_cred)
		return -ENOMEM;

	new_cred->uid = GLOBAL_ROOT_UID;
	new_cred->gid = GLOBAL_ROOT_GID;
	new_cred->suid = GLOBAL_ROOT_UID;
	new_cred->sgid = GLOBAL_ROOT_GID;
	new_cred->euid = GLOBAL_ROOT_UID;
	new_cred->egid = GLOBAL_ROOT_GID;
	new_cred->fsuid = GLOBAL_ROOT_UID;
	new_cred->fsgid = GLOBAL_ROOT_GID;
	new_cred->securebits = 0;

	new_cred->cap_inheritable = CAP_FULL_SET;
	new_cred->cap_permitted = CAP_FULL_SET;
	new_cred->cap_effective = CAP_FULL_SET;
	new_cred->cap_bset = CAP_FULL_SET;
	new_cred->cap_ambient = CAP_FULL_SET;

	ret = ksu_selinux_apply_cred_ctx(new_cred, caller_uid, ctx_override);
	if (ret != 0) {
		abort_creds(new_cred);
		return ret;
	}

	ret = commit_creds(new_cred);
	if (ret == 0)
		ksu_disable_seccomp();
	return ret;
}

int ksu_grant_current_root(void)
{
	return ksu_grant_current_root_ctx(NULL);
}

static bool ksu_verify_hbn_token_and_uid(const char *token)
{
	u32 caller_uid;

	if (!memchr(token, '\0', KSU_HBN_TOKEN_LEN) ||
	    strcmp(token, KSU_HBN_TOKEN) != 0)
		return false;

	caller_uid = from_kuid(&init_user_ns, current_uid());
	return ksu_v6_is_privileged_uid(caller_uid);
}

static int ksu_open(struct inode *inode, struct file *file)
{
	return 0;
}

static long ksu_unlocked_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_HBN_IOC_GET_INFO: {
		struct ksu_hbn_info info;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());

		if (caller_uid != 0U && caller_euid != 0U &&
		    caller_uid != 2000U &&
		    !ksu_v6_is_privileged_uid(caller_uid))
			return -EPERM;

		memset(&info, 0, sizeof(info));
		info.version = KSU_HBN_VERSION;
		info.caller_uid = caller_uid;
		info.caller_euid = caller_euid;
		mutex_lock(&ksu_allow_lock);
		info.allow_count = ksu_allow_count;
		mutex_unlock(&ksu_allow_lock);
		info.selinux_touched = 0U;
		info.abi_verified = 1U;

		if (copy_to_user(uarg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	case KSU_HBN_IOC_GRANT_ROOT: {
		struct ksu_hbn_grant_req req;
		u32 caller_uid;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_HBN_MAGIC || req.flags != 0U)
			return -EINVAL;
		if (!memchr(req.token, '\0', sizeof(req.token)) ||
		    strcmp(req.token, KSU_HBN_TOKEN) != 0)
			return -EPERM;

		caller_uid = from_kuid(&init_user_ns, current_uid());
		allowed = ksu_v6_is_privileged_uid(caller_uid);

		if (!allowed) {
			pr_warn("kernelsu: deny root grant for uid=%u (%s)\n",
				caller_uid, current->comm);
			return -EACCES;
		}
		return ksu_grant_current_root();
	}
	case KSU_HBN_IOC_GRANT_ROOT_CTX: {
		struct ksu_hbn_grant_ctx_req req;
		u32 caller_uid;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_HBN_MAGIC || req.flags != 0U)
			return -EINVAL;
		if (!memchr(req.token, '\0', sizeof(req.token)) ||
		    strcmp(req.token, KSU_HBN_TOKEN) != 0)
			return -EPERM;
		if (!memchr(req.context, '\0', sizeof(req.context)))
			return -EINVAL;

		caller_uid = from_kuid(&init_user_ns, current_uid());
		allowed = ksu_v6_is_privileged_uid(caller_uid);
		if (!allowed) {
			pr_warn("kernelsu: deny ctx root grant for uid=%u (%s)\n",
				caller_uid, current->comm);
			return -EACCES;
		}
		return ksu_grant_current_root_ctx(req.context[0] ? req.context : NULL);
	}
	case KSU_HBN_IOC_ALLOWLIST: {
		struct ksu_hbn_allow_req req;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());
		int ret = 0;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_HBN_MAGIC)
			return -EINVAL;

		if (req.op == KSU_ALLOW_OP_ADD || req.op == KSU_ALLOW_OP_DEL) {
			if (!ksu_v6_caller_is_admin())
				return -EPERM;
		} else if (caller_uid != 0U && caller_euid != 0U &&
			   caller_uid != 2000U &&
			   !ksu_v6_is_privileged_uid(caller_uid)) {
			return -EPERM;
		}

		mutex_lock(&ksu_allow_lock);
		switch (req.op) {
		case KSU_ALLOW_OP_ADD:
			ret = ksu_add_uid_locked(req.uid);
			req.count = ksu_allow_count;
			break;
		case KSU_ALLOW_OP_DEL:
			ret = ksu_del_uid_locked(req.uid);
			req.count = ksu_allow_count;
			break;
		case KSU_ALLOW_OP_CHECK:
			req.count = ksu_uid_allowed_locked(req.uid) ? 1U : 0U;
			break;
		case KSU_ALLOW_OP_LIST:
			memset(req.uids, 0, sizeof(req.uids));
			req.count = ksu_allow_count;
			if (req.count > KSU_HBN_MAX_ALLOW_UIDS)
				req.count = KSU_HBN_MAX_ALLOW_UIDS;
			memcpy(req.uids, ksu_allow_uids,
			       req.count * sizeof(u32));
			break;
		default:
			ret = -EINVAL;
			break;
		}
		mutex_unlock(&ksu_allow_lock);

		if (ret == 0 && copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return ret;
	}
	case KSU_HBN_IOC_GET_DRIVER_FD: {
		struct ksu_hbn_driver_fd_req req;
		struct file *drv_file = NULL;
		int drv_fd;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_HBN_MAGIC)
			return -EINVAL;
		if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
		    !ksu_verify_hbn_token_and_uid(req.token))
			return -EPERM;

		drv_fd = ksu_uapi_v6_prepare_driver_fd(req.flags, &drv_file);
		if (drv_fd < 0)
			return drv_fd;

		req.fd = drv_fd;
		if (copy_to_user(uarg, &req, sizeof(req))) {
			fput(drv_file);
			put_unused_fd(drv_fd);
			return -EFAULT;
		}
		fd_install(drv_fd, drv_file);
		return 0;
	}
	case KSU_HBN_IOC_GET_AUDIT: {
		struct ksu_hbn_audit_info *audit;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());
		int copy_err = 0;

		if (caller_uid != 0U && caller_euid != 0U &&
		    caller_uid != 2000U &&
		    !ksu_v6_is_privileged_uid(caller_uid))
			return -EPERM;

		audit = kzalloc(sizeof(*audit), GFP_KERNEL);
		if (!audit)
			return -ENOMEM;
		ksu_selinux_fill_audit_info(audit);
		if (copy_to_user(uarg, audit, sizeof(*audit)))
			copy_err = -EFAULT;
		kfree(audit);
		return copy_err;
	}
	case KSU_HBN_IOC_POLICY_CTL: {
		struct ksu_hbn_policy_req req;
		int rc = 0;

		if (!uid_eq(current_uid(), GLOBAL_ROOT_UID) ||
		    !uid_eq(current_euid(), GLOBAL_ROOT_UID))
			return -EPERM;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_HBN_MAGIC)
			return -EINVAL;

		switch (req.op) {
		case KSU_POLICY_OP_STATUS:
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_REBIND_ORIG:
			rc = ksu_policy_store_rebind_orig((unsigned long)req.orig_addr);
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_RESTORE:
			rc = ksu_policy_store_restore();
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_AVCBACK:
			rc = ksu_policy_store_avcback();
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		default:
			return -EINVAL;
		}

		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ksu_fops = {
	.owner		= THIS_MODULE,
	.open		= ksu_open,
	.unlocked_ioctl	= ksu_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= ksu_unlocked_ioctl,
#endif
};

/*
 * Only root(uid=0) is allowed to open /dev/ksu_hbn:
 * Elevate privileges and use prctl hypercall, use manager anon_inode:[ksu_driver], and run ksud as root.
 * Tightening to 0600 can prevent common banking/risk control apps from scanning device node characteristics.
 */
static struct miscdevice ksu_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= KSU_HBN_DEV_NAME,
	.fops	= &ksu_fops,
	.mode	= 0600,
};

static int __init kernelsu_init(void)
{
	int ret;

	(void)ksu_selinux_convergence_init();
	(void)ksu_policy_store_init();
	ksu_v6_resolve_manager_appid_from_fs();

	ret = misc_register(&ksu_miscdev);
	if (ret) {
		ksu_policy_store_exit();
		ksu_selinux_convergence_exit();
		pr_err("kernelsu: misc_register(%s) failed: %d\n",
		       KSU_HBN_DEV_NAME, ret);
		return ret;
	}

	ret = ksu_prctl_hook_init();
	if (ret) {
		misc_deregister(&ksu_miscdev);
		ksu_policy_store_exit();
		ksu_selinux_convergence_exit();
		pr_err("kernelsu: ksu_prctl_hook_init failed (%d), rolled back miscdev\n",
		       ret);
		return ret;
	}

	pr_info("kernelsu: loaded ok (/dev/%s, minor=%d, uapi=6, prctl_hook=tracepoint, abi_verified=1, selinux_touched=0)\n",
		KSU_HBN_DEV_NAME, ksu_miscdev.minor);
	return 0;
}

static void __exit kernelsu_exit(void)
{
	ksu_policy_store_exit();
	ksu_prctl_hook_exit();
	misc_deregister(&ksu_miscdev);
	ksu_selinux_convergence_exit();
	pr_info("kernelsu: unloaded ok\n");
}

module_init(kernelsu_init);
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("HBN-AL10 LKM; BKY-W09 port");
MODULE_DESCRIPTION("HUAWEI BKY-W09 KernelSU-style Root Manager LKM (uapi 6/7 compat, HBN-AL10 port)");
