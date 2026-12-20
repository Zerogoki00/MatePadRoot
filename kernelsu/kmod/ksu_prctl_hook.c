// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI BKY-W09 (5.10.43) KernelSU identification and hypercall compatibility layer
 * (ported from the HBN-AL10 LKM; offsets re-verified for BKY-W09).
 *
 * Architecture description:
 * 1. The target kernel enables CONFIG_HKIP_EARLY_RODATA_PROTECTION=y and CONFIG_HKIP_XOM_CODE=y,
 *    sys_call_table is located in .rodata and __arm64_sys_prctl is located in .text in EL2 Hypervisor
 *    Stage-2 is permanently locked read-only, set_memory_rw returns -EINVAL for the kernel image area;
 * 2. Therefore, the sys_enter Tracepoint that is natively enabled in the target kernel and exported with full symbols is used.
 *    (tracepoint_probe_register) + current task task_work (TWA_RESUME) architecture:
 *    - sys_enter probe in preempt_disable() context: zero-invasive read-only filtering,
 *      99.99% of regular system calls are transmitted transparently without touching any registers or kernel tables;
 *    - Only if prctl(0xDEADBEEF, ...) or reboot(0xDEADBEEF, 0xCAFEBABE, ...) is hit
 *      Hold the module reference and deliver task_work to the current task queue;
 *    - do_notify_resume -> task_work_run is completed in the sleepable process context before returning to user mode
 *      Manager identification, version/flag writeback with anon_inode:[ksu_driver] fd install on demand.
 */

#include <linux/build_bug.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <asm/cmpxchg.h>
#include <asm/ptrace.h>
#include <asm/thread_info.h>

#include "ksu_hbn_internal.h"
#include "ksu_policy_store.h"
#include "ksu_prctl_dispatch.h"
#include "ksu_uapi_v6.h"

/* Strong verification of real machine task_struct / mm_struct key offsets during compilation to prevent ABI drift */
static_assert(offsetof(struct task_struct, mm) == 0x798,
	      "struct task_struct.mm offset mismatch for BKY-W09 (0x798)");
static_assert(offsetof(struct task_struct, files) == 0xa60,
	      "struct task_struct.files offset mismatch for BKY-W09 (0xa60)");
static_assert(offsetof(struct task_struct, task_works) == 0xad0,
	      "struct task_struct.task_works offset mismatch for BKY-W09 (0xad0)");
static_assert(offsetof(struct task_struct, alloc_lock) == 0xb08,
	      "struct task_struct.alloc_lock offset mismatch for BKY-W09 (0xb08)");
static_assert(offsetof(struct mm_struct, arg_lock) == 0x140,
	      "struct mm_struct.arg_lock offset mismatch for BKY-W09 (0x140)");
static_assert(offsetof(struct mm_struct, arg_start) == 0x190,
	      "struct mm_struct.arg_start offset mismatch for BKY-W09 (0x190)");
static_assert(offsetof(struct mm_struct, arg_end) == 0x198,
	      "struct mm_struct.arg_end offset mismatch for BKY-W09 (0x198)");
static_assert(offsetof(struct pt_regs, sp) == 0xf8,
	      "struct pt_regs.sp offset mismatch for ARM64 ABI (0xf8)");

#define KSU_MANAGER_PKG_NAME	"me.weishu.kernelsu"
#define KSU_MATEPAD_PKG_NAME	"com.matepad.root"

static char ksu_su_target_path[64] = "/data/adb/su";
module_param_string(su_path, ksu_su_target_path, sizeof(ksu_su_target_path), 0600);

static bool ksu_su_stat_redirect = true;
module_param_named(su_stat_redirect, ksu_su_stat_redirect, bool, 0600);

struct ksu_tw_req {
	struct callback_head cb;
	struct ksu_syscall_work_args args;
	struct pt_regs *regs;
	u64 retry_path;
	u64 retry_sp;
	u8 retry_path_fault;
	u8 retry_stack_fault;
};

#define KSU_EXEC_PATH_MAX	256U

static struct tracepoint *ksu_sys_enter_tp;
static struct callback_head *ksu_work_exited_sentinel;
static bool ksu_tp_registered;
static DEFINE_MUTEX(ksu_fd_install_lock);

/*
 * 4 cross-kernel module callback functions through function pointers use external links (non-static),
 * Ensure Clang Cross-DSO CFI generates full .cfi_jt jump table with 64-bit typeid.
 */
void ksu_find_sys_enter_tp_cb(struct tracepoint *tp, void *priv);
void ksu_sys_enter_probe(void *data, struct pt_regs *regs, long id);
void ksu_tw_handler(struct callback_head *cb);
int ksu_find_driver_fd_cb(const void *data, struct file *file, unsigned int fd);

int ksu_find_driver_fd_cb(const void *data, struct file *file, unsigned int fd)
{
	(void)data;
	if (file && file->f_op == ksu_uapi_v6_get_driver_fops())
		return (int)(fd + 1U);
	return 0;
}

static int ksu_ensure_driver_fd(bool cloexec)
{
	int found_plus_one;
	int fd;

	if (unlikely(!current->files))
		return -EBADF;

	mutex_lock(&ksu_fd_install_lock);
	found_plus_one = iterate_fd(current->files, 0U, ksu_find_driver_fd_cb, NULL);
	if (found_plus_one > 0) {
		fd = found_plus_one - 1;
	} else {
		fd = ksu_uapi_v6_get_driver_fd(cloexec ? 1U : 0U);
	}
	mutex_unlock(&ksu_fd_install_lock);
	return fd;
}

static bool ksu_is_manager_cmdline(void)
{
	struct mm_struct *mm = READ_ONCE(current->mm);
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long len;
	char buf[256];

	if (!mm)
		return false;

	spin_lock(&mm->arg_lock);
	arg_start = mm->arg_start;
	arg_end = mm->arg_end;
	spin_unlock(&mm->arg_lock);

	if (!arg_start || arg_end <= arg_start)
		return false;

	len = arg_end - arg_start;
	if (len >= sizeof(buf))
		len = sizeof(buf) - 1U;

	memset(buf, 0, sizeof(buf));
	if (copy_from_user(buf, (const void __user *)arg_start, len))
		return false;
	buf[sizeof(buf) - 1U] = '\0';

	if (strcmp(buf, KSU_MANAGER_PKG_NAME) == 0)
		return true;
	if (strncmp(buf, KSU_MANAGER_PKG_NAME ":",
		    sizeof(KSU_MANAGER_PKG_NAME)) == 0)
		return true;

	/*
	 * KernelSU Manager's root shell helper is its APK native library:
	 * /data/app/.../me.weishu.kernelsu-.../lib/arm64/libksud.so debug su
	 * Recognize it before the app process makes its first JNI call, otherwise
	 * KsuCli.SHELL is created while the manager UID is still unbound and the
	 * first Manager launch after module load falls back to a non-root shell
	 * ("grant_root_failed") until the app is restarted.
	 */
	if (strstr(buf, "/me.weishu.kernelsu-") != NULL &&
	    strstr(buf, "/libksud.so") != NULL)
		return true;

	return false;
}

static bool ksu_is_matepad_cmdline(void)
{
	struct mm_struct *mm = READ_ONCE(current->mm);
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long len;
	char buf[192];

	if (!mm)
		return false;

	spin_lock(&mm->arg_lock);
	arg_start = mm->arg_start;
	arg_end = mm->arg_end;
	spin_unlock(&mm->arg_lock);

	if (!arg_start || arg_end <= arg_start)
		return false;

	len = arg_end - arg_start;
	if (len >= sizeof(buf))
		len = sizeof(buf) - 1U;

	memset(buf, 0, sizeof(buf));
	if (copy_from_user(buf, (const void __user *)arg_start, len))
		return false;
	buf[sizeof(buf) - 1U] = '\0';

	/* The native exploit process cmdline is
	 * /data/app/.../com.matepad.root-.../lib/arm64/libmatepadroot.so ...
	 * Require both the package directory and our binary name.
	 */
	return strstr(buf, KSU_MATEPAD_PKG_NAME) != NULL &&
	       strstr(buf, "libmatepadroot.so") != NULL;
}

static bool ksu_caller_authorized(u32 uid, u32 euid)
{
	if (ksu_is_manager_cmdline()) {
		if (uid == 0U || ksu_v6_try_bind_manager_appid(uid))
			return true;
	}
	if (ksu_is_matepad_cmdline()) {
		if (uid >= 10000U && ksu_v6_try_bind_matepad_appid(uid))
			return true;
	}
	if (uid == 0U || euid == 0U || uid == 2000U)
		return true;
	return ksu_v6_is_privileged_uid(uid);
}

static void ksu_reply_magic_ok(u64 arg4)
{
	u32 ok = KSU_PRCTL_OPTION;

	if (arg4)
		(void)copy_to_user((void __user *)(uintptr_t)arg4, &ok,
				   sizeof(ok));
}

static void ksu_handle_prctl_work(const struct ksu_syscall_work_args *args,
				  u32 uid, u32 euid)
{
	void __user *p2 = (void __user *)(uintptr_t)args->arg2;
	void __user *p3 = (void __user *)(uintptr_t)args->arg3;

	switch (args->cmd) {
	case KSU_PRCTL_CMD_GET_VERSION: {
		/*
		 * Alignment libkernelsu.so @ 0x5498..0x54d8:
		 * arg2 = &version (u32), arg3 = &flags (u32), arg4 = &reply
		 */
		u32 ver = KSU_KERNEL_VER_CODE;
		u32 flags = KSU_GET_INFO_FLAG_LKM |
			    KSU_GET_INFO_FLAG_LATE_LOAD;

		if (ksu_v6_caller_is_admin())
			flags |= KSU_GET_INFO_FLAG_MANAGER;

		if (p2 && copy_to_user(p2, &ver, sizeof(ver)))
			return;
		if (p3 && copy_to_user(p3, &flags, sizeof(flags)))
			return;

		/* Only install anon_inode:[ksu_driver] fd on demand for the administrator process, and other ordinary privilege escalation processes follow the original strategy of ioctl */
		if (ksu_v6_caller_is_admin())
			(void)ksu_ensure_driver_fd(true);
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_FD: {
		int fd = ksu_ensure_driver_fd(true);
		s32 fd32 = (s32)fd;

		if (fd >= 0 && p2 && !copy_to_user(p2, &fd32, sizeof(fd32)))
			ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_POLICY_CTL: {
		struct ksu_hbn_policy_req req;
		int rc;

		/* Root or ADB shell only (uid=2000) Execute policy managed control via hypercall */
		if (uid != 0U && euid != 0U && uid != 2000U)
			break;
		if (!p2 || copy_from_user(&req, p2, sizeof(req)))
			return;
		if (req.magic != KSU_HBN_MAGIC)
			break;

		switch (req.op) {
		case KSU_POLICY_OP_STATUS:
			rc = 0;
			break;
		case KSU_POLICY_OP_REBIND_ORIG:
			rc = ksu_policy_store_rebind_orig((unsigned long)req.orig_addr);
			break;
		case KSU_POLICY_OP_RESTORE:
			rc = ksu_policy_store_restore();
			break;
		case KSU_POLICY_OP_AVCBACK:
			rc = ksu_policy_store_avcback();
			break;
		default:
			rc = -EINVAL;
			break;
		}
		if (rc != 0)
			break;

		ksu_policy_store_get_status(&req);
		if (copy_to_user(p2, &req, sizeof(req)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GRANT_ROOT: {
		char ctx_buf[KSU_HBN_SELINUX_CTX_LEN];

		if (!ksu_v6_is_privileged_uid(uid) &&
		    !ksu_v6_is_privileged_uid(euid))
			break;
		if (args->arg2 != 0ULL &&
		    args->arg3 == KSU_PRCTL_GRANT_CTX_MAGIC) {
			if (!p2 || copy_from_user(ctx_buf, p2, sizeof(ctx_buf)))
				return;
			if (!memchr(ctx_buf, '\0', sizeof(ctx_buf)) ||
			    ctx_buf[0] == '\0')
				break;
			if (ksu_grant_current_root_ctx(ctx_buf) == 0)
				ksu_reply_magic_ok(args->arg4);
			break;
		}
		if (ksu_grant_current_root() == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_ALLOW_LIST:
	case KSU_PRCTL_CMD_GET_DENY_LIST: {
		u32 tmp_uids[KSU_HBN_MAX_ALLOW_UIDS];
		u32 cnt;

		if (args->cmd == KSU_PRCTL_CMD_GET_ALLOW_LIST)
			cnt = ksu_v6_copy_allow_uids(tmp_uids,
						     KSU_HBN_MAX_ALLOW_UIDS);
		else
			cnt = ksu_v6_copy_deny_uids(tmp_uids,
						    KSU_HBN_MAX_ALLOW_UIDS);

		if (p2 && cnt > 0U &&
		    copy_to_user(p2, tmp_uids, cnt * sizeof(u32)))
			return;
		if (p3 && copy_to_user(p3, &cnt, sizeof(cnt)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_CHECK_SAFEMODE: {
		u8 in_safe = 0U;

		if (p2 && copy_to_user(p2, &in_safe, sizeof(in_safe)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_APP_PROFILE:
		if (p2 && ksu_v6_handle_get_app_profile_user(p2) == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	case KSU_PRCTL_CMD_SET_APP_PROFILE:
		if (ksu_v6_caller_is_admin() && p2 &&
		    ksu_v6_handle_set_app_profile_user(p2) == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	case KSU_PRCTL_CMD_UID_GRANTED_ROOT: {
		bool allowed;
		u8 res;

		mutex_lock(&ksu_allow_lock);
		allowed = ksu_uid_allowed_locked((u32)args->arg2);
		mutex_unlock(&ksu_allow_lock);
		res = allowed ? 1U : 0U;

		if (p3 && copy_to_user(p3, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_UID_SHOULD_UMOUNT: {
		u8 res = ksu_v6_uid_should_umount((u32)args->arg2) ? 1U : 0U;

		if (p3 && copy_to_user(p3, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_IS_SU_ENABLED: {
		u8 res = ksu_v6_get_su_enabled() ? 1U : 0U;

		if (p2 && copy_to_user(p2, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_ENABLE_SU:
		if (ksu_v6_caller_is_admin()) {
			ksu_v6_set_su_enabled(args->arg2 != 0ULL);
			ksu_reply_magic_ok(args->arg4);
		}
		break;
	case KSU_PRCTL_CMD_GET_MANAGER_UID: {
		u32 mgr_uid = ksu_v6_get_manager_appid();

		if (p2 && copy_to_user(p2, &mgr_uid, sizeof(mgr_uid)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	default:
		break;
	}
}

static void ksu_get_su_target(char *out, size_t out_sz)
{
	size_t i;
	size_t limit;

	if (!out || out_sz == 0U)
		return;
	if (out_sz > sizeof(ksu_su_target_path))
		out_sz = sizeof(ksu_su_target_path);
	limit = out_sz - 1U;
	for (i = 0U; i < limit; i++) {
		char ch = READ_ONCE(ksu_su_target_path[i]);

		out[i] = ch;
		if (ch == '\0')
			break;
	}
	out[out_sz - 1U] = '\0';
}

/*
 * task_work runs with page faults enabled, so these helpers can fault in a
 * user page that was not yet present/young.  The sys_enter tracepoint itself
 * runs with preemption disabled and can only use the nofault/GUP fast paths.
 */
static bool ksu_fault_in_user_path(u64 user_addr)
{
	char ch;
	size_t i;

	if (user_addr < 0x10000ULL)
		return false;
	for (i = 0U; i < KSU_EXEC_PATH_MAX; i++) {
		if (copy_from_user(&ch,
				   (const void __user *)(uintptr_t)(user_addr + i),
				   1U) != 0)
			return false;
		if (ch == '\0')
			return true;
	}
	return false;
}

static bool ksu_fault_in_su_stack(u64 sp)
{
	char target[sizeof(ksu_su_target_path)];
	size_t tlen;
	u64 dst = 0ULL;

	ksu_get_su_target(target, sizeof(target));
	tlen = strnlen(target, sizeof(target) - 1U) + 1U;
	if (tlen <= 1U)
		return false;
	if (!ksu_pick_user_stack_slot(sp, tlen, &dst))
		return false;
	return copy_to_user((void __user *)(uintptr_t)dst, target, tlen) == 0;
}

static void ksu_handle_exec_retry(struct ksu_tw_req *tw)
{
	bool ok = true;

	if (tw->retry_path_fault && !ksu_fault_in_user_path(tw->retry_path))
		ok = false;
	if (ok && tw->retry_stack_fault && !ksu_fault_in_su_stack(tw->retry_sp))
		ok = false;
	if (ok) {
		if (tw->regs && tw->regs->pc >= 4ULL)
			tw->regs->pc -= 4ULL;
		else
			ok = false;
	}
	if (!ok && tw->regs)
		tw->regs->regs[0] = (u64)-EFAULT;
}

/*
 * task_work can sleep the process context execution body.
 * KCFI signature is strictly aligned with real machines task_work_run: void (*)(struct callback_head *)
 */
void ksu_tw_handler(struct callback_head *cb)
{
	struct ksu_tw_req *tw = container_of(cb, struct ksu_tw_req, cb);
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());

	if (tw->args.kind == KSU_DISPATCH_EXEC_RETRY) {
		ksu_handle_exec_retry(tw);
		kfree(tw);
		module_put(THIS_MODULE);
		return;
	}

	if (tw->args.kind == KSU_DISPATCH_ADB_ROOT) {
		/* Runs after execve returns, before the new adbd image enters user mode. */
		if (strcmp(current->comm, "adbd") == 0 &&
		    ksu_selinux_is_adbd_cred(current_cred())) {
			int ret = ksu_grant_current_root_ctx(NULL);

			if (ret != 0)
				pr_err("kernelsu: adb_root: escalate adbd pid=%d failed: %d\n",
				       task_pid_nr(current), ret);
			else
				pr_info("kernelsu: adb_root: escalated adbd pid=%d\n",
					task_pid_nr(current));
		}
		kfree(tw);
		module_put(THIS_MODULE);
		return;
	}

	if (ksu_caller_authorized(uid, euid)) {
		if (tw->args.kind == KSU_DISPATCH_PRCTL) {
			ksu_handle_prctl_work(&tw->args, uid, euid);
		} else if (tw->args.kind == KSU_DISPATCH_REBOOT_INSTALL_FD) {
			int fd = ksu_ensure_driver_fd(false);
			s32 fd32 = (s32)fd;

			if (fd >= 0 && tw->args.arg3)
				(void)copy_to_user(
					(void __user *)(uintptr_t)tw->args.arg3,
					&fd32, sizeof(fd32));
		}
	}

	kfree(tw);
	module_put(THIS_MODULE);
}

static int ksu_queue_current_task_work(struct callback_head *cb)
{
	struct callback_head *head;

	do {
		head = READ_ONCE(current->task_works);
		if (unlikely(head == ksu_work_exited_sentinel))
			return -ESRCH;
		cb->next = head;
	} while (cmpxchg(&current->task_works, head, cb) != head);

	/* Set TIF_NOTIFY_RESUME to ensure that task_work_run is executed before this system call returns to user mode. */
	set_thread_flag(TIF_NOTIFY_RESUME);
	return 0;
}

static int ksu_queue_exec_retry(struct pt_regs *regs, u64 path,
				bool path_fault, bool stack_fault)
{
	struct ksu_tw_req *tw;

	if (!try_module_get(THIS_MODULE))
		return -ENOMEM;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw) {
		module_put(THIS_MODULE);
		return -ENOMEM;
	}
	tw->cb.func = ksu_tw_handler;
	tw->args.kind = KSU_DISPATCH_EXEC_RETRY;
	tw->regs = regs;
	tw->retry_path = path;
	tw->retry_sp = regs->sp;
	tw->retry_path_fault = path_fault ? 1U : 0U;
	tw->retry_stack_fault = stack_fault ? 1U : 0U;
	if (ksu_queue_current_task_work(&tw->cb) != 0) {
		kfree(tw);
		module_put(THIS_MODULE);
		return -ESRCH;
	}
	return 0;
}

static bool ksu_read_user_path_nofault(u64 user_addr, char *buf, size_t buf_sz)
{
	size_t n1;
	size_t n2;

	if (!user_addr || user_addr < 0x10000ULL || buf_sz < 4U)
		return false;

	n1 = (size_t)(PAGE_SIZE - (user_addr & ~PAGE_MASK));
	if (n1 > buf_sz - 1U)
		n1 = buf_sz - 1U;

	if (copy_from_user_nofault(buf, (const void __user *)(uintptr_t)user_addr,
				   n1) != 0)
		return false;

	if (memchr(buf, '\0', n1)) {
		buf[buf_sz - 1U] = '\0';
		return true;
	}

	n2 = (buf_sz - 1U) - n1;
	if (n2 > 0U &&
	    copy_from_user_nofault(buf + n1,
				   (const void __user *)(uintptr_t)(user_addr + n1),
				   n2) == 0) {
		buf[buf_sz - 1U] = '\0';
		return memchr(buf, '\0', buf_sz) != NULL;
	}

	return false;
}

/*
 * copy_from_user_nofault() fails on a present page whose arm64 access flag is
 * clear (the page is still "old") and on a not-yet-present page.  Fork marks
 * every copied PTE old, so a freshly forked shell cannot exec a path that its
 * parent already resolved: the path page is present but not young.  GUP fast
 * can pin a present old/COW page without faulting and lets us read it through
 * the kernel direct map.  A genuinely missing page still needs task_work
 * retry with page faults enabled.
 */
static bool ksu_gup_read_user_path(u64 user_addr, char *buf, size_t buf_sz)
{
	size_t done = 0U;

	if (user_addr < 0x10000ULL || buf_sz < 2U)
		return false;
	buf[0] = '\0';
	while (done < buf_sz - 1U) {
		u64 va = user_addr + done;
		unsigned long page_addr = va & PAGE_MASK;
		size_t off = (size_t)(va & ~PAGE_MASK);
		struct page *page = NULL;
		size_t chunk;
		void *kaddr;
		int pinned;

		pinned = pin_user_pages_fast_only(page_addr, 1, 0, &page);
		if (pinned != 1 || !page)
			return false;
		kaddr = kmap_atomic(page);
		chunk = PAGE_SIZE - off;
		if (chunk > buf_sz - 1U - done)
			chunk = buf_sz - 1U - done;
		memcpy(buf + done, (char *)kaddr + off, chunk);
		kunmap_atomic(kaddr);
		unpin_user_page(page);
		done += chunk;
		buf[done] = '\0';
		if (memchr(buf, '\0', done))
			return true;
	}
	return false;
}

static bool ksu_gup_write_user(u64 user_addr, const void *src, size_t len)
{
	unsigned long page_addr = user_addr & PAGE_MASK;
	size_t off = (size_t)(user_addr & ~PAGE_MASK);
	struct page *page = NULL;
	void *kaddr;
	int pinned;

	if (user_addr < 0x10000ULL || len == 0U || off + len > PAGE_SIZE)
		return false;
	pinned = pin_user_pages_fast_only(page_addr, 1, FOLL_WRITE, &page);
	if (pinned != 1 || !page)
		return false;
	kaddr = kmap_atomic(page);
	memcpy((char *)kaddr + off, src, len);
	kunmap_atomic(kaddr);
	unpin_user_page(page);
	return true;
}

/*
 * Atomic context (preempt_disable/RCU read-side) execution for whitelist and manager processes
 * sucompat path redirection; any copy failure will be allowed as it is without side effects.
 */
static int ksu_try_redirect_su_path(struct pt_regs *regs, long id,
				    u64 *retry_path_out)
{
	int path_reg_idx = -1;
	enum ksu_sucompat_kind kind;
	u32 uid;
	u32 euid;
	char kbuf[KSU_EXEC_PATH_MAX];
	char target_snap[sizeof(ksu_su_target_path)];
	size_t tlen;
	u64 dst = 0ULL;

	if (unlikely(!ksu_v6_su_compat_enabled_atomic()))
		return KSU_SUCOMPAT_OK;

	kind = ksu_classify_sucompat_syscall(is_compat_task() ? 1 : 0, id,
					     regs->regs,
					     ksu_su_stat_redirect ? 1 : 0,
					     &path_reg_idx);
	if (kind == KSU_SUCOMPAT_NONE)
		return KSU_SUCOMPAT_OK;

	if (unlikely(path_reg_idx < 0 || path_reg_idx >= 6))
		return KSU_SUCOMPAT_OK;

	uid = from_kuid(&init_user_ns, current_uid());
	euid = from_kuid(&init_user_ns, current_euid());
	if (!ksu_uid_allowed_atomic(uid) &&
	    (euid == uid || !ksu_uid_allowed_atomic(euid)))
		return KSU_SUCOMPAT_OK;

	if (!ksu_read_user_path_nofault(regs->regs[path_reg_idx], kbuf,
					sizeof(kbuf)) &&
	    !ksu_gup_read_user_path(regs->regs[path_reg_idx], kbuf,
				    sizeof(kbuf))) {
		if (kind == KSU_SUCOMPAT_EXEC) {
			if (retry_path_out)
				*retry_path_out = regs->regs[path_reg_idx];
			return KSU_SUCOMPAT_RETRY_PATH;
		}
		return KSU_SUCOMPAT_OK;
	}

	/* Read the module parameter snapshot byte by byte to prevent race truncation when sysfs concurrently writes su_path */
	ksu_get_su_target(target_snap, sizeof(target_snap));

	if (!ksu_path_should_redirect(kbuf, sizeof(kbuf), target_snap))
		return KSU_SUCOMPAT_OK;

	tlen = strnlen(target_snap, sizeof(target_snap) - 1U) + 1U;
	if (unlikely(tlen <= 1U || tlen > sizeof(target_snap)))
		return KSU_SUCOMPAT_OK;

	if (!ksu_pick_user_stack_slot(regs->sp, tlen, &dst))
		return KSU_SUCOMPAT_OK;

	if (ksu_gup_write_user(dst, target_snap, tlen)) {
		regs->regs[path_reg_idx] = dst;
		return KSU_SUCOMPAT_REDIRECTED;
	}

	if (kind == KSU_SUCOMPAT_EXEC) {
		if (retry_path_out)
			*retry_path_out = regs->regs[path_reg_idx];
		return KSU_SUCOMPAT_RETRY_STACK;
	}
	return KSU_SUCOMPAT_OK;
}

#define KSU_ADB_ROOT_MAX_ENV	256U

static bool ksu_path_is_adbd(const char *path, size_t buf_sz)
{
	static const char suffix[] = "/adbd";
	size_t len = strnlen(path, buf_sz);
	size_t slen = sizeof(suffix) - 1U;

	return len >= slen && memcmp(path + len - slen, suffix, slen) == 0;
}

/*
 * Inject LD_PRELOAD/LD_LIBRARY_PATH into an init-domain execve("/.../adbd") call
 * in atomic sys_enter context.  The credential switch to root happens later in
 * task_work, after execve has transitioned the task to the adbd domain but
 * before the new program starts executing in user mode.
 */
static bool ksu_try_adb_root_exec(struct pt_regs *regs, long id)
{
	static const char ld_preload[] =
		"LD_PRELOAD=/data/adb/ksu/lib/libadbroot.so";
	static const char ld_library_path[] =
		"LD_LIBRARY_PATH=/data/adb/ksu/lib";
	int path_idx;
	int envp_idx;
	char path[96];
	u64 envp;
	u64 sp;
	u64 lp;
	u64 llp;
	u64 array_addr;
	u64 array_bytes;
	size_t env_count = 0U;
	bool env_done = false;

	if (!ksu_v6_adb_root_enabled_atomic())
		return false;
	if (is_compat_task())
		return false;

	if (id == KSU_ARM64_NR_EXECVE) {
		path_idx = 0;
		envp_idx = 2;
	} else if (id == KSU_ARM64_NR_EXECVEAT) {
		path_idx = 1;
		envp_idx = 3;
	} else {
		return false;
	}

	if (task_pid_nr(current) == 1)
		return false;
	if (!ksu_read_user_path_nofault(regs->regs[path_idx], path,
					sizeof(path)))
		return false;
	if (!ksu_path_is_adbd(path, sizeof(path)))
		return false;

	if (!ksu_selinux_is_init_cred(current_cred())) {
		pr_info("kernelsu: adb_root: skip non-init adbd exec pid=%d comm=%s\n",
			task_pid_nr(current), current->comm);
		return false;
	}

	envp = (u64)regs->regs[envp_idx];
	if (envp != 0ULL) {
		while (env_count < KSU_ADB_ROOT_MAX_ENV) {
			u64 val;

			if (copy_from_user_nofault(
				    &val,
				    (const void __user *)(uintptr_t)(envp +
						env_count * sizeof(u64)),
				    sizeof(val)) != 0)
				return false;
			if (val == 0ULL) {
				env_done = true;
				break;
			}
			env_count++;
		}
		if (!env_done)
			return false;
	}

	sp = (u64)regs->sp;
	if (sp < 0x10000ULL)
		return false;
	lp = ALIGN_DOWN(sp - (u64)sizeof(ld_preload), 8);
	llp = ALIGN_DOWN(lp - (u64)sizeof(ld_library_path), 8);
	array_bytes = ((u64)env_count + 3ULL) * sizeof(u64);
	if (llp < array_bytes + 0x10000ULL)
		return false;
	array_addr = llp - array_bytes;

	if (copy_to_user_nofault((void __user *)(uintptr_t)lp, ld_preload,
				 sizeof(ld_preload)) != 0)
		return false;
	if (copy_to_user_nofault((void __user *)(uintptr_t)llp,
				 ld_library_path,
				 sizeof(ld_library_path)) != 0)
		return false;

	if (envp != 0ULL) {
		size_t i;

		for (i = 0U; i < env_count; i++) {
			u64 val;

			if (copy_from_user_nofault(
				    &val,
				    (const void __user *)(uintptr_t)(envp +
						i * sizeof(u64)),
				    sizeof(val)) != 0)
				return false;
			if (copy_to_user_nofault(
				    (void __user *)(uintptr_t)(array_addr +
						i * sizeof(u64)),
				    &val, sizeof(val)) != 0)
				return false;
		}
	}

	{
		u64 tail[3] = { lp, llp, 0ULL };

		if (copy_to_user_nofault(
			    (void __user *)(uintptr_t)(array_addr +
					env_count * sizeof(u64)),
			    tail, sizeof(tail)) != 0)
			return false;
	}

	regs->regs[envp_idx] = array_addr;
	pr_info("kernelsu: adb_root: prepared adbd exec pid=%d env=%zu\n",
		task_pid_nr(current), env_count);
	return true;
}

/*
 * sys_enter tracepoint probe.
 * Runs in preempt_disable() context, read-only filtering, zero blocking, and returns immediately if not hit.
 * KCFI signature strictly aligned __traceiter_sys_enter: void (*)(void *, struct pt_regs *, long)
 */
void ksu_sys_enter_probe(void *data, struct pt_regs *regs, long id)
{
	struct ksu_syscall_work_args args;
	struct ksu_tw_req *tw;

	(void)data;
	if (unlikely(!regs))
		return;

	if (likely(ksu_classify_sys_enter(is_compat_task() ? 1 : 0, id,
					  regs->regs, &args) ==
		   KSU_DISPATCH_PASSTHROUGH)) {
		u64 retry_path = 0ULL;
		int sucompat_rc;

		sucompat_rc = ksu_try_redirect_su_path(regs, id, &retry_path);
		if (sucompat_rc == KSU_SUCOMPAT_RETRY_PATH ||
		    sucompat_rc == KSU_SUCOMPAT_RETRY_STACK) {
			bool path_fault = sucompat_rc == KSU_SUCOMPAT_RETRY_PATH;
			bool stack_fault = path_fault ||
					   sucompat_rc == KSU_SUCOMPAT_RETRY_STACK;

			if (ksu_queue_exec_retry(regs, retry_path, path_fault,
						 stack_fault) == 0) {
				regs->syscallno = NO_SYSCALL;
				return;
			}
		}
		if (!ksu_try_adb_root_exec(regs, id))
			return;
		args.kind = KSU_DISPATCH_ADB_ROOT;
	}

	if (unlikely(!try_module_get(THIS_MODULE)))
		return;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (unlikely(!tw)) {
		module_put(THIS_MODULE);
		return;
	}

	tw->cb.func = ksu_tw_handler;
	tw->args = args;

	if (unlikely(ksu_queue_current_task_work(&tw->cb) != 0)) {
		kfree(tw);
		module_put(THIS_MODULE);
	}
}

void ksu_find_sys_enter_tp_cb(struct tracepoint *tp, void *priv)
{
	struct tracepoint **out = (struct tracepoint **)priv;

	if (tp && tp->name && strcmp(tp->name, "sys_enter") == 0)
		*out = tp;
}

int ksu_prctl_hook_init(void)
{
	unsigned long sentinel_addr;
	int ret;

	sentinel_addr = kallsyms_lookup_name("work_exited");
	if (!sentinel_addr) {
		pr_err("kernelsu: kallsyms_lookup_name('work_exited') failed\n");
		return -ENOENT;
	}
	ksu_work_exited_sentinel = (struct callback_head *)sentinel_addr;

	ksu_sys_enter_tp = NULL;
	for_each_kernel_tracepoint(ksu_find_sys_enter_tp_cb, &ksu_sys_enter_tp);
	if (!ksu_sys_enter_tp) {
		pr_err("kernelsu: sys_enter tracepoint not found\n");
		return -ENOENT;
	}

	ret = tracepoint_probe_register(ksu_sys_enter_tp,
					(void *)ksu_sys_enter_probe, NULL);
	if (ret) {
		pr_err("kernelsu: tracepoint_probe_register(sys_enter) failed: %d\n",
		       ret);
		ksu_sys_enter_tp = NULL;
		return ret;
	}

	ksu_tp_registered = true;
	pr_info("kernelsu: sys_enter tracepoint hook installed (tp=%px)\n",
		ksu_sys_enter_tp);
	return 0;
}

void ksu_prctl_hook_exit(void)
{
	if (ksu_tp_registered && ksu_sys_enter_tp) {
		tracepoint_probe_unregister(ksu_sys_enter_tp,
					    (void *)ksu_sys_enter_probe, NULL);
		/* Wait for the RCU grace period to expire and ensure that no probes are executing before unloading the code segment */
		synchronize_rcu();
		ksu_tp_registered = false;
	}
	ksu_sys_enter_tp = NULL;
	ksu_work_exited_sentinel = NULL;
}
