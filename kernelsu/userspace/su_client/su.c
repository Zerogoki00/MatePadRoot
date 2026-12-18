/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI BKY-W09 KernelSU-style LKM user-mode su shim client (HBN-AL10 port)
 *
 * characteristic:
 * 1. Fully compatible with official KernelSU manager/libsu/Magisk calling habits:
 *    - `su`, `su 0`, `su root`, `su -c CMD`, `su --mount-master`, `su -mm`,
 *      `su -s SHELL`, `su -v`, `su -V`, `su -- CMD...`
 *    - By default, priority is given to requesting kernel privilege escalation through /dev/ksu_hbn ioctl, and automatic fallback after failure.
 *      prctl(0xDEADBEEF, KSU_PRCTL_CMD_GRANT_ROOT, ...) super call;
 * 2. After elevating privileges, raise Ambient Capabilities and mount the main namespace (if -mm is requested),
 *    Add /data/adb/ksu/bin to PATH and transparently transmit the child process exit code as it is;
 * 3. Do not modify the SELinux policy and execute it directly in the current debugging environment.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "ksu_hbn_uapi.h"
#include "ksu_prctl_dispatch.h"
#include "su_cli_parse.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT		47
#define PR_CAP_AMBIENT_RAISE	2
#endif

#ifndef CLONE_NEWNS
#define CLONE_NEWNS		0x00020000
#endif

#define SU_VERSION_NAME		"3.3.2:KernelSU"
#define SU_VERSION_CODE		32767

static void ensure_ambient_caps(void)
{
	int cap;

	for (cap = 0; cap <= 40; cap++)
		(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0);
}

static int open_ksu_dev(void)
{
	int fd = open(KSU_HBN_DEV_PATH, O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		fprintf(stderr, "su: Unable to open %s: %s (Please confirm kernelsu.ko is loaded)\n",
			KSU_HBN_DEV_PATH, strerror(errno));
	}
	return fd;
}

static int cmd_info(int fd)
{
	struct ksu_hbn_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(fd, KSU_HBN_IOC_GET_INFO, &info) < 0) {
		perror("su: KSU_HBN_IOC_GET_INFO");
		return 1;
	}
	printf("version=0x%08x caller_uid=%u caller_euid=%u allow_count=%u selinux_touched=%u abi_verified=%u\n",
	       info.version, info.caller_uid, info.caller_euid,
	       info.allow_count, info.selinux_touched, info.abi_verified);
	return 0;
}

static int cmd_allow_op(int fd, uint32_t op, uint32_t uid)
{
	struct ksu_hbn_allow_req req;
	uint32_t i;

	memset(&req, 0, sizeof(req));
	req.magic = KSU_HBN_MAGIC;
	req.op = op;
	req.uid = uid;

	if (ioctl(fd, KSU_HBN_IOC_ALLOWLIST, &req) < 0) {
		perror("su: KSU_HBN_IOC_ALLOWLIST");
		return 1;
	}

	if (op == KSU_ALLOW_OP_LIST) {
		printf("allowlist (%u):", req.count);
		for (i = 0; i < req.count && i < KSU_HBN_MAX_ALLOW_UIDS; i++)
			printf(" %u", req.uids[i]);
		printf("\n");
	} else if (op == KSU_ALLOW_OP_CHECK) {
		printf("uid %u allowed=%u\n", uid, req.count);
	} else {
		printf("allowlist updated, count=%u\n", req.count);
	}
	return 0;
}

static int cmd_audit(int fd)
{
	struct ksu_hbn_audit_info audit;
	uint32_t i;

	memset(&audit, 0, sizeof(audit));
	if (ioctl(fd, KSU_HBN_IOC_GET_AUDIT, &audit) < 0) {
		perror("su: KSU_HBN_IOC_GET_AUDIT");
		return 1;
	}
	printf("version=0x%08x policy_modified=%u hkip_selinux_prot=%u domain_switch_enabled=%u domain_verified=%u lbs_cred_offset=%u target_secid=%u\n",
	       audit.version, audit.policy_modified, audit.hkip_selinux_prot,
	       audit.domain_switch_enabled, audit.domain_verified,
	       audit.lbs_cred_offset, audit.target_secid);
	printf("su_domain_cfg=%s active_domain=%s grant_count=%u domain_switch_count=%u domain_switch_fail_count=%u allow_count=%u manager_uid=%u recent_count=%u\n",
	       audit.su_domain_cfg, audit.active_domain, audit.grant_count,
	       audit.domain_switch_count, audit.domain_switch_fail_count,
	       audit.allow_count, audit.manager_uid, audit.recent_count);
	for (i = 0; i < audit.recent_count && i < KSU_HBN_AUDIT_MAX_EVENTS; i++) {
		const struct ksu_hbn_audit_event *ev = &audit.recent_events[i];

		printf("  event[%u]: uid=%u pid=%u comm=%s from_sid=%u to_sid=%u flags=0x%x\n",
		       i, ev->uid, ev->pid, ev->comm,
		       ev->from_sid, ev->to_sid, ev->flags);
	}
	return 0;
}

static void print_policy_status(const struct ksu_hbn_policy_req *req)
{
	uint32_t avc_ok = (req->flags & KSU_POLICY_FLAG_AVC_OK) ? 1U : 0U;
	uint32_t perm_cnt = (req->flags & KSU_POLICY_FLAG_PERM_CNT_MASK) >>
			    KSU_POLICY_FLAG_PERM_CNT_SHIFT;
	const char *perm_mode = (req->flags & KSU_POLICY_FLAG_PERM_ALL)
					? "all"
					: "minimal";

	printf("active=%u clone=0x%llx real=0x%llx cur=0x%llx sidtab_ok=%u reinstall=%u anomaly=%u avc_ok=%u perm_mode=%s perm_cnt=%u\n",
	       req->active,
	       (unsigned long long)req->clone_addr,
	       (unsigned long long)req->real_addr,
	       (unsigned long long)req->orig_addr,
	       req->sidtab_ok,
	       req->reinstall_cnt,
	       req->anomaly_cnt,
	       avc_ok,
	       perm_mode,
	       perm_cnt);
}

static int cmd_policy_ctl(int fd, uint32_t op, uint64_t orig_addr)
{
	struct ksu_hbn_policy_req req;

	memset(&req, 0, sizeof(req));
	req.magic = KSU_HBN_MAGIC;
	req.op = op;
	req.orig_addr = orig_addr;

	if (ioctl(fd, KSU_HBN_IOC_POLICY_CTL, &req) < 0) {
		perror("su: KSU_HBN_IOC_POLICY_CTL");
		return 1;
	}
	print_policy_status(&req);
	return 0;
}

/*
 * Prioritize using prctl(KSU_PRCTL_CMD_POLICY_CTL) directly to the kernel, completely bypassing /system/bin/sh and
 * /dev/ksu_hbn permission restrictions (to ensure that even if the enforcing has been rolled back to the original factory, it can still be queried/recovered without loss).
 */
static int cmd_policy_ctl_auto(uint32_t op, uint64_t orig_addr)
{
	struct ksu_hbn_policy_req req;
	uint32_t reply = 0U;
	int fd;
	int rc;

	memset(&req, 0, sizeof(req));
	req.magic = KSU_HBN_MAGIC;
	req.op = op;
	req.orig_addr = orig_addr;

	(void)prctl((int)KSU_PRCTL_OPTION,
		    (unsigned long)KSU_PRCTL_CMD_POLICY_CTL,
		    (unsigned long)&req, 0UL, (unsigned long)&reply);
	if (reply == KSU_PRCTL_OPTION) {
		print_policy_status(&req);
		return 0;
	}

	fd = open_ksu_dev();
	if (fd < 0)
		return 1;
	rc = cmd_policy_ctl(fd, op, orig_addr);
	close(fd);
	return rc;
}

static int grant_root_via_ioctl(const char *ctx_override)
{
	int has_ctx = (ctx_override && ctx_override[0]) ? 1 : 0;
	int fd;
	int rc;

	if (has_ctx) {
		size_t len = strlen(ctx_override);
		struct ksu_hbn_grant_ctx_req req;

		if (len >= KSU_HBN_SELINUX_CTX_LEN)
			return -EINVAL;

		fd = open(KSU_HBN_DEV_PATH, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			return -errno;

		memset(&req, 0, sizeof(req));
		req.magic = KSU_HBN_MAGIC;
		snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_TOKEN);
		memcpy(req.context, ctx_override, len);
		req.flags = 0U;

		rc = ioctl(fd, KSU_HBN_IOC_GRANT_ROOT_CTX, &req);
		if (rc < 0)
			rc = -errno;
		close(fd);
		return rc;
	}

	fd = open(KSU_HBN_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	{
		struct ksu_hbn_grant_req req;

		memset(&req, 0, sizeof(req));
		req.magic = KSU_HBN_MAGIC;
		snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_TOKEN);
		req.flags = 0U;

		rc = ioctl(fd, KSU_HBN_IOC_GRANT_ROOT, &req);
		if (rc < 0)
			rc = -errno;
	}
	close(fd);
	return rc;
}

static int grant_root_via_prctl(const char *ctx_override)
{
	uint32_t reply = 0U;

	if (ctx_override && ctx_override[0]) {
		char ctx_buf[KSU_HBN_SELINUX_CTX_LEN];
		size_t len = strlen(ctx_override);

		if (len >= sizeof(ctx_buf))
			return -EINVAL;
		memset(ctx_buf, 0, sizeof(ctx_buf));
		memcpy(ctx_buf, ctx_override, len);

		(void)prctl((int)KSU_PRCTL_OPTION,
			    (unsigned long)KSU_PRCTL_CMD_GRANT_ROOT,
			    (unsigned long)ctx_buf,
			    (unsigned long)KSU_PRCTL_GRANT_CTX_MAGIC,
			    (unsigned long)&reply);
		/* It is strictly forbidden to use geteuid()==0 for explicit domain cutting to prevent failure to cover up illegal context when there is already root. */
		if (reply == KSU_PRCTL_OPTION)
			return 0;
		return -EINVAL;
	}

	(void)prctl((int)KSU_PRCTL_OPTION, (unsigned long)KSU_PRCTL_CMD_GRANT_ROOT,
		    0UL, 0UL, (unsigned long)&reply);
	if (reply == KSU_PRCTL_OPTION || geteuid() == 0)
		return 0;
	return -EPERM;
}

static int grant_root_via_kernel(const char *ctx_override)
{
	int has_ctx = (ctx_override && ctx_override[0]) ? 1 : 0;
	int rc;

	if (!has_ctx && geteuid() == 0 && getuid() == 0)
		return 0;

	/* In Enforcing mode, priority is given to elevating privileges/domain switching through the prctl hypercall path to avoid triggering the open avc audit of device nodes. */
	if (grant_root_via_prctl(ctx_override) == 0)
		return 0;

	rc = grant_root_via_ioctl(ctx_override);
	if (rc == 0)
		return 0;

	if (has_ctx) {
		fprintf(stderr,
			"su: Privilege escalation or domain switching failed (%s): %s (Please check the context, whitelist or kernel module)\n",
			ctx_override, strerror(rc < 0 ? -rc : EPERM));
	} else {
		fprintf(stderr, "su: Privilege escalation failed: %s (Please check the whitelist or kernel module)\n",
			strerror(rc < 0 ? -rc : EPERM));
	}
	return -1;
}

static void enter_mount_master(void)
{
	int nsfd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);

	if (nsfd < 0)
		return;
	(void)setns(nsfd, CLONE_NEWNS);
	close(nsfd);
}

static void ensure_ksu_path(void)
{
	const char *old_path = getenv("PATH");
	const char *ksu_bin = "/data/adb/ksu/bin";
	char *new_path;
	size_t len;

	if (!old_path || !old_path[0]) {
		setenv("PATH", "/data/adb/ksu/bin:/system/bin:/vendor/bin", 1);
		return;
	}
	if (strstr(old_path, ksu_bin) != NULL)
		return;

	len = strlen(ksu_bin) + 1U + strlen(old_path) + 1U;
	new_path = malloc(len);
	if (!new_path)
		return;
	snprintf(new_path, len, "%s:%s", ksu_bin, old_path);
	setenv("PATH", new_path, 1);
	free(new_path);
}

static const char *pick_shell(const char *preferred)
{
	if (preferred && preferred[0] && access(preferred, X_OK) == 0)
		return preferred;
	if (access("/system/bin/sh", X_OK) == 0)
		return "/system/bin/sh";
	return "/bin/sh";
}

static char *join_command_args(int argc, char **argv)
{
	size_t total = 1U;
	char *buf;
	char *p;
	int i;

	for (i = 0; i < argc; i++)
		total += strlen(argv[i]) + 1U;

	buf = malloc(total);
	if (!buf)
		return NULL;
	p = buf;
	for (i = 0; i < argc; i++) {
		size_t l = strlen(argv[i]);
		if (i > 0)
			*p++ = ' ';
		memcpy(p, argv[i], l);
		p += l;
	}
	*p = '\0';
	return buf;
}

static void print_help(void)
{
	puts("Usage: su [options] [-] [user [argument...]]");
	puts("Options:");
	puts("  -c, --command COMMAND    pass COMMAND to the invoked shell");
	puts("  -h, --help               display this help message and exit");
	puts("  -l, --login              pretend the shell to be a login shell");
	puts("  -m, -p, --preserve-environment");
	puts("                           preserve entire environment");
	puts("  -M, -mm, --mount-master  run in the global mount namespace");
	puts("  -s, --shell SHELL        use SHELL instead of default /system/bin/sh");
	puts("  -Z, -cn, --context CTX   run in the specified SELinux security context");
	puts("  -v, --version            display version number and exit");
	puts("  -V                       display version code and exit");
	puts("  --info / --list / --audit / --allow UID / --deny UID");
	puts("  --policy-status / --policy-rebind HEXADDR / --policy-restore / --policy-avcback");
}

int main(int argc, char **argv)
{
	struct su_cli_opts opts;
	int fd;
	int rc;

	rc = su_parse_args(argc, argv, &opts);
	if (rc != 0) {
		fprintf(stderr, "su: Invalid parameter (%s)\n", strerror(-rc));
		return 1;
	}

	switch (opts.action) {
	case SU_ACT_HELP:
		print_help();
		return 0;
	case SU_ACT_VERSION:
		puts(SU_VERSION_NAME);
		return 0;
	case SU_ACT_VERSION_CODE:
		printf("%d\n", SU_VERSION_CODE);
		return 0;
	case SU_ACT_INFO:
		fd = open_ksu_dev();
		if (fd < 0)
			return 1;
		rc = cmd_info(fd);
		close(fd);
		return rc;
	case SU_ACT_LIST:
		fd = open_ksu_dev();
		if (fd < 0)
			return 1;
		rc = cmd_allow_op(fd, KSU_ALLOW_OP_LIST, 0U);
		close(fd);
		return rc;
	case SU_ACT_ALLOW:
		fd = open_ksu_dev();
		if (fd < 0)
			return 1;
		rc = cmd_allow_op(fd, KSU_ALLOW_OP_ADD, opts.uid_arg);
		close(fd);
		return rc;
	case SU_ACT_DENY:
		fd = open_ksu_dev();
		if (fd < 0)
			return 1;
		rc = cmd_allow_op(fd, KSU_ALLOW_OP_DEL, opts.uid_arg);
		close(fd);
		return rc;
	case SU_ACT_AUDIT:
		fd = open_ksu_dev();
		if (fd < 0)
			return 1;
		rc = cmd_audit(fd);
		close(fd);
		return rc;
	case SU_ACT_POLICY_STATUS:
		return cmd_policy_ctl_auto(KSU_POLICY_OP_STATUS, 0ULL);
	case SU_ACT_POLICY_REBIND:
		return cmd_policy_ctl_auto(KSU_POLICY_OP_REBIND_ORIG, opts.addr_arg);
	case SU_ACT_POLICY_RESTORE:
		return cmd_policy_ctl_auto(KSU_POLICY_OP_RESTORE, 0ULL);
	case SU_ACT_POLICY_AVCBACK:
		return cmd_policy_ctl_auto(KSU_POLICY_OP_AVCBACK, 0ULL);
	case SU_ACT_EXEC:
		break;
	}

	if (grant_root_via_kernel(opts.context_arg) != 0)
		return 1;

	ensure_ambient_caps();
	if (opts.mount_master)
		enter_mount_master();

	if (!opts.preserve_env) {
		setenv("HOME", "/data/adb", 1);
		setenv("USER", "root", 1);
		setenv("LOGNAME", "root", 1);
	}
	ensure_ksu_path();

	const char *sh = pick_shell(opts.shell_path);

	if (opts.cmd_mode == 1) {
		char *cmd_str = (opts.cmd_argc == 1)
					? opts.cmd_argv[0]
					: join_command_args(opts.cmd_argc,
							    opts.cmd_argv);
		if (!cmd_str) {
			fprintf(stderr, "su: Insufficient memory\n");
			return 1;
		}
		char *sh_argv[] = {
			(char *)(opts.login_shell ? "-sh" : sh),
			"-c",
			cmd_str,
			NULL
		};
		execv(sh, sh_argv);
		perror("su: execv");
		return 127;
	}

	if (opts.cmd_mode == 2 && opts.cmd_argc > 0) {
		execvp(opts.cmd_argv[0], opts.cmd_argv);
		perror("su: execvp");
		return 127;
	}

	{
		char *sh_argv[] = {
			(char *)(opts.login_shell ? "-sh" : sh),
			NULL
		};
		execv(sh, sh_argv);
		perror("su: execv");
		return 127;
	}
}
