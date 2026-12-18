/*
 * HUAWEI BKY-W09 KernelSU uapi 6/7 driver fd injection wrapper (ksud_wrapper.c, HBN-AL10 port)
 *
 * How it works:
 * 1. Open /dev/ksu_hbn (can be overridden through the environment variable KSU_HBN_DEV);
 * 2. If the current euid != 0, call KSU_HBN_IOC_GRANT_ROOT to request kernel privilege escalation;
 * 3. Call KSU_HBN_IOC_GET_DRIVER_FD to obtain anon_inode:[ksu_driver] anonymous inode fd;
 * 4. Call fcntl(drv_fd, F_SETFD, 0) to clear FD_CLOEXEC, and confirm it twice with F_GETFD.
 *    Ensure that the driver fd can remain in the child process /proc/self/fd/N after execv() and be recognized by the official ksud scan;
 * 5. Close the private control node fd (only keep anon_inode:[ksu_driver] fd), execv true ksud.real.
 *
 * Error handling and fallback:
 * - Unable to open /dev/ksu_hbn: print error to stderr, return exit code 10;
 * - Unable to obtain driver fd: return exit code 11;
 * - Clear FD_CLOEXEC failed: exit code 12 returned;
 * - If the environment variable KSUD_WRAPPER_FALLBACK=1 is set, then when obtaining fd fails, a warning will be printed and then execv ksud.real will be directly executed.
 *   (ksud will try the prctl fallback path).
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "ksu_hbn_uapi.h"
#include "ksu_uapi_v6.h"

#define DEFAULT_KSUD_REAL_PATH	"/data/adb/ksu/bin/ksud.real"

#define EXIT_ERR_OPEN_DEV	10
#define EXIT_ERR_GET_DRV_FD	11
#define EXIT_ERR_CLOEXEC	12
#define EXIT_ERR_EXEC		127

static int acquire_driver_fd(const char *dev_path, int *out_fd)
{
	int ctl_fd;
	struct ksu_hbn_driver_fd_req req;
	int fd_flags;

	ctl_fd = open(dev_path, O_RDWR | O_CLOEXEC);
	if (ctl_fd < 0) {
		fprintf(stderr, "ksud_wrapper: Unable to open %s: %s\n",
			dev_path, strerror(errno));
		return EXIT_ERR_OPEN_DEV;
	}

	if (geteuid() != 0) {
		struct ksu_hbn_grant_req greq;

		memset(&greq, 0, sizeof(greq));
		greq.magic = KSU_HBN_MAGIC;
		snprintf(greq.token, sizeof(greq.token), "%s", KSU_HBN_TOKEN);
		if (ioctl(ctl_fd, KSU_HBN_IOC_GRANT_ROOT, &greq) < 0) {
			fprintf(stderr,
				"ksud_wrapper: KSU_HBN_IOC_GRANT_ROOT failed: %s\n",
				strerror(errno));
		}
	}

	memset(&req, 0, sizeof(req));
	req.magic = KSU_HBN_MAGIC;
	snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_TOKEN);
	req.fd = -1;
	req.flags = 0U;

	if (ioctl(ctl_fd, KSU_HBN_IOC_GET_DRIVER_FD, &req) < 0 || req.fd < 0) {
		fprintf(stderr,
			"ksud_wrapper: KSU_HBN_IOC_GET_DRIVER_FD failed: %s\n",
			strerror(errno));
		close(ctl_fd);
		return EXIT_ERR_GET_DRV_FD;
	}

	/* Clear FD_CLOEXEC explicitly, guarantee anon_inode:[ksu_driver] fd is inherited across execs */
	if (fcntl(req.fd, F_SETFD, 0) < 0) {
		fprintf(stderr, "ksud_wrapper: fcntl(F_SETFD, 0) failed: %s\n",
			strerror(errno));
		close(req.fd);
		close(ctl_fd);
		return EXIT_ERR_CLOEXEC;
	}

	fd_flags = fcntl(req.fd, F_GETFD);
	if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) != 0) {
		fprintf(stderr, "ksud_wrapper: FD_CLOEXEC clear verification failed (flags=%d)\n",
			fd_flags);
		close(req.fd);
		close(ctl_fd);
		return EXIT_ERR_CLOEXEC;
	}

	/* Close the control device fd, leaving only anon_inode:[ksu_driver] fd to enter subsequent exec */
	close(ctl_fd);
	*out_fd = req.fd;
	return 0;
}

static int run_self_check(int drv_fd)
{
	char proc_path[64];
	char link_buf[PATH_MAX];
	ssize_t n;
	struct ksu_get_info_cmd info;

	snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", drv_fd);
	n = readlink(proc_path, link_buf, sizeof(link_buf) - 1);
	if (n >= 0) {
		link_buf[n] = '\0';
	} else {
		snprintf(link_buf, sizeof(link_buf), "(readlink err: %s)",
			 strerror(errno));
	}

	memset(&info, 0, sizeof(info));
	if (ioctl(drv_fd, KSU_IOCTL_GET_INFO, &info) < 0) {
		fprintf(stderr, "ksud_wrapper: KSU_IOCTL_GET_INFO failed: %s\n",
			strerror(errno));
		return 1;
	}

	printf("drv_fd=%d link=%s version=%u flags=0x%x uapi_version=%u\n",
	       drv_fd, link_buf, info.version, info.flags, info.uapi_version);
	return 0;
}

int main(int argc, char **argv)
{
	const char *dev_path = getenv("KSU_HBN_DEV");
	const char *real_bin = getenv("KSUD_REAL_BIN");
	const char *fallback = getenv("KSUD_WRAPPER_FALLBACK");
	int drv_fd = -1;
	int rc;

	if (!dev_path || !dev_path[0])
		dev_path = KSU_HBN_DEV_PATH;
	if (!real_bin || !real_bin[0])
		real_bin = DEFAULT_KSUD_REAL_PATH;

	rc = acquire_driver_fd(dev_path, &drv_fd);
	if (rc != 0) {
		if (fallback && strcmp(fallback, "1") == 0) {
			fprintf(stderr,
				"ksud_wrapper: Warning, failed to obtain driver fd (rc=%d), fallback to start directly %s\n",
				rc, real_bin);
		} else {
			return rc;
		}
	}

	if (argc >= 2 && strcmp(argv[1], "--self-check") == 0) {
		if (drv_fd < 0)
			return rc;
		rc = run_self_check(drv_fd);
		close(drv_fd);
		return rc;
	}

	/* Keep the complete command line parameters and execute the real ksud.real, drv_fd has been cleared FD_CLOEXEC */
	execv(real_bin, argv);
	fprintf(stderr, "ksud_wrapper: execv(%s) failed: %s\n",
		real_bin, strerror(errno));
	if (drv_fd >= 0)
		close(drv_fd);
	return EXIT_ERR_EXEC;
}
