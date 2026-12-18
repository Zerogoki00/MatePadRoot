/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * HUAWEI BKY-W09 / HBN-AL10-port KernelSU-style LKM user/kernel shared UAPI definition
 * Only provides process credential privilege escalation, whitelist management and obtaining KSU uapi 6 driver fd interface.
 * Never touch SELinux policies and syscall tables.
 */

#ifndef _KSU_HBN_UAPI_H
#define _KSU_HBN_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KSU_HBN_DEV_NAME	"ksu_hbn"
#define KSU_HBN_DEV_PATH	"/dev/ksu_hbn"

#define KSU_HBN_MAGIC		0x48424E4B53553130ULL /* "HBNKSU10" */
#define KSU_HBN_VERSION		0x00010000U
#define KSU_HBN_TOKEN		"HBN-AL10-KSU-172"
#define KSU_HBN_TOKEN_LEN	32
#define KSU_HBN_MAX_ALLOW_UIDS	64

/* Whitelist operation type */
#define KSU_ALLOW_OP_ADD	1U
#define KSU_ALLOW_OP_DEL	2U
#define KSU_ALLOW_OP_CHECK	3U
#define KSU_ALLOW_OP_LIST	4U

/* Query module status and caller credential information */
struct ksu_hbn_info {
	uint32_t version;
	uint32_t caller_uid;
	uint32_t caller_euid;
	uint32_t allow_count;
	uint32_t selinux_touched;	/* Fixed to 0: Reloading or modifying SELinux policies is strictly prohibited */
	uint32_t abi_verified;		/* Fixed to 1: The full set of offset static assertions has been passed at compile time */
};

/* Privilege escalation request structure */
struct ksu_hbn_grant_req {
	uint64_t magic;
	char token[KSU_HBN_TOKEN_LEN];
	uint32_t flags;			/* Reserved field, currently only supports 0 (pure credential privilege escalation) */
	uint32_t reserved;
};

/* UID whitelist management structure */
struct ksu_hbn_allow_req {
	uint64_t magic;
	uint32_t op;
	uint32_t uid;
	uint32_t count;			/* Output only for LIST / CHECK */
	uint32_t reserved;
	uint32_t uids[KSU_HBN_MAX_ALLOW_UIDS];
};

/* Create anon_inode:[ksu_driver] driver fd via /dev/ksu_hbn request */
struct ksu_hbn_driver_fd_req {
	uint64_t magic;
	char token[KSU_HBN_TOKEN_LEN];
	int32_t fd;			/* Output: the newly allocated driver fd of the current process */
	uint32_t flags;			/* Reserved: 0 means no FD_CLOEXEC is set */
};

#define KSU_HBN_SELINUX_CTX_LEN		64
#define KSU_HBN_AUDIT_MAX_EVENTS	16
#define KSU_HBN_AUDIT_FLAG_DOMAIN_SW	(1U << 0)
#define KSU_HBN_AUDIT_FLAG_SW_FAILED	(1U << 1)

/* Single privilege escalation and SELinux context convergence audit record */
struct ksu_hbn_audit_event {
	uint32_t uid;
	uint32_t pid;
	uint32_t from_sid;
	uint32_t to_sid;
	uint32_t flags;
	uint32_t reserved;
	char comm[16];
};

/* Module SELinux policy convergence status and audit list query structure */
struct ksu_hbn_audit_info {
	uint32_t version;
	uint32_t policy_modified;	/* Fixed to 0: Modification of the original read-only policydb is strictly prohibited */
	uint32_t hkip_selinux_prot;	/* Fixed to 1: Target kernel enables PRMEM read-only protection */
	uint32_t domain_switch_enabled;	/* 1=Enable on-demand domain switching, 0=Disable */
	uint32_t domain_verified;	/* 1=Task_security_struct offset self-test completed */
	uint32_t lbs_cred_offset;	/* selinux_blob_sizes.lbs_cred measured value */
	uint32_t target_secid;		/* Current effective target domain secid (0 means not enabled/unresolved) */
	uint32_t grant_count;		/* Cumulative number of legal rights escalations */
	uint32_t domain_switch_count;	/* Number of successful target domain switches */
	uint32_t domain_switch_fail_count;
	uint32_t allow_count;		/* Current number of whitelist UIDs */
	uint32_t manager_uid;		/* Identified manager UID */
	uint32_t recent_count;		/* recent_events valid number (<= 16) */
	uint32_t reserved;
	char su_domain_cfg[KSU_HBN_SELINUX_CTX_LEN];
	char active_domain[KSU_HBN_SELINUX_CTX_LEN];
	struct ksu_hbn_audit_event recent_events[KSU_HBN_AUDIT_MAX_EVENTS];
};

/* Module Managed Policy Copy Control Action Type */
#define KSU_POLICY_OP_STATUS		1U
#define KSU_POLICY_OP_REBIND_ORIG	2U
#define KSU_POLICY_OP_RESTORE		3U
#define KSU_POLICY_OP_AVCBACK		4U

/* ksu_hbn_policy_req.flags status flag bits (56-byte ABI remains unchanged) */
#define KSU_POLICY_FLAG_AVC_OK		(1U << 0)
#define KSU_POLICY_FLAG_PERM_ALL	(1U << 1)
#define KSU_POLICY_FLAG_PERM_CNT_SHIFT	8U
#define KSU_POLICY_FLAG_PERM_CNT_MASK	0x0000FF00U

/* Query or reanchor module-managed SELinux policy replica status */
struct ksu_hbn_policy_req {
	uint64_t magic;
	uint32_t op;
	uint32_t flags;
	uint64_t orig_addr;
	uint64_t clone_addr;
	uint64_t real_addr;
	uint32_t sidtab_ok;
	uint32_t reinstall_cnt;
	uint32_t anomaly_cnt;
	uint32_t active;
};

/* Elevate privileges and switch SELinux context request structure in one go */
struct ksu_hbn_grant_ctx_req {
	uint64_t magic;
	char token[KSU_HBN_TOKEN_LEN];
	char context[KSU_HBN_SELINUX_CTX_LEN];
	uint32_t flags;			/* Reserved field, currently only supports 0 */
	uint32_t reserved;
};

#define KSU_HBN_IOC_MAGIC		'K'
#define KSU_HBN_IOC_GET_INFO		_IOR(KSU_HBN_IOC_MAGIC, 0x01, struct ksu_hbn_info)
#define KSU_HBN_IOC_GRANT_ROOT		_IOW(KSU_HBN_IOC_MAGIC, 0x02, struct ksu_hbn_grant_req)
#define KSU_HBN_IOC_ALLOWLIST		_IOWR(KSU_HBN_IOC_MAGIC, 0x03, struct ksu_hbn_allow_req)
#define KSU_HBN_IOC_GET_DRIVER_FD	_IOWR(KSU_HBN_IOC_MAGIC, 0x04, struct ksu_hbn_driver_fd_req)
#define KSU_HBN_IOC_GET_AUDIT		_IOR(KSU_HBN_IOC_MAGIC, 0x05, struct ksu_hbn_audit_info)
#define KSU_HBN_IOC_POLICY_CTL		_IOWR(KSU_HBN_IOC_MAGIC, 0x06, struct ksu_hbn_policy_req)
#define KSU_HBN_IOC_GRANT_ROOT_CTX	_IOW(KSU_HBN_IOC_MAGIC, 0x07, struct ksu_hbn_grant_ctx_req)

#ifdef __cplusplus
}
#endif

#endif /* _KSU_HBN_UAPI_H */
