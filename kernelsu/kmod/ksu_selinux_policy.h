/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI BKY-W09 SELinux zero-policy-modification convergence helpers (HBN-AL10 port; shared with host unit tests)
 *
 * Originally based on HBN-AL10 hbn_172.Image disassembly; layout verified for BKY-W09:
 * 1. CONFIG_HKIP_SELINUX_PROT=y locks the original policydb/avtab/permissive_map in
 *    prmem_pool(selinux_pool, ro_recl) and protected as read-only after sel_write_load;
 * 2. task_security_struct is laid out as 24-byte order fields in the real image:
 *    osid(+0), sid(+4), exec_sid(+8), create_sid(+12),
 *    keycreate_sid(+16), sockcreate_sid(+20)。
 * 3. This header file only verifies/switches a single prepared new credential copy (new_cred->security + lbs_cred),
 *    Never touch selinux_state.policy or any global policy pointers.
 */

#ifndef _KSU_SELINUX_POLICY_H
#define _KSU_SELINUX_POLICY_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#define KSU_SELINUX_CTX_MAX	64U
#define KSU_SELINUX_LBS_MAX	256

struct ksu_tsec_layout {
	uint32_t osid;
	uint32_t sid;
	uint32_t exec_sid;
	uint32_t create_sid;
	uint32_t keycreate_sid;
	uint32_t sockcreate_sid;
};

#ifdef __KERNEL__
#include <linux/build_bug.h>
static_assert(sizeof(struct ksu_tsec_layout) == 24,
	      "ksu_tsec_layout size must be 24 bytes");
static_assert(offsetof(struct ksu_tsec_layout, sid) == 4,
	      "ksu_tsec_layout.sid offset must be 4");
#else
_Static_assert(sizeof(struct ksu_tsec_layout) == 24,
	       "ksu_tsec_layout size must be 24 bytes");
_Static_assert(offsetof(struct ksu_tsec_layout, sid) == 4,
	       "ksu_tsec_layout.sid offset must be 4");
#endif

typedef int (*ksu_ctx_resolve_fn)(const char *ctx, uint32_t *out_sid, void *priv);

static inline void ksu_copy_ctx_str(char *dst, size_t dst_sz, const char *src)
{
	size_t i = 0;

	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	while (i + 1 < dst_sz && src[i] != '\0') {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';
}

static inline int ksu_selinux_is_disabled_cfg(const char *cfg)
{
	if (!cfg || !cfg[0])
		return 1;
	if (strcmp(cfg, "none") == 0 || strcmp(cfg, "off") == 0 ||
	    strcmp(cfg, "0") == 0)
		return 1;
	return 0;
}

/*
 * Parse the Enforcing target domain SID based on the configuration string:
 * - "none" / "off" / "0" / empty string: Explicitly disable domain switching, return 0 and *out_sid = 0;
 * - "auto": Detect the original factory policy built-in domains in order of priority (system_server -> init -> kernel -> su);
 *   u:r:system_server:s0 is preferred because it has no support for zygote_exec/toolbox_exec in the factory policy
 *   type_transition domain drift, and natively allows the entire App domain to communicate with it for binder/fd and servicemanager;
 * - Other non-empty strings: Explicitly specify context resolution according to the caller.
 */
static inline int ksu_selinux_select_domain(const char *cfg,
					    ksu_ctx_resolve_fn resolve_fn,
					    void *priv,
					    uint32_t *out_sid,
					    char *out_name,
					    size_t out_sz)
{
	static const char *const candidates[] = {
		"u:r:system_server:s0",
		"u:r:init:s0",
		"u:r:kernel:s0",
		"u:r:su:s0",
	};
	size_t i;

	if (!out_sid || !resolve_fn)
		return -EINVAL;

	*out_sid = 0U;
	if (out_name && out_sz > 0)
		out_name[0] = '\0';

	if (ksu_selinux_is_disabled_cfg(cfg)) {
		ksu_copy_ctx_str(out_name, out_sz, "disabled");
		return 0;
	}

	if (strcmp(cfg, "auto") == 0) {
		for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
			uint32_t sid = 0U;

			if (resolve_fn(candidates[i], &sid, priv) == 0 &&
			    sid != 0U) {
				*out_sid = sid;
				ksu_copy_ctx_str(out_name, out_sz,
						 candidates[i]);
				return 0;
			}
		}
		return -ENOENT;
	}

	{
		uint32_t sid = 0U;
		int rc = resolve_fn(cfg, &sid, priv);

		if (rc == 0 && sid != 0U) {
			*out_sid = sid;
			ksu_copy_ctx_str(out_name, out_sz, cfg);
			return 0;
		}
		return rc < 0 ? rc : -ENOENT;
	}
}

/*
 * Before writing new_cred->security, force the expected_cur_sid verification offset checked by the official API.
 * If tsec->sid does not match expected_cur_sid, refuse to write any bytes to prevent memory offset drift damage.
 */
static inline int ksu_tsec_validate_and_apply(void *cred_sec,
					      int lbs_cred,
					      uint32_t expected_cur_sid,
					      uint32_t target_sid)
{
	struct ksu_tsec_layout *tsec;

	if (!cred_sec || expected_cur_sid == 0U || target_sid == 0U)
		return -EINVAL;
	if (lbs_cred < 0 || lbs_cred > KSU_SELINUX_LBS_MAX || (lbs_cred & 3) != 0)
		return -EINVAL;

	tsec = (struct ksu_tsec_layout *)((uint8_t *)cred_sec + lbs_cred);
	if (tsec->sid != expected_cur_sid)
		return -EINVAL;

	tsec->osid = target_sid;
	tsec->sid = target_sid;
	tsec->exec_sid = 0U;
	tsec->create_sid = 0U;
	tsec->keycreate_sid = 0U;
	tsec->sockcreate_sid = 0U;
	return 0;
}

#endif /* _KSU_SELINUX_POLICY_H */
