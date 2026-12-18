// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI BKY-W09 (5.10.43) SELinux zero-policy modification convergence implementation (HBN-AL10 port)
 *
 * Design principles:
 * 1. Never replace selinux_state.policy and never enable CONFIG_HKIP_SELINUX_PROT=y
 *    PRMEM read-only pool (selinux_pool) writes any avtab/policydb/permissive_map data,
 *    Keep the system running at the original factory Enforcing baseline;
 * 2. Only use real machines to export the LSM security API (security_secctx_to_secid /
 *    security_secid_to_secctx / security_release_secctx / security_cred_getsecid），
 *    Complete verifiable, configurable, hot-rollback domain convergence for the new credential copy (new_cred) currently being elevated;
 * 3. Provide sysfs module parameters (read-only invariants + adjustable thresholds) and ring audit records for QA verification.
 */

#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/lsm_hooks.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_hbn_internal.h"
#include "ksu_policy_store.h"
#include "ksu_selinux_policy.h"

static DEFINE_MUTEX(ksu_audit_lock);

static char ksu_su_domain_cfg[KSU_HBN_SELINUX_CTX_LEN] = "auto";
module_param_string(su_domain, ksu_su_domain_cfg, sizeof(ksu_su_domain_cfg), 0600);
MODULE_PARM_DESC(su_domain,
		 "Target Enforcing domain on root grant ('auto', 'none', or security context)");

static bool ksu_selinux_domain_switch = true;
module_param_named(selinux_domain_switch, ksu_selinux_domain_switch, bool, 0600);
MODULE_PARM_DESC(selinux_domain_switch,
		 "Enable per-cred SELinux domain convergence during root grant");

/* Read-only baseline invariants: This module will never tamper with or overload the original policydb */
static unsigned int ksu_selinux_policy_modified;
module_param_named(selinux_policy_modified, ksu_selinux_policy_modified, uint, 0400);
MODULE_PARM_DESC(selinux_policy_modified,
		 "Always 0: stock SELinux policydb is never modified");

static unsigned int ksu_selinux_active_sid;
module_param_named(selinux_active_sid, ksu_selinux_active_sid, uint, 0400);
MODULE_PARM_DESC(selinux_active_sid,
		 "Resolved secid currently used for root credential convergence");

static char ksu_selinux_active_domain[KSU_HBN_SELINUX_CTX_LEN] = "unresolved";
module_param_string(selinux_active_domain, ksu_selinux_active_domain,
		    sizeof(ksu_selinux_active_domain), 0400);
MODULE_PARM_DESC(selinux_active_domain,
		 "Canonical context string of selinux_active_sid");

static int ksu_lbs_cred_offset = -1;
static u32 ksu_init_sid;
static u32 ksu_adbd_sid;
static u32 ksu_domain_verified;
static u32 ksu_grant_count;
static u32 ksu_domain_switch_count;
static u32 ksu_domain_switch_fail_count;

static struct ksu_hbn_audit_event ksu_audit_ring[KSU_HBN_AUDIT_MAX_EVENTS];
static u32 ksu_audit_head;
static u32 ksu_audit_total;

static __always_inline int ksu_resolve_ctx_kernel(const char *ctx,
						  uint32_t *out_sid,
						  void *priv)
{
	u32 sid = 0U;
	size_t len;
	int rc;

	(void)priv;
	if (!ctx || !out_sid)
		return -EINVAL;

	len = strlen(ctx);
	if (len == 0U || len >= KSU_HBN_SELINUX_CTX_LEN)
		return -EINVAL;

	rc = security_secctx_to_secid(ctx, (u32)len, &sid);
	if (rc == 0 && sid != 0U) {
		*out_sid = sid;
		return 0;
	}
	return rc < 0 ? rc : -ENOENT;
}

static void ksu_normalize_cfg(const char *src, char *dst, size_t dst_sz)
{
	size_t i = 0U;
	size_t len;

	if (!dst || dst_sz == 0U)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	/* Read sysfs parameter snapshot byte-by-byte READ_ONCE to avoid tearing with concurrent writes */
	while (i + 1U < dst_sz) {
		char ch = READ_ONCE(src[i]);

		dst[i] = ch;
		if (ch == '\0')
			break;
		i++;
	}
	dst[i] = '\0';
	len = strlen(dst);
	while (len > 0U && (dst[len - 1U] == '\n' || dst[len - 1U] == '\r' ||
			    dst[len - 1U] == ' ' || dst[len - 1U] == '\t')) {
		dst[--len] = '\0';
	}
}

static void ksu_canonicalize_sid_name(u32 sid, const char *fallback,
				      char *out, size_t out_sz)
{
	char *secctx = NULL;
	u32 seclen = 0U;

	if (sid != 0U &&
	    security_secid_to_secctx(sid, &secctx, &seclen) == 0 &&
	    secctx != NULL) {
		size_t copy_len = seclen;

		if (copy_len >= out_sz)
			copy_len = out_sz - 1U;
		memcpy(out, secctx, copy_len);
		out[copy_len] = '\0';
		security_release_secctx(secctx, seclen);
		return;
	}
	ksu_copy_ctx_str(out, out_sz, fallback ? fallback : "unknown");
}

static void ksu_probe_lbs_cred_locked(void)
{
	unsigned long addr;
	const struct cred *cur;
	u32 cur_sid = 0U;
	int lbs_val;

	if (ksu_lbs_cred_offset >= 0 && ksu_domain_verified)
		return;

	addr = kallsyms_lookup_name("selinux_blob_sizes");
	if (!addr) {
		pr_warn("kernelsu: selinux_blob_sizes lookup failed; domain switch disabled\n");
		return;
	}

	lbs_val = *(const int *)addr;
	if (lbs_val < 0 || lbs_val > KSU_SELINUX_LBS_MAX || (lbs_val & 3) != 0) {
		pr_warn("kernelsu: invalid lbs_cred=%d; domain switch disabled\n",
			lbs_val);
		return;
	}

	cur = current_cred();
	if (!cur || !cur->security)
		return;

	security_cred_getsecid(cur, &cur_sid);
	if (cur_sid == 0U)
		return;

	{
		const struct ksu_tsec_layout *tsec =
			(const struct ksu_tsec_layout *)((const u8 *)cur->security + lbs_val);

		if (tsec->sid != cur_sid) {
			pr_warn("kernelsu: task_security_struct verify mismatch (got=%u want=%u)\n",
				tsec->sid, cur_sid);
			return;
		}
	}

	ksu_lbs_cred_offset = lbs_val;
	ksu_domain_verified = 1U;
}

static u32 ksu_resolve_target_sid_locked(void)
{
	char cfg_clean[KSU_HBN_SELINUX_CTX_LEN];
	char picked[KSU_HBN_SELINUX_CTX_LEN];
	uint32_t resolved_sid = 0U;
	int rc;

	ksu_normalize_cfg(ksu_su_domain_cfg, cfg_clean, sizeof(cfg_clean));
	if (!READ_ONCE(ksu_selinux_domain_switch) ||
	    ksu_selinux_is_disabled_cfg(cfg_clean)) {
		ksu_selinux_active_sid = 0U;
		ksu_copy_ctx_str(ksu_selinux_active_domain,
				 sizeof(ksu_selinux_active_domain), "disabled");
		return 0U;
	}

	rc = ksu_selinux_select_domain(cfg_clean, ksu_resolve_ctx_kernel, NULL,
				       &resolved_sid, picked, sizeof(picked));
	if (rc == 0 && resolved_sid != 0U) {
		ksu_selinux_active_sid = resolved_sid;
		ksu_canonicalize_sid_name(resolved_sid, picked,
					  ksu_selinux_active_domain,
					  sizeof(ksu_selinux_active_domain));
		return resolved_sid;
	}

	ksu_selinux_active_sid = 0U;
	ksu_copy_ctx_str(ksu_selinux_active_domain,
			 sizeof(ksu_selinux_active_domain), "unresolved");
	return 0U;
}

static void ksu_record_audit_locked(u32 uid, u32 pid, u32 from_sid, u32 to_sid,
				    u32 flags, const char *comm)
{
	u32 slot = ksu_audit_head % KSU_HBN_AUDIT_MAX_EVENTS;
	struct ksu_hbn_audit_event *ev = &ksu_audit_ring[slot];

	memset(ev, 0, sizeof(*ev));
	ev->uid = uid;
	ev->pid = pid;
	ev->from_sid = from_sid;
	ev->to_sid = to_sid;
	ev->flags = flags;
	if (comm)
		strscpy(ev->comm, comm, sizeof(ev->comm));

	ksu_audit_head = (ksu_audit_head + 1U) % KSU_HBN_AUDIT_MAX_EVENTS;
	if (ksu_audit_total < KSU_HBN_AUDIT_MAX_EVENTS)
		ksu_audit_total++;
}

int ksu_selinux_convergence_init(void)
{
	u32 sid;
	u32 init_sid = 0U;
	u32 adbd_sid = 0U;

	if (ksu_resolve_ctx_kernel("u:r:init:s0", &init_sid, NULL) == 0)
		ksu_init_sid = init_sid;
	if (ksu_resolve_ctx_kernel("u:r:adbd:s0", &adbd_sid, NULL) == 0)
		ksu_adbd_sid = adbd_sid;

	mutex_lock(&ksu_audit_lock);
	memset(ksu_audit_ring, 0, sizeof(ksu_audit_ring));
	ksu_audit_head = 0U;
	ksu_audit_total = 0U;
	ksu_grant_count = 0U;
	ksu_domain_switch_count = 0U;
	ksu_domain_switch_fail_count = 0U;
	ksu_probe_lbs_cred_locked();
	sid = ksu_resolve_target_sid_locked();
	mutex_unlock(&ksu_audit_lock);

	pr_info("kernelsu: selinux convergence init (policy_modified=0, lbs_cred=%d, verified=%u, active_domain=%s, sid=%u)\n",
		ksu_lbs_cred_offset, ksu_domain_verified,
		ksu_selinux_active_domain, sid);
	return 0;
}

void ksu_selinux_convergence_exit(void)
{
	mutex_lock(&ksu_audit_lock);
	memset(ksu_audit_ring, 0, sizeof(ksu_audit_ring));
	ksu_audit_head = 0U;
	ksu_audit_total = 0U;
	ksu_selinux_active_sid = 0U;
	ksu_copy_ctx_str(ksu_selinux_active_domain,
			 sizeof(ksu_selinux_active_domain), "unloaded");
	mutex_unlock(&ksu_audit_lock);
}

int ksu_selinux_apply_cred_ctx(struct cred *new_cred, u32 caller_uid,
			       const char *ctx_override)
{
	u32 from_sid = 0U;
	u32 to_sid = 0U;
	u32 after_sid = 0U;
	u32 flags = 0U;
	u32 target_sid = 0U;
	int ret = 0;

	/* Synchronize the policy copy with the real policy before each authorization (idempotent, costing one 0x278 copy) */
	ksu_policy_store_refresh();

	if (!new_cred)
		return -EINVAL;

	security_cred_getsecid(new_cred, &from_sid);
	to_sid = from_sid;

	if (ctx_override != NULL) {
		char override_clean[KSU_HBN_SELINUX_CTX_LEN];
		char picked[KSU_HBN_SELINUX_CTX_LEN];
		int rc;

		ksu_normalize_cfg(ctx_override, override_clean,
				  sizeof(override_clean));
		if (override_clean[0] == '\0')
			return -EINVAL;

		mutex_lock(&ksu_audit_lock);
		ksu_grant_count++;
		ksu_probe_lbs_cred_locked();

		/* Cover the domain once and never modify the global ksu_selinux_active_sid/active_domain */
		rc = ksu_selinux_select_domain(override_clean,
					       ksu_resolve_ctx_kernel, NULL,
					       &target_sid, picked,
					       sizeof(picked));
		if (rc != 0) {
			flags |= KSU_HBN_AUDIT_FLAG_SW_FAILED;
			ksu_domain_switch_fail_count++;
			ksu_record_audit_locked(caller_uid,
						(u32)task_pid_nr(current),
						from_sid, to_sid, flags,
						current->comm);
			mutex_unlock(&ksu_audit_lock);
			return rc;
		}
		if (target_sid == 0U) {
			/* Explicitly specifying none/off/0 means retaining the original domain */
			ksu_record_audit_locked(caller_uid,
						(u32)task_pid_nr(current),
						from_sid, to_sid, flags,
						current->comm);
			mutex_unlock(&ksu_audit_lock);
			return 0;
		}
		if (ksu_domain_verified && new_cred->security &&
		    from_sid != 0U &&
		    ksu_tsec_validate_and_apply(new_cred->security,
						ksu_lbs_cred_offset,
						from_sid, target_sid) == 0) {
			security_cred_getsecid(new_cred, &after_sid);
			if (after_sid == target_sid) {
				to_sid = after_sid;
				flags |= KSU_HBN_AUDIT_FLAG_DOMAIN_SW;
				ksu_domain_switch_count++;
				ret = 0;
			} else {
				flags |= KSU_HBN_AUDIT_FLAG_SW_FAILED;
				ksu_domain_switch_fail_count++;
				ret = -EINVAL;
			}
		} else {
			flags |= KSU_HBN_AUDIT_FLAG_SW_FAILED;
			ksu_domain_switch_fail_count++;
			ret = ksu_domain_verified ? -EINVAL : -ENODEV;
		}

		ksu_record_audit_locked(caller_uid, (u32)task_pid_nr(current),
					from_sid, to_sid, flags, current->comm);
		mutex_unlock(&ksu_audit_lock);
		return ret;
	}

	mutex_lock(&ksu_audit_lock);
	ksu_grant_count++;
	ksu_probe_lbs_cred_locked();
	target_sid = ksu_resolve_target_sid_locked();

	if (READ_ONCE(ksu_selinux_domain_switch) && target_sid != 0U &&
	    ksu_domain_verified && new_cred->security && from_sid != 0U) {
		if (ksu_tsec_validate_and_apply(new_cred->security,
						ksu_lbs_cred_offset,
						from_sid, target_sid) == 0) {
			security_cred_getsecid(new_cred, &after_sid);
			if (after_sid == target_sid) {
				to_sid = after_sid;
				flags |= KSU_HBN_AUDIT_FLAG_DOMAIN_SW;
				ksu_domain_switch_count++;
			} else {
				flags |= KSU_HBN_AUDIT_FLAG_SW_FAILED;
				ksu_domain_switch_fail_count++;
			}
		} else {
			flags |= KSU_HBN_AUDIT_FLAG_SW_FAILED;
			ksu_domain_switch_fail_count++;
		}
	}

	ksu_record_audit_locked(caller_uid, (u32)task_pid_nr(current),
				from_sid, to_sid, flags, current->comm);
	mutex_unlock(&ksu_audit_lock);
	return 0;
}

void ksu_selinux_apply_cred(struct cred *new_cred, u32 caller_uid)
{
	(void)ksu_selinux_apply_cred_ctx(new_cred, caller_uid, NULL);
}

bool ksu_selinux_is_init_cred(const struct cred *cred)
{
	u32 sid = 0U;

	if (!cred || ksu_init_sid == 0U)
		return false;
	security_cred_getsecid(cred, &sid);
	return sid == ksu_init_sid;
}

bool ksu_selinux_is_adbd_cred(const struct cred *cred)
{
	u32 sid = 0U;

	if (!cred || ksu_adbd_sid == 0U)
		return false;
	security_cred_getsecid(cred, &sid);
	return sid == ksu_adbd_sid;
}

void ksu_selinux_fill_audit_info(struct ksu_hbn_audit_info *out)
{
	u32 allow_cnt;
	u32 mgr_uid;
	u32 i;
	u32 start;

	if (!out)
		return;

	mutex_lock(&ksu_allow_lock);
	allow_cnt = ksu_allow_count;
	mutex_unlock(&ksu_allow_lock);
	mgr_uid = ksu_v6_get_manager_appid();

	memset(out, 0, sizeof(*out));
	mutex_lock(&ksu_audit_lock);
	(void)ksu_resolve_target_sid_locked();

	out->version = KSU_HBN_VERSION;
	out->policy_modified = ksu_selinux_policy_modified;
	out->hkip_selinux_prot = 1U;
	out->domain_switch_enabled = READ_ONCE(ksu_selinux_domain_switch) ? 1U : 0U;
	out->domain_verified = ksu_domain_verified;
	out->lbs_cred_offset = ksu_lbs_cred_offset >= 0 ? (u32)ksu_lbs_cred_offset : 0U;
	out->target_secid = ksu_selinux_active_sid;
	out->grant_count = ksu_grant_count;
	out->domain_switch_count = ksu_domain_switch_count;
	out->domain_switch_fail_count = ksu_domain_switch_fail_count;
	out->allow_count = allow_cnt;
	out->manager_uid = mgr_uid;
	out->recent_count = ksu_audit_total;

	ksu_normalize_cfg(ksu_su_domain_cfg, out->su_domain_cfg,
			  sizeof(out->su_domain_cfg));
	ksu_copy_ctx_str(out->active_domain, sizeof(out->active_domain),
			 ksu_selinux_active_domain);

	if (ksu_audit_total > 0U) {
		start = (ksu_audit_total < KSU_HBN_AUDIT_MAX_EVENTS) ? 0U : ksu_audit_head;
		for (i = 0U; i < ksu_audit_total && i < KSU_HBN_AUDIT_MAX_EVENTS; i++) {
			u32 idx = (start + i) % KSU_HBN_AUDIT_MAX_EVENTS;

			out->recent_events[i] = ksu_audit_ring[idx];
		}
	}
	mutex_unlock(&ksu_audit_lock);
}
