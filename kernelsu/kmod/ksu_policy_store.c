// SPDX-License-Identifier: GPL-2.0
/*
 * BKY-W09 kernelsu.ko - Kernel-managed permissive policy copy (ksu_policy_store, HBN-AL10 port)
 *
 * Background (2026-12-07 real machine verification):
 *   This 0x278 byte copy of struct selinux_policy was placed by the payload hbn-root
 *   "Parked child process" holds the order-3 temporary buffer page (in-page +0x1180). The physical page life cycle
 *   Not managed by kernel objects: Once recycled or reused with __GFP_ZERO, the entire page is reset to zero →
 *   policy->sidtab == NULL → Any SELinux query dereferencing 0x20 immediately multi-core panics.
 *
 * Policy persistent hosting reinforcement design:
 *   1. Copies, snapshots and permissive_map bitmaps are all managed by the kernel module’s own kzalloc;
 *   2. Convergence of permissive_map to only specify minimum 4 domains for permissive_domains by default
 *      (Default u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0)
 *      Set, other common applications (untrusted_app, etc.) are strictly locked in the original Enforcing judgment;
 *      Retain permissive_mode=1 as an all-1 switch, and pass --policy-rebind 0x0 for RCU hot switching;
 *   3. Self-manage selinux_state.avc (+0x60) and restore it to the kernel’s native selinux_avc, no longer relying on the load.
 *      @hbn-rw channel execution priv avcback;
 *   4. Any reinstallation or self-healing switch will create new copies and bitmap nodes, verify byte-by-byte consistency, and then maintain policy_mutex
 *      Release the old object atomically with smp_store_release and synchronize_rcu();
 *   5. Deliberately retain active data during unloading and do not write back potentially invalid old pointers.
 */

#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_hbn_internal.h"
#include "ksu_policy_bitmap.h"
#include "ksu_policy_store.h"

/* Field offset within selinux_state (real machine disassembly test, 2026-12) */
#define KSPS_STATE_AVC_OFF	0x60UL
#define KSPS_STATE_POLICY_OFF	0x68UL
#define KSPS_STATE_MUTEX_OFF	0x70UL

/* Real machine verification offset in struct selinux_policy (2026-12-07 measured invariant) */
#define KSPS_SIZE		0x278UL
#define KSPS_OFF_SIDTAB		0x00UL
#define KSPS_OFF_HDR_U32S	0x08UL	/* policydb header two u32 (1..0x10000) */
#define KSPS_OFF_SYMTAB_0	0x18UL	/* symtab[0] header kernel pointer */
#define KSPS_OFF_SYMTAB_1	0x60UL	/* symtab[1] header kernel pointer */
#define KSPS_OFF_PERM_MAP	0x238UL	/* policydb.permissive_map (struct ebitmap) */
#define KSPS_OFF_LATEST_GRANT	0x270UL	/* latest_granting (1..1024) */

static_assert(KSPS_OFF_HDR_U32S + sizeof(u32) * 2U <= KSPS_SIZE,
	      "Policydb header field offset is out of bounds");
static_assert(KSPS_OFF_SYMTAB_1 + sizeof(unsigned long) <= KSPS_SIZE,
	      "symtab offset out of bounds");
static_assert(KSPS_OFF_LATEST_GRANT + sizeof(u32) <= KSPS_SIZE,
	      "latest_granting offset out of bounds");
static_assert(KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap) <= KSPS_SIZE,
	      "permissive_map exceeds selinux_policy structure");

static DEFINE_MUTEX(ksps_store_lock);

static void **ksps_avc_slot;		/* &selinux_state.avc */
static void *ksps_real_avc;		/* &selinux_avc */
static void **ksps_policy_slot;		/* &selinux_state.policy */
static struct mutex *ksps_policy_mtx;	/* &selinux_state.policy_mutex */
static void *ksps_clone;		/* The currently released relaxed copy (module memory) */
static void *ksps_restored;		/* Enforcing persistent page built by the module during rollback */
static void *ksps_real;			/* Verified and unrelaxed original factory policy guidelines */
static void *ksps_snapshot;		/* Pure factory baseline snapshot (module memory, empty permissive_map) */
static struct ksps_ebitmap_node *ksps_nodes;

typedef int (*ksps_avc_reset_fn_t)(void *avc, u32 seqno);
typedef void (*ksps_selnl_notify_fn_t)(u32 seqno);
typedef void (*ksps_status_update_fn_t)(void *state, u32 seqno);
static ksps_avc_reset_fn_t ksps_avc_reset_fn;
static ksps_selnl_notify_fn_t ksps_selnl_notify_fn;
static ksps_status_update_fn_t ksps_status_update_fn;
static void *ksps_state_ptr;

static char ksps_state[24] = "off";
static unsigned long ksps_addr;
static unsigned long ksps_clone_addr;
static u32 ksps_refresh_cnt;
static u32 ksps_reinstall_cnt;
static u32 ksps_anomaly_cnt;
static u32 ksps_sidtab_ok;
static u32 ksps_avc_ok;
static u32 ksps_avc_restore_cnt;
static unsigned int ksps_perm_mode;	/* 0 = Minimum domain-accurate bitmap, 1 = All 1’s */
static char ksps_perm_domains[256] =
	"u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0";
static char ksps_perm_types[128] = "none";
static u32 ksps_perm_all_active;
static u32 ksps_perm_cnt_active;

module_param_string(policy_store, ksps_state, sizeof(ksps_state), 0400);
MODULE_PARM_DESC(policy_store, "off/active/restored/nostate/noanon/nomem: policy copy hosting status");
module_param(ksps_addr, ulong, 0400);
MODULE_PARM_DESC(ksps_addr, "Kernel address of the policy pointer field (0 = unmanaged)");
module_param(ksps_clone_addr, ulong, 0400);
MODULE_PARM_DESC(ksps_clone_addr, "The kernel address of the currently active policy copy (0 = not ready)");
module_param(ksps_refresh_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_refresh_cnt, "refresh times");
module_param(ksps_reinstall_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_reinstall_cnt, "The number of times the policy was replaced or re-anchored by the kernel");
module_param(ksps_anomaly_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_anomaly_cnt, "Cumulative number of field anomalies found during self-test");
module_param(ksps_sidtab_ok, uint, 0400);
MODULE_PARM_DESC(ksps_sidtab_ok, "1 = The copy is verbatim identical to the snapshot and sidtab is in the canonical kernel range");
module_param(ksps_avc_ok, uint, 0400);
MODULE_PARM_DESC(ksps_avc_ok, "1 = selinux_state.avc points to the kernel's native selinux_avc");
module_param(ksps_avc_restore_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_avc_restore_cnt, "The module automatically recovers the real AVC times");
module_param_named(permissive_mode, ksps_perm_mode, uint, 0600);
MODULE_PARM_DESC(permissive_mode, "0=Only relax the permissive_domains specified domain, 1=Relax all 6144 bits");
module_param_string(permissive_domains, ksps_perm_domains, sizeof(ksps_perm_domains), 0600);
MODULE_PARM_DESC(permissive_domains, "Comma separated list of relaxed domains (default minimum 4 domains: init,toolbox,zygote,system_server)");
module_param_string(ksps_perm_types, ksps_perm_types, sizeof(ksps_perm_types), 0400);
MODULE_PARM_DESC(ksps_perm_types, "The set of SELinux type numbers in which the relaxed bitmap is currently in effect");

static __always_inline struct ksps_ebitmap *ksps_perm_map(void *policy)
{
	return (struct ksps_ebitmap *)((u8 *)policy + KSPS_OFF_PERM_MAP);
}

static void ksps_clear_perm_map(void *policy)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = NULL;
	pm->highbit = 0U;
#ifdef CONFIG_HKIP_SELINUX_PROT
	pm->protectable = false;
#endif
}

static void ksps_apply_perm_map_nodes(void *policy,
				      struct ksps_ebitmap_node *nodes,
				      u32 highbit)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = nodes;
	pm->highbit = highbit;
#ifdef CONFIG_HKIP_SELINUX_PROT
	/* Align ebitmap_init(&p->permissive_map, false) in original policydb_init */
	pm->protectable = false;
#endif
}

/*
 * Notify SELinux that the active policy changed: reset AVC and update the
 * policy-load sequence used by userspace status pages. The target symbols are
 * not exported in the BKY kernel, so resolve them through kallsyms_lookup_name
 * and call them from an uninstrumented (__nocfi) helper.
 */
__nocfi static void ksps_notify_policy_load(u32 new_seq)
{
	void *avc = NULL;

	if (ksps_avc_slot)
		avc = smp_load_acquire(ksps_avc_slot);
	if (ksps_avc_reset_fn && avc)
		ksps_avc_reset_fn(avc, new_seq);
	if (ksps_selnl_notify_fn)
		ksps_selnl_notify_fn(new_seq);
	if (ksps_status_update_fn && ksps_state_ptr)
		ksps_status_update_fn(ksps_state_ptr, new_seq);
}

/* Update and restore selinux_state.avc -> &selinux_avc as needed, caller must hold ksps_store_lock */
static void ksps_ensure_real_avc_locked(bool restore_if_mismatch)
{
	void *cur_avc;

	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		return;
	}

	cur_avc = smp_load_acquire(ksps_avc_slot);
	if (cur_avc != ksps_real_avc) {
		if (restore_if_mismatch) {
			smp_store_release(ksps_avc_slot, ksps_real_avc);
			ksps_avc_restore_cnt++;
			ksps_avc_ok = 1U;
			pr_info("kernelsu: policy_store: The real AVC has been restored automatically (%px -> %px, cnt=%u)\n",
				cur_avc, ksps_real_avc, ksps_avc_restore_cnt);
		} else {
			ksps_avc_ok = 0U;
		}
	} else {
		ksps_avc_ok = 1U;
	}
}

/*
 * Verify whether the policy header and key table structures are reasonable:
 *   +0x00 sidtab, +0x18/+0x60 symtab must be canonical kernel pointers;
 *   +0x08 The two first u32s are located at 1..0x10000; +0x270 latest_granting is located at 1..1024;
 *   +0x238 permissive_map must be empty or a valid bitmap header (must be strictly empty when require_empty_perm=true).
 */
static bool ksps_offset_looks_sane(const void *policy, bool require_empty_perm)
{
	const struct ksps_ebitmap *m;
	const u32 *hdr_u32;
	unsigned long sid;
	unsigned long sym0;
	unsigned long sym1;
	u32 latest_grant;

	if (!ksps_ptr_is_valid(policy))
		return false;

	sid = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	hdr_u32 = (const u32 *)((const u8 *)policy + KSPS_OFF_HDR_U32S);
	if (hdr_u32[0] < 1U || hdr_u32[0] > 0x10000U ||
	    hdr_u32[1] < 1U || hdr_u32[1] > 0x10000U)
		return false;

	sym0 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_0);
	sym1 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_1);
	if (!ksps_ptr_is_valid((const void *)sym0) ||
	    !ksps_ptr_is_valid((const void *)sym1))
		return false;

	latest_grant = *(const u32 *)((const u8 *)policy + KSPS_OFF_LATEST_GRANT);
	if (latest_grant < 1U || latest_grant > 1024U)
		return false;

	m = (const struct ksps_ebitmap *)((const u8 *)policy + KSPS_OFF_PERM_MAP);
	if (m->node == NULL)
		return m->highbit == 0U;
	if (require_empty_perm)
		return false;
	/*
	 * Accept any valid non-empty map as a source (the BKY helper module uses
	 * 64 fake ebitmap nodes with highbit=0xffffffff); callers never traverse
	 * the source map, they only copy the policy object and replace the map.
	 */
	if (ksps_ptr_is_valid(m->node) && m->highbit != 0U)
		return true;
	return false;
}

/* Verify that the target copy is byte-for-byte consistent with the reference snapshot except for permissive_map(+0x238..+0x247) */
static bool ksps_clone_matches_snapshot(const void *clone, const void *snap)
{
	unsigned long sid;
	size_t tail_off = KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap);

	if (!clone || !snap)
		return false;

	sid = *(const unsigned long *)((const u8 *)clone + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	if (memcmp(clone, snap, KSPS_OFF_PERM_MAP) != 0)
		return false;

	if (tail_off < KSPS_SIZE &&
	    memcmp((const u8 *)clone + tail_off,
		   (const u8 *)snap + tail_off,
		   KSPS_SIZE - tail_off) != 0)
		return false;

	return true;
}

/* Convert the configuration domain list to a SECID array in advance outside the lock to avoid calling the LSM API when holding policy_mutex */
static u32 ksps_resolve_configured_sids(unsigned int *out_mode,
					char *out_csv,
					size_t csv_sz,
					u32 *out_sids,
					u32 max_sids)
{
	char domains[KSPS_MAX_PERM_DOMAINS][KSPS_PERM_DOMAIN_LEN];
	u32 dom_cnt;
	u32 sid_cnt = 0U;
	size_t i;

	*out_mode = READ_ONCE(ksps_perm_mode);
	for (i = 0U; i < csv_sz - 1U; i++) {
		char ch = READ_ONCE(ksps_perm_domains[i]);

		out_csv[i] = ch;
		if (ch == '\0')
			break;
	}
	out_csv[csv_sz - 1U] = '\0';

	if (*out_mode != 0U)
		return 0U;

	dom_cnt = ksps_parse_domain_list(out_csv, domains, KSPS_MAX_PERM_DOMAINS);
	for (i = 0U; i < dom_cnt && sid_cnt < max_sids; i++) {
		u32 sid = 0U;
		size_t dlen = strlen(domains[i]);
		int rc;

		rc = security_secctx_to_secid(domains[i], (u32)dlen, &sid);
		if (rc == 0 && sid != 0U)
			out_sids[sid_cnt++] = sid;
		else
			pr_warn("kernelsu: policy_store: Failed to parse SECID for domain '%s' (rc=%d)\n",
				domains[i], rc);
	}
	return sid_cnt;
}

static void ksps_format_types_str(char *buf, size_t buf_sz,
				  const u32 *types, u32 cnt)
{
	size_t pos = 0U;
	u32 i;

	if (!buf || buf_sz == 0U)
		return;
	if (!types || cnt == 0U) {
		strscpy(buf, "none", buf_sz);
		return;
	}

	buf[0] = '\0';
	for (i = 0U; i < cnt && pos + 1U < buf_sz; i++) {
		int n = scnprintf(buf + pos, buf_sz - pos,
				  (i == 0U) ? "%u" : ",%u", types[i]);
		if (n <= 0)
			break;
		pos += (size_t)n;
	}
}

/*
 * Newly allocate a completely independent 0x278 policy copy and 16-node permissive_map based on source,
 * Update the snapshot and publish it in an RCU secure manner. The caller must hold ksps_store_lock.
 */
static int ksps_publish_from_source_locked(void *source, bool update_real)
{
	unsigned int req_mode = 0U;
	char csv_snap[sizeof(ksps_perm_domains)];
	u32 sids[KSPS_MAX_PERM_DOMAINS];
	u32 sid_cnt;
	u32 types[KSPS_MAX_PERM_DOMAINS];
	u32 type_cnt = 0U;
	u32 highbit = KSPS_BITS;
	bool fallback_to_all = false;
	u32 effective_all = 0U;
	char types_buf[sizeof(ksps_perm_types)];
	void *new_clone;
	void *new_snap;
	struct ksps_ebitmap_node *new_nodes;
	struct ksps_ebitmap_node *old_nodes;
	void *old_clone;
	void *old_restored;
	void *cur;
	const void *sidtab;
	u32 i;

	if (!ksps_policy_slot || !ksps_policy_mtx)
		return -ENODEV;

	sid_cnt = ksps_resolve_configured_sids(&req_mode, csv_snap,
					       sizeof(csv_snap), sids,
					       KSPS_MAX_PERM_DOMAINS);

	new_clone = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_snap = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_nodes = kzalloc(sizeof(*new_nodes) * KSPS_NODES, GFP_KERNEL);
	if (!new_clone || !new_snap || !new_nodes) {
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -ENOMEM;
	}

	mutex_lock(ksps_policy_mtx);
	if (!source)
		source = smp_load_acquire(ksps_policy_slot);

	if (!ksps_offset_looks_sane(source, false)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		pr_warn("kernelsu: policy_store: source=%px Verification failed, refused to publish \n",
			source);
		return -EINVAL;
	}

	/* Offline traversal from the policy sidtab to query the type number corresponding to the target SECID (zero unexported function call) */
	sidtab = *(void *const *)((const u8 *)source + KSPS_OFF_SIDTAB);
	if (req_mode == 0U && sid_cnt > 0U) {
		for (i = 0U; i < sid_cnt; i++) {
			u32 t = 0U;
			u32 j;
			bool dup = false;

			if (ksps_sidtab_lookup_type(sidtab, sids[i], &t) != 0)
				continue;
			for (j = 0U; j < type_cnt; j++) {
				if (types[j] == t) {
					dup = true;
					break;
				}
			}
			if (!dup && type_cnt < KSPS_MAX_PERM_DOMAINS)
				types[type_cnt++] = t;
		}
	}

	if (req_mode == 0U && type_cnt > 0U) {
		ksps_fill_ebitmap_for_types(new_nodes, KSPS_NODES, types,
					    type_cnt, &highbit);
		effective_all = 0U;
		ksps_format_types_str(types_buf, sizeof(types_buf),
				      types, type_cnt);
	} else {
		ksps_fill_ebitmap_all(new_nodes, KSPS_NODES, &highbit);
		effective_all = 1U;
		strscpy(types_buf, "all(6144)", sizeof(types_buf));
		if (req_mode == 0U)
			fallback_to_all = true;
	}

	/* The snapshot retains the pure original Enforcing state (permissive_map is cleared), and the copy mounts the new bitmap */
	memcpy(new_snap, source, KSPS_SIZE);
	ksps_clear_perm_map(new_snap);
	{
		u32 seq = *(u32 *)((u8 *)new_snap + KSPS_OFF_LATEST_GRANT);
		u32 new_seq = (seq < 1U || seq >= 0x7fffffffU) ? 2U : seq + 1U;

		*(u32 *)((u8 *)new_snap + KSPS_OFF_LATEST_GRANT) = new_seq;
	}
	memcpy(new_clone, new_snap, KSPS_SIZE);
	ksps_apply_perm_map_nodes(new_clone, new_nodes, highbit);

	if (!ksps_clone_matches_snapshot(new_clone, new_snap)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -EFAULT;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (update_real && source != ksps_snapshot && source != ksps_clone &&
	    source != ksps_restored && ksps_offset_looks_sane(source, true)) {
		ksps_real = source;
	} else if (!ksps_real && cur != ksps_clone && cur != ksps_snapshot &&
		   cur != ksps_restored && ksps_offset_looks_sane(cur, true)) {
		ksps_real = cur;
	}

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;
	old_restored = ksps_restored;
	ksps_restored = NULL;

	if (!ksps_snapshot) {
		ksps_snapshot = new_snap;
	} else {
		memcpy(ksps_snapshot, new_snap, KSPS_SIZE);
		kfree(new_snap);
	}

	ksps_nodes = new_nodes;
	ksps_clone = new_clone;
	ksps_clone_addr = (unsigned long)new_clone;
	ksps_perm_all_active = effective_all;
	ksps_perm_cnt_active = (effective_all == 0U) ? type_cnt : 0U;
	strscpy(ksps_perm_types, types_buf, sizeof(ksps_perm_types));

	smp_store_release(ksps_policy_slot, new_clone);
	ksps_ensure_real_avc_locked(true);
	ksps_reinstall_cnt++;
	ksps_sidtab_ok = 1U;
	strscpy(ksps_state, "active", sizeof(ksps_state));
	{
		u32 new_seq = *(u32 *)((u8 *)new_clone + KSPS_OFF_LATEST_GRANT);

		mutex_unlock(ksps_policy_mtx);
		ksps_notify_policy_load(new_seq);
	}

	if (fallback_to_all)
		pr_warn("kernelsu: policy_store: domains='%s' No valid type was parsed, safe downgrade to full 6144-bit \n",
			csv_snap);

	synchronize_rcu();
	if (old_clone && old_clone != new_clone)
		kfree(old_clone);
	if (old_nodes && old_nodes != new_nodes)
		kfree(old_nodes);
	if (old_restored && old_restored != new_clone)
		kfree(old_restored);

	pr_info("kernelsu: policy_store: Release copy clone=%px real=%px mode=%s types=[%s] avc_ok=%u (reinstall=%u)\n",
		ksps_clone, ksps_real, effective_all ? "all" : "minimal",
		ksps_perm_types, ksps_avc_ok, ksps_reinstall_cnt);
	return 0;
}

int ksu_policy_store_init(void)
{
	unsigned long state;
	unsigned long avc;
	int rc;

	mutex_lock(&ksps_store_lock);
	state = kallsyms_lookup_name("selinux_state");
	if (!state) {
		pr_warn("kernelsu: policy_store: selinux_state not found, policy hosting skipped\n");
		strscpy(ksps_state, "nostate", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	avc = kallsyms_lookup_name("selinux_avc");
	ksps_real_avc = (void *)avc;
	ksps_avc_slot = (void **)(state + KSPS_STATE_AVC_OFF);
	if (!avc)
		pr_warn("kernelsu: policy_store: selinux_avc not found, skip AVC self-management\n");

	ksps_policy_slot = (void **)(state + KSPS_STATE_POLICY_OFF);
	ksps_policy_mtx = (struct mutex *)(state + KSPS_STATE_MUTEX_OFF);
	ksps_state_ptr = (void *)state;
	ksps_avc_reset_fn = (ksps_avc_reset_fn_t)kallsyms_lookup_name("avc_ss_reset");
	ksps_selnl_notify_fn = (ksps_selnl_notify_fn_t)kallsyms_lookup_name("selnl_notify_policyload");
	ksps_status_update_fn = (ksps_status_update_fn_t)kallsyms_lookup_name("selinux_status_update_policyload");
	ksps_addr = state + KSPS_STATE_POLICY_OFF;

	rc = ksps_publish_from_source_locked(NULL, true);
	if (rc) {
		kfree(ksps_snapshot);
		kfree(ksps_nodes);
		ksps_snapshot = NULL;
		ksps_nodes = NULL;
		ksps_clone = NULL;
		ksps_clone_addr = 0;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, (rc == -ENOMEM) ? "nomem" : "noanon", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	mutex_unlock(&ksps_store_lock);
	pr_info("kernelsu: policy_store: Kernel managed copy ready (clone=%px, mode=%s, types=[%s])\n",
		ksps_clone, ksps_perm_all_active ? "all" : "minimal",
		ksps_perm_types);
	return 0;
}

void ksu_policy_store_refresh(void)
{
	void *cur;
	bool healthy;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(true);
	if (!ksps_policy_slot || !ksps_clone) {
		mutex_unlock(&ksps_store_lock);
		return;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (cur != ksps_clone) {
		/* The kernel has switched strategies or the pointer has been changed externally: re-establish a new copy based on the current strategy. */
		(void)ksps_publish_from_source_locked(cur, true);
		mutex_unlock(&ksps_store_lock);
		return;
	}

	ksps_refresh_cnt++;
	healthy = ksps_clone_matches_snapshot(ksps_clone, ksps_snapshot);
	ksps_sidtab_ok = healthy ? 1U : 0U;
	if (!healthy && ksps_snapshot) {
		ksps_anomaly_cnt++;
		/* Allocate a fresh copy before publishing the switch to avoid in-place rewriting of objects being used by concurrent RCU readers */
		if (ksps_publish_from_source_locked(ksps_snapshot, false) == 0)
			ksps_sidtab_ok = 1U;
	}
	mutex_unlock(&ksps_store_lock);
}

int ksu_policy_store_rebind_orig(unsigned long orig_addr)
{
	int rc;

	if (orig_addr != 0UL && !ksps_ptr_is_valid((const void *)orig_addr))
		return -EINVAL;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	if (orig_addr == 0UL) {
		/* orig_addr=0: Safely rebuild from an existing healthy baseline snapshot in the module and switch back to active relaxed copy */
		if (!ksps_snapshot || !ksps_offset_looks_sane(ksps_snapshot, true)) {
			mutex_unlock(&ksps_store_lock);
			return -ENOENT;
		}
		rc = ksps_publish_from_source_locked(ksps_snapshot, false);
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	if ((void *)orig_addr == ksps_clone ||
	    (void *)orig_addr == ksps_snapshot ||
	    (void *)orig_addr == ksps_restored) {
		mutex_unlock(&ksps_store_lock);
		return -EINVAL;
	}

	rc = ksps_publish_from_source_locked((void *)orig_addr, true);
	mutex_unlock(&ksps_store_lock);
	return rc;
}

int ksu_policy_store_restore(void)
{
	void *cur;
	void *real_ptr;
	void *old_clone = NULL;
	struct ksps_ebitmap_node *old_nodes = NULL;
	void *old_restored = NULL;
	void *new_restored = NULL;
	bool reuse_real;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (!ksps_clone || cur != ksps_clone) {
		ksps_ensure_real_avc_locked(true);
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		pr_info("kernelsu: policy_store: current policy(%px) inactive relaxed copy, maintain unmanaged state\n", cur);
		return 0;
	}

	real_ptr = ksps_real;
	reuse_real = (real_ptr &&
		      ksps_offset_looks_sane(real_ptr, true) &&
		      ksps_snapshot &&
		      ksps_clone_matches_snapshot(real_ptr, ksps_snapshot));

	if (reuse_real) {
		mutex_lock(ksps_policy_mtx);
		if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
			smp_store_release(ksps_policy_slot, real_ptr);
		ksps_ensure_real_avc_locked(true);
		mutex_unlock(ksps_policy_mtx);

		old_clone = ksps_clone;
		old_nodes = ksps_nodes;
		ksps_clone = NULL;
		ksps_nodes = NULL;
		ksps_clone_addr = 0;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);

		synchronize_rcu();
		kfree(old_clone);
		kfree(old_nodes);
		pr_info("kernelsu: policy_store: The original policy pointer has been safely returned %px\n", real_ptr);
		return 0;
	}

	/* When ksps_real has been recycled or has not been verified, it is strictly prohibited to write back potential wild pointers; instead, the module persistent page releases a pure Enforcing snapshot. */
	if (!ksps_snapshot || !ksps_offset_looks_sane(ksps_snapshot, true)) {
		mutex_unlock(&ksps_store_lock);
		pr_warn("kernelsu: policy_store: real=%px is unavailable and has no healthy snapshot, keep the current copy\n",
			real_ptr);
		return -EINVAL;
	}

	new_restored = kzalloc(KSPS_SIZE, GFP_KERNEL);
	if (!new_restored) {
		mutex_unlock(&ksps_store_lock);
		return -ENOMEM;
	}
	memcpy(new_restored, ksps_snapshot, KSPS_SIZE);
	ksps_clear_perm_map(new_restored);

	mutex_lock(ksps_policy_mtx);
	if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
		smp_store_release(ksps_policy_slot, new_restored);
	ksps_ensure_real_avc_locked(true);
	mutex_unlock(ksps_policy_mtx);

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;
	old_restored = ksps_restored;
	ksps_restored = new_restored;
	ksps_clone = NULL;
	ksps_nodes = NULL;
	ksps_clone_addr = 0;
	ksps_real = NULL;
	ksps_sidtab_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	strscpy(ksps_state, "restored", sizeof(ksps_state));
	mutex_unlock(&ksps_store_lock);

	synchronize_rcu();
	kfree(old_clone);
	kfree(old_nodes);
	kfree(old_restored);
	pr_info("kernelsu: policy_store: The original pointer (%px) cannot be reused, and the published module Enforcing restore page %px\n",
		real_ptr, new_restored);
	return 0;
}

int ksu_policy_store_avcback(void)
{
	mutex_lock(&ksps_store_lock);
	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}
	ksps_ensure_real_avc_locked(true);
	mutex_unlock(&ksps_store_lock);
	return 0;
}

bool ksu_policy_store_active(void)
{
	bool active;

	mutex_lock(&ksps_store_lock);
	active = (ksps_policy_slot && ksps_clone &&
		  smp_load_acquire(ksps_policy_slot) == ksps_clone);
	mutex_unlock(&ksps_store_lock);
	return active;
}

void ksu_policy_store_get_status(struct ksu_hbn_policy_req *out)
{
	void *cur = NULL;
	u32 flags = 0U;
	bool is_active;

	if (!out)
		return;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(false);
	if (ksps_policy_slot)
		cur = smp_load_acquire(ksps_policy_slot);

	is_active = (ksps_clone && cur == ksps_clone);
	if (ksps_avc_ok)
		flags |= KSU_POLICY_FLAG_AVC_OK;
	if (is_active) {
		if (ksps_perm_all_active)
			flags |= KSU_POLICY_FLAG_PERM_ALL;
		flags |= ((ksps_perm_cnt_active & 0xFFU) << KSU_POLICY_FLAG_PERM_CNT_SHIFT);
	}

	out->flags = flags;
	out->clone_addr = (uint64_t)(unsigned long)ksps_clone;
	out->real_addr = (uint64_t)(unsigned long)ksps_real;
	out->orig_addr = (uint64_t)(unsigned long)cur;
	out->sidtab_ok = ksps_sidtab_ok;
	out->reinstall_cnt = ksps_reinstall_cnt;
	out->anomaly_cnt = ksps_anomaly_cnt;
	out->active = is_active ? 1U : 0U;
	mutex_unlock(&ksps_store_lock);
}

/*
 * Uninstall: Deliberately retain active copies, snapshots and bitmap data without writing back old pointers to prevent temporary old objects from being
 * Republishing to kernel readers resulted in a null pointer restart.
 */
void ksu_policy_store_exit(void)
{
	void *cur = NULL;

	mutex_lock(&ksps_store_lock);
	if (ksps_policy_slot)
		cur = smp_load_acquire(ksps_policy_slot);

	if (ksps_clone && cur == ksps_clone) {
		pr_warn("kernelsu: policy_store: keep an active relaxed copy when unloading (do not write back the old pointer to prevent dangling dereferences)\n");
	} else {
		kfree(ksps_clone);
		kfree(ksps_nodes);
	}
	if (ksps_restored && cur == ksps_restored) {
		pr_warn("kernelsu: policy_store: Keep active Enforcing restore page on uninstall\n");
	} else {
		kfree(ksps_restored);
	}
	kfree(ksps_snapshot);

	ksps_avc_reset_fn = NULL;
	ksps_selnl_notify_fn = NULL;
	ksps_status_update_fn = NULL;
	ksps_state_ptr = NULL;
	ksps_avc_slot = NULL;
	ksps_real_avc = NULL;
	ksps_policy_slot = NULL;
	ksps_policy_mtx = NULL;
	ksps_clone = NULL;
	ksps_restored = NULL;
	ksps_real = NULL;
	ksps_snapshot = NULL;
	ksps_nodes = NULL;
	strscpy(ksps_state, "off", sizeof(ksps_state));
	ksps_addr = 0;
	ksps_clone_addr = 0;
	ksps_sidtab_ok = 0U;
	ksps_avc_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	mutex_unlock(&ksps_store_lock);
}
