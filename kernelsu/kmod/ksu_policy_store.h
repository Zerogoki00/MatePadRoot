/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HBN-AL10 kernelsu.ko — Kernel-managed copy of the permissive policy (interface declaration)
 */

#ifndef _KSU_POLICY_STORE_H
#define _KSU_POLICY_STORE_H

#include <linux/types.h>

#include "ksu_hbn_uapi.h"

/*
 * Host the "relaxed copy" pointed to by selinux_state.policy into the module's own kernel memory.
 * Failure does not affect the rest of the module's functionality (only the relaxed semantics of su are not available).
 * Returns 0 = taken over; -ENODEV = selinux_state not found; -ENOMEM = allocation failed
 */
int ksu_policy_store_init(void);

/* Called before unloading: Do not write back potentially invalid pointers, only clean up the index within the module (deliberately keeping pure data pages alive) */
void ksu_policy_store_exit(void);

/*
 * Idempotent physical check: If the policy is completely replaced by the kernel, it will be reinstalled. Otherwise, a consistency self-check will be performed based on the snapshot and the active copy.
 * Create new and atomically switch replicas when drift is discovered.
 */
void ksu_policy_store_refresh(void);

/* Explicitly restore the original factory strategy (emergency: root will fail, but is the most stable) */
int ksu_policy_store_restore(void);

/* Make sure selinux_state.avc points to kernel native selinux_avc (get rid of @hbn-rw dependency) */
int ksu_policy_store_avcback(void);

/* 1 = current selinux_state.policy points to our copy */
bool ksu_policy_store_active(void);

/* Re-anchor the snapshot and new copy with the real original factory policy address, and replace ksps_real after release */
int ksu_policy_store_rebind_orig(unsigned long orig_addr);

/* Read current module hosting policy status information */
void ksu_policy_store_get_status(struct ksu_hbn_policy_req *out);

#endif /* _KSU_POLICY_STORE_H */
