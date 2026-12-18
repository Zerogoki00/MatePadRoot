/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI BKY-W09 kernelsu.ko internal shared declarations (HBN-AL10 port)
 */

#ifndef _KSU_HBN_INTERNAL_H
#define _KSU_HBN_INTERNAL_H

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/types.h>

#include "ksu_hbn_uapi.h"

extern struct mutex ksu_allow_lock;
extern u32 ksu_allow_uids[KSU_HBN_MAX_ALLOW_UIDS];
extern u32 ksu_allow_count;

bool ksu_uid_allowed_locked(u32 uid);
bool ksu_uid_allowed_atomic(u32 uid);
int ksu_add_uid_locked(u32 uid);
int ksu_del_uid_locked(u32 uid);
int ksu_grant_current_root(void);
int ksu_grant_current_root_ctx(const char *ctx_override);

int ksu_uapi_v6_get_driver_fd(u32 flags);
int ksu_uapi_v6_prepare_driver_fd(u32 flags, struct file **out_file);
const struct file_operations *ksu_uapi_v6_get_driver_fops(void);

void ksu_v6_set_manager_appid(u32 uid);
void ksu_v6_resolve_manager_appid_from_fs(void);
bool ksu_v6_try_bind_manager_appid(u32 uid);
u32 ksu_v6_get_manager_appid(void);
u32 ksu_v6_get_manager_appid_atomic(void);
bool ksu_v6_try_bind_matepad_appid(u32 uid);
u32 ksu_v6_get_matepad_appid_atomic(void);
bool ksu_v6_is_privileged_uid(u32 uid);
bool ksu_v6_caller_is_admin(void);
bool ksu_v6_su_compat_enabled_atomic(void);
bool ksu_v6_adb_root_enabled_atomic(void);

int ksu_v6_handle_get_app_profile_user(void __user *uarg);
int ksu_v6_handle_set_app_profile_user(void __user *uarg);

bool ksu_v6_get_su_enabled(void);
void ksu_v6_set_su_enabled(bool enabled);
bool ksu_v6_uid_should_umount(u32 uid);
u32 ksu_v6_copy_allow_uids(u32 *buf, u32 max_cnt);
u32 ksu_v6_copy_deny_uids(u32 *buf, u32 max_cnt);

int ksu_prctl_hook_init(void);
void ksu_prctl_hook_exit(void);

int ksu_selinux_convergence_init(void);
void ksu_selinux_convergence_exit(void);
void ksu_selinux_apply_cred(struct cred *new_cred, u32 caller_uid);
int ksu_selinux_apply_cred_ctx(struct cred *new_cred, u32 caller_uid,
			       const char *ctx_override);
void ksu_selinux_fill_audit_info(struct ksu_hbn_audit_info *out);
bool ksu_selinux_is_init_cred(const struct cred *cred);
bool ksu_selinux_is_adbd_cred(const struct cred *cred);

#endif /* _KSU_HBN_INTERNAL_H */
