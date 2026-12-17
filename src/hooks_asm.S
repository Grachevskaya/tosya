/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hooks_asm.S - zero-stack, zero-PAC ARM64 fast-path stubs for callsite hooks.
 *
 * Each stub:
 *   - begins with `bti c` (valid target for direct BL and veneer BR x16)
 *   - uses only caller-saved scratch registers x9..x16 (never touches x0..x7,
 *     x18/SCS, x29, x30, or sp)
 *   - tail-calls the original kernel function via `br x16` (valid BTI c /
 *     PACIASP target) on the fast path
 *   - branches unconditionally (`b`, R_AARCH64_JUMP26) to the C slow path so
 *     cross-section calls never overflow R_AARCH64_CONDBR19 under KASLR
 */
#include <linux/linkage.h>

#include "kmi_offsets.h"

#define HOOK_FIND_USER		0
#define HOOK_COMMIT_CREDS	1
#define HOOK_LOOKUP_FAST	2
#define HOOK_D_LOOKUP		3
#define HOOK_UNLOCK_NEW_INODE	4
#define HOOK_EVICT		5

#define OFF_ORIG(idx)		(OFF_FAST_ORIG + (idx) * 8)

#define TOSYA_APP_MIN		10000
#define TOSYA_APP_SPAN		10000
#define TOSYA_SHADOW_DEV_MAX	4

	.section .text.hot, "ax", @progbits

/*
 * tosya_commit_creds_asm(struct cred *new)
 * Non-root already-tagged tasks skip directly to commit_creds(); untagged tasks
 * and root tasks (fsuid == 0) enter tosya_commit_creds_slow().
 */
	.balign 16
SYM_FUNC_START(tosya_commit_creds_asm)
	bti	c
	mrs	x9, sp_el0
	ldr	x10, [x9]
	ubfx	x10, x10, #40, #14
	cbz	x10, .Lcc_slow
	ldr	x11, [x9, #OFF_TASK_CRED]
	cbz	x11, .Lcc_orig
	ldr	w11, [x11, #OFF_CRED_FSUID]
	cbnz	w11, .Lcc_orig
.Lcc_slow:
	b	tosya_commit_creds_slow
.Lcc_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_COMMIT_CREDS)]
	br	x16
SYM_FUNC_END(tosya_commit_creds_asm)

/*
 * tosya_find_user_asm(kuid_t uid)
 * Tagged apps without UID hiding rules (and targets < 10000 or fsuid == 0)
 * bypass RCU and tail-call find_user() directly. Pending isolated children
 * inherit wildcard rules via app = TOSYA_APP_SPAN.
 */
	.balign 16
SYM_FUNC_START(tosya_find_user_asm)
	bti	c
	mrs	x13, sp_el0
	ldr	x14, [x13]
	ubfx	x9, x14, #40, #14
	cbz	x9, .Lfu_tag_zero
	mov	w11, #TOSYA_APP_MIN
	cmp	w0, w11
	b.lo	.Lfu_orig
	sub	w10, w9, #1
	cmp	w10, w11
	b.hs	.Lfu_orig
	adrp	x11, g_uid_callers
	add	x11, x11, :lo12:g_uid_callers
	lsr	x12, x10, #6
	ldr	x11, [x11, x12, lsl #3]
	lsr	x11, x11, x10
	tbz	x11, #0, .Lfu_orig
.Lfu_check_root:
	ldr	x15, [x13, #OFF_TASK_CRED]
	cbz	x15, .Lfu_orig
	ldr	w15, [x15, #OFF_CRED_FSUID]
	cbz	w15, .Lfu_orig
	mov	w1, w10
	b	tosya_find_user_ruled
.Lfu_tag_zero:
	tbz	x14, #55, .Lfu_untagged
	mov	w11, #TOSYA_APP_MIN
	cmp	w0, w11
	b.lo	.Lfu_orig
	mov	w10, #TOSYA_APP_SPAN
	b	.Lfu_check_root
.Lfu_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_FIND_USER)]
	br	x16
.Lfu_untagged:
	b	tosya_find_user_untagged
SYM_FUNC_END(tosya_find_user_asm)

/*
 * tosya_lookup_fast_asm(void *nd, void *a1, void *a2)
 * Untagged tasks, pending tasks without wildcards, apps without directory
 * rules, non-guarded parents, and root fsuid == 0 exit straight to lookup_fast().
 */
	.balign 16
SYM_FUNC_START(tosya_lookup_fast_asm)
	bti	c
	mrs	x13, sp_el0
	ldr	x14, [x13]
	ubfx	x9, x14, #40, #14
	cbz	x9, .Llf_check_pending
	sub	w10, w9, #1
	mov	w11, #TOSYA_APP_SPAN
	cmp	w10, w11
	b.hs	.Llf_orig
	adrp	x11, g_dir_callers
	add	x11, x11, :lo12:g_dir_callers
	lsr	x12, x10, #6
	ldr	x11, [x11, x12, lsl #3]
	lsr	x11, x11, x10
	tbz	x11, #0, .Llf_orig
.Llf_check_parent:
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	w11, [x15, #OFF_FAST_ND_DENTRY_OFF]
	ldr	x11, [x0, x11]			// parent = nd->path.dentry
	cbz	x11, .Llf_orig
	ldr	x12, [x11, #OFF_DENTRY_INODE]	// dir = parent->d_inode
	cbz	x12, .Llf_orig
	ldr	x14, [x12, #OFF_INODE_IOP]	// iop = dir->i_op
	adrp	x9, g_dir_pool
	add	x9, x9, :lo12:g_dir_pool
	sub	x14, x14, x9
	ldr	x16, [x15, #OFF_FAST_DIR_POOL_BYTES]
	cmp	x14, x16
	b.hs	.Llf_orig
	ldr	x12, [x13, #OFF_TASK_CRED]
	cbz	x12, .Llf_orig
	ldr	w12, [x12, #OFF_CRED_FSUID]
	cbz	w12, .Llf_orig
	add	x3, x14, x9			// g = (struct dir_guard *)iop
	mov	w4, w10				// app
	b	tosya_lookup_fast_slow
.Llf_check_pending:
	tbz	x14, #55, .Llf_orig
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	w11, [x15, #OFF_FAST_DIR_HAS_WILD]
	cbz	w11, .Llf_orig
	mov	w10, #TOSYA_APP_SPAN
	b	.Llf_check_parent
.Llf_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_LOOKUP_FAST)]
	br	x16
SYM_FUNC_END(tosya_lookup_fast_asm)

/*
 * tosya_d_lookup_rcu_asm(const struct dentry *parent, const struct qstr *name,
 *                        unsigned int *seqp)
 * Fallback RCU-walk fast dcache filter when lookup_fast() is inlined into its
 * VFS callers; preserves x0..x2 and uses HOOK_LOOKUP_FAST's orig slot.
 */
	.balign 16
SYM_FUNC_START(tosya_d_lookup_rcu_asm)
	bti	c
	cbz	x0, .Ldlr_orig
	mrs	x13, sp_el0
	ldr	x14, [x13]
	ubfx	x9, x14, #40, #14
	cbz	x9, .Ldlr_check_pending
	sub	w10, w9, #1
	mov	w11, #TOSYA_APP_SPAN
	cmp	w10, w11
	b.hs	.Ldlr_orig
	adrp	x11, g_dir_callers
	add	x11, x11, :lo12:g_dir_callers
	lsr	x12, x10, #6
	ldr	x11, [x11, x12, lsl #3]
	lsr	x11, x11, x10
	tbz	x11, #0, .Ldlr_orig
.Ldlr_check_parent:
	ldr	x12, [x0, #OFF_DENTRY_INODE]	// dir = parent->d_inode
	cbz	x12, .Ldlr_orig
	ldr	x14, [x12, #OFF_INODE_IOP]	// iop = dir->i_op
	adrp	x9, g_dir_pool
	add	x9, x9, :lo12:g_dir_pool
	sub	x14, x14, x9
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	x16, [x15, #OFF_FAST_DIR_POOL_BYTES]
	cmp	x14, x16
	b.hs	.Ldlr_orig
	ldr	x12, [x13, #OFF_TASK_CRED]
	cbz	x12, .Ldlr_orig
	ldr	w12, [x12, #OFF_CRED_FSUID]
	cbz	w12, .Ldlr_orig
	add	x3, x14, x9			// g = (struct dir_guard *)iop
	mov	w4, w10				// app
	b	tosya_d_lookup_rcu_slow
.Ldlr_check_pending:
	tbz	x14, #55, .Ldlr_orig
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	w11, [x15, #OFF_FAST_DIR_HAS_WILD]
	cbz	w11, .Ldlr_orig
	mov	w10, #TOSYA_APP_SPAN
	b	.Ldlr_check_parent
.Ldlr_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_LOOKUP_FAST)]
	br	x16
SYM_FUNC_END(tosya_d_lookup_rcu_asm)

/*
 * tosya_d_lookup_asm(const struct dentry *parent, const struct qstr *name)
 * Intercepts lookup_open / lookup_dcache -> d_lookup calls on protected parents
 * using the same zero-stack identity and root exemption gate.
 */
	.balign 16
SYM_FUNC_START(tosya_d_lookup_asm)
	bti	c
	cbz	x0, .Ldl_orig
	mrs	x13, sp_el0
	ldr	x14, [x13]
	ubfx	x9, x14, #40, #14
	cbz	x9, .Ldl_check_pending
	sub	w10, w9, #1
	mov	w11, #TOSYA_APP_SPAN
	cmp	w10, w11
	b.hs	.Ldl_orig
	adrp	x11, g_dir_callers
	add	x11, x11, :lo12:g_dir_callers
	lsr	x12, x10, #6
	ldr	x11, [x11, x12, lsl #3]
	lsr	x11, x11, x10
	tbz	x11, #0, .Ldl_orig
.Ldl_check_parent:
	ldr	x12, [x0, #OFF_DENTRY_INODE]	// dir = parent->d_inode
	cbz	x12, .Ldl_orig
	ldr	x14, [x12, #OFF_INODE_IOP]	// iop = dir->i_op
	adrp	x9, g_dir_pool
	add	x9, x9, :lo12:g_dir_pool
	sub	x14, x14, x9
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	x16, [x15, #OFF_FAST_DIR_POOL_BYTES]
	cmp	x14, x16
	b.hs	.Ldl_orig
	ldr	x12, [x13, #OFF_TASK_CRED]
	cbz	x12, .Ldl_orig
	ldr	w12, [x12, #OFF_CRED_FSUID]
	cbz	w12, .Ldl_orig
	add	x2, x14, x9			// g = (struct dir_guard *)iop
	mov	w3, w10				// app
	b	tosya_d_lookup_slow
.Ldl_check_pending:
	tbz	x14, #55, .Ldl_orig
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	w11, [x15, #OFF_FAST_DIR_HAS_WILD]
	cbz	w11, .Ldl_orig
	mov	w10, #TOSYA_APP_SPAN
	b	.Ldl_check_parent
.Ldl_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_D_LOOKUP)]
	br	x16
SYM_FUNC_END(tosya_d_lookup_asm)

/*
 * tosya_d_alloc_parallel_asm(struct dentry *parent, const struct qstr *name,
 *                            wait_queue_head_t *wq)
 * Intercepts dcache-miss allocation calls (lookup_open / __lookup_slow) on
 * protected parents before in-lookup dentry allocation can return a warm
 * positive dentry for a cold mask.
 */
	.balign 16
SYM_FUNC_START(tosya_d_alloc_parallel_asm)
	bti	c
	cbz	x0, .Ldap_orig
	mrs	x13, sp_el0
	ldr	x14, [x13]
	ubfx	x9, x14, #40, #14
	cbz	x9, .Ldap_check_pending
	sub	w10, w9, #1
	mov	w11, #TOSYA_APP_SPAN
	cmp	w10, w11
	b.hs	.Ldap_orig
	adrp	x11, g_dir_callers
	add	x11, x11, :lo12:g_dir_callers
	lsr	x12, x10, #6
	ldr	x11, [x11, x12, lsl #3]
	lsr	x11, x11, x10
	tbz	x11, #0, .Ldap_orig
.Ldap_check_parent:
	ldr	x12, [x0, #OFF_DENTRY_INODE]	// dir = parent->d_inode
	cbz	x12, .Ldap_orig
	ldr	x14, [x12, #OFF_INODE_IOP]	// iop = dir->i_op
	adrp	x9, g_dir_pool
	add	x9, x9, :lo12:g_dir_pool
	sub	x14, x14, x9
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	x16, [x15, #OFF_FAST_DIR_POOL_BYTES]
	cmp	x14, x16
	b.hs	.Ldap_orig
	ldr	x12, [x13, #OFF_TASK_CRED]
	cbz	x12, .Ldap_orig
	ldr	w12, [x12, #OFF_CRED_FSUID]
	cbz	w12, .Ldap_orig
	add	x3, x14, x9			// g = (struct dir_guard *)iop
	mov	w4, w10				// app
	b	tosya_d_alloc_parallel_slow
.Ldap_check_pending:
	tbz	x14, #55, .Ldap_orig
	adrp	x15, tosya_fast
	add	x15, x15, :lo12:tosya_fast
	ldr	w11, [x15, #OFF_FAST_DIR_HAS_WILD]
	cbz	w11, .Ldap_orig
	mov	w10, #TOSYA_APP_SPAN
	b	.Ldap_check_parent
.Ldap_orig:
	adrp	x16, tosya_orig_d_alloc_parallel
	ldr	x16, [x16, :lo12:tosya_orig_d_alloc_parallel]
	br	x16
SYM_FUNC_END(tosya_d_alloc_parallel_asm)

/*
 * tosya_security_rename_asm(struct inode *old_dir, struct dentry *old_dentry,
 *                           struct inode *new_dir, struct dentry *new_dentry,
 *                           unsigned int flags)
 * Intercepts BL security_inode_rename inside vfs_rename(). Non-guarded source
 * and destination parents exit straight to security_inode_rename().
 */
	.balign 16
SYM_FUNC_START(tosya_security_rename_asm)
	bti	c
	adrp	x9, tosya_fast
	add	x9, x9, :lo12:tosya_fast
	ldr	x9, [x9, #OFF_FAST_DIR_POOL_BYTES]
	cbz	x9, .Lsr_orig
	adrp	x10, g_dir_pool
	add	x10, x10, :lo12:g_dir_pool
	cbz	x0, .Lsr_check_new
	ldr	x11, [x0, #OFF_INODE_IOP]
	sub	x11, x11, x10
	cmp	x11, x9
	b.lo	.Lsr_slow
.Lsr_check_new:
	cbz	x2, .Lsr_orig
	ldr	x11, [x2, #OFF_INODE_IOP]
	sub	x11, x11, x10
	cmp	x11, x9
	b.lo	.Lsr_slow
.Lsr_orig:
	adrp	x16, tosya_orig_security_rename
	ldr	x16, [x16, :lo12:tosya_orig_security_rename]
	br	x16
.Lsr_slow:
	b	tosya_security_rename_slow
SYM_FUNC_END(tosya_security_rename_asm)

/*
 * tosya_evict_asm(struct inode *inode)
 * Unshadowed and non-dir-guarded inodes skip directly to evict().
 */
	.balign 16
SYM_FUNC_START(tosya_evict_asm)
	bti	c
	cbz	x0, .Lev_orig
	ldr	x9, [x0, #OFF_INODE_IFOP]
	cbz	x9, .Lev_check_dir
	ldr	x10, [x9, #OFF_FOP_OPEN]
	adrp	x11, tosya_shadow_open
	add	x11, x11, :lo12:tosya_shadow_open
	cmp	x10, x11
	b.eq	.Lev_slow
.Lev_check_dir:
	ldr	x9, [x0, #OFF_INODE_IOP]
	adrp	x10, g_dir_pool
	add	x10, x10, :lo12:g_dir_pool
	sub	x9, x9, x10
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x11, [x16, #OFF_FAST_DIR_POOL_BYTES]
	cmp	x9, x11
	b.lo	.Lev_slow
	ldr	x16, [x16, #OFF_ORIG(HOOK_EVICT)]
	br	x16
.Lev_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_EVICT)]
	br	x16
.Lev_slow:
	b	tosya_evict_slow
SYM_FUNC_END(tosya_evict_asm)

/*
 * tosya_unlock_inode_asm(struct inode *inode)
 * Dispatches regular inodes on tracked APK devices and directory inodes when
 * dormant protected directory guards exist; all other inodes skip to orig.
 */
	.balign 16
SYM_FUNC_START(tosya_unlock_inode_asm)
	bti	c
	cbz	x0, .Lui_orig
	ldrh	w9, [x0, #OFF_INODE_IMODE]
	and	w9, w9, #0xf000			// S_IFMT
	cmp	w9, #0x8000			// S_IFREG (common case)
	b.ne	.Lui_not_reg
	adrp	x10, g_shadow_dev_n
	ldr	w11, [x10, :lo12:g_shadow_dev_n]
	cbz	w11, .Lui_orig
	cmp	w11, #TOSYA_SHADOW_DEV_MAX
	b.hi	.Lui_slow
	ldr	x12, [x0, #OFF_INODE_ISB]
	ldr	w12, [x12, #OFF_SB_DEV]
	adrp	x13, g_shadow_devs
	add	x13, x13, :lo12:g_shadow_devs
.Lui_loop:
	ldr	w14, [x13], #4
	cmp	w14, w12
	b.eq	.Lui_slow
	subs	w11, w11, #1
	b.ne	.Lui_loop
	b	.Lui_orig
.Lui_not_reg:
	cmp	w9, #0x4000			// S_IFDIR
	b.ne	.Lui_orig
	adrp	x10, g_dir_dormant_n
	ldr	w11, [x10, :lo12:g_dir_dormant_n]
	cbnz	w11, .Lui_slow
.Lui_orig:
	adrp	x16, tosya_fast
	add	x16, x16, :lo12:tosya_fast
	ldr	x16, [x16, #OFF_ORIG(HOOK_UNLOCK_NEW_INODE)]
	br	x16
.Lui_slow:
	b	tosya_unlock_inode_slow
SYM_FUNC_END(tosya_unlock_inode_asm)
