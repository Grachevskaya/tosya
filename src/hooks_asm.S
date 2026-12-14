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
#define HOOK_UNLOCK_NEW_INODE	3
#define HOOK_EVICT		4

#define OFF_ORIG(idx)		((idx) * SIZEOF_HOOK + OFF_HOOK_ORIG)

#define TOSYA_APP_MIN		10000
#define TOSYA_APP_SPAN		10000
#define TOSYA_SHADOW_DEV_MAX	4

	.section .text.hot, "ax", @progbits

/*
 * tosya_commit_creds_asm(struct cred *new)
 * Already-tagged tasks skip directly to commit_creds().
 */
	.balign 16
SYM_FUNC_START(tosya_commit_creds_asm)
	bti	c
	mrs	x9, sp_el0
	ldr	x9, [x9]
	ubfx	x9, x9, #40, #14
	cbnz	x9, .Lcc_orig
	b	tosya_commit_creds_slow
.Lcc_orig:
	adrp	x16, tosya_hooks_table
	add	x16, x16, :lo12:tosya_hooks_table
	ldr	x16, [x16, #OFF_ORIG(HOOK_COMMIT_CREDS)]
	br	x16
SYM_FUNC_END(tosya_commit_creds_asm)

/*
 * tosya_find_user_asm(kuid_t uid)
 * Tagged apps without UID hiding rules (and targets < 10000) bypass RCU and
 * tail-call find_user() directly.
 */
	.balign 16
SYM_FUNC_START(tosya_find_user_asm)
	bti	c
	mrs	x9, sp_el0
	ldr	x9, [x9]
	ubfx	x9, x9, #40, #14
	cbz	x9, .Lfu_untagged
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
	tbnz	x11, #0, .Lfu_ruled
.Lfu_orig:
	adrp	x16, tosya_hooks_table
	add	x16, x16, :lo12:tosya_hooks_table
	ldr	x16, [x16, #OFF_ORIG(HOOK_FIND_USER)]
	br	x16
.Lfu_untagged:
	b	tosya_find_user_untagged
.Lfu_ruled:
	mov	w1, w10
	b	tosya_find_user_ruled
SYM_FUNC_END(tosya_find_user_asm)

/*
 * tosya_lookup_fast_asm(void *nd, void *a1, void *a2)
 * Untagged tasks and apps without directory rules exit before touching nd,
 * parent dentry, or inode; ruled apps only enter C on protected parents.
 */
	.balign 16
SYM_FUNC_START(tosya_lookup_fast_asm)
	bti	c
	mrs	x9, sp_el0
	ldr	x9, [x9]
	ubfx	x9, x9, #40, #14
	cbz	x9, .Llf_orig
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
	ldr	x11, [x0, #8]			// parent = nd->path.dentry
	cbz	x11, .Llf_orig
	ldr	x12, [x11, #OFF_DENTRY_INODE]	// dir = parent->d_inode
	cbz	x12, .Llf_orig
	ldr	x13, [x12, #OFF_INODE_IOP]	// iop = dir->i_op
	adrp	x14, g_dir_pool
	add	x14, x14, :lo12:g_dir_pool
	sub	x13, x13, x14
	adrp	x15, g_dir_pool_bytes
	ldr	x15, [x15, :lo12:g_dir_pool_bytes]
	cmp	x13, x15
	b.lo	.Llf_slow
.Llf_orig:
	adrp	x16, tosya_hooks_table
	add	x16, x16, :lo12:tosya_hooks_table
	ldr	x16, [x16, #OFF_ORIG(HOOK_LOOKUP_FAST)]
	br	x16
.Llf_slow:
	add	x3, x13, x14			// g = (struct dir_guard *)iop
	mov	w4, w10				// app = tag - 1
	b	tosya_lookup_fast_slow
SYM_FUNC_END(tosya_lookup_fast_asm)

/*
 * tosya_evict_asm(struct inode *inode)
 * Non-shadowed inodes skip directly to evict().
 */
	.balign 16
SYM_FUNC_START(tosya_evict_asm)
	bti	c
	ldr	x9, [x0, #OFF_INODE_IFOP]
	cbz	x9, .Lev_orig
	ldr	x10, [x9, #OFF_FOP_OPEN]
	adrp	x11, tosya_shadow_open
	add	x11, x11, :lo12:tosya_shadow_open
	cmp	x10, x11
	b.eq	.Lev_slow
.Lev_orig:
	adrp	x16, tosya_hooks_table
	add	x16, x16, :lo12:tosya_hooks_table
	ldr	x16, [x16, #OFF_ORIG(HOOK_EVICT)]
	br	x16
.Lev_slow:
	b	tosya_evict_slow
SYM_FUNC_END(tosya_evict_asm)

/*
 * tosya_unlock_inode_asm(struct inode *inode)
 * Non-regular inodes and regular inodes on non-tracked devices skip directly
 * to unlock_new_inode().
 */
	.balign 16
SYM_FUNC_START(tosya_unlock_inode_asm)
	bti	c
	ldrh	w9, [x0, #OFF_INODE_IMODE]
	and	w9, w9, #0xf000			// S_IFMT
	cmp	w9, #0x8000			// S_IFREG
	b.ne	.Lui_orig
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
.Lui_orig:
	adrp	x16, tosya_hooks_table
	add	x16, x16, :lo12:tosya_hooks_table
	ldr	x16, [x16, #OFF_ORIG(HOOK_UNLOCK_NEW_INODE)]
	br	x16
.Lui_slow:
	b	tosya_unlock_inode_slow
SYM_FUNC_END(tosya_unlock_inode_asm)
