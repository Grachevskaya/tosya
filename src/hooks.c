// SPDX-License-Identifier: GPL-2.0
/*
 * hooks.c - unified callsite BL hooks for all kernel interception points.
 *
 * Every kernel hook uses the same mechanism (callsite.c): rewrite direct BL
 * instructions in core kernel text targeting the symbol, leaving the original
 * function body untouched:
 *
 *   find_user        UID existence queries (getpriority/setpriority/ioprio)
 *   commit_creds     identity birth tracking on credential commit
 *   lookup_fast      fast dcache walk masking for hidden data directories
 *   unlock_new_inode shadow newly instantiated APK/lib inodes
 *   evict            reclaim shadow records when inodes are evicted
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <linux/user.h>

#include "tosya.h"
#include "callsite.h"
#include "kaux.h"

extern char g_dir_pool[];
extern unsigned long g_dir_pool_bytes;

enum {
	HOOK_FIND_USER = 0,
	HOOK_COMMIT_CREDS,
	HOOK_LOOKUP_FAST,
	HOOK_UNLOCK_NEW_INODE,
	HOOK_EVICT,
	HOOK_COUNT,
};

extern struct user_struct *tosya_find_user_asm(kuid_t uid);
extern int tosya_commit_creds_asm(struct cred *new);
extern struct dentry *tosya_lookup_fast_asm(void *nd, void *a1, void *a2);
extern void tosya_unlock_inode_asm(struct inode *inode);
extern void tosya_evict_asm(struct inode *inode);

struct user_struct *tosya_find_user_untagged(kuid_t uid);
struct user_struct *tosya_find_user_ruled(kuid_t uid, u32 app);
int tosya_commit_creds_slow(struct cred *new);
struct dentry *tosya_lookup_fast_slow(void *nd, void *a1, void *a2,
				      struct dir_guard *g, u32 app);
void tosya_unlock_inode_slow(struct inode *inode);
void tosya_evict_slow(struct inode *inode);

static const char *const g_commit_creds_callers[] = {
	"__sys_setuid", "__sys_setreuid", "__sys_setresuid", "__sys_setfsuid",
	NULL,
};

struct tosya_fast tosya_fast __aligned(64);

struct tosya_callsite_hook tosya_hooks_table[HOOK_COUNT] = {
	[HOOK_FIND_USER] = {
		.name = "find_user",
		.hook = (unsigned long)tosya_find_user_asm,
	},
	[HOOK_COMMIT_CREDS] = {
		.name = "commit_creds",
		.callers = g_commit_creds_callers,
		.hook = (unsigned long)tosya_commit_creds_asm,
	},
	[HOOK_LOOKUP_FAST] = {
		.name = "lookup_fast",
		.hook = (unsigned long)tosya_lookup_fast_asm,
	},
	[HOOK_UNLOCK_NEW_INODE] = {
		.name = "unlock_new_inode",
		.hook = (unsigned long)tosya_unlock_inode_asm,
	},
	[HOOK_EVICT] = {
		.name = "evict",
		.hook = (unsigned long)tosya_evict_asm,
	},
};

typedef struct user_struct *(*find_user_fn)(kuid_t);
typedef int (*commit_creds_fn)(struct cred *);
typedef struct dentry *(*lookup_fast_fn)(void *, void *, void *);
typedef void (*inode_fn)(struct inode *);

noinline __used struct user_struct *__nocfi tosya_find_user_untagged(kuid_t uid)
{
	policy_tagless_note();
	return ((find_user_fn)tosya_hooks_table[HOOK_FIND_USER].orig)(uid);
}

noinline __used struct user_struct *__nocfi tosya_find_user_ruled(kuid_t uid,
								  u32 app)
{
	const u32 replacement = policy_query_ruled((u32)__kuid_val(uid), app);
	const u32 query =
		(u32)tosya_select(replacement, __kuid_val(uid), replacement);
	struct user_struct *real =
		((find_user_fn)tosya_hooks_table[HOOK_FIND_USER].orig)(
			KUIDT_INIT(query));
	struct user_struct *drop =
		(struct user_struct *)(unsigned long)tosya_select(
			(unsigned long)real, 0, replacement);

	if (unlikely(drop)) {
		free_uid(drop);
		return NULL;
	}
	return real;
}

noinline __used int __nocfi tosya_commit_creds_slow(struct cred *new)
{
	u32 before, after;
	bool interesting;
	int ret;

	before = (u32)__kuid_val(current_fsuid());
	after = (u32)__kuid_val(new->fsuid);
	interesting = before == 0 || (before % 100000u) >= TOSYA_APP_MIN;
	ret = ((commit_creds_fn)tosya_hooks_table[HOOK_COMMIT_CREDS].orig)(new);
	if (ret == 0 && interesting && after >= TOSYA_APP_MIN &&
	    (after % 100000u) >= TOSYA_APP_MIN) {
		tosya_tag_adopt(before, after);
		tosya_tag_note(0, 0, before, after);
	}
	return ret;
}

/*
 * Locate nd->last inside lookup_fast() without depending on private fs/namei.c
 * struct layout: lookup_fast() passes &nd->last as x1 to __d_lookup_rcu() /
 * __d_lookup() and loads nd->flags at nd + off + 0x28.
 */
#define TOSYA_LOOKUP_SCAN_MAX 2048u
#define TOSYA_A64_INSN 4u
#define TOSYA_A64_ADD_IMM 0x91000000u
#define TOSYA_A64_ADD_IMM_MASK 0xff000000u
#define TOSYA_A64_MOV_X 0xaa0003e0u
#define TOSYA_A64_MOV_X_MASK 0xffe0ffe0u
#define TOSYA_A64_LDRB_IMM 0x39400000u
#define TOSYA_A64_LDRW_IMM 0xb9400000u
#define TOSYA_A64_LDR_IMM_MASK 0xffc00000u

static bool tosya_nd_last_offset(u32 *out)
{
	static u32 source[TOSYA_LOOKUP_SCAN_MAX / TOSYA_A64_INSN];
	unsigned long addr, size, dlookup, dlookup_rcu;
	u32 alias, x1_off, off = 0;
	size_t words, i;
	bool found = false;

	if (!tosya_symbol_range("lookup_fast", &addr, &size))
		return false;
	if (size > TOSYA_LOOKUP_SCAN_MAX)
		size = TOSYA_LOOKUP_SCAN_MAX;
	size &= ~(unsigned long)(TOSYA_A64_INSN - 1u);
	if (size < 8u * TOSYA_A64_INSN ||
	    !tosya_read((const void *)addr, source, size))
		return false;

	dlookup = tosya_lookup_raw("__d_lookup");
	dlookup_rcu = tosya_lookup_raw("__d_lookup_rcu");
	words = size / TOSYA_A64_INSN;

	alias = 1u;
	x1_off = ~0u;
	for (i = 0; i < words; i++) {
		const u32 insn = source[i];
		const u32 rd = insn & 31u;
		const u32 rn = (insn >> 5) & 31u;

		if ((insn & TOSYA_A64_MOV_X_MASK) == TOSYA_A64_MOV_X) {
			const u32 rm = (insn >> 16) & 31u;

			if (alias & (1u << rm)) {
				alias |= 1u << rd;
				if (rd == 1u)
					x1_off = 0;
			} else {
				alias &= ~(1u << rd);
				if (rd == 1u)
					x1_off = ~0u;
			}
			continue;
		}
		if ((insn & TOSYA_A64_ADD_IMM_MASK) == TOSYA_A64_ADD_IMM &&
		    !(insn & (1u << 22))) {
			const u32 imm = (insn >> 10) & 0xfffu;

			if (alias & (1u << rn)) {
				alias |= 1u << rd;
				if (rd == 1u)
					x1_off = imm;
			} else {
				alias &= ~(1u << rd);
				if (rd == 1u)
					x1_off = ~0u;
			}
			continue;
		}
		if (arm64_is_bl(insn)) {
			const unsigned long pc = addr + i * TOSYA_A64_INSN;
			const unsigned long target = arm64_bl_target(pc, insn);

			if ((target == dlookup || target == dlookup_rcu) &&
			    x1_off != ~0u && x1_off >= 8u && x1_off <= 512u &&
			    !(x1_off & 7u)) {
				off = x1_off;
				found = true;
			}
			continue;
		}
		if (rd != 31u) {
			alias &= ~(1u << rd);
			if (rd == 1u)
				x1_off = ~0u;
		}
	}

	alias = 1u;
	for (i = 0; found && i < words; i++) {
		const u32 insn = source[i];
		const u32 rd = insn & 31u;
		const u32 rn = (insn >> 5) & 31u;

		if ((insn & TOSYA_A64_MOV_X_MASK) == TOSYA_A64_MOV_X) {
			const u32 rm = (insn >> 16) & 31u;

			if (alias & (1u << rm))
				alias |= 1u << rd;
			else
				alias &= ~(1u << rd);
			continue;
		}
		if ((insn & TOSYA_A64_LDR_IMM_MASK) == TOSYA_A64_LDRB_IMM ||
		    (insn & TOSYA_A64_LDR_IMM_MASK) == TOSYA_A64_LDRW_IMM) {
			const u32 imm = (insn >> 10) & 0xfffu;

			if ((alias & (1u << rn)) &&
			    (imm == off + 0x28u || imm == off + 0x29u))
				goto confirmed;
		}
		if (rd != 31u)
			alias &= ~(1u << rd);
	}
	return false;

confirmed:
	*out = off;
	pr_info("tosya: lookup_fast's nd->last is at +%#x (checked against nd->flags)\n",
		off);
	return true;
}

static u32 g_nd_last_off;

noinline __used struct dentry *__nocfi tosya_lookup_fast_slow(
	void *nd, void *a1, void *a2, struct dir_guard *g, u32 app)
{
	tosya_dir_walk_qstr(g, app, (struct qstr *)((u8 *)nd + g_nd_last_off));
	return ((lookup_fast_fn)tosya_hooks_table[HOOK_LOOKUP_FAST].orig)(
		nd, a1, a2);
}

noinline __used void __nocfi tosya_unlock_inode_slow(struct inode *inode)
{
	((inode_fn)tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].orig)(inode);
	tosya_apk_shadow_apply(inode);
}

noinline __used void __nocfi tosya_evict_slow(struct inode *inode)
{
	tosya_apk_shadow_reclaim(inode);
	((inode_fn)tosya_hooks_table[HOOK_EVICT].orig)(inode);
}

int hooks_install(void)
{
	int installed;

	BUILD_BUG_ON(offsetof(struct task_struct, thread_info) != 0);
	BUILD_BUG_ON(offsetof(struct thread_info, flags) != 0);
	BUILD_BUG_ON(sizeof(dev_t) != 4);
	BUILD_BUG_ON(TOSYA_APP_MIN != 10000u || TOSYA_APP_SPAN != 10000u);
	BUILD_BUG_ON(TOSYA_SHADOW_DEV_MAX != 4u);

	if (tosya_patch_init())
		return 0;

	if (!tosya_nd_last_offset(&g_nd_last_off)) {
		pr_warn("tosya: lookup_fast's nameidata layout cannot be confirmed; the walk is not filtered\n");
		tosya_hooks_table[HOOK_LOOKUP_FAST].hook = 0;
	}

	{
		size_t i;

		for (i = 0; i < ARRAY_SIZE(tosya_hooks_table); i++)
			tosya_fast.orig[i] =
				tosya_sym(tosya_hooks_table[i].name);
		smp_wmb();
	}

	installed = tosya_callsite_install_all(tosya_hooks_table,
					       ARRAY_SIZE(tosya_hooks_table));
	if (installed < 0) {
		tosya_status_note(installed);
		return 0;
	}

	if (tosya_hooks_table[HOOK_FIND_USER].patched > 0) {
		tosya_status_add_flags(KAUX_F_FIND_USER);
	} else {
		tosya_status_note(-ENODEV);
		pr_err("tosya: find_user callsite hook did not install\n");
	}

	if (tosya_hooks_table[HOOK_COMMIT_CREDS].patched > 0) {
		tosya_status_add_flags(KAUX_F_COMMIT_CREDS);
	} else {
		tosya_status_note(-ENODEV);
		pr_err("tosya: commit_creds callsite hook did not install\n");
	}

	if (tosya_hooks_table[HOOK_LOOKUP_FAST].patched > 0) {
		tosya_status_add_flags(KAUX_F_LOOKUP_FAST);
	} else {
		pr_warn("tosya: the fast walk is not filtered\n");
	}
	if (tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].patched > 0) {
		tosya_status_add_flags(KAUX_F_UNLOCK_INODE);
	} else {
		pr_warn("tosya: the inode unlock hook is not in place; names are not shadowed\n");
	}
	if (tosya_hooks_table[HOOK_EVICT].patched > 0) {
		tosya_status_add_flags(KAUX_F_EVICT);
	} else {
		pr_warn("tosya: the inode reclaim hook is not in place; records are never given back\n");
	}

	if (tosya_hooks_table[HOOK_FIND_USER].patched == 0 &&
	    tosya_hooks_table[HOOK_COMMIT_CREDS].patched == 0)
		return 0;

	tosya_tag_prime();
	return installed;
}

void hooks_remove(void)
{
	tosya_apk_remove();
}
