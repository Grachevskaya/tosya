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

extern struct inode_operations g_dir_iop[TOSYA_DIR_MAX];
extern u32 g_dir_fs;

enum {
	HOOK_FIND_USER = 0,
	HOOK_COMMIT_CREDS,
	HOOK_LOOKUP_FAST,
	HOOK_UNLOCK_NEW_INODE,
	HOOK_EVICT,
	HOOK_COUNT,
};

static struct user_struct *tosya_find_user_hook(kuid_t uid);
static int tosya_commit_creds_hook(struct cred *new);
static struct dentry *tosya_lookup_fast_hook(void *nd, void *a1, void *a2);
static void tosya_unlock_inode_hook(struct inode *inode);
static void tosya_evict_hook(struct inode *inode);

static const char *const g_commit_creds_callers[] = {
	"__sys_setuid", "__sys_setreuid", "__sys_setresuid", "__sys_setfsuid",
	NULL,
};

static struct tosya_callsite_hook g_hooks[HOOK_COUNT] = {
	[HOOK_FIND_USER] = {
		.name = "find_user",
		.hook = (unsigned long)tosya_find_user_hook,
	},
	[HOOK_COMMIT_CREDS] = {
		.name = "commit_creds",
		.callers = g_commit_creds_callers,
		.hook = (unsigned long)tosya_commit_creds_hook,
	},
	[HOOK_LOOKUP_FAST] = {
		.name = "lookup_fast",
		.hook = (unsigned long)tosya_lookup_fast_hook,
	},
	[HOOK_UNLOCK_NEW_INODE] = {
		.name = "unlock_new_inode",
		.hook = (unsigned long)tosya_unlock_inode_hook,
	},
	[HOOK_EVICT] = {
		.name = "evict",
		.hook = (unsigned long)tosya_evict_hook,
	},
};

typedef struct user_struct *(*find_user_fn)(kuid_t);
typedef int (*commit_creds_fn)(struct cred *);
typedef struct dentry *(*lookup_fast_fn)(void *, void *, void *);
typedef void (*inode_fn)(struct inode *);

__attribute__((hot)) static noinline struct user_struct *__nocfi
tosya_find_user_hook(kuid_t uid)
{
	const u32 replacement = policy_query((u32)__kuid_val(uid));
	const u32 query =
		(u32)tosya_select(replacement, __kuid_val(uid), replacement);
	struct user_struct *real =
		((find_user_fn)g_hooks[HOOK_FIND_USER].orig)(KUIDT_INIT(query));
	struct user_struct *drop =
		(struct user_struct *)(unsigned long)tosya_select(
			(unsigned long)real, 0, replacement);

	if (unlikely(drop)) {
		free_uid(drop);
		return NULL;
	}
	return real;
}

__attribute__((hot)) static noinline int __nocfi
tosya_commit_creds_hook(struct cred *new)
{
	u32 before, after;
	bool interesting;
	int ret;

	if (likely(tosya_tag_app() != 0))
		return ((commit_creds_fn)g_hooks[HOOK_COMMIT_CREDS].orig)(new);
	before = (u32)__kuid_val(current_fsuid());
	after = (u32)__kuid_val(new->fsuid);
	interesting = before == 0 || (before % 100000u) >= TOSYA_APP_MIN;
	ret = ((commit_creds_fn)g_hooks[HOOK_COMMIT_CREDS].orig)(new);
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

static noinline void tosya_lookup_fast_guarded(void *nd, struct dentry *parent)
{
	struct qstr *last = (struct qstr *)((u8 *)nd + g_nd_last_off);
	const u8 *mask_bytes = last->name;
	u32 mask_hash = last->hash;
	bool hit;

	hit = tosya_dir_walk_last(parent, last, &mask_bytes, &mask_hash);
	last->name = hit ? mask_bytes : last->name;
	last->hash = hit ? mask_hash : last->hash;
}

__attribute__((hot)) static noinline struct dentry *__nocfi
tosya_lookup_fast_hook(void *nd, void *a1, void *a2)
{
	struct dentry *parent = *(struct dentry **)((u8 *)nd + 8);
	struct inode *dir = d_backing_inode(parent);
	const struct inode_operations *iop = dir ? READ_ONCE(dir->i_op) : NULL;

	if (unlikely(iop >= &g_dir_iop[0] &&
		     iop < &g_dir_iop[READ_ONCE(g_dir_fs)]))
		tosya_lookup_fast_guarded(nd, parent);
	return ((lookup_fast_fn)g_hooks[HOOK_LOOKUP_FAST].orig)(nd, a1, a2);
}

__attribute__((hot)) static noinline void __nocfi
tosya_unlock_inode_hook(struct inode *inode)
{
	((inode_fn)g_hooks[HOOK_UNLOCK_NEW_INODE].orig)(inode);
	if (unlikely(S_ISREG(inode->i_mode) && READ_ONCE(g_shadow_n) != 0))
		tosya_apk_shadow_apply(inode);
}

__attribute__((hot)) static noinline void __nocfi
tosya_evict_hook(struct inode *inode)
{
	const struct file_operations *op = READ_ONCE(inode->i_fop);

	if (unlikely(op != NULL && op->open == tosya_shadow_open))
		tosya_apk_shadow_reclaim(inode);
	((inode_fn)g_hooks[HOOK_EVICT].orig)(inode);
}

int hooks_install(void)
{
	int installed;

	if (tosya_patch_init())
		return 0;

	if (!tosya_nd_last_offset(&g_nd_last_off)) {
		pr_warn("tosya: lookup_fast's nameidata layout cannot be confirmed; the walk is not filtered\n");
		g_hooks[HOOK_LOOKUP_FAST].hook = 0;
	}

	installed = tosya_callsite_install_all(g_hooks, ARRAY_SIZE(g_hooks));
	if (installed < 0) {
		tosya_status_note(installed);
		return 0;
	}

	if (g_hooks[HOOK_FIND_USER].patched > 0) {
		tosya_status_set_uid_tier("callsite find_user");
	} else {
		tosya_status_set_uid_tier(NULL);
		tosya_status_note(-ENODEV);
		pr_err("tosya: find_user callsite hook did not install\n");
	}

	if (g_hooks[HOOK_COMMIT_CREDS].patched > 0) {
		tosya_status_set_setuid_tier("callsite commit_creds");
	} else {
		tosya_status_set_setuid_tier(NULL);
		tosya_status_note(-ENODEV);
		pr_err("tosya: commit_creds callsite hook did not install\n");
	}

	if (g_hooks[HOOK_LOOKUP_FAST].patched == 0)
		pr_warn("tosya: the fast walk is not filtered\n");
	if (g_hooks[HOOK_UNLOCK_NEW_INODE].patched == 0)
		pr_warn("tosya: the inode unlock hook is not in place; names are not shadowed\n");
	if (g_hooks[HOOK_EVICT].patched == 0)
		pr_warn("tosya: the inode reclaim hook is not in place; records are never given back\n");

	if (g_hooks[HOOK_FIND_USER].patched == 0 &&
	    g_hooks[HOOK_COMMIT_CREDS].patched == 0)
		return 0;

	tosya_tag_prime();
	return installed;
}

void hooks_remove(void)
{
	tosya_apk_remove();
}
