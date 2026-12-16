// SPDX-License-Identifier: GPL-2.0
/*
 * hooks.c - unified callsite BL hooks for all kernel interception points.
 *
 * Every kernel hook uses the same mechanism (callsite.c): rewrite direct BL
 * instructions in core kernel text targeting the symbol, leaving the original
 * function body untouched:
 *
 *   find_user         UID existence queries (getpriority/setpriority/ioprio)
 *   commit_creds      identity birth tracking on credential commit
 *   lookup_fast       fast dcache walk masking for hidden data directories
 *   d_lookup          create/unlink/mkdir/O_CREAT dcache lookup interception
 *   d_alloc_parallel       lookup_open/__lookup_slow in-lookup masking
 *   security_inode_rename  cross-directory rename write guard inside vfs_rename
 *   unlock_new_inode       shadow newly instantiated APK/lib and dormant dir inodes
 *   evict             reclaim shadow and directory guard records on inode evict
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uidgid.h>
#include <linux/user.h>
#include <linux/version.h>
#include <linux/wait.h>

#include "tosya.h"
#include "callsite.h"
#include "a64_scan.h"
#include "kaux.h"

extern char g_dir_pool[];
extern unsigned long g_dir_pool_bytes;

enum {
	HOOK_FIND_USER = 0,
	HOOK_COMMIT_CREDS,
	HOOK_LOOKUP_FAST,
	HOOK_D_LOOKUP,
	HOOK_UNLOCK_NEW_INODE,
	HOOK_EVICT,
	HOOK_D_ALLOC_PARALLEL,
	HOOK_SECURITY_RENAME,
	HOOK_COUNT,
};

extern struct user_struct *tosya_find_user_asm(kuid_t uid);
extern int tosya_commit_creds_asm(struct cred *new);
extern struct dentry *tosya_lookup_fast_asm(void *nd, void *a1, void *a2);
extern struct dentry *tosya_d_lookup_rcu_asm(const struct dentry *parent,
					     const struct qstr *name,
					     unsigned int *seqp);
extern struct dentry *tosya_d_lookup_asm(const struct dentry *parent,
					 const struct qstr *name);
extern struct dentry *tosya_d_alloc_parallel_asm(struct dentry *parent,
						 const struct qstr *name,
						 wait_queue_head_t *wq);
extern int tosya_security_rename_asm(struct inode *old_dir,
				     struct dentry *old_dentry,
				     struct inode *new_dir,
				     struct dentry *new_dentry,
				     unsigned int flags);
extern void tosya_unlock_inode_asm(struct inode *inode);
extern void tosya_evict_asm(struct inode *inode);

struct user_struct *tosya_find_user_untagged(kuid_t uid);
struct user_struct *tosya_find_user_ruled(kuid_t uid, u32 app);
int tosya_commit_creds_slow(struct cred *new);
struct dentry *tosya_lookup_fast_slow(void *nd, void *a1, void *a2,
				      struct dir_guard *g, u32 app);
struct dentry *tosya_d_lookup_rcu_slow(const struct dentry *parent,
				       const struct qstr *name,
				       unsigned int *seqp, struct dir_guard *g,
				       u32 app);
struct dentry *tosya_d_lookup_slow(const struct dentry *parent,
				   const struct qstr *name, struct dir_guard *g,
				   u32 app);
struct dentry *tosya_d_alloc_parallel_slow(struct dentry *parent,
					   const struct qstr *name,
					   wait_queue_head_t *wq,
					   struct dir_guard *g, u32 app);
int tosya_security_rename_slow(struct inode *old_dir, struct dentry *old_dentry,
			       struct inode *new_dir, struct dentry *new_dentry,
			       unsigned int flags);
void tosya_unlock_inode_slow(struct inode *inode);
void tosya_evict_slow(struct inode *inode);

static const char *const g_commit_creds_callers[] = {
	"__sys_setuid", "__sys_setreuid", "__sys_setresuid", "__sys_setfsuid",
	NULL,
};

struct tosya_fast tosya_fast __aligned(64);
unsigned long tosya_orig_d_alloc_parallel __aligned(8);
unsigned long tosya_orig_security_rename __aligned(8);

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
	[HOOK_D_LOOKUP] = {
		.name = "d_lookup",
		.hook = (unsigned long)tosya_d_lookup_asm,
	},
	[HOOK_UNLOCK_NEW_INODE] = {
		.name = "unlock_new_inode",
		.hook = (unsigned long)tosya_unlock_inode_asm,
	},
	[HOOK_EVICT] = {
		.name = "evict",
		.hook = (unsigned long)tosya_evict_asm,
	},
	[HOOK_D_ALLOC_PARALLEL] = {
		.name = "d_alloc_parallel",
		.hook = (unsigned long)tosya_d_alloc_parallel_asm,
	},
	[HOOK_SECURITY_RENAME] = {
		.name = "security_inode_rename",
		.hook = (unsigned long)tosya_security_rename_asm,
	},
};

typedef struct user_struct *(*find_user_fn)(kuid_t);
typedef int (*commit_creds_fn)(struct cred *);
typedef struct dentry *(*lookup_fast_fn)(void *, void *, void *);
typedef struct dentry *(*d_lookup_rcu_fn)(const struct dentry *,
					  const struct qstr *, unsigned int *);
typedef struct dentry *(*d_lookup_fn)(const struct dentry *,
				      const struct qstr *);
typedef struct dentry *(*d_alloc_parallel_fn)(struct dentry *,
					      const struct qstr *,
					      wait_queue_head_t *);
typedef int (*security_rename_fn)(struct inode *, struct dentry *,
				  struct inode *, struct dentry *,
				  unsigned int);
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

#define TOSYA_LOOKUP_SCAN_MAX 2048u

static bool tosya_nd_layout_scan(u32 *dentry_off, u32 *last_off, u32 *flags_off)
{
	u32 *source;
	struct tosya_nd_layout layout;
	unsigned long addr, size, dlookup, dlookup_rcu;
	size_t words;
	bool ok;

	if (!tosya_symbol_range("lookup_fast", &addr, &size))
		return false;
	if (size > TOSYA_LOOKUP_SCAN_MAX)
		size = TOSYA_LOOKUP_SCAN_MAX;
	size &= ~(unsigned long)(sizeof(u32) - 1u);
	if (size < 8u * sizeof(u32))
		return false;
	source = kmalloc(size, GFP_KERNEL);
	if (source == NULL)
		return false;
	if (!tosya_read((const void *)addr, source, size)) {
		kfree(source);
		return false;
	}

	dlookup = tosya_lookup_raw("__d_lookup");
	dlookup_rcu = tosya_lookup_raw("__d_lookup_rcu");
	words = size / sizeof(u32);
	ok = tosya_a64_scan_lookup_fast(source, words, addr, dlookup,
					dlookup_rcu, &layout);
	kfree(source);
	if (!ok)
		return false;

	*dentry_off = layout.dentry_off;
	*last_off = layout.last_off;
	*flags_off = layout.flags_off;
	pr_info("tosya: lookup_fast nd->path.dentry +%#x nd->last +%#x flags +%#x\n",
		layout.dentry_off, layout.last_off, layout.flags_off);
	return true;
}

static u32 g_nd_dentry_off;
static u32 g_nd_last_off;
static u32 g_nd_flags_off;

noinline __used struct dentry *__nocfi tosya_lookup_fast_slow(
	void *nd, void *a1, void *a2, struct dir_guard *g, u32 app)
{
	return tosya_dir_lookup_fast(
		nd, a1, a2, g, app, g_nd_dentry_off, g_nd_last_off,
		g_nd_flags_off,
		(lookup_fast_fn)tosya_hooks_table[HOOK_LOOKUP_FAST].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_lookup_rcu_slow(const struct dentry *parent, const struct qstr *name,
			unsigned int *seqp, struct dir_guard *g, u32 app)
{
	return tosya_dir_d_lookup_rcu(
		parent, name, seqp, g, app,
		(d_lookup_rcu_fn)tosya_hooks_table[HOOK_LOOKUP_FAST].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_lookup_slow(const struct dentry *parent, const struct qstr *name,
		    struct dir_guard *g, u32 app)
{
	return tosya_dir_d_lookup(
		parent, name, g, app,
		(d_lookup_fn)tosya_hooks_table[HOOK_D_LOOKUP].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_alloc_parallel_slow(struct dentry *parent, const struct qstr *name,
			    wait_queue_head_t *wq, struct dir_guard *g, u32 app)
{
	return tosya_dir_d_alloc_parallel(
		parent, name, wq, g, app,
		(d_alloc_parallel_fn)tosya_hooks_table[HOOK_D_ALLOC_PARALLEL]
			.orig);
}

noinline __used int __nocfi tosya_security_rename_slow(
	struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	struct dentry *new_dentry, unsigned int flags)
{
	if (tosya_dir_rename_forbidden(old_dentry, new_dentry))
		return -EACCES;
	return ((security_rename_fn)tosya_hooks_table[HOOK_SECURITY_RENAME]
			.orig)(old_dir, old_dentry, new_dir, new_dentry, flags);
}

bool tosya_lookup_fast_partial(void)
{
	return READ_ONCE(tosya_hooks_table[HOOK_LOOKUP_FAST].patched) < 2u;
}

noinline __used void __nocfi tosya_unlock_inode_slow(struct inode *inode)
{
	const bool is_dir = inode != NULL && S_ISDIR(inode->i_mode);

	if (is_dir)
		tosya_dir_rebind_inode(inode);
	((inode_fn)tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].orig)(inode);
	if (!is_dir)
		tosya_apk_shadow_apply(inode);
}

noinline __used void __nocfi tosya_evict_slow(struct inode *inode)
{
	tosya_dir_evict_inode(inode);
	tosya_apk_shadow_reclaim(inode);
	((inode_fn)tosya_hooks_table[HOOK_EVICT].orig)(inode);
}

typedef void (*tosya_for_each_tp_fn)(void (*)(struct tracepoint *, void *),
				     void *);
typedef int (*tosya_tp_probe_fn)(struct tracepoint *, void *, void *);

static struct tracepoint *g_evict_tp;
static bool g_evict_tp_registered;
static bool g_evict_tp_pinned;
static unsigned long g_tp_unreg_addr;

static void tosya_evict_trace(void *data, struct inode *inode)
{
	(void)data;
	if (inode == NULL)
		return;
	tosya_dir_evict_inode(inode);
	tosya_apk_shadow_reclaim(inode);
}

static void tosya_find_evict_tp(struct tracepoint *tp, void *data)
{
	struct tracepoint **res = data;

	if (tp != NULL && tp->name != NULL &&
	    strcmp(tp->name, "android_vh_evict") == 0)
		*res = tp;
}

static noinline void __nocfi
tosya_call_for_each_tp(unsigned long fn_addr,
		       void (*cb)(struct tracepoint *, void *), void *data)
{
	((tosya_for_each_tp_fn)fn_addr)(cb, data);
}

static noinline int __nocfi tosya_call_tp_probe(unsigned long fn_addr,
						struct tracepoint *tp,
						void *probe, void *data)
{
	return ((tosya_tp_probe_fn)fn_addr)(tp, probe, data);
}

static const char *const g_d_lookup_probes[] = {
	"lookup_one_qstr_excl", "__lookup_hash", "lookup_open",
	"path_openat",		"lookup_dcache", NULL,
};

static const char *const g_d_lookup_direct_callers[] = {
	"lookup_one_qstr_excl",
	"__lookup_hash",
	"lookup_open",
	"lookup_dcache",
	NULL,
};

static const char *const g_d_lookup_self[] = {
	"d_lookup",
	NULL,
};

static const char *const g_lookup_fast_callers[] = {
	"walk_component",    "path_lookupat",  "path_openat",
	"open_last_lookups", "link_path_walk", NULL,
};

static const char *const g_evict_iput_probes[] = {
	"iput",
	"iput_final",
	NULL,
};

static bool tosya_probe_has_bl(const char *sym, unsigned long target, u32 *buf)
{
	unsigned long addr = 0, size = 0;

	if (!tosya_symbol_range(sym, &addr, &size))
		return false;
	if (size > 32768ul)
		size = 32768ul;
	size &= ~(unsigned long)(sizeof(u32) - 1u);
	if (size < sizeof(u32) || !tosya_read((const void *)addr, buf, size))
		return false;
	return tosya_callsite_scan(buf, addr, size / sizeof(u32), target, NULL,
				   0) > 0;
}

static bool tosya_has_bl_to(const char *callee, const char *const *probes)
{
	const unsigned long target = tosya_lookup_raw(callee);
	const char *const *p;
	u32 *buf;
	bool found = false;

	if (target == 0ul)
		return false;
	buf = kmalloc(32768u, GFP_KERNEL);
	if (buf == NULL)
		return true;
	for (p = probes; *p != NULL; p++) {
		char cold[128];
		int n;

		if (tosya_probe_has_bl(*p, target, buf)) {
			found = true;
			break;
		}
		if (strstr(*p, ".cold") != NULL)
			continue;
		n = snprintf(cold, sizeof(cold), "%s.cold", *p);
		if (n > 0 && (size_t)n < sizeof(cold) &&
		    tosya_probe_has_bl(cold, target, buf)) {
			found = true;
			break;
		}
	}
	kfree(buf);
	return found;
}

int hooks_install(void)
{
	bool lookup_fast_inlined;
	bool evict_ok = false;
	int installed;

	BUILD_BUG_ON(offsetof(struct task_struct, thread_info) != 0);
	BUILD_BUG_ON(offsetof(struct thread_info, flags) != 0);
	BUILD_BUG_ON(sizeof(dev_t) != 4);
	BUILD_BUG_ON(sizeof(kuid_t) != 4);
	BUILD_BUG_ON(sizeof(struct tosya_fast) != 64);
	BUILD_BUG_ON(TOSYA_APP_MIN != 10000u || TOSYA_APP_SPAN != 10000u);
	BUILD_BUG_ON(TOSYA_SHADOW_DEV_MAX != 4u);

	if (tosya_patch_init())
		return 0;

	tosya_dir_resolve_syms();

	lookup_fast_inlined =
		tosya_has_bl_to("__d_lookup_rcu", g_lookup_fast_callers) ||
		!tosya_nd_layout_scan(&g_nd_dentry_off, &g_nd_last_off,
				      &g_nd_flags_off) ||
		!tosya_has_bl_to("lookup_fast", g_lookup_fast_callers);

	if (!lookup_fast_inlined) {
		WRITE_ONCE(tosya_fast.nd_dentry_off, g_nd_dentry_off);
	} else if (tosya_lookup_raw("__d_lookup_rcu") != 0ul) {
		tosya_hooks_table[HOOK_LOOKUP_FAST].name = "__d_lookup_rcu";
		tosya_hooks_table[HOOK_LOOKUP_FAST].hook =
			(unsigned long)tosya_d_lookup_rcu_asm;
		pr_info("tosya: lookup_fast inlined; using __d_lookup_rcu callsite hook\n");
	} else {
		pr_warn("tosya: lookup_fast's nameidata layout cannot be confirmed; the walk is not filtered\n");
		tosya_hooks_table[HOOK_LOOKUP_FAST].hook = 0;
	}

	if (tosya_lookup_raw("__d_lookup") != 0ul &&
	    (!tosya_has_bl_to("d_lookup", g_d_lookup_probes) ||
	     ((lookup_fast_inlined ||
	       tosya_has_bl_to("__d_lookup", g_d_lookup_direct_callers)) &&
	      tosya_has_bl_to("__d_lookup", g_d_lookup_self)))) {
		tosya_hooks_table[HOOK_D_LOOKUP].name = "__d_lookup";
		pr_info("tosya: d_lookup/lookup_fast inlined; using __d_lookup callsite hook\n");
	}

	if (tosya_lookup_raw("evict") != 0ul &&
	    !tosya_has_bl_to("evict", g_evict_iput_probes)) {
		tosya_hooks_table[HOOK_EVICT].hook = 0ul;
		pr_info("tosya: evict inlined into iput; deferring to android_vh_evict\n");
	}

	{
		size_t i;

		for (i = 0; i < ARRAY_SIZE(tosya_hooks_table); i++) {
			const unsigned long sym =
				tosya_lookup_raw(tosya_hooks_table[i].name);

			if (i < ARRAY_SIZE(tosya_fast.orig))
				tosya_fast.orig[i] = sym;
			else if (i == HOOK_D_ALLOC_PARALLEL)
				tosya_orig_d_alloc_parallel = sym;
			else if (i == HOOK_SECURITY_RENAME)
				tosya_orig_security_rename = sym;
			if (sym == 0ul)
				tosya_hooks_table[i].hook = 0ul;
		}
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
	if (tosya_hooks_table[HOOK_D_LOOKUP].patched > 0 &&
	    tosya_hooks_table[HOOK_D_ALLOC_PARALLEL].patched > 0 &&
	    tosya_hooks_table[HOOK_SECURITY_RENAME].patched > 0) {
		tosya_status_add_flags(KAUX_F_D_LOOKUP);
	} else {
		if (tosya_hooks_table[HOOK_D_LOOKUP].patched == 0)
			pr_warn("tosya: d_lookup callsite hook did not install\n");
		if (tosya_hooks_table[HOOK_D_ALLOC_PARALLEL].patched == 0)
			pr_warn("tosya: d_alloc_parallel callsite hook did not install\n");
		if (tosya_hooks_table[HOOK_SECURITY_RENAME].patched == 0)
			pr_warn("tosya: security_inode_rename callsite hook did not install\n");
	}

	if (tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].patched > 0) {
		tosya_status_add_flags(KAUX_F_UNLOCK_INODE);
	} else {
		pr_warn("tosya: the inode unlock hook is not in place; names are not shadowed\n");
	}
	if (tosya_hooks_table[HOOK_EVICT].patched > 0) {
		evict_ok = true;
		tosya_status_add_flags(KAUX_F_EVICT);
	} else {
		const unsigned long direct_tp =
			tosya_lookup_raw("__tracepoint_android_vh_evict");
		const unsigned long each_tp =
			tosya_sym("for_each_kernel_tracepoint");
		const unsigned long reg_tp =
			tosya_sym("tracepoint_probe_register");

		g_tp_unreg_addr = tosya_sym("tracepoint_probe_unregister");
		if (direct_tp != 0ul)
			g_evict_tp = (struct tracepoint *)direct_tp;
		else if (each_tp != 0ul)
			tosya_call_for_each_tp(each_tp, tosya_find_evict_tp,
					       &g_evict_tp);
		if (g_evict_tp != NULL && reg_tp != 0ul &&
		    g_tp_unreg_addr != 0ul && try_module_get(THIS_MODULE)) {
			if (tosya_call_tp_probe(reg_tp, g_evict_tp,
						(void *)tosya_evict_trace,
						NULL) == 0) {
				g_evict_tp_pinned = true;
				g_evict_tp_registered = true;
				evict_ok = true;
				installed++;
				tosya_status_add_flags(KAUX_F_EVICT);
				pr_info("tosya: evict fallback attached via android_vh_evict\n");
			} else {
				module_put(THIS_MODULE);
			}
		}
		if (!evict_ok)
			pr_warn("tosya: the inode reclaim hook is not in place; directory guards disabled\n");
	}
	tosya_dir_set_evict_ready(evict_ok);

	if (tosya_hooks_table[HOOK_FIND_USER].patched == 0 &&
	    tosya_hooks_table[HOOK_COMMIT_CREDS].patched == 0)
		return 0;

	tosya_tag_prime();
	return installed;
}

void hooks_remove(void)
{
	tosya_dir_set_evict_ready(false);
	if (g_evict_tp_registered && g_evict_tp != NULL) {
		if (g_tp_unreg_addr != 0ul)
			(void)tosya_call_tp_probe(g_tp_unreg_addr, g_evict_tp,
						  (void *)tosya_evict_trace,
						  NULL);
		synchronize_rcu();
		g_evict_tp_registered = false;
		g_evict_tp = NULL;
		if (g_evict_tp_pinned) {
			g_evict_tp_pinned = false;
			module_put(THIS_MODULE);
		}
	}
	tosya_apk_remove();
}
