// SPDX-License-Identifier: GPL-2.0
/*
 * dir_guard.c - VFS i_op guards, RCU stack-buffered lookup_fast/d_lookup handlers,
 * no-pin parent lifecycle (evict / unlock_new_inode), and staging/publication.
 */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "tosya.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
struct dir_names __rcu *g_dir_names;
u64 g_dir_callers[(TOSYA_APP_SPAN + 63u) / 64u];

/*
 * Per-parent guard pool: each entry embeds its own inode_operations copy at
 * offset 0 so lookup_fast() and d_lookup() identify protected parents in one
 * range check without acquiring locks or hash tables. Guards hold no long-term
 * igrab/dget references and reclaim/rebind automatically via evict/unlock_new_inode.
 */
struct dir_guard g_dir_pool[TOSYA_DIR_MAX];
unsigned long g_dir_pool_bytes;
u32 g_dir_pool_hwm;
u32 g_dir_live_count;
u32 g_dir_dormant_n;
bool g_dir_pinned;
static DEFINE_SPINLOCK(g_dir_pool_lock);
DEFINE_MUTEX(g_dir_lock);
DECLARE_RWSEM(g_dir_sem);
static u64 g_mask_next_gen = 2ull;

u32 *g_uid_pairs;
u32 g_uid_pairs_n;

struct dir_stage *g_dir_stage;
u32 g_dir_stage_n, g_dir_stage_cap;
u8 *g_dir_stage_names;
u32 g_dir_stage_names_n, g_dir_stage_names_cap;

u32 g_dir_stage_stream_n;
u32 g_dir_stage_stream_names_n;
bool g_dir_stage_published;

#ifdef __KERNEL__
struct dir_mask_retire_batch {
	struct dir_mask_retire_batch *next;
	u8 **ptrs;
	u32 n;
};

static DEFINE_SPINLOCK(g_dir_retire_lock);
static struct dir_mask_retire_batch *g_dir_retire_head;
static bool g_dir_exiting;
static bool g_dir_evict_ready;

typedef int (*dir_finish_no_open_fn)(struct file *, struct dentry *);
typedef struct dentry *(*dir_d_find_alias_fn)(struct inode *);
typedef void (*dir_d_drop_fn)(struct dentry *);
typedef struct dentry *(*dir_d_hash_and_lookup_fn)(struct dentry *,
						   struct qstr *);

static dir_finish_no_open_fn g_finish_no_open;
static dir_d_find_alias_fn g_d_find_alias;
static dir_d_drop_fn g_d_drop;
static dir_d_hash_and_lookup_fn g_d_hash_and_lookup;

static void dir_rebuild_workfn(struct work_struct *work);
static DECLARE_WORK(g_dir_rebuild_work, dir_rebuild_workfn);

static void dir_mask_reap_workfn(struct work_struct *work);
static DECLARE_WORK(g_dir_mask_reap_work, dir_mask_reap_workfn);
#endif

static inline struct dir_guard *dir_guard_of(struct inode *dir)
{
	const struct inode_operations *iop;
	unsigned long off;

	if (dir == NULL)
		return NULL;
	iop = READ_ONCE(dir->i_op);
	off = (unsigned long)iop - (unsigned long)g_dir_pool;
	if (off >= READ_ONCE(g_dir_pool_bytes))
		return NULL;
	return (struct dir_guard *)iop;
}

static inline void dir_schedule_rebuild(struct dir_guard *g,
					const struct dentry *parent)
{
	if (parent == NULL)
		return;
	if (READ_ONCE(g->pending_salt) != (unsigned long)parent) {
		WRITE_ONCE(g->pending_salt, (unsigned long)parent);
#ifdef __KERNEL__
		if (!READ_ONCE(g_dir_exiting))
			schedule_work(&g_dir_rebuild_work);
#endif
	}
}

static const struct dir_ent *dir_names_find_pair(const struct dir_names *set,
						 u32 app, u64 hash,
						 const u8 *name, u32 len)
{
	const u32 mask = (1u << set->pair_bits) - 1u;
	u32 pos = dir_pair_hash(app, hash, len) & mask;
	u32 probe;

	for (probe = 0u; probe <= mask; probe++) {
		const u32 slot = set->pair[pos];
		const struct dir_ent *e;

		if (slot == 0u)
			return NULL;
		if (DIR_PAIR_APP(slot) == app) {
			const u32 idx = DIR_PAIR_ENT(slot) - 1u;

			if (idx < set->nent) {
				e = &set->ent[idx];
				if (e->hash == hash && e->len == len &&
				    memcmp(set->arena + e->name_off, name,
					   len) == 0)
					return e;
			}
		}
		pos = (pos + 1u) & mask;
	}
	return NULL;
}

/*
 * Exact fallback when @g has no per-parent index yet (fresh dormant rebind) or
 * when its dentry salt has drifted after dentry reclaim/remount.
 */
static noinline bool dir_walk_fallback(struct dir_guard *g,
				       const struct dentry *parent, u32 app,
				       const struct qstr *last,
				       const u8 **mask_bytes, u32 *mask_hash)
{
	const struct dir_names *set = rcu_dereference(g_dir_names);
	const struct dir_ent *e = NULL;
	u64 h;

	if (set == NULL || parent == NULL || last == NULL || last->len == 0u ||
	    last->len > TOSYA_NAME_MAX)
		return false;

	dir_schedule_rebuild(g, parent);
	if (set->nent == 0u)
		return false;

	h = dir_hash(last->name, last->len);
	if (app < TOSYA_APP_SPAN)
		e = dir_names_find_pair(set, app, h, last->name, last->len);
	if (e == NULL)
		e = dir_names_find_pair(set, TOSYA_APP_SPAN, h, last->name,
					last->len);
	if (e == NULL || e->mask_ptr == NULL)
		return false;

	*mask_bytes = e->mask_ptr;
	*mask_hash = dir_vfs_hash(parent, e->mask_ptr, last->len);
	if (unlikely(READ_ONCE(g_mask_handed) == 0u))
		WRITE_ONCE(g_mask_handed, 1u);
	return true;
}

static __attribute__((always_inline)) inline bool
dir_walk_guarded(struct dir_guard *g, const struct dentry *parent, u32 app,
		 const struct qstr *last, const u8 **mask_bytes, u32 *mask_hash)
{
	const struct dir_index *ix;
	u16 grp;
	u32 hit;

	ix = rcu_dereference(g->idx);
	if (unlikely(ix == NULL || ix->salt != (unsigned long)parent))
		return dir_walk_fallback(g, parent, app, last, mask_bytes,
					 mask_hash);
	if (likely(ix->ngroups == 1u)) {
		if (ix->wild_group == DIR_GROUP_NONE &&
		    (app >= TOSYA_APP_SPAN ||
		     !((READ_ONCE(ix->caller_bm[app >> 6]) >> (app & 63u)) &
		       1ull)))
			return false;
		grp = 0u;
	} else {
		grp = (app < TOSYA_APP_SPAN) ? ix->group[app] : ix->wild_group;
		if (grp == DIR_GROUP_NONE)
			return false;
	}
	{
		const u64 head8 = dir_head8(last->name, last->len);
		const u64 tail8 = last->len > 8u ?
					  dir_tail8(last->name, last->len) :
					  head8;
		const u64 mid = dir_mid_fold(last->name, last->len,
					     ix->key0 ^ ix->key1);

		hit = dir_index_lookup_mask(ix, grp, last->hash, last->len,
					    head8, tail8, mid, last->name,
					    last->hash, mask_bytes, mask_hash);
	}
	if (unlikely(READ_ONCE(g_mask_handed) == 0u) && hit)
		WRITE_ONCE(g_mask_handed, 1u);
	return hit != 0u;
}

#ifndef __KERNEL__
/*
 * Host/direct walk entrypoint: resolves caller identity and probes @parent.
 */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash)
{
	const u32 app = dir_caller_app();
	struct dir_guard *g;
	bool hit;

	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	g = dir_guard_of(d_backing_inode(parent));
	hit = g != NULL &&
	      dir_walk_guarded(g, parent, app, last, mask_bytes, mask_hash);
	rcu_read_unlock();
	return hit;
}
#endif

/*
 * Return true if creating/modifying @name inside @dir/@parent must be blocked
 * (any syntactic mask name, or any name currently hidden from the caller).
 */
static bool tosya_dir_write_forbidden(struct inode *dir,
				      const struct dentry *parent,
				      const struct qstr *name)
{
	struct dir_guard *g;
	const u8 *mask_bytes;
	u32 app, mask_hash;
	bool hit = false;

	if (name == NULL || name->len == 0u)
		return false;
	g = dir_guard_of(dir);
	if (g == NULL)
		return false;
	if (dir_name_is_mask_syntax(name->name, name->len))
		return true;
	app = dir_caller_app();
	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	mask_bytes = name->name;
	mask_hash = name->hash;
	if (parent != NULL)
		hit = dir_walk_guarded(g, parent, app, name, &mask_bytes,
				       &mask_hash);
	rcu_read_unlock();
	return hit;
}

static bool tosya_dir_dentry_write_forbidden(const struct dentry *dentry)
{
	const struct dentry *parent;

	if (dentry == NULL)
		return false;
	parent = READ_ONCE(dentry->d_parent);
	if (parent == NULL)
		return false;
	return tosya_dir_write_forbidden(d_backing_inode(parent), parent,
					 &dentry->d_name);
}

bool tosya_dir_rename_forbidden(struct dentry *old_dentry,
				struct dentry *new_dentry)
{
	return tosya_dir_dentry_write_forbidden(old_dentry) ||
	       tosya_dir_dentry_write_forbidden(new_dentry);
}

#ifdef __KERNEL__
static noinline struct dentry *
tosya_dir_materialize_mask_locked(struct dentry *parent, struct inode *dir,
				  const struct inode_operations *orig,
				  const struct qstr *masked, unsigned int flags)
{
	DECLARE_WAIT_QUEUE_HEAD_ONSTACK(wq);
	struct dentry *d, *res;

	if (orig == NULL || orig->lookup == NULL || parent == NULL ||
	    dir == NULL)
		return NULL;
	if (unlikely(IS_DEADDIR(dir)))
		return ERR_PTR(-ENOENT);
	d = d_alloc_parallel(parent, masked, &wq);
	if (!IS_ERR(d) && d_in_lookup(d)) {
		res = orig->lookup(dir, d, flags);
		d_lookup_done(d);
		if (res != NULL) {
			dput(d);
			d = res;
		}
	}
	return d;
}
#endif

/*
 * Fallback i_op->lookup guard: catches callers that bypassed lookup_fast/d_lookup
 * (e.g. kernfs d_revalidate returning 0 on negative, create/mkdir/unlink cold path,
 * or partial LTO inlining). Materializes negative dentry(M) under caller's i_rwsem
 * so subsequent probes hit dcache identically to an absent entry.
 */
static struct dentry *tosya_iop_lookup(struct inode *dir, struct dentry *dentry,
				       unsigned int flags)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;
	const u32 app = dir_caller_app();

	if (g == NULL)
		return ERR_PTR(-ENOENT);
	orig = READ_ONCE(g->orig);
	if (app != POLICY_ID_NONE && dentry != NULL) {
#ifdef __KERNEL__
		u8 mask_buf[TOSYA_NAME_MAX + 1];
		bool can_buf = false;
#endif
		const u8 *mask_bytes = dentry->d_name.name;
		u32 mask_hash = dentry->d_name.hash;
		bool hit;

		rcu_read_lock();
		hit = dir_walk_guarded(g, dentry->d_parent, app,
				       &dentry->d_name, &mask_bytes,
				       &mask_hash);
#ifdef __KERNEL__
		if (hit && mask_bytes != NULL &&
		    dentry->d_name.len <= TOSYA_NAME_MAX) {
			memcpy(mask_buf, mask_bytes, dentry->d_name.len);
			mask_buf[dentry->d_name.len] = '\0';
			can_buf = true;
		}
#endif
		rcu_read_unlock();
		if (hit) {
#ifdef __KERNEL__
			if (likely(can_buf) && orig != NULL &&
			    orig->lookup != NULL && dentry->d_parent != NULL &&
			    !in_atomic() && !irqs_disabled()) {
				struct qstr masked = dentry->d_name;
				struct dentry *md;

				masked.name = mask_buf;
				masked.hash = mask_hash;
				md = tosya_dir_materialize_mask_locked(
					dentry->d_parent, dir, orig, &masked,
					flags);
				if (md != NULL)
					return md;
			}
#endif
			/* Leave negative and unhashed so unrestricted callers never inherit it. */
			dentry->d_inode = NULL;
			return NULL;
		}
	}
	if (orig == NULL || orig->lookup == NULL)
		return ERR_PTR(-EOPNOTSUPP);
	return orig->lookup(dir, dentry, flags);
}

#ifdef __KERNEL__
void tosya_dir_set_evict_ready(bool ready)
{
	WRITE_ONCE(g_dir_evict_ready, ready);
}

void tosya_dir_resolve_syms(void)
{
	WRITE_ONCE(g_finish_no_open,
		   (dir_finish_no_open_fn)tosya_sym("finish_no_open"));
	WRITE_ONCE(g_d_find_alias,
		   (dir_d_find_alias_fn)tosya_sym("d_find_alias"));
	WRITE_ONCE(g_d_drop, (dir_d_drop_fn)tosya_sym("d_drop"));
	WRITE_ONCE(g_d_hash_and_lookup,
		   (dir_d_hash_and_lookup_fn)tosya_sym("d_hash_and_lookup"));
}

static noinline struct dentry *
tosya_dir_materialize_mask(struct dentry *parent, struct inode *dir,
			   struct dir_guard *g, const struct qstr *masked)
{
	const struct inode_operations *orig = READ_ONCE(g->orig);
	struct dentry *d;

	if (orig == NULL || orig->lookup == NULL || parent == NULL ||
	    dir == NULL)
		return NULL;
	inode_lock_shared(dir);
	d = tosya_dir_materialize_mask_locked(parent, dir, orig, masked, 0u);
	inode_unlock_shared(dir);
	return d;
}

/*
 * Guarded lookup_fast() slow path: copies mask bytes into a stack buffer under
 * RCU so no pool pointer outlives RCU, runs original lookup_fast(), materializes
 * negative dentry(M) on cold REF-walk miss, and restores nd->last before return.
 */
noinline struct dentry *__nocfi
tosya_dir_lookup_fast(void *nd, void *a1, void *a2, struct dir_guard *g,
		      u32 app, u32 dentry_off, u32 last_off, u32 flags_off,
		      struct dentry *(*orig_fn)(void *, void *, void *))
{
	struct qstr *last = (struct qstr *)((u8 *)nd + last_off);
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct dentry *parent;
	struct dentry *d;
	const u8 *orig_name;
	u32 orig_hash;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool hit, can_buf;

	rcu_read_lock();
	parent = READ_ONCE(*(struct dentry **)((u8 *)nd + dentry_off));
	orig_name = last->name;
	orig_hash = last->hash;
	mask_bytes = orig_name;
	mask_hash = orig_hash;
	hit = parent != NULL &&
	      dir_walk_guarded(g, parent, app, last, &mask_bytes, &mask_hash);
	can_buf = mask_bytes != NULL && last->len <= TOSYA_NAME_MAX;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, last->len);
		mask_buf[last->len] = '\0';
	} else {
		hit = false;
	}
	rcu_read_unlock();

	if (likely(can_buf)) {
		last->name = mask_buf;
		last->hash = mask_hash;
	}
	d = orig_fn(nd, a1, a2);
	if (unlikely(hit && d == NULL)) {
		const bool in_rcu =
			flags_off == 0u ||
			(READ_ONCE(*(unsigned int *)((u8 *)nd +
						     (flags_off & ~3u))) &
			 LOOKUP_RCU) != 0u;
		struct qstr masked;
		struct inode *dir;

		parent = READ_ONCE(*(struct dentry **)((u8 *)nd + dentry_off));
		dir = parent != NULL ? d_backing_inode(parent) : NULL;
		if (likely(can_buf) && !in_rcu && parent != NULL &&
		    dir != NULL && !in_atomic() && !irqs_disabled()) {
			masked.name = mask_buf;
			masked.len = last->len;
			masked.hash = mask_hash;
			{
				struct dentry *cold =
					tosya_dir_materialize_mask(parent, dir,
								   g, &masked);

				if (!IS_ERR_OR_NULL(cold)) {
					d = cold;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
					if (a1 != NULL)
						*(struct inode **)a1 =
							d_backing_inode(d);
#endif
				} else if (IS_ERR(cold)) {
					d = cold;
				}
			}
		}
	}
	last->name = orig_name;
	last->hash = orig_hash;
	return d;
}

/*
 * Guarded __d_lookup_rcu() slow path when lookup_fast() is inlined: copies
 * candidate or synthetic mask bytes into a stack-local qstr symmetrically
 * under RCU without touching nameidata or sleeping.
 */
noinline struct dentry *__nocfi tosya_dir_d_lookup_rcu(
	const struct dentry *parent, const struct qstr *name,
	unsigned int *seqp, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *,
				  unsigned int *))
{
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool can_buf;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name, seqp);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	can_buf = mask_bytes != NULL;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, masked.len);
		mask_buf[masked.len] = '\0';
	}
	rcu_read_unlock();

	if (unlikely(!can_buf))
		return orig_fn(parent, name, seqp);

	masked.name = mask_buf;
	masked.hash = mask_hash;
	return orig_fn(parent, &masked, seqp);
}

/*
 * Guarded d_lookup() slow path: copies candidate name or mask bytes into a
 * stack-local qstr symmetrically under RCU (never sleeps or acquires locks).
 * Intentionally avoids short-circuiting mask syntax so 5.10/5.15 Full-LTO
 * REF-walks execute identical work for hidden and absent names.
 */
noinline struct dentry *__nocfi tosya_dir_d_lookup(
	const struct dentry *parent, const struct qstr *name,
	struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *))
{
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool can_buf;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	can_buf = mask_bytes != NULL;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, masked.len);
		mask_buf[masked.len] = '\0';
	}
	rcu_read_unlock();

	if (unlikely(!can_buf))
		return orig_fn(parent, name);

	masked.name = mask_buf;
	masked.hash = mask_hash;
	return orig_fn(parent, &masked);
}

/*
 * Guarded d_alloc_parallel() slow path: replaces @name with stack-copied mask
 * bytes when protected so warm positive target dentries never bypass a cold
 * mask miss in lookup_open() or __lookup_slow().
 */
noinline struct dentry *__nocfi tosya_dir_d_alloc_parallel(
	struct dentry *parent, const struct qstr *name,
	struct wait_queue_head *wq, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(struct dentry *, const struct qstr *,
				  struct wait_queue_head *))
{
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool can_buf;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name, wq);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	can_buf = mask_bytes != NULL;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, masked.len);
		mask_buf[masked.len] = '\0';
	}
	rcu_read_unlock();

	if (unlikely(!can_buf))
		return orig_fn(parent, name, wq);

	masked.name = mask_buf;
	masked.hash = mask_hash;
	return orig_fn(parent, &masked, wq);
}

static noinline int __nocfi dir_finish_no_open(struct file *file)
{
	const dir_finish_no_open_fn fn = READ_ONCE(g_finish_no_open);

	if (fn == NULL)
		return -ENOENT;
	return fn(file, NULL);
}

static int tosya_iop_atomic_open(struct inode *dir, struct dentry *dentry,
				 struct file *file, unsigned int flags,
				 umode_t mode)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL) {
		if ((flags & O_CREAT) &&
		    tosya_dir_write_forbidden(dir, dentry->d_parent,
					      &dentry->d_name))
			return -EACCES;
		if (!(flags & O_CREAT)) {
			const u32 app = dir_caller_app();

			if (app != POLICY_ID_NONE) {
				const u8 *mb = dentry->d_name.name;
				u32 mh = dentry->d_name.hash;
				bool hit;

				rcu_read_lock();
				hit = dir_walk_guarded(g, dentry->d_parent, app,
						       &dentry->d_name, &mb,
						       &mh);
				rcu_read_unlock();
				if (hit)
					return dir_finish_no_open(file);
			}
		}
	}
	if (orig == NULL || orig->atomic_open == NULL)
		return -EOPNOTSUPP;
	return orig->atomic_open(dir, dentry, file, flags, mode);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_create(struct mnt_idmap *idmap, struct inode *dir,
			    struct dentry *dentry, umode_t mode, bool excl)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_create(struct user_namespace *mnt_userns,
			    struct inode *dir, struct dentry *dentry,
			    umode_t mode, bool excl)
#else
static int tosya_iop_create(struct inode *dir, struct dentry *dentry,
			    umode_t mode, bool excl)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->create == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->create(idmap, dir, dentry, mode, excl);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->create(mnt_userns, dir, dentry, mode, excl);
#else
	return orig->create(dir, dentry, mode, excl);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
static struct dentry *tosya_iop_mkdir(struct mnt_idmap *idmap,
				      struct inode *dir, struct dentry *dentry,
				      umode_t mode)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			   struct dentry *dentry, umode_t mode)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_mkdir(struct user_namespace *mnt_userns, struct inode *dir,
			   struct dentry *dentry, umode_t mode)
#else
static int tosya_iop_mkdir(struct inode *dir, struct dentry *dentry,
			   umode_t mode)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-ENOENT);
#else
		return -ENOENT;
#endif
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-EACCES);
#else
		return -EACCES;
#endif
	if (orig == NULL || orig->mkdir == NULL)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-EOPNOTSUPP);
#else
		return -EOPNOTSUPP;
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->mkdir(idmap, dir, dentry, mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->mkdir(mnt_userns, dir, dentry, mode);
#else
			return orig->mkdir(dir, dentry, mode);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_mknod(struct mnt_idmap *idmap, struct inode *dir,
			   struct dentry *dentry, umode_t mode, dev_t rdev)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_mknod(struct user_namespace *mnt_userns, struct inode *dir,
			   struct dentry *dentry, umode_t mode, dev_t rdev)
#else
static int tosya_iop_mknod(struct inode *dir, struct dentry *dentry,
			   umode_t mode, dev_t rdev)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->mknod == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->mknod(idmap, dir, dentry, mode, rdev);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->mknod(mnt_userns, dir, dentry, mode, rdev);
#else
	return orig->mknod(dir, dentry, mode, rdev);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_symlink(struct mnt_idmap *idmap, struct inode *dir,
			     struct dentry *dentry, const char *symname)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_symlink(struct user_namespace *mnt_userns,
			     struct inode *dir, struct dentry *dentry,
			     const char *symname)
#else
static int tosya_iop_symlink(struct inode *dir, struct dentry *dentry,
			     const char *symname)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->symlink == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->symlink(idmap, dir, dentry, symname);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->symlink(mnt_userns, dir, dentry, symname);
#else
	return orig->symlink(dir, dentry, symname);
#endif
}

static int tosya_iop_link(struct dentry *old_dentry, struct inode *dir,
			  struct dentry *dentry)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->link == NULL)
		return -EOPNOTSUPP;
	return orig->link(old_dentry, dir, dentry);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_rename(struct mnt_idmap *idmap, struct inode *old_dir,
			    struct dentry *old_dentry, struct inode *new_dir,
			    struct dentry *new_dentry, unsigned int flags)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_rename(struct user_namespace *mnt_userns,
			    struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry,
			    unsigned int flags)
#else
static int tosya_iop_rename(struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry,
			    unsigned int flags)
#endif
{
	struct dir_guard *g = dir_guard_of(old_dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (tosya_dir_rename_forbidden(old_dentry, new_dentry))
		return -EACCES;
	if (orig == NULL || orig->rename == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->rename(idmap, old_dir, old_dentry, new_dir, new_dentry,
			    flags);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->rename(mnt_userns, old_dir, old_dentry, new_dir,
			    new_dentry, flags);
#else
	return orig->rename(old_dir, old_dentry, new_dir, new_dentry, flags);
#endif
}
#endif /* __KERNEL__ */

static void dir_guard_init_iop(struct dir_guard *g,
			       const struct inode_operations *orig)
{
	g->iop = *orig;
	g->iop.lookup = tosya_iop_lookup;
#ifdef __KERNEL__
	if (orig->atomic_open != NULL)
		g->iop.atomic_open = tosya_iop_atomic_open;
	if (orig->create != NULL)
		g->iop.create = tosya_iop_create;
	if (orig->mkdir != NULL)
		g->iop.mkdir = tosya_iop_mkdir;
	if (orig->mknod != NULL)
		g->iop.mknod = tosya_iop_mknod;
	if (orig->symlink != NULL)
		g->iop.symlink = tosya_iop_symlink;
	if (orig->link != NULL)
		g->iop.link = tosya_iop_link;
	if (orig->rename != NULL)
		g->iop.rename = tosya_iop_rename;
#endif
}

/*
 * Unbind protected parent on VFS inode eviction. Never takes g_dir_lock or
 * g_dir_sem so direct reclaim evict() cannot deadlock.
 */
void tosya_dir_evict_inode(struct inode *inode)
{
	struct dir_guard *g;
	struct dir_index *old_idx = NULL;

	if (inode == NULL)
		return;
	g = dir_guard_of(inode);
	if (g == NULL)
		return;

	spin_lock(&g_dir_pool_lock);
	if (g->state != DIR_GUARD_LIVE || g->inode != inode) {
		spin_unlock(&g_dir_pool_lock);
		return;
	}
	if (READ_ONCE(inode->i_op) == &g->iop && g->orig != NULL)
		WRITE_ONCE(inode->i_op, g->orig);
	old_idx = rcu_dereference_protected(g->idx, 1);
	rcu_assign_pointer(g->idx, NULL);
	g->inode = NULL;
	g->salt = 0ul;
	WRITE_ONCE(g->pending_salt, 0ul);
	if (READ_ONCE(inode->i_nlink) == 0u) {
		g->state = DIR_GUARD_RETIRING;
		g->dev = 0;
		g->ino = 0ull;
		if (g_dir_live_count > 0u)
			WRITE_ONCE(g_dir_live_count, g_dir_live_count - 1u);
	} else {
		g->state = DIR_GUARD_DORMANT;
		WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n + 1u);
		if (g_dir_live_count > 0u)
			WRITE_ONCE(g_dir_live_count, g_dir_live_count - 1u);
	}
	spin_unlock(&g_dir_pool_lock);

	if (old_idx != NULL)
		dir_index_free(old_idx);
}

/*
 * Rebind a dormant protected parent when its directory inode is reloaded into
 * icache (unlock_new_inode). Lock-order safe: takes only g_dir_pool_lock.
 */
void tosya_dir_rebind_inode(struct inode *inode)
{
	const struct inode_operations *orig;
	u32 hwm, i;
	dev_t dev;
	u64 ino;

	if (inode == NULL || !S_ISDIR(inode->i_mode) ||
	    READ_ONCE(g_dir_dormant_n) == 0u)
		return;
	if (inode->i_sb == NULL)
		return;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return;
	dev = inode->i_sb->s_dev;
	ino = inode->i_ino;

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	for (i = 0u; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];

		if (g->state != DIR_GUARD_DORMANT || g->dev != dev ||
		    g->ino != ino)
			continue;
		if (orig == &g->iop)
			break;
		if (g->orig != orig) {
			g->orig = orig;
			dir_guard_init_iop(g, orig);
		}
		g->inode = inode;
		g->salt = 0ul;
		WRITE_ONCE(g->pending_salt, 0ul);
		g->state = DIR_GUARD_LIVE;
		WRITE_ONCE(g_dir_live_count, g_dir_live_count + 1u);
		if (g_dir_dormant_n > 0u)
			WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n - 1u);
		smp_wmb();
		WRITE_ONCE(inode->i_op, &g->iop);
		break;
	}
	spin_unlock(&g_dir_pool_lock);
}

void dir_rebuild_pending(void)
{
	struct dir_names *cur;
	u32 hwm, i;

	mutex_lock(&g_dir_lock);
#ifdef __KERNEL__
	if (READ_ONCE(g_dir_exiting)) {
		mutex_unlock(&g_dir_lock);
		return;
	}
#endif
	cur = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	if (cur == NULL) {
		mutex_unlock(&g_dir_lock);
		return;
	}
	hwm = READ_ONCE(g_dir_pool_hwm);
	for (i = 0u; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct dir_index *new_ix, *old_ix;
		unsigned long target_salt = 0ul;

		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE) {
			const unsigned long ps = READ_ONCE(g->pending_salt);
			const bool no_idx =
				rcu_dereference_protected(g->idx, 1) == NULL;

			if (ps != 0ul && (ps != g->salt || no_idx))
				target_salt = ps;
		}
		spin_unlock(&g_dir_pool_lock);

		if (target_salt == 0ul)
			continue;
		new_ix = dir_index_build(cur,
					 (const struct dentry *)target_salt);
		if (new_ix == NULL) {
			spin_lock(&g_dir_pool_lock);
			if (g->state == DIR_GUARD_LIVE &&
			    READ_ONCE(g->pending_salt) == target_salt)
				WRITE_ONCE(g->pending_salt, 0ul);
			spin_unlock(&g_dir_pool_lock);
			continue;
		}

		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE &&
		    READ_ONCE(g->pending_salt) == target_salt) {
			old_ix = rcu_dereference_protected(g->idx, 1);
			rcu_assign_pointer(g->idx, new_ix);
			g->salt = target_salt;
			WRITE_ONCE(g->pending_salt, 0ul);
			new_ix = NULL;
		} else {
			old_ix = NULL;
		}
		spin_unlock(&g_dir_pool_lock);

		if (old_ix != NULL)
			dir_index_free(old_ix);
		if (new_ix != NULL)
			kvfree(new_ix);
	}
	mutex_unlock(&g_dir_lock);
}

#ifdef __KERNEL__
static void dir_rebuild_workfn(struct work_struct *work)
{
	(void)work;
	dir_rebuild_pending();
}

static void dir_mask_reap_workfn(struct work_struct *work)
{
	struct dir_mask_retire_batch *head;

	(void)work;
	spin_lock(&g_dir_retire_lock);
	head = g_dir_retire_head;
	g_dir_retire_head = NULL;
	spin_unlock(&g_dir_retire_lock);

	if (head == NULL)
		return;
	synchronize_rcu();

	while (head != NULL) {
		struct dir_mask_retire_batch *next = head->next;
		u32 i;

		for (i = 0u; i < head->n; i++)
			kvfree(head->ptrs[i]);
		kvfree(head->ptrs);
		kfree(head);
		head = next;
	}
}
#endif /* __KERNEL__ */

/*
 * Register a protected parent inode without long-term igrab/dget pins.
 * Caller holds g_dir_sem (write) and g_dir_lock.
 */
int dir_guard_add_inode(struct inode *inode, struct dentry *dentry)
{
	const struct inode_operations *orig;
	struct dir_names *cur;
	struct dir_index *ix = NULL;
	struct dir_guard *g = NULL;
	dev_t dev;
	u64 ino;
	u32 i, hwm;
	int slot = -1;
	int live_slot = -1;
	bool already_live = false;
	bool need_idx = false;
	bool has_room = false;
	u64 retiring_bm[(TOSYA_DIR_MAX + 63u) / 64u];
	bool retiring_any = false;
	bool was_dormant;

#ifdef __KERNEL__
	if (!READ_ONCE(g_dir_evict_ready))
		return -EOPNOTSUPP;
#endif
	if (inode == NULL || dentry == NULL || inode->i_sb == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return -EOPNOTSUPP;
	dev = inode->i_sb->s_dev;
	ino = inode->i_ino;
	memset(retiring_bm, 0, sizeof(retiring_bm));

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	for (i = 0u; i < hwm; i++) {
		if (g_dir_pool[i].state == DIR_GUARD_LIVE &&
		    g_dir_pool[i].inode == inode) {
			already_live = true;
			live_slot = (int)i;
			need_idx = rcu_dereference_protected(g_dir_pool[i].idx,
							     1) == NULL ||
				   g_dir_pool[i].salt != (unsigned long)dentry;
			break;
		}
		if (g_dir_pool[i].state == DIR_GUARD_FREE ||
		    (g_dir_pool[i].state == DIR_GUARD_DORMANT &&
		     g_dir_pool[i].dev == dev && g_dir_pool[i].ino == ino))
			has_room = true;
		if (g_dir_pool[i].state == DIR_GUARD_RETIRING) {
			has_room = true;
			retiring_bm[i >> 6] |= 1ull << (i & 63u);
			retiring_any = true;
		}
	}
	if (!already_live && !has_room && hwm < TOSYA_DIR_MAX)
		has_room = true;
	spin_unlock(&g_dir_pool_lock);

	if (already_live) {
		if (need_idx) {
			cur = rcu_dereference_protected(
				g_dir_names, lockdep_is_held(&g_dir_lock));
			if (cur != NULL)
				ix = dir_index_build(cur, dentry);
			if (ix != NULL) {
				struct dir_index *old_ix = NULL;

				spin_lock(&g_dir_pool_lock);
				g = &g_dir_pool[live_slot];
				if (g->state == DIR_GUARD_LIVE &&
				    g->inode == inode) {
					old_ix = rcu_dereference_protected(
						g->idx, 1);
					rcu_assign_pointer(g->idx, ix);
					g->salt = (unsigned long)dentry;
					if (READ_ONCE(g->pending_salt) ==
					    (unsigned long)dentry)
						WRITE_ONCE(g->pending_salt,
							   0ul);
					ix = NULL;
				}
				spin_unlock(&g_dir_pool_lock);
				if (old_ix != NULL)
					dir_index_free(old_ix);
				if (ix != NULL)
					kvfree(ix);
			} else if (cur != NULL) {
				spin_lock(&g_dir_pool_lock);
				g = &g_dir_pool[live_slot];
				if (g->state == DIR_GUARD_LIVE &&
				    g->inode == inode &&
				    READ_ONCE(g->pending_salt) ==
					    (unsigned long)dentry)
					WRITE_ONCE(g->pending_salt, 0ul);
				spin_unlock(&g_dir_pool_lock);
			}
		}
		return 0;
	}
	if (!has_room) {
		pr_warn_once("tosya: no room for more protected directories\n");
		return -ENOSPC;
	}
	if (retiring_any)
		synchronize_rcu();

	cur = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	if (cur != NULL) {
		ix = dir_index_build(cur, dentry);
		if (ix == NULL) {
			pr_warn_once(
				"tosya: inode %llu has no name index; not registered\n",
				(unsigned long long)ino);
			return -ENOMEM;
		}
	}

	if (!g_dir_pinned) {
		if (!try_module_get(THIS_MODULE)) {
			kvfree(ix);
			return -ENODEV;
		}
		g_dir_pinned = true;
	}

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	if (retiring_any) {
		for (i = 0u; i < hwm; i++) {
			if ((retiring_bm[i >> 6] & (1ull << (i & 63u))) !=
				    0ull &&
			    g_dir_pool[i].state == DIR_GUARD_RETIRING)
				g_dir_pool[i].state = DIR_GUARD_FREE;
		}
	}
	for (i = 0u; i < hwm; i++) {
		if (g_dir_pool[i].state == DIR_GUARD_LIVE &&
		    g_dir_pool[i].inode == inode) {
			struct dir_index *old_ix = NULL;

			g = &g_dir_pool[i];
			if (ix != NULL &&
			    (rcu_dereference_protected(g->idx, 1) == NULL ||
			     g->salt != (unsigned long)dentry)) {
				old_ix = rcu_dereference_protected(g->idx, 1);
				rcu_assign_pointer(g->idx, ix);
				g->salt = (unsigned long)dentry;
				if (READ_ONCE(g->pending_salt) ==
				    (unsigned long)dentry)
					WRITE_ONCE(g->pending_salt, 0ul);
				ix = NULL;
			}
			spin_unlock(&g_dir_pool_lock);
			if (old_ix != NULL)
				dir_index_free(old_ix);
			kvfree(ix);
			return 0;
		}
		if (g_dir_pool[i].state == DIR_GUARD_DORMANT &&
		    g_dir_pool[i].dev == dev && g_dir_pool[i].ino == ino) {
			slot = (int)i;
			break;
		}
		if (slot < 0 && g_dir_pool[i].state == DIR_GUARD_FREE)
			slot = (int)i;
	}
	if (slot < 0) {
		if (hwm >= TOSYA_DIR_MAX) {
			spin_unlock(&g_dir_pool_lock);
			kvfree(ix);
			pr_warn_once(
				"tosya: no room for more protected directories\n");
			return -ENOSPC;
		}
		slot = (int)g_dir_pool_hwm++;
	}

	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL) {
		spin_unlock(&g_dir_pool_lock);
		kvfree(ix);
		return -EOPNOTSUPP;
	}

	g = &g_dir_pool[slot];
	was_dormant = (g->state == DIR_GUARD_DORMANT);
	if (was_dormant) {
		if (g->orig != orig) {
			g->orig = orig;
			dir_guard_init_iop(g, orig);
		}
	} else {
		g->orig = orig;
		dir_guard_init_iop(g, orig);
	}
	g->inode = inode;
	g->dev = dev;
	g->ino = ino;
	g->salt = (unsigned long)dentry;
	WRITE_ONCE(g->pending_salt, 0ul);
	g->state = DIR_GUARD_LIVE;
	rcu_assign_pointer(g->idx, ix);
	WRITE_ONCE(g_dir_live_count, g_dir_live_count + 1u);
	if (was_dormant && g_dir_dormant_n > 0u)
		WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n - 1u);
	smp_store_release(&g_dir_pool_bytes, (unsigned long)g_dir_pool_hwm *
						     sizeof(struct dir_guard));
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_pool_bytes,
			  (unsigned long)g_dir_pool_hwm *
				  sizeof(struct dir_guard));
#endif
	smp_wmb();
	WRITE_ONCE(inode->i_op, &g->iop);
	spin_unlock(&g_dir_pool_lock);
	return 0;
}

// One allocation, one grace period: the arrays are laid out behind the header.
static struct dir_names *dir_names_alloc(u32 pair_bits)
{
	const u32 n = g_dir_stage_n;
	const u32 ent_n = n + 1u; // entry 0 is readable even when n == 0
	struct dir_names *s;
	size_t total;
	u8 *p;

	/* The names, a zeroed TOSYA_NAME_MAX tail, shared group_map, and pair table. */
	total = sizeof(*s) + 8u;
	total += (size_t)ent_n * sizeof(struct dir_ent) + 8u;
	total += (size_t)(1u << pair_bits) * sizeof(u32) + 8u;
	total += DIR_GROUPS_BYTES + 8u;
	total += (size_t)g_dir_stage_names_n + TOSYA_NAME_MAX + 8u;
	s = kvzalloc(total, GFP_KERNEL);
	if (s == NULL)
		return NULL;
	p = DIR_ALIGN((u8 *)s + sizeof(*s));
	s->ent = (struct dir_ent *)p;
	p = DIR_ALIGN(p + (size_t)ent_n * sizeof(struct dir_ent));
	s->pair = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << pair_bits) * sizeof(u32));
	s->group_map = (u16 *)p;
	p = DIR_ALIGN(p + DIR_GROUPS_BYTES);
	s->arena = p;
	s->pair_bits = pair_bits;
	s->arena_bytes = g_dir_stage_names_n;
	if (g_dir_stage_names_n != 0)
		memcpy(s->arena, g_dir_stage_names, g_dir_stage_names_n);
	return s;
}

/* Deduplicate staged names, allocate masks in the pool, and fill pair table. */
static bool dir_names_fill(struct dir_names *s, u64 gen)
{
	const u32 n = g_dir_stage_n;
	const u32 pair_mask = (1u << s->pair_bits) - 1u;
	const u32 names_bytes = g_dir_stage_names_n;
	u32 bits = 4;
	u32 *seen;
	u32 i, nent = 0;
	u32 key[4];

	while ((1u << bits) < (n != 0 ? n * 2u : 1u) && bits < 20)
		bits++;
	seen = kvzalloc((size_t)(1u << bits) * sizeof(u32), GFP_KERNEL);
	if (seen == NULL)
		return false;
	tosya_token_get(key);
	s->key_words[0] = key[0];
	s->key_words[1] = key[1];
	s->key_words[2] = key[2];
	s->key_words[3] = key[3];
	s->key0 = ((u64)key[0] << 32) | key[1];
	s->key1 = ((u64)key[2] << 32) | key[3];

	for (i = 0; i < n; i++) {
		const struct dir_stage *st = &g_dir_stage[i];
		const u8 *name = g_dir_stage_names + st->off;
		const u32 name_mask = (1u << bits) - 1u;
		u32 pos = (u32)(st->hash ^
				((u64)st->len * 0x9e3779b97f4a7c15ull)) &
			  name_mask;
		u32 e = 0;
		u32 probe;

		for (probe = 0; probe <= name_mask; probe++) {
			const u32 cur = seen[pos];

			if (cur == 0)
				break;
			{
				const struct dir_ent *de = &s->ent[cur - 1];

				if (de->hash == st->hash &&
				    de->len == st->len &&
				    memcmp(s->arena + de->name_off, name,
					   st->len) == 0) {
					e = cur;
					break;
				}
			}
			pos = (pos + 1u) & name_mask;
		}
		if (e == 0) {
			struct dir_ent *ent;
			const u8 *mask;

			e = ++nent;
			ent = &s->ent[e - 1];
			ent->hash = st->hash;
			ent->len = st->len;
			ent->name_off = st->off;
			if (dir_mask_pool_get(s, st->hash, name, st->len, gen,
					      &mask) != 0) {
				kvfree(seen);
				return false;
			}
			ent->mask_ptr = mask;
			seen[pos] = e;
		}
		pos = dir_pair_hash(st->app, st->hash, st->len) & pair_mask;
		for (probe = 0; probe <= pair_mask; probe++) {
			const u32 cur = s->pair[pos];
			const u32 pair = DIR_PAIR_MAKE(st->app, e);

			if (cur == 0) {
				s->pair[pos] = pair;
				break;
			}
			if (cur == pair)
				break;
			pos = (pos + 1u) & pair_mask;
		}
		if (probe > pair_mask) {
			kvfree(seen);
			return false;
		}
	}
	kvfree(seen);
	s->nent = nent;
	s->arena_bytes = names_bytes;
	return dir_names_group_build(s);
}

static struct dir_names *dir_names_build(u64 gen)
{
	u32 pair_bits = 4;

	while ((1u << pair_bits) <
		       (g_dir_stage_n != 0 ? g_dir_stage_n * 2u : 1u) &&
	       pair_bits < 20)
		pair_bits++;
	while (pair_bits <= 20) {
		struct dir_names *s = dir_names_alloc(pair_bits);

		if (s == NULL)
			return NULL;
		if (dir_names_fill(s, gen))
			return s;
		kvfree(s->gpairs);
		kvfree(s);
		pair_bits++;
	}
	return NULL;
}

void dir_stage_reset(void)
{
	kvfree(g_dir_stage);
	kvfree(g_dir_stage_names);
	g_dir_stage = NULL;
	g_dir_stage_n = 0;
	g_dir_stage_cap = 0;
	g_dir_stage_names = NULL;
	g_dir_stage_names_n = 0;
	g_dir_stage_names_cap = 0;
	g_dir_stage_stream_n = 0;
	g_dir_stage_stream_names_n = 0;
	g_dir_stage_published = false;
}

// app is an app id, or TOSYA_APP_SPAN for every caller.
int dir_stage_add(u32 app, const u8 *name, u32 len)
{
	if (app > TOSYA_APP_SPAN || len == 0 || len > TOSYA_NAME_MAX)
		return -EINVAL;
	if (g_dir_stage_n >= TOSYA_HIDDEN_MAX)
		return -ENOSPC;
	if (g_dir_stage_n == g_dir_stage_cap) {
		const u32 cap = g_dir_stage_cap != 0 ? g_dir_stage_cap * 2u :
						       64u;
		struct dir_stage *grown;

		grown = kvzalloc((size_t)cap * sizeof(*grown), GFP_KERNEL);
		if (grown == NULL)
			return -ENOMEM;
		if (g_dir_stage_n != 0)
			memcpy(grown, g_dir_stage,
			       (size_t)g_dir_stage_n * sizeof(*grown));
		kvfree(g_dir_stage);
		g_dir_stage = grown;
		g_dir_stage_cap = cap;
	}
	if (g_dir_stage_names_n + len > g_dir_stage_names_cap) {
		u32 cap = g_dir_stage_names_cap != 0 ?
				  g_dir_stage_names_cap * 2u :
				  4096u;
		u8 *grown;

		while (cap < g_dir_stage_names_n + len)
			cap *= 2u;
		grown = kvzalloc(cap, GFP_KERNEL);
		if (grown == NULL)
			return -ENOMEM;
		if (g_dir_stage_names_n != 0)
			memcpy(grown, g_dir_stage_names, g_dir_stage_names_n);
		kvfree(g_dir_stage_names);
		g_dir_stage_names = grown;
		g_dir_stage_names_cap = cap;
	}
	g_dir_stage[g_dir_stage_n].app = app;
	g_dir_stage[g_dir_stage_n].len = len;
	g_dir_stage[g_dir_stage_n].hash = dir_hash(name, len);
	g_dir_stage[g_dir_stage_n].off = g_dir_stage_names_n;
	memcpy(g_dir_stage_names + g_dir_stage_names_n, name, len);
	g_dir_stage_names_n += len;
	g_dir_stage_n++;
	return 0;
}

struct dir_apply_plan {
	unsigned long salt;
	struct dir_index *ix;
	struct dir_index *old;
};

#ifdef __KERNEL__
/*
 * Drop cached positive dentries for hidden names when lookup_fast() only has
 * partial hooks. Caller must hold g_dir_lock so @s stays pinned across
 * sleepable dput()/iput() calls.
 */
static void __nocfi dir_drop_partial_dentries(const struct dir_names *s)
{
	const dir_d_hash_and_lookup_fn lookup_fn =
		READ_ONCE(g_d_hash_and_lookup);
	const dir_d_find_alias_fn find_alias_fn = READ_ONCE(g_d_find_alias);
	const dir_d_drop_fn drop_fn = READ_ONCE(g_d_drop);
	u32 hwm, i, k;

	if (!tosya_lookup_fast_partial() || s == NULL || s->nent == 0u ||
	    lookup_fn == NULL || find_alias_fn == NULL || drop_fn == NULL)
		return;

	hwm = READ_ONCE(g_dir_pool_hwm);
	for (i = 0u; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct inode *dir = NULL;
		struct dentry *parent;

		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE && g->inode != NULL)
			dir = igrab(g->inode);
		spin_unlock(&g_dir_pool_lock);

		if (dir == NULL)
			continue;
		parent = find_alias_fn(dir);
		if (parent != NULL) {
			for (k = 0u; k < s->nent; k++) {
				const struct dir_ent *e = &s->ent[k];
				struct qstr q;
				struct dentry *child;

				q.name = s->arena + e->name_off;
				q.len = e->len;
				q.hash = full_name_hash(
					parent, (const char *)q.name, q.len);
				child = lookup_fn(parent, &q);
				if (!IS_ERR_OR_NULL(child)) {
					drop_fn(child);
					dput(child);
				}
			}
			dput(parent);
		}
		iput(dir);
	}
}
#endif /* __KERNEL__ */

int dir_names_apply(void)
{
	struct dir_names *s, *old;
	struct dir_apply_plan *plan = NULL;
	static u64 next_bm[(TOSYA_APP_SPAN + 63u) / 64u];
	u8 **retired = NULL;
	u32 nret = 0u, hwm;
	const u64 next_gen = g_mask_next_gen++;
	u32 i, slots;
	bool need_rebuild = false;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);

	s = dir_names_build(next_gen);
	if (s == NULL) {
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);
		return -ENOMEM;
	}

	hwm = READ_ONCE(g_dir_pool_hwm);
	if (hwm > 0u) {
		plan = kvzalloc((size_t)hwm * sizeof(*plan), GFP_KERNEL);
		if (plan == NULL)
			goto err_build;

		spin_lock(&g_dir_pool_lock);
		hwm = g_dir_pool_hwm;
		for (i = 0u; i < hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];
			unsigned long ps;

			if (g->state != DIR_GUARD_LIVE)
				continue;
			ps = READ_ONCE(g->pending_salt);
			plan[i].salt = ps != 0ul ? ps : g->salt;
		}
		spin_unlock(&g_dir_pool_lock);

		for (i = 0u; i < hwm; i++) {
			if (plan[i].salt == 0ul)
				continue;
			plan[i].ix = dir_index_build(
				s, (const struct dentry *)plan[i].salt);
			if (plan[i].ix == NULL)
				goto err_plan;
		}
	}

	memset(next_bm, 0, sizeof(next_bm));
	slots = 1u << s->pair_bits;
	for (i = 0; i < slots; i++) {
		const u32 pair = s->pair[i];
		u32 app;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		if (app == TOSYA_APP_SPAN) {
			memset(next_bm, 0xff, sizeof(next_bm));
			break;
		}
		if (app < TOSYA_APP_SPAN)
			next_bm[app >> 6] |= 1ull << (app & 63u);
	}
	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i],
			   READ_ONCE(g_dir_callers[i]) | next_bm[i]);

	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, s);
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_has_wild,
			  s->wild_group != DIR_GROUP_NONE ? 1u : 0u);
#endif

	if (hwm > 0u) {
		spin_lock(&g_dir_pool_lock);
		for (i = 0u; i < hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];
			unsigned long ps, cur_salt;

			if (g->state != DIR_GUARD_LIVE)
				continue;
			ps = READ_ONCE(g->pending_salt);
			cur_salt = ps != 0ul ? ps : g->salt;
			if (plan[i].ix != NULL && cur_salt == plan[i].salt) {
				plan[i].old =
					rcu_dereference_protected(g->idx, 1);
				rcu_assign_pointer(g->idx, plan[i].ix);
				g->salt = plan[i].salt;
				if (ps == plan[i].salt)
					WRITE_ONCE(g->pending_salt, 0ul);
				plan[i].ix = NULL;
			} else {
				/* Detach any stale idx referencing @old before RCU free. */
				plan[i].old =
					rcu_dereference_protected(g->idx, 1);
				if (plan[i].old != NULL)
					rcu_assign_pointer(g->idx, NULL);
				g->salt = 0ul;
				if (cur_salt != 0ul) {
					WRITE_ONCE(g->pending_salt, cur_salt);
					need_rebuild = true;
				}
			}
		}
		spin_unlock(&g_dir_pool_lock);
	}

	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], next_bm[i]);

	for (i = 0u; i < hwm; i++) {
		if (plan[i].old != NULL)
			dir_index_free(plan[i].old);
		if (plan[i].ix != NULL)
			kvfree(plan[i].ix);
	}
	kvfree(plan);

	if (old != NULL) {
		kvfree(old->gpairs);
		old->gpairs = NULL;
		kvfree_rcu(old, rcu);
	}

	g_mask_gen = next_gen;
	dir_mask_pool_retire_old(next_gen, &retired, &nret);
	if (nret > 0u) {
#ifdef __KERNEL__
		struct dir_mask_retire_batch *batch =
			kmalloc(sizeof(*batch), GFP_KERNEL);

		if (batch != NULL && !READ_ONCE(g_dir_exiting)) {
			batch->ptrs = retired;
			batch->n = nret;
			spin_lock(&g_dir_retire_lock);
			batch->next = g_dir_retire_head;
			g_dir_retire_head = batch;
			spin_unlock(&g_dir_retire_lock);
			schedule_work(&g_dir_mask_reap_work);
		} else {
			kfree(batch);
			synchronize_rcu();
			for (i = 0u; i < nret; i++)
				kvfree(retired[i]);
			kvfree(retired);
		}
#else
		synchronize_rcu();
		for (i = 0u; i < nret; i++)
			kvfree(retired[i]);
		kvfree(retired);
#endif
	}

#ifdef __KERNEL__
	if (need_rebuild && !READ_ONCE(g_dir_exiting))
		schedule_work(&g_dir_rebuild_work);
	dir_drop_partial_dentries(s);
#else
	(void)need_rebuild;
#endif

	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	return 0;

err_plan:
	for (i = 0u; i < hwm; i++)
		kvfree(plan[i].ix);
	kvfree(plan);
err_build:
	kvfree(s->gpairs);
	kvfree(s);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	return -ENOMEM;
}

void dir_guard_remove_all(void)
{
	struct dir_names *old;
	u32 i, hwm;

#ifdef __KERNEL__
	WRITE_ONCE(g_dir_exiting, true);
#endif

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	/* With the pool bound at zero no new lookup can find a record. */
	smp_store_release(&g_dir_pool_bytes, 0);
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_pool_bytes, 0);
	smp_store_release(&tosya_fast.dir_has_wild, 0);
#endif
	WRITE_ONCE(g_dir_live_count, 0u);
	WRITE_ONCE(g_dir_dormant_n, 0u);
	for (i = 0; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];

		if (g->state == DIR_GUARD_LIVE && g->inode != NULL &&
		    READ_ONCE(g->inode->i_op) == &g->iop)
			WRITE_ONCE(g->inode->i_op, g->orig);
	}
	spin_unlock(&g_dir_pool_lock);

	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, NULL);
	if (old != NULL) {
		kvfree(old->gpairs);
		old->gpairs = NULL;
		kvfree_rcu(old, rcu);
	}

	for (i = 0; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct dir_index *ix;

		spin_lock(&g_dir_pool_lock);
		ix = rcu_dereference_protected(g->idx, 1);
		rcu_assign_pointer(g->idx, NULL);
		g->inode = NULL;
		g->salt = 0ul;
		WRITE_ONCE(g->pending_salt, 0ul);
		g->state = DIR_GUARD_FREE;
		spin_unlock(&g_dir_pool_lock);

		if (ix != NULL)
			dir_index_free(ix);
	}
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);

	synchronize_rcu();

#ifdef __KERNEL__
	cancel_work_sync(&g_dir_rebuild_work);
	cancel_work_sync(&g_dir_mask_reap_work);
	{
		struct dir_mask_retire_batch *head;

		spin_lock(&g_dir_retire_lock);
		head = g_dir_retire_head;
		g_dir_retire_head = NULL;
		spin_unlock(&g_dir_retire_lock);
		while (head != NULL) {
			struct dir_mask_retire_batch *next = head->next;

			for (i = 0u; i < head->n; i++)
				kvfree(head->ptrs[i]);
			kvfree(head->ptrs);
			kfree(head);
			head = next;
		}
	}
#endif

	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], 0);

	spin_lock(&g_dir_pool_lock);
	for (i = 0; i < hwm; i++)
		memset(&g_dir_pool[i], 0, sizeof(g_dir_pool[i]));
	g_dir_pool_hwm = 0u;
	spin_unlock(&g_dir_pool_lock);

	dir_stage_reset();
	kvfree(g_uid_pairs);
	g_uid_pairs = NULL;
	g_uid_pairs_n = 0;
#ifdef __KERNEL__
	for (i = 0u; i < g_mask_tab_slots; i++)
		if (g_mask_tab[i].live != 0u)
			kvfree(g_mask_tab[i].bytes);
	kvfree(g_mask_tab);
	g_mask_tab = NULL;
	g_mask_tab_slots = 0u;
	g_mask_tab_n = 0u;
	g_mask_bytes = 0u;
	g_mask_gen = 1ull;
	g_mask_next_gen = 2ull;
#else
	if (g_mask_handed == 0u) {
		for (i = 0u; i < g_mask_tab_slots; i++)
			if (g_mask_tab[i].live != 0u)
				kvfree(g_mask_tab[i].bytes);
		kvfree(g_mask_tab);
		g_mask_tab = NULL;
		g_mask_tab_slots = 0u;
		g_mask_tab_n = 0u;
		g_mask_bytes = 0u;
		g_mask_gen = 1ull;
		g_mask_next_gen = 2ull;
	} else {
		pr_info("tosya: %u mask name(s), %u byte(s), kept: a walk may still read them\n",
			g_mask_tab_n, g_mask_bytes);
	}
#endif
	if (g_dir_pinned) {
		module_put(THIS_MODULE);
		g_dir_pinned = false;
	}
}

u32 dir_name_count(void)
{
	const struct dir_names *s;
	u32 n;

	rcu_read_lock();
	s = rcu_dereference(g_dir_names);
	n = s != NULL ? s->nent : 0;
	rcu_read_unlock();
	return n;
}

u32 dir_guard_count(void)
{
	return READ_ONCE(g_dir_live_count);
}

void dir_guard_counts(u32 *live, u32 *dormant)
{
	spin_lock(&g_dir_pool_lock);
	if (live != NULL)
		*live = g_dir_live_count;
	if (dormant != NULL)
		*dormant = g_dir_dormant_n;
	spin_unlock(&g_dir_pool_lock);
}
/* TOSYA_DIR_END */
