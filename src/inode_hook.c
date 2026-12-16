// SPDX-License-Identifier: GPL-2.0
/*
 * inode_hook.c - name isolated children from the first shadowed APK/lib opened.
 *
 * Each tracked (dev, ino) gets a per-file file_operations copy whose ->open
 * calls tosya_tag_name() when the current task is pending. The cuckoo index
 * lives in inode_index.c.
 */
#include <linux/vmalloc.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>

#include "tosya.h"
#include "inode_internal.h"

// the host test has no inodes to shadow
#ifndef TOSYA_HOST_TEST
/* TOSYA_SHADOW_BEGIN: scripts/extract_shadow.py lifts this block into the host test */

// cp_new_stat() hands userspace this encoding of s_dev; match it by hand.
u32 tosya_encode_dev(dev_t s_dev)
{
	const u32 major = (u32)(s_dev >> 20) & 0xfffu;
	const u32 minor = (u32)s_dev & 0xfffffu;

	return (minor & 0xffu) | (major << 8) | ((minor & ~0xffu) << 12);
}

struct tosya_shadow *g_shadow[TOSYA_APK_MAX]; // installed, in use
u32 g_shadow_n;
static u32 g_shadow_stream_base;
dev_t g_shadow_devs[TOSYA_SHADOW_DEV_MAX];
u32 g_shadow_dev_n;
DEFINE_MUTEX(g_shadow_lock);

static void shadow_dev_add(u32 enc_dev)
{
	const dev_t kdev = new_decode_dev(enc_dev);
	u32 i, n = g_shadow_dev_n;

	if (n > TOSYA_SHADOW_DEV_MAX)
		return;
	for (i = 0; i < n; i++)
		if (g_shadow_devs[i] == kdev)
			return;
	if (n < TOSYA_SHADOW_DEV_MAX)
		WRITE_ONCE(g_shadow_devs[n], kdev);
	smp_wmb();
	WRITE_ONCE(g_shadow_dev_n, n + 1u);
}

int tosya_shadow_open(struct inode *inode, struct file *file)
{
	const struct file_operations *op = READ_ONCE(inode->i_fop);
	struct tosya_shadow *s;

	if (op == NULL)
		return 0;
	if (op->open != tosya_shadow_open)
		return op->open != NULL ? op->open(inode, file) : 0;
	s = container_of(op, struct tosya_shadow, fops);

	if (tosya_tag_pending()) {
		// Verify (dev, ino) in case an inode reused a shadowed table.
		if (s->dev == tosya_encode_dev(inode->i_sb->s_dev) &&
		    s->ino == inode->i_ino)
			tosya_tag_name(s->app);
	}
	return s->orig_open ? s->orig_open(inode, file) : 0;
}

static struct tosya_shadow *shadow_find(u32 dev, u64 ino)
{
	return tosya_index_get(dev, ino);
}

static struct tosya_shadow *shadow_find_locked(u32 dev, u64 ino)
{
	struct tosya_shadow *s = shadow_find(dev, ino);
	u32 i;

	if (s != NULL)
		return s;
	for (i = g_shadow_stream_base; i < g_shadow_n; i++) {
		s = g_shadow[i];
		if (!READ_ONCE(s->parked) && s->dev == dev && s->ino == ino)
			return s;
	}
	return NULL;
}

/* Populate s->fops from the first matching inode; caller holds g_shadow_lock. */
static void shadow_build(struct tosya_shadow *s,
			 const struct file_operations *cur)
{
	struct file_operations copy = *cur;

	copy.open = tosya_shadow_open;
	copy.owner = THIS_MODULE;
	WRITE_ONCE(s->orig_open, cur->open);
	s->fops = copy;
	smp_wmb();
	WRITE_ONCE(s->orig_fops, cur);
}

static int shadow_arm(u32 dev, u64 ino, u32 uid)
{
	const u32 app = uid % 100000u;
	struct tosya_shadow *s;

	if (!ino || app < TOSYA_APP_MIN ||
	    app >= TOSYA_APP_MIN + TOSYA_APP_SPAN)
		return -EINVAL;
	if (shadow_find_locked(dev, ino) != NULL)
		return 0;
	if (g_shadow_n >= TOSYA_APK_MAX) {
		pr_warn_once(
			"tosya: %u app apk(s) are named and the rest cannot be\n",
			g_shadow_n);
		return -ENOSPC;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (s == NULL)
		return -ENOMEM;
	s->app = app - TOSYA_APP_MIN;
	s->dev = dev;
	s->ino = ino;
	shadow_dev_add(dev);
	g_shadow[g_shadow_n++] = s;
	return 0;
}

__maybe_unused static void shadow_drop_id(u32 dev, u64 ino)
{
	struct tosya_shadow *s = NULL;
	u32 i;

	for (i = 0; i < g_shadow_n; i++)
		if (g_shadow[i]->dev == dev && g_shadow[i]->ino == ino)
			s = g_shadow[i];
	if (s == NULL)
		return;
	// Park the record; freed after eviction or unload, dropped from index at stream END.
	WRITE_ONCE(s->parked, true);
}

/*
 * Mark a shadowed record for RCU reclamation when its inode is evicted.
 * Must remain lock-free: android_vh_evict runs inside tracepoint
 * preempt_disable_notrace() context where sleeping on g_shadow_lock is illegal.
 */
void tosya_apk_shadow_reclaim(struct inode *inode)
{
	const struct file_operations *op;
	struct tosya_shadow *s;

	if (inode == NULL)
		return;
	rcu_read_lock();
	op = READ_ONCE(inode->i_fop);
	if (op != NULL && op->open == tosya_shadow_open) {
		s = container_of(op, struct tosya_shadow, fops);
		WRITE_ONCE(s->parked, true);
		smp_wmb();
		WRITE_ONCE(s->reclaimed, true);
	}
	rcu_read_unlock();
}

/* Attach our fops copy to @inode if tracked; @locked indicates g_shadow_lock is held. */
static bool shadow_apply(struct inode *inode, bool locked)
{
	const struct file_operations *cur;
	struct tosya_shadow *s;
	u32 dev;

	if (inode == NULL || g_shadow_n == 0)
		return false;
	if (!S_ISREG(inode->i_mode))
		return false;
	dev = tosya_encode_dev(inode->i_sb->s_dev);
	s = tosya_index_get(dev, inode->i_ino);
	if (s == NULL)
		return false;
	cur = READ_ONCE(inode->i_fop);
	if (cur == NULL || cur == &s->fops)
		return false;
	if (READ_ONCE(s->orig_fops) == NULL) {
		if (locked) {
			if (READ_ONCE(s->orig_fops) == NULL)
				shadow_build(s, cur);
			else if (cur != READ_ONCE(s->orig_fops))
				return false;
		} else {
			mutex_lock(&g_shadow_lock);
			if (READ_ONCE(s->orig_fops) == NULL) {
				shadow_build(s, cur);
			} else if (cur != READ_ONCE(s->orig_fops)) {
				mutex_unlock(&g_shadow_lock);
				return false;
			}
			mutex_unlock(&g_shadow_lock);
		}
	} else if (cur != READ_ONCE(s->orig_fops)) {
		return false;
	}
	WRITE_ONCE(inode->i_fop, &s->fops);
	return true;
}

bool tosya_apk_shadow_apply(struct inode *inode)
{
	return shadow_apply(inode, false);
}

typedef struct super_block *(*tosya_user_get_super_t)(dev_t, bool);
static tosya_user_get_super_t g_user_get_super;

struct tosya_shadow_key {
	u32 dev;
	u64 ino;
};

static u32 shadow_snapshot(struct tosya_shadow_key *keys, u32 max)
{
	u32 i, n = 0;

	for (i = 0; i < g_shadow_n && n < max; i++) {
		struct tosya_shadow *s = g_shadow[i];

		if (READ_ONCE(s->parked) || READ_ONCE(s->orig_fops) != NULL)
			continue;
		keys[n].dev = s->dev;
		keys[n].ino = s->ino;
		n++;
	}
	return n;
}

/*
 * Check the inode cache for @key without instantiating from disk.
 * Normally called with g_shadow_lock dropped so iput() -> evict() ->
 * tosya_apk_shadow_reclaim() cannot deadlock on g_shadow_lock.
 */
static void __nocfi shadow_sweep_one(const struct tosya_shadow_key *key,
				     bool locked)
{
	const struct file_operations *cur;
	struct super_block *sb;
	struct inode *inode;

	sb = g_user_get_super(new_decode_dev(key->dev), false);
	if (sb == NULL)
		return;
	inode = ilookup(sb, key->ino);
	if (inode != NULL) {
		if (!shadow_apply(inode, locked)) {
			cur = READ_ONCE(inode->i_fop);
			if (cur == NULL || cur->open != tosya_shadow_open)
				pr_info_once(
					"tosya: sweep could not arm ino %llu: mode %o, fop %s\n",
					(unsigned long long)key->ino,
					inode->i_mode,
					cur == NULL ? "none" : "set");
		}
		iput(inode);
	}
	drop_super(sb);
}

void tosya_apk_shadow_sweep(void)
{
	struct tosya_shadow_key *keys;
	u32 i, n;

	if (g_user_get_super == NULL)
		g_user_get_super = (void *)tosya_sym("user_get_super");
	if (g_user_get_super == NULL)
		return;
	mutex_lock(&g_shadow_lock);
	if (g_shadow_n == 0) {
		mutex_unlock(&g_shadow_lock);
		return;
	}
	keys = kmalloc_array(g_shadow_n, sizeof(*keys), GFP_KERNEL);
	if (keys != NULL) {
		n = shadow_snapshot(keys, g_shadow_n);
		mutex_unlock(&g_shadow_lock);
		for (i = 0; i < n; i++)
			shadow_sweep_one(&keys[i], false);
		kfree(keys);
		return;
	}
	// Fallback when snapshot allocation fails: sweep under g_shadow_lock.
	for (i = 0; i < g_shadow_n; i++) {
		struct tosya_shadow_key key;

		if (READ_ONCE(g_shadow[i]->parked) ||
		    READ_ONCE(g_shadow[i]->orig_fops) != NULL)
			continue;
		key.dev = g_shadow[i]->dev;
		key.ino = g_shadow[i]->ino;
		shadow_sweep_one(&key, true);
	}
	mutex_unlock(&g_shadow_lock);
}

void tosya_apk_stream_lock(void)
{
	mutex_lock(&g_shadow_lock);
}

void tosya_apk_stream_unlock(void)
{
	mutex_unlock(&g_shadow_lock);
}

int tosya_apk_stream_locked(u32 op, u32 uid, u32 dev, u64 ino, const char *path,
			    u32 bytes)
{
	(void)bytes;
	(void)path;

	if (op == KAUX_OP_DEL) {
		shadow_drop_id(dev, ino);
		return 0;
	}
	return shadow_arm(dev, ino, uid);
}

static u32 shadow_detach_reclaimed_locked(struct rcu_head **reap)
{
	u32 i, detached = 0;

	for (i = 0; i < g_shadow_n;) {
		struct tosya_shadow *s = g_shadow[i];

		if (!READ_ONCE(s->reclaimed)) {
			i++;
			continue;
		}
		WRITE_ONCE(s->parked, true);
		s->rcu.next = *reap;
		*reap = &s->rcu;
		g_shadow[i] = g_shadow[--g_shadow_n];
		detached++;
	}
	return detached;
}

static void shadow_restore_reclaimed_locked(struct rcu_head **reap)
{
	while (*reap != NULL) {
		struct tosya_shadow *s =
			container_of(*reap, struct tosya_shadow, rcu);

		*reap = s->rcu.next;
		s->rcu.next = NULL;
		if (g_shadow_n < TOSYA_APK_MAX)
			g_shadow[g_shadow_n++] = s;
	}
}

static void shadow_free_reclaimed(struct rcu_head *reap)
{
	while (reap != NULL) {
		struct tosya_shadow *s =
			container_of(reap, struct tosya_shadow, rcu);

		reap = reap->next;
		s->rcu.next = NULL;
		kvfree_rcu(s, rcu);
	}
}

/* Publish rebuilt cuckoo index, sweep cached inodes, and RCU-free reclaimed records. */
u32 tosya_apk_stream_finish(void)
{
	struct rcu_head *reap = NULL;
	u32 i, left = 0, attached = 0;

	mutex_lock(&g_shadow_lock);
	(void)shadow_detach_reclaimed_locked(&reap);
	if (!tosya_index_rebuild_locked())
		shadow_restore_reclaimed_locked(&reap);
	g_shadow_stream_base = g_shadow_n;
	mutex_unlock(&g_shadow_lock);
	shadow_free_reclaimed(reap);
	reap = NULL;

	tosya_apk_shadow_sweep();

	mutex_lock(&g_shadow_lock);
	if (shadow_detach_reclaimed_locked(&reap) != 0) {
		if (!tosya_index_rebuild_locked())
			shadow_restore_reclaimed_locked(&reap);
	}
	g_shadow_stream_base = g_shadow_n;
	for (i = 0; i < g_shadow_n; i++)
		if (!READ_ONCE(g_shadow[i]->parked)) {
			left++;
			if (READ_ONCE(g_shadow[i]->orig_fops) != NULL)
				attached++;
		}
	mutex_unlock(&g_shadow_lock);
	shadow_free_reclaimed(reap);
	pr_info("tosya: apk records: %u active, %u have encountered an inode\n",
		left, attached);
	return left;
}

/* Restore cached inodes' original i_fop and release all records on module unload. */
void __nocfi tosya_apk_remove(void)
{
	u32 i, unresolved = 0;

	if (g_user_get_super == NULL)
		g_user_get_super = (void *)tosya_sym("user_get_super");
	mutex_lock(&g_shadow_lock);
	for (i = 0; i < g_shadow_n; i++) {
		const struct file_operations *orig;
		struct tosya_shadow *s = g_shadow[i];
		struct super_block *sb;
		struct inode *inode;

		orig = READ_ONCE(s->orig_fops);
		if (orig == NULL || g_user_get_super == NULL) {
			unresolved++;
			continue;
		}
		sb = g_user_get_super(new_decode_dev(s->dev), false);
		if (sb == NULL) {
			unresolved++;
			continue;
		}
		inode = ilookup(sb, s->ino);
		if (inode != NULL) {
			if (READ_ONCE(inode->i_fop) == &s->fops)
				WRITE_ONCE(inode->i_fop, orig);
			iput(inode);
		}
		drop_super(sb);
	}
	if (unresolved != 0)
		pr_info("tosya: %u apk record(s) had no inode to put back at unload\n",
			unresolved);
	WRITE_ONCE(g_shadow_dev_n, 0);
	tosya_index_free_locked();
	for (i = 0; i < g_shadow_n; i++) {
		kfree(g_shadow[i]);
		g_shadow[i] = NULL;
	}
	g_shadow_n = 0;
	g_shadow_stream_base = 0;
	mutex_unlock(&g_shadow_lock);
}
/* TOSYA_SHADOW_END */
#endif
