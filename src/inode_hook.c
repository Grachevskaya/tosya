// SPDX-License-Identifier: GPL-2.0
/*
 * inode_hook.c - naming a child from the apk it opens.
 *
 * The first file of its own code that an isolated child opens is what gives it
 * its identity. Every app that has rules has its base.apk's ->open replaced with
 * a copy of the inode's file_operations that differs in that one member and
 * carries the app id behind it, so the first open of its own code names the
 * whole thread group (tag.c keeps the record).
 *
 * Nothing is looked up on the open path and no reference to the inode is taken:
 * the copy is reached through the inode's own i_fop, so what is in that field is
 * the only thing the hook has to trust, and it checks for its own function
 * before reading anything behind it.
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
DEFINE_MUTEX(g_shadow_lock);

static int tosya_shadow_open(struct inode *inode, struct file *file)
{
	const struct file_operations *op = READ_ONCE(inode->i_fop);
	struct tosya_shadow *s;

	/*
	 * What is in i_fop is what this call came through, and there is a record of
	 * ours behind it only when ->open is this function: a filesystem may have put
	 * its own table back since, and then the pointer is not ours to read.
	 */
	if (op == NULL)
		return 0;
	if (op->open != tosya_shadow_open)
		return op->open != NULL ? op->open(inode, file) : 0;
	s = container_of(op, struct tosya_shadow, fops);

	/*
	 * The hot path is this test: a load and a branch that falls through to the
	 * open the inode had before, as a tail call, so the fail path is a handful of
	 * instructions and nothing an attacker does can reach the other one -- only a
	 * task the framework is still setting up is pending.
	 *
	 * The numbers are checked as well, because an inode number is a number and not
	 * a name: a table of ours can outlive the file it was made for, and naming an
	 * app for a file that is not its own is the one thing that could come of that.
	 */
	if (s->dev != tosya_encode_dev(inode->i_sb->s_dev) ||
	    s->ino != inode->i_ino)
		return s->orig_open ? s->orig_open(inode, file) : 0;
	if (tosya_tag_pending())
		tosya_tag_name(s->app);
	return s->orig_open ? s->orig_open(inode, file) : 0;
}

// One table per file, told apart by the numbers a helper can name it by.
static struct tosya_shadow *shadow_find(u32 dev, u64 ino)
{
	return tosya_index_get(dev, ino);
}

/*
 * The same question on the writing side, where the mutex is held: what a reader can see, and what
 * the push that has not happened yet is holding. A parked record is not a name taken either way.
 */
static struct tosya_shadow *shadow_find_locked(u32 dev, u64 ino)
{
	struct tosya_shadow *s = shadow_find(dev, ino);

	if (s != NULL)
		return s;
	s = tosya_index_get_staging(dev, ino);
	return (s != NULL && !s->parked) ? s : NULL;
}

/*
 * The table a record answers opens with is made from the file operations of the first inode that
 * carries the rule. A record is named by its numbers and by nothing else, so a push never looks a
 * file up: a path walk there is visible to anything watching the paths, and that visibility is what
 * this design exists to remove.
 *
 * Two callers can arrive here at once -- the cache sweep and the inode-creation hook -- and both
 * would write the same table, so no lock is taken. What matters is that no reader sees a table that
 * is not finished: inode->i_fop is published only after the table is complete.
 */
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

/*
 * A record, made from the numbers the userspace half already read. No inode is touched and no path
 * is resolved here; what the file operations are is learned from the first inode the rule meets.
 */
static int shadow_arm(u32 dev, u64 ino, u32 uid)
{
	const u32 app = uid % 100000u;
	struct tosya_shadow *s;

	if (!ino || app < TOSYA_APP_MIN ||
	    app >= TOSYA_APP_MIN + TOSYA_APP_SPAN)
		return -EINVAL;
	if (shadow_find_locked(dev, ino) != NULL)
		return 0; /* this file is already named */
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
	g_shadow[g_shadow_n++] = s;
	/*
	 * A record the index did not take is a record nothing will ever look up or sweep:
	 * it would be reported as named while the kernel matches nothing by it. Take it back
	 * out here, so the table and the index say the same thing.
	 */
	if (!tosya_index_put(s->dev, s->ino, s)) {
		g_shadow_n--;
		kfree(s);
		return -ENOSPC;
	}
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
	/*
	 * Only the module's own table changes here: that inode is the package manager's and it
	 * is on its way out -- the file is gone, which is why the userspace half sent this --
	 * so its i_fop is left alone. The record is parked, and parked is final: the
	 * table belongs to that one file for the rest of the module's life, because the
	 * inode may still be read from and every open through it has to keep finding
	 * the operations it was made for. A file that comes back -- even at the same
	 * inode number -- is given a table of its own.
	 */
	s->parked = true;
	/*
	 * The index is not touched: nothing is removed between pushes, and the rebuild at the end
	 * of the stream is what leaves this record out. Until then it is still found -- which is
	 * what the paragraph above is about.
	 */
}

/*
 * The inode that carried a record is being reclaimed. Nothing can reach the record through it any
 * more, so it is marked for the next push to take out -- not freed here, because a reader may still
 * be inside the table that points at it.
 */
void tosya_apk_shadow_reclaim(struct inode *inode)
{
	const struct file_operations *op = READ_ONCE(inode->i_fop);
	struct tosya_shadow *s;

	if (op == NULL || op->open != tosya_shadow_open)
		return;
	s = container_of(op, struct tosya_shadow, fops);
	mutex_lock(&g_shadow_lock);
	WRITE_ONCE(s->parked, true);
	WRITE_ONCE(s->reclaimed, true);
	mutex_unlock(&g_shadow_lock);
}

/*
 * Is this inode one of ours? Called with a newly read inode before it is unlocked, so the file
 * system has finished setting i_fop and nothing can open it yet: replacing it here is the one
 * moment with no window and no race.
 *
 * locked says the caller is already inside the table lock, which the sweep is: a task that reaches
 * for a lock it owns waits on itself.
 */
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
	if (s == NULL && tosya_index_has_staging()) {
		/*
		 * A record this push has armed is not published yet: the table a reader sees only gets
		 * it when the push ends. The lock is taken for that case alone, so the path every new
		 * inode walks stays the lockless one.
		 */
		if (locked) {
			s = shadow_find_locked(dev, inode->i_ino);
		} else {
			mutex_lock(&g_shadow_lock);
			s = shadow_find_locked(dev, inode->i_ino);
			mutex_unlock(&g_shadow_lock);
		}
	}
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
		return false; /* another table: never replaced */
	}
	WRITE_ONCE(inode->i_fop, &s->fops);
	return true;
}

bool tosya_apk_shadow_apply(struct inode *inode)
{
	return shadow_apply(inode, false);
}

/*
 * The rules arrived and the files behind them may already be in the cache. They are asked of the
 * cache, and only of the cache: a file the cache does not hold has no inode to arm, and looking it
 * up by name would instantiate one -- visible to anything watching the paths, which is the thing
 * this design exists to avoid. Such a file is covered by the other half: when something next opens
 * it, the inode is created and unlock_new_inode carries the rule to it.
 *
 * Two things make the cache safe to ask, and both are the callee's doing:
 *   - user_get_super(dev, false) takes the super block's read lock, and drop_super() gives it back;
 *   - ilookup() takes the inode hash lock itself, calls __iget() on what it finds -- so the answer
 *     comes with a reference this call owns -- waits out I_NEW, and retries if the inode was
 *     unhashed in the meantime.
 *
 * What must not be done is grabbing it again, or reading i_count first: an extra reference leaks,
 * and a count read from an inode nobody holds is a read of something that may already be free.
 * What it must not do either is ask the cache while holding the table: an inode that is evicted
 * here runs tosya_apk_shadow_reclaim(), which takes that same lock, so the whole scan would wait
 * on itself. The numbers are copied out under the lock and the asking is done without it.
 */
typedef struct super_block *(*tosya_user_get_super_t)(dev_t, bool);
static tosya_user_get_super_t g_user_get_super;

/*
 * What the sweep carries out of the table: the numbers a record is named by, never the record.
 * A record can be parked, or given back to the allocator by the stream ending, while the cache is
 * being asked with the lock dropped, so a pointer read under the lock would be a pointer to
 * something that may already be gone. Numbers are values: what they name is found again by
 * ilookup(), and a record that left in the meantime is simply not found, which is the answer the
 * scan would have given for it anyway.
 */
struct tosya_shadow_key {
	u32 dev;
	u64 ino;
};

// Every record still waiting for a table, copied out as the numbers that name it.
static u32 shadow_snapshot(struct tosya_shadow_key *keys, u32 max)
{
	u32 i, n = 0;

	for (i = 0; i < g_shadow_n && n < max; i++) {
		struct tosya_shadow *s = g_shadow[i];

		if (s->parked || READ_ONCE(s->orig_fops) != NULL)
			continue;
		keys[n].dev = s->dev;
		keys[n].ino = s->ino;
		n++;
	}
	return n;
}

/*
 * Is this inode already carrying one of our tables? Read through i_fop the way the open path
 * does, and nothing behind the pointer is read unless ->open is this module's function.
 */
static bool shadow_armed(struct inode *inode)
{
	const struct file_operations *op = READ_ONCE(inode->i_fop);

	return op != NULL && op->open == tosya_shadow_open;
}

/*
 * One record's file, asked of the cache. locked says the caller is still holding the table, which
 * is only true when there was no memory for the snapshot: the sweep's ordinary shape is to call
 * this with the lock dropped, so the cache is never held up by the rest of the scan, and the
 * iput() below can run an eviction that takes the table lock for itself.
 *
 * The reference ilookup() answered with is this call's to give back, and it is given back before
 * the super block is: an inode evicted by that iput() runs the filesystem's ->evict_inode, which
 * is where tosya_apk_shadow_reclaim() takes the very lock this call is not holding.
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
		// An inode already carrying this record's table is the ordinary case, not a refusal.
		if (!shadow_apply(inode, locked) && !shadow_armed(inode)) {
			cur = READ_ONCE(inode->i_fop);
			pr_info_once(
				"tosya: sweep could not arm ino %llu: mode %o, fop %s\n",
				(unsigned long long)key->ino, inode->i_mode,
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
	/*
	 * Two phases, so an apk scan does not stand in the way of every eviction: the lock is held
	 * only while the numbers are copied out, and the cache is asked with it dropped. The numbers
	 * are what makes that safe -- a record the array no longer holds cannot be read here.
	 */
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
	/*
	 * No memory for the snapshot: the shape this function had before, with correctness kept.
	 * The table stays locked while the cache is asked, and shadow_apply() is told that it is.
	 */
	for (i = 0; i < g_shadow_n; i++) {
		struct tosya_shadow_key key;

		if (g_shadow[i]->parked ||
		    READ_ONCE(g_shadow[i]->orig_fops) != NULL)
			continue;
		key.dev = g_shadow[i]->dev;
		key.ino = g_shadow[i]->ino;
		shadow_sweep_one(&key, true);
	}
	mutex_unlock(&g_shadow_lock);
}

/*
 * Streaming: one record names one file and carries its generation. ADD goes through
 * shadow_arm, DEL through shadow_drop_id (parking); the two share code, not meaning.
 */
int tosya_apk_stream(u32 op, u32 uid, u32 dev, u64 ino, const char *path,
		     u32 bytes)
{
	int rc;

	(void)bytes;
	(void)path;

	if (op == KAUX_OP_DEL) {
		mutex_lock(&g_shadow_lock);
		shadow_drop_id(dev, ino);
		mutex_unlock(&g_shadow_lock);
		return 0;
	}

	mutex_lock(&g_shadow_lock);
	rc = shadow_arm(dev, ino, uid);
	mutex_unlock(&g_shadow_lock);
	return rc;
}

/*
 * End of a stream: entries outside this generation leave. Parking is leaving -- lookups skip them,
 * and the record itself stays allocated, because an inode may still be pointing at its table: the
 * memory is bounded by TOSYA_APK_MAX and given back at unload.
 */
u32 tosya_apk_stream_finish(void)
{
	u32 i, left = 0, attached = 0;

	tosya_apk_shadow_sweep();

	mutex_lock(&g_shadow_lock);
	/*
	 * The one moment the table is rebuilt: what the stream left out is left out here too, so a
	 * table never carries the history of what it held and the lookup stays two buckets. The table it replaces goes to RCU.
	 */
	tosya_index_rebuild_locked();
	/*
	 * The records whose inode is gone leave here: the table that pointed at them was just
	 * replaced, so what is left is the grace period, and it is the same one the old table waits
	 * for.
	 */
	for (i = 0; i < g_shadow_n;) {
		if (!g_shadow[i]->reclaimed) {
			i++;
			continue;
		}
		kvfree_rcu(g_shadow[i], rcu);
		g_shadow[i] = g_shadow[--g_shadow_n];
	}
	for (i = 0; i < g_shadow_n; i++)
		if (!g_shadow[i]->parked) {
			left++;
			if (g_shadow[i]->orig_fops != NULL)
				attached++;
		}
	mutex_unlock(&g_shadow_lock);
	pr_info("tosya: apk records: %u active, %u have encountered an inode\n",
		left, attached);
	return left;
}

/*
 * Put every table back, at unload. A record is found by its numbers and only in the inode cache: an
 * inode that is not cached cannot be holding a pointer to that table -- it would have to have been
 * instantiated and armed for that -- so nothing is missed by not looking for it by name.
 *
 * The records themselves are released here. What can still reference one is a file opened through
 * its table, which holds a reference on THIS_MODULE (the owner set in the copy), and module_exit
 * runs only with that count at zero.
 */
void __nocfi tosya_apk_remove(void)
{
	u32 i, unresolved = 0;

	if (g_user_get_super == NULL)
		g_user_get_super = (void *)tosya_sym("user_get_super");
	mutex_lock(&g_shadow_lock);
	for (i = 0; i < g_shadow_n; i++) {
		struct tosya_shadow *s = g_shadow[i];
		struct super_block *sb;
		struct inode *inode;

		if (s->orig_fops == NULL || g_user_get_super == NULL) {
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
				WRITE_ONCE(inode->i_fop, s->orig_fops);
			iput(inode);
		}
		drop_super(sb);
	}
	if (unresolved != 0)
		pr_info("tosya: %u apk record(s) had no inode to put back at unload\n",
			unresolved);
	for (i = 0; i < g_shadow_n; i++) {
		kfree(g_shadow[i]);
		g_shadow[i] = NULL;
	}
	g_shadow_n = 0;
	tosya_index_free_locked();
	mutex_unlock(&g_shadow_lock);
}
/* TOSYA_SHADOW_END */
#endif
