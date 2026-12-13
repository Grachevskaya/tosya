// SPDX-License-Identifier: GPL-2.0
/*
 * dir_guard.c - VFS i_op guards, tosya_lookup(), fast-walk masking, and
 * hidden-name staging/publication.
 */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
struct dir_names __rcu *g_dir_names;

/*
 * The operations a protected inode answers with: its own filesystem's table with ->lookup replaced.
 *
 * One copy per filesystem, and the copies are one array, because a walk's first test has to stay one
 * comparison: an inode is ours when its table is inside this array. The array is what a per-filesystem
 * copy needs and what a single shared copy cannot do -- the parents are not all on one filesystem. On
 * this device /data/user/<u> is on the data filesystem and the cgroup trees are kernfs; giving a kernfs
 * directory the data filesystem's table would leave every other operation in it -- mkdir, rmdir,
 * setattr, permission -- pointing at functions that expect an ext4 inode, and a started process touches
 * exactly those when it is put into a cgroup.
 *
 * Each copy keeps the table it was made from, so the filesystem's own lookup is still the one that
 * answers, including for a record that is no longer in the table.
 */
struct inode_operations g_dir_iop[TOSYA_DIR_MAX];
const struct inode_operations *g_dir_iop_orig[TOSYA_DIR_MAX];
struct super_block *g_dir_iop_sb[TOSYA_DIR_MAX];
u32 g_dir_fs;
struct dir_guard *g_dir_guard[TOSYA_DIR_MAX];
u32 g_dir_guards;
/*
 * A module reference taken with the first record. i_op has no owner the VFS
 * could get a reference on, so without this a task that read ->lookup just
 * before unload could enter freed module text. Armed, the module refuses to
 * unload; the module already takes its own name off the module list, so this
 * changes no workflow.
 */
bool g_dir_pinned;

DEFINE_MUTEX(g_dir_lock);
DECLARE_RWSEM(g_dir_sem);

/*
 * The (caller, target uid) pairs the policy stream carried. They are what "hidden from a caller" means,
 * so the directory half derives from them the names that are only about a uid: a cgroup lists a running
 * package as uid_<n>, and that name has to answer as absent for the callers that hide n. Deriving them
 * here keeps one source of truth -- a second half that had to publish them could drift from the policy.
 */
u32 *g_uid_pairs;
u32 g_uid_pairs_n;

struct dir_stage *g_dir_stage;
u32 g_dir_stage_n, g_dir_stage_cap;
u8 *g_dir_stage_names;
u32 g_dir_stage_names_n, g_dir_stage_names_cap;

/*
 * What the last names stream staged, and whether the set built from it is the one being answered:
 * the records the stream carried are kept after publication (the uid names are appended after them),
 * so a policy that changes afterwards can lay the same set out again with the names the new pairs
 * imply. dir_stage_reset() is the only thing that drops it.
 */
u32 g_dir_stage_stream_n;
u32 g_dir_stage_stream_names_n;
bool g_dir_stage_published;

static bool dir_ent_is(const struct dir_names *s, u32 idx, const u8 *name,
		       u32 len, u64 hash)
{
	const struct dir_ent *e = &s->ent[idx];

	return e->hash == hash && e->len == len &&
	       memcmp(s->arena + e->name_off, name, len) == 0;
}

static struct dir_guard *dir_guard_of(struct inode *dir);
static struct dentry *tosya_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags);

/*
 * One fixed probe of the published set: the only table read the fast walk does.
 * Both paths run it the same number of times, with the same number of slot
 * reads and 128-bit key comparisons. It reports the hit, the entry's stored
 * mask bytes and the parent's hash(M); the hook turns those into two csel
 * choices, and the length is never touched.
 *
 * The mask pointer lives in the module-lifetime mask pool so nd->last remains
 * valid if lookup_slow() sleeps after this hook has returned; replaced sets
 * themselves are released via RCU.
 */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash)
{
	struct dir_guard *g;
	const struct dir_index *ix;
	u32 app, idx, hit;

	g = dir_guard_of(d_backing_inode(parent));
	if (g == NULL)
		return false;
	app = dir_caller_app();
	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	ix = rcu_dereference(g->idx);
	if (ix != NULL) {
		const u64 head8 = dir_head8(last->name, last->len);
		const u64 tail8 = last->len > 8u ?
					  dir_tail8(last->name, last->len) :
					  head8;

		idx = dir_index_hidden(ix, app, last->hash, last->len, head8,
				       tail8);
	} else {
		idx = DIR_HIT_NONE;
	}
	hit = (u32)(idx != DIR_HIT_NONE);
	if (hit) {
		*mask_bytes = ix->mask_ptr[idx];
		*mask_hash = ix->mask_hash[idx];
		/*
		 * A pointer into the pool has now escaped into a nameidata, and the VFS may carry it through
		 * lookup_slow() (d_alloc_parallel() copies it into a dentry, and sleeps waiting for one). This is
		 * the one fact that decides whether the pool can be given back at teardown.
		 */
		if (READ_ONCE(g_mask_handed) == 0u)
			WRITE_ONCE(g_mask_handed, 1u);
	}
	rcu_read_unlock();
	return hit != 0u;
}

/* Whether this table is one of the copies this module installs: one range check on a contiguous array. */
static inline bool dir_iop_is_ours(const struct inode_operations *iop)
{
	return iop >= &g_dir_iop[0] && iop < &g_dir_iop[g_dir_fs];
}

/* The filesystem table a copy was made from, for the answer a walk gets when its record is gone. */
static inline const struct inode_operations *
dir_iop_original(const struct inode_operations *iop)
{
	if (!dir_iop_is_ours(iop))
		return NULL;
	return READ_ONCE(g_dir_iop_orig[iop - &g_dir_iop[0]]);
}

/*
 * The copy for this filesystem, made the first time a parent on it is registered. Two parents on one
 * filesystem share it, which is what keeps the walk's test a comparison against an address inside the
 * array rather than a per-inode scan; parents on different filesystems get different copies, which is
 * what keeps every operation but ->lookup the one their own filesystem wrote.
 */
static const struct inode_operations *
dir_iop_for(struct super_block *sb, const struct inode_operations *orig)
{
	u32 i;

	for (i = 0; i < g_dir_fs; i++) {
		if (READ_ONCE(g_dir_iop_sb[i]) == sb)
			return &g_dir_iop[i];
	}
	if (g_dir_fs >= TOSYA_DIR_MAX)
		return NULL;
	g_dir_iop[g_dir_fs] = *orig;
	g_dir_iop[g_dir_fs].lookup = tosya_lookup;
	WRITE_ONCE(g_dir_iop_orig[g_dir_fs], orig);
	WRITE_ONCE(g_dir_iop_sb[g_dir_fs], sb);
	smp_store_release(&g_dir_fs, g_dir_fs + 1u);
	return &g_dir_iop[g_dir_fs - 1u];
}

/*
 * The record of one protected inode. One load and one compare come first: every inode
 * this module protects points at the module's one table, and no other inode does, so a
 * parent that was never registered leaves here -- the record scan below is only reached
 * by an inode that is one of ours, and a walk of any other directory costs one compare.
 */
static struct dir_guard *dir_guard_of(struct inode *dir)
{
	u32 i, n;

	if (dir == NULL || !dir_iop_is_ours(READ_ONCE(dir->i_op)))
		return NULL;
	n = smp_load_acquire(&g_dir_guards);
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g != NULL && g->inode == dir)
			return g;
	}
	return NULL;
}

/*
 * The copy's ->lookup.
 *
 * The fast walk has already turned a hidden name N into its mask M and put
 * hash(M) in nd->last; when the dcache had no entry for that pair, this is the
 * cold path that leaves one behind. The dentry it receives is a copy of M with
 * the entry's hash(M). The mask table finds the entry by that hash and the
 * stored mask bytes confirm it -- and the name is then handed to the table this
 * inode had, like any other: the filesystem looks the mask up, finds nothing, and
 * leaves the negative entry itself, so the first walk of a hidden name costs what
 * the first walk of a name that was never installed costs. Nothing here marks that
 * entry or second-guesses its revalidation: it is the filesystem's own, which is
 * what keeps the two names on one path on every walk.
 *
 * Any other name goes to the same table, unchanged.
 */
static struct dentry *tosya_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	const u32 len = dentry->d_name.len;
	struct dir_guard *g;
	struct dentry *res;
	bool mask = false;

	down_read(&g_dir_sem);
	g = dir_guard_of(dir);
	if (unlikely(g == NULL)) {
		/*
		 * The record is gone but this inode still points at a copy of the operations, so the walk
		 * must not be told the name does not exist: it is answered by the filesystem itself, the
		 * way it would have been before this module registered the directory.
		 */
		const struct inode_operations *fallback =
			dir_iop_original(READ_ONCE(dir->i_op));

		up_read(&g_dir_sem);
		if (fallback != NULL && fallback->lookup != NULL)
			return fallback->lookup(dir, dentry, flags);
		return ERR_PTR(-EAGAIN);
	}
	if (len != 0 && len <= TOSYA_NAME_MAX) {
		const struct dir_index *ix;
		const u8 *name = dentry->d_name.name;
		const u32 app = dir_caller_app();

		rcu_read_lock();
		ix = rcu_dereference(g->idx);
		/*
		 * The caller's bit first, as in the fast walk: a caller no pair in
		 * this index names cannot be holding a mask of ours, and the key is
		 * never made for it.
		 */
		if (ix != NULL && dir_index_caller(ix, app))
			mask = dir_index_mask(ix, dentry->d_name.hash, len,
					      dir_head8(name, len),
					      dir_tail8(name, len)) !=
			       DIR_HIT_NONE;
		rcu_read_unlock();
	}
	if (mask) {
		/*
		 * A mask is a name no directory can hold, so the filesystem finds
		 * nothing -- and it is the filesystem that leaves the negative entry,
		 * after the same htree or tree lookup it makes for a name that was never
		 * installed, and with the state its own revalidation needs. Answering a
		 * mask here instead, with a negative dentry of this module's own, is what
		 * made the first walk of a hidden name cheaper than the first walk of an
		 * absent one; the answer is the filesystem's, exactly as it is for every
		 * other name.
		 */
		res = g->orig->lookup(dir, dentry, flags);
		up_read(&g_dir_sem);
		return res;
	}
	res = g->orig->lookup(dir, dentry, flags);
	up_read(&g_dir_sem);
	return res;
}

/*
 * One protected parent. The inode is pointed at the module's one copy of the table,
 * which the first registration makes; nothing that was not registered changes, because
 * an inode reaches the copy only by being given it here. Called under g_dir_sem
 * (writing) and g_dir_lock.
 */
int dir_guard_add_inode(struct inode *inode, struct dentry *dentry)
{
	const struct inode_operations *orig;
	const struct inode_operations *iop;
	struct dir_guard *g;
	u32 i, n;

	if (inode == NULL || dentry == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return -EOPNOTSUPP;
	iop = dir_iop_for(inode->i_sb, orig);
	if (iop == NULL)
		return -ENOSPC;
	n = smp_load_acquire(&g_dir_guards);
	for (i = 0; i < n; i++) {
		g = READ_ONCE(g_dir_guard[i]);
		if (g != NULL && g->inode == inode)
			return 0;
	}
	if (n >= TOSYA_DIR_MAX) {
		pr_warn_once("tosya: no room for more protected directories\n");
		return -ENOSPC;
	}
	if (!g_dir_pinned) {
		if (!try_module_get(THIS_MODULE))
			return -ENODEV;
		g_dir_pinned = true;
	}
	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (g == NULL)
		return -ENOMEM;
	g->inode = igrab(inode);
	if (g->inode == NULL) {
		kfree(g);
		return -ENOENT;
	}
	g->dentry = dget(dentry);
	g->orig = orig;
	g->iop = iop;
	g->dev = inode->i_sb->s_dev;
	g->ino = inode->i_ino;
	/*
	 * If a names set is already live (e.g. KAUX_CMD_REFRESH after a new
	 * user was added), build this parent's index immediately so lookups
	 * into the new directory are hidden right away rather than waiting
	 * for the next names stream.
	 */
	{
		struct dir_names *cur = rcu_dereference_protected(
			g_dir_names, lockdep_is_held(&g_dir_lock));

		if (cur != NULL) {
			struct dir_index *ix = dir_index_build(cur, dentry);

			if (ix != NULL)
				rcu_assign_pointer(g->idx, ix);
			else
				pr_warn_once(
					"tosya: inode %llu has no name index; it hides nothing\n",
					(unsigned long long)g->ino);
		}
	}
	/*
	 * The table is complete before any inode can point at it, and the record
	 * is complete before a lookup can find it.
	 */
	WRITE_ONCE(g_dir_guard[n], g);
	smp_store_release(&g_dir_guards, n + 1u);
	WRITE_ONCE(inode->i_op, iop);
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

	/* The names, a zeroed TOSYA_NAME_MAX tail, and the publish-time pair table. */
	total = sizeof(*s) + 8u;
	total += (size_t)ent_n * sizeof(struct dir_ent) + 8u;
	total += (size_t)(1u << pair_bits) * sizeof(u32) + 8u;
	total += (size_t)g_dir_stage_names_n + TOSYA_NAME_MAX + 8u;
	s = kvzalloc(total, GFP_KERNEL);
	if (s == NULL)
		return NULL;
	p = DIR_ALIGN((u8 *)s + sizeof(*s));
	s->ent = (struct dir_ent *)p;
	p = DIR_ALIGN(p + (size_t)ent_n * sizeof(struct dir_ent));
	s->pair = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << pair_bits) * sizeof(u32));
	s->arena = p;
	s->pair_bits = pair_bits;
	s->arena_bytes = g_dir_stage_names_n;
	if (g_dir_stage_names_n != 0)
		memcpy(s->arena, g_dir_stage_names, g_dir_stage_names_n);
	return s;
}

/*
 * Lay the staged records out: one entry per distinct name, one pair-table slot
 * per (caller, name), duplicate pairs included once, and the hash of the mask
 * each name will build. This table is read only at publication, to enumerate the
 * pairs, so it may fill a slot by probing until it finds one; the fixed probe
 * budget belongs to the per-parent index, not here. False means an insertion the
 * table cannot undo failed, and the set is refused rather than published short.
 */
static bool dir_names_fill(struct dir_names *s)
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
			if (dir_ent_is(s, cur - 1, name, st->len, st->hash)) {
				e = cur;
				break;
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
			/*
			 * The mask is made once, in the pool, and its hash is stored
			 * here: the walk only reads the bytes and the word, and the
			 * cold path does the same. The bytes outlive this set.
			 */
			if (dir_mask_pool_get(s, (u32)st->hash, st->len,
					      &mask) != 0) {
				kvfree(seen);
				return false;
			}
			ent->mask_hash = dir_mask_hash(mask, st->len);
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
	return true;
}

static struct dir_names *dir_names_build(void)
{
	u32 pair_bits = 4;

	/*
	 * Half full is enough now. The set's pair table is read only while a set is being published -- the query reads
	 * the perfect table instead -- and an insertion that cannot find a slot in the table at all refuses the set,
	 * so the load factor governs memory here, not the probe budget of a walk. This table stays in memory for as
	 * long as the set is kept, so the difference is what every policy change costs: at one eighth full a set of
	 * 585 pairs held 32 KB of pair table for a table nothing queries.
	 */
	while ((1u << pair_bits) <
		       (g_dir_stage_n != 0 ? g_dir_stage_n * 2u : 1u) &&
	       pair_bits < 20)
		pair_bits++;
	while (pair_bits <= 20) {
		struct dir_names *s = dir_names_alloc(pair_bits);

		if (s == NULL)
			return NULL;
		if (dir_names_fill(s))
			return s;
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

int dir_names_apply(void)
{
	struct dir_names *s, *old;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	s = dir_names_build();
	if (s == NULL) {
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);
		return -ENOMEM;
	}
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, s);
	dir_guards_index(s);
	/*
	 * The replaced set holds nothing a walk can still be reading: the mask bytes are in the pool, the
	 * name bytes were only read while this set was being laid out, and the index a walk uses points at
	 * neither. One grace period is therefore all it takes, and the cost of a policy change stops being
	 * permanent.
	 */
	if (old != NULL)
		kvfree_rcu(old, rcu);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	/*
	 * The records stay: they are what a later policy re-lays out. A stream that replaces this set
	 * resets them when it begins, and teardown resets them at exit.
	 */
	return 0;
}

void dir_guard_remove_all(void)
{
	struct dir_names *old;
	u32 i, n;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	n = smp_load_acquire(&g_dir_guards);
	/* With the count at zero no new lookup can find a record. */
	smp_store_release(&g_dir_guards, 0);
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g == NULL)
			continue;
		if (g->inode != NULL && READ_ONCE(g->inode->i_op) == g->iop)
			WRITE_ONCE(g->inode->i_op, g->orig);
	}
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, NULL);
	if (old != NULL)
		kvfree_rcu(old, rcu);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	/*
	 * The fast walk enters under RCU, and the replaced lookup is kept out by
	 * g_dir_sem, so one grace period after the count and the set are gone no
	 * reader can still be inside a record.
	 */
	synchronize_rcu();
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g == NULL)
			continue;
		iput(g->inode);
		dput(g->dentry);
		/*
		 * All readers have drained past synchronize_rcu() and no writers run during
		 * teardown, so the index pointer is exclusively owned here and freed via RCU.
		 */
		dir_index_free(rcu_dereference_protected(g->idx, 1));
		kfree(g);
		g_dir_guard[i] = NULL;
	}
	dir_stage_reset();
	/*
	 * The (caller, uid) pairs are read only while a stream is applied, and no stream arrives after the teardown
	 * above; holding them past this point would be a leak in the one path that can reach it.
	 */
	kvfree(g_uid_pairs);
	g_uid_pairs = NULL;
	g_uid_pairs_n = 0;
	/*
	 * The mask pool goes back only when no walk was ever handed a pointer into it: with one outstanding, a task
	 * may be asleep in d_alloc_parallel() with nd->last.name pointing here, and no grace period covers that. A
	 * device never reaches this teardown -- a protected parent keeps the module pinned -- and if one ever does
	 * with walks outstanding, the pool is a few bytes per name and is reported rather than freed under a reader.
	 */
	if (g_mask_handed == 0u) {
		u32 i;

		for (i = 0; i < g_mask_tab_slots; i++)
			if (g_mask_tab[i].live != 0u)
				kvfree(g_mask_tab[i].bytes);
		kvfree(g_mask_tab);
		g_mask_tab = NULL;
		g_mask_tab_slots = 0u;
		g_mask_tab_n = 0u;
		g_mask_bytes = 0u;
	} else {
		pr_info("tosya: %u mask name(s), %u byte(s), kept: a walk may still read them\n",
			g_mask_tab_n, g_mask_bytes);
	}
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
	return smp_load_acquire(&g_dir_guards);
}
/* TOSYA_DIR_END */
