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
u64 g_dir_callers[(TOSYA_APP_SPAN + 63u) / 64u];

/* Per-filesystem i_op copies (contiguous array so dir_iop_is_ours() is one range check). */
struct inode_operations g_dir_iop[TOSYA_DIR_MAX];
const struct inode_operations *g_dir_iop_orig[TOSYA_DIR_MAX];
struct super_block *g_dir_iop_sb[TOSYA_DIR_MAX];
u32 g_dir_fs;
#define DIR_GUARD_HT_SIZE (TOSYA_DIR_MAX * 2u)
#define DIR_GUARD_HT_MASK (DIR_GUARD_HT_SIZE - 1u)

struct dir_guard *g_dir_guard[TOSYA_DIR_MAX];
static struct dir_guard *g_dir_guard_ht[DIR_GUARD_HT_SIZE];
u32 g_dir_guards;
// Module ref taken on first guard because inode_operations has no owner field.
bool g_dir_pinned;

DEFINE_MUTEX(g_dir_lock);
DECLARE_RWSEM(g_dir_sem);

// Policy (caller, target) pairs used to derive cgroup uid_<n> hidden names.
u32 *g_uid_pairs;
u32 g_uid_pairs_n;

struct dir_stage *g_dir_stage;
u32 g_dir_stage_n, g_dir_stage_cap;
u8 *g_dir_stage_names;
u32 g_dir_stage_names_n, g_dir_stage_names_cap;

// High-water marks of the last names stream so policy updates can re-append uid_<n> names.
u32 g_dir_stage_stream_n;
u32 g_dir_stage_stream_names_n;
bool g_dir_stage_published;

static inline u32 dir_guard_hash(const struct inode *dir)
{
	const unsigned long v = (unsigned long)dir;

	return (u32)(((v >> 6) ^ (v >> 16)) * 0x9e3779b9u) & DIR_GUARD_HT_MASK;
}

static inline struct dir_guard *dir_guard_find(struct inode *dir)
{
	u32 pos = dir_guard_hash(dir);

	for (;;) {
		struct dir_guard *g = READ_ONCE(g_dir_guard_ht[pos]);

		if (g == NULL)
			return NULL;
		if (g->inode == dir)
			return g;
		pos = (pos + 1u) & DIR_GUARD_HT_MASK;
	}
}

static struct dir_guard *dir_guard_of(struct inode *dir);
static struct dentry *tosya_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags);

static __attribute__((always_inline)) inline bool
dir_walk_guarded(struct dir_guard *g, u32 app, const struct qstr *last,
		 const u8 **mask_bytes, u32 *mask_hash)
{
	const struct dir_index *ix;
	const u8 *mptr;
	u32 idx, hit, safe_idx, mhash;

	ix = rcu_dereference(g->idx);
	if (unlikely(ix == NULL) || !test_bit(app, ix->callers))
		return false;
	{
		const u64 head8 = dir_head8(last->name, last->len);
		const u64 tail8 = last->len > 8u ?
					  dir_tail8(last->name, last->len) :
					  head8;

		idx = dir_index_hidden(ix, app, last->hash, last->len, head8,
				       tail8);
	}
	/*
	 * Branchless mask selection: dir_index_build() always allocates at
	 * least one slot in ix->mask, so reading [0] on miss keeps hit and
	 * miss memory accesses identical.
	 */
	hit = (u32)(idx != DIR_HIT_NONE);
	safe_idx = idx & (0u - hit);
	mptr = READ_ONCE(ix->mask[safe_idx].ptr);
	mhash = READ_ONCE(ix->mask[safe_idx].hash);
	{
		const unsigned long mask = 0ul - (unsigned long)hit;

		*mask_bytes = (const u8 *)(((unsigned long)mptr & mask) |
					   ((unsigned long)last->name & ~mask));
		*mask_hash = (mhash & (u32)mask) | (last->hash & ~(u32)mask);
	}
	if (unlikely(READ_ONCE(g_mask_handed) == 0u) && hit)
		WRITE_ONCE(g_mask_handed, 1u);
	return hit != 0u;
}

/*
 * Fast-walk check called from lookup_fast(): looks up (parent, last) in the
 * per-parent perfect table and returns stored mask bytes + hash(M) on hit.
 * Returned mask bytes live in the module-lifetime pool so lookup_slow() can
 * safely sleep with nd->last pointing to them.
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
	      dir_walk_guarded(g, app, last, mask_bytes, mask_hash);
	rcu_read_unlock();
	return hit;
}

/*
 * Direct lookup_fast() entry for already-confirmed protected parents: skips
 * the redundant i_op range check and rewrites nd->last in place.
 */
void tosya_dir_walk_qstr(struct inode *dir, struct qstr *last)
{
	const u32 app = dir_caller_app();
	const u8 *mask_bytes = last->name;
	u32 mask_hash = last->hash;
	struct dir_guard *g;

	if (unlikely(app == POLICY_ID_NONE))
		return;
	rcu_read_lock();
	g = dir_guard_find(dir);
	if (likely(g != NULL)) {
		(void)dir_walk_guarded(g, app, last, &mask_bytes, &mask_hash);
		last->name = mask_bytes;
		last->hash = mask_hash;
	}
	rcu_read_unlock();
}

static inline bool dir_iop_is_ours(const struct inode_operations *iop)
{
	return iop >= &g_dir_iop[0] && iop < &g_dir_iop[g_dir_fs];
}

/* Return or allocate the per-superblock i_op copy with ->lookup = tosya_lookup. */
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

static struct dir_guard *dir_guard_of(struct inode *dir)
{
	if (dir == NULL || !dir_iop_is_ours(READ_ONCE(dir->i_op)))
		return NULL;
	return dir_guard_find(dir);
}

/*
 * Replaced ->lookup for protected parents. Hidden names were already rewritten
 * to their synthetic mask M in lookup_fast(); delegating M to g->orig->lookup()
 * lets the filesystem miss and populate a normal negative dentry.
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
		const struct inode_operations *cur_iop = READ_ONCE(dir->i_op);
		const struct inode_operations *fallback =
			dir_iop_is_ours(cur_iop) ?
				READ_ONCE(g_dir_iop_orig[cur_iop -
							 &g_dir_iop[0]]) :
				NULL;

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
		if (ix != NULL && dir_index_caller(ix, app))
			mask = dir_index_mask(ix, dentry->d_name.hash, len,
					      dir_head8(name, len),
					      dir_tail8(name, len)) !=
			       DIR_HIT_NONE;
		rcu_read_unlock();
	}
	if (mask) {
		res = g->orig->lookup(dir, dentry, flags);
		up_read(&g_dir_sem);
		return res;
	}
	res = g->orig->lookup(dir, dentry, flags);
	up_read(&g_dir_sem);
	return res;
}

/* Register a protected parent inode; caller holds g_dir_sem (write) and g_dir_lock. */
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
	{
		u32 pos = dir_guard_hash(g->inode);

		while (g_dir_guard_ht[pos] != NULL)
			pos = (pos + 1u) & DIR_GUARD_HT_MASK;
		smp_store_release(&g_dir_guard_ht[pos], g);
	}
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

/* Deduplicate staged names, allocate masks in the pool, and fill pair table. */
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
	static u64 next_bm[(TOSYA_APP_SPAN + 63u) / 64u];
	u32 i, slots;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	s = dir_names_build();
	if (s == NULL) {
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);
		return -ENOMEM;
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
		WRITE_ONCE(g_dir_callers[i], g_dir_callers[i] | next_bm[i]);
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, s);
	dir_guards_index(s);
	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], next_bm[i]);
	if (old != NULL)
		kvfree_rcu(old, rcu);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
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
	for (i = 0; i < DIR_GUARD_HT_SIZE; i++)
		WRITE_ONCE(g_dir_guard_ht[i], NULL);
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
	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], 0);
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
	kvfree(g_uid_pairs);
	g_uid_pairs = NULL;
	g_uid_pairs_n = 0;
	// Only free the mask pool if no pointer ever escaped into a sleeping VFS walk.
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
