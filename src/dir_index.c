// SPDX-License-Identifier: GPL-2.0
/*
 * dir_index.c - per-parent two-level perfect hash index for hidden names and
 * stored masks.
 */
#include <linux/bitops.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
/*
 * Release a published index after a grace period. The arrays are what a reader inside
 * rcu_read_lock() is looking at (ix->slot, ix->disp, ix->name_key), so they cannot be freed with
 * the publication that replaces them: every names stream application replaces the index of every
 * parent, and a walk that took the pointer a moment earlier is still reading it. One kvfree_rcu()
 * releases the header and the arrays, because they are one allocation.
 */
void dir_index_free(struct dir_index *ix)
{
	if (ix != NULL)
		kvfree_rcu(ix, rcu);
}

/*
 * The two multiply-shift constants. A seed picks a pair of them, so a table that
 * cannot be displaced with one seed is tried with another before it grows; the
 * query loads the pair from the index and multiplies exactly twice.
 */
static const u64 dir_ph_a1[DIR_PH_SEEDS] = {
	0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull, 0x94d049bb133111ebull,
	0xd6e8feb86659fd93ull, 0xa0761d6478bd642full, 0xe7037ed1a0b428dbull,
	0x8ebc6af09c88c6e3ull, 0x589965cc75374cc3ull,
};
static const u64 dir_ph_a2[DIR_PH_SEEDS] = {
	0xc2b2ae3d27d4eb4full, 0x165667b19e3779f9ull, 0x27d4eb2f165667c5ull,
	0x85ebca77c2b2ae63ull, 0xff51afd7ed558ccdull, 0xc4ceb9fe1a85ec53ull,
	0x9e3779b185ebca87ull, 0xbf58476d1ce4e5b9ull,
};

/* The first level: one multiply-shift, read from the index so a seed can change it. */
static inline u32 dir_index_bucket(const struct dir_index *ix,
				   const struct dir_key *key)
{
	return (u32)((key->w0 * ix->ph_a1) >> ix->shift1);
}

/* The second level: the bucket's displacement folded in, one multiply-shift. */
static inline u32 dir_index_pos(const struct dir_index *ix,
				const struct dir_key *key, u32 disp)
{
	const u64 spread = (u64)disp | ((u64)disp << 32);
	const u64 x = key->w0 ^ key->w1 ^ (key->w1 >> 29) ^ spread;

	return (u32)((x * ix->ph_a2) >> ix->shift2);
}

/*
 * One direct lookup: a bucket, its displacement, one slot, two 64-bit compares.
 * The empty-slot test and the miss select are branchless, and there is no second
 * attempt: publication put every item at the slot this function computes.
 */
static inline u32 dir_index_lookup(const struct dir_index *ix,
				   const struct dir_key *key)
{
	const u32 b = dir_index_bucket(ix, key);
	const u32 pos = dir_index_pos(ix, key, ix->disp[b]);
	const struct dir_slot *slot = &ix->slot[pos];
	const u64 diff = (slot->key.w0 ^ key->w0) | (slot->key.w1 ^ key->w1);
	const u32 same = (u32)(diff == 0u);

	/*
	 * An empty slot has ent == 0, so (ent - 1) is DIR_HIT_NONE whether its
	 * zeroed key matches or not: no separate empty test is needed.
	 */
	return (slot->ent - 1u) | (0u - (same ^ 1u));
}

/*
 * The entry this caller hides, or DIR_HIT_NONE. The caller's bit first: a caller no
 * pair in this index names cannot be answered here, and no key is made for it. Then
 * one key from the values the walk already has and one direct lookup answer the
 * caller's own pair. A caller-0 record is the only pair a caller does not name
 * itself, so a set that has one is flagged at publication and its wildcard key is a
 * second direct lookup -- not a retry of the first, and not a scan: both keys are in
 * the table and each answers at its own slot.
 */
u32 dir_index_hidden(const struct dir_index *ix, u32 app, u32 hash,
			    u32 len, u64 head8, u64 tail8)
{
	const u32 own_app = app < TOSYA_APP_SPAN ? app : TOSYA_APP_SPAN;
	struct dir_key name, key;
	u32 hit;

	/* One compare, one load, one test, one branch: a caller the set does not name. */
	if (!dir_index_caller(ix, own_app))
		return DIR_HIT_NONE;
	name = dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);
	key = dir_pair_key(&name, own_app);
	hit = dir_index_lookup(ix, &key);

	if (ix->has_wild != 0u && own_app != TOSYA_APP_SPAN) {
		const struct dir_key wild = dir_pair_key(&name, TOSYA_APP_SPAN);
		const u32 w = dir_index_lookup(ix, &wild);
		const u32 use = 0u - (u32)(w != DIR_HIT_NONE);

		hit = (hit & ~use) | (w & use);
	}
	return hit;
}

/*
 * The mask direct map's "the table has to answer": not an entry index (those are
 * below TOSYA_HIDDEN_MAX) and not DIR_HIT_NONE, which is a real answer.
 */
#define DIR_MASK_SLOT_MISS 0xfffffffeu

/*
 * The cold path's first attempt. Publication put the first stored mask whose hash
 * lands on a position in that position, so one load and one compare find the mask a
 * dentry carries: the four values the key is made from are the four it stored. A
 * position another mask's hash already took, or one the four values do not confirm,
 * is left to the perfect table -- which is exact for every input, so this is only
 * ever a shortcut to the entry that table would name.
 */
static inline u32 dir_index_mask_slot(const struct dir_index *ix, u32 hash,
				      u32 len, u64 head8, u64 tail8)
{
	const u32 v = ix->mask_slot[hash & ix->mask_pos_mask];
	const u32 e = v - 1u;

	if (v == 0u)
		return DIR_MASK_SLOT_MISS;
	/*
	 * The entry's own four values, compared with the query's: equal means the
	 * table would answer with this entry, because the first entry a position
	 * took is also the first the perfect table was given for that key.
	 */
	if (ix->mask_hash[e] != hash || ix->mask_len[e] != len ||
	    dir_head8(ix->mask_ptr[e], len) != head8 ||
	    dir_tail8(ix->mask_ptr[e], len) != tail8)
		return DIR_MASK_SLOT_MISS;
	return e;
}

/*
 * The table's own answer: the mask lives in the same table as the names, under a key
 * with the mask domain bit, so this is one direct lookup.
 */
static u32 dir_index_mask_perfect(const struct dir_index *ix, u32 hash, u32 len,
				  u64 head8, u64 tail8)
{
	struct dir_key key =
		dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);

	key.w1 ^= DIR_KEY_MASK_BIT;
	return dir_index_lookup(ix, &key);
}

/*
 * The entry whose stored mask the dentry carries, when the slow path is handed one:
 * the direct map first, the perfect table when it cannot answer.
 */
u32 dir_index_mask(const struct dir_index *ix, u32 hash, u32 len,
			  u64 head8, u64 tail8)
{
	const u32 e = dir_index_mask_slot(ix, hash, len, head8, tail8);

	if (e != DIR_MASK_SLOT_MISS)
		return e;
	return dir_index_mask_perfect(ix, hash, len, head8, tail8);
}

/*
 * How many (caller, name) pairs the published set holds. A pair is what the index answers, so this -- not
 * the number of distinct names -- is what sizes it: a policy names a few uids and hides each of them from
 * many callers, and a table sized by the names would answer for a prefix of the pairs and drop the rest.
 */
static u32 dir_pair_count(const struct dir_names *s)
{
	const u32 slots = 1u << s->pair_bits;
	u32 i, n = 0;

	for (i = 0; i < slots; i++)
		n += s->pair[i] != 0u;
	return n;
}

/* Smallest power-of-two slot count that keeps items / slots <= 3/5. */
static u32 dir_index_bits(u32 items)
{
	u32 bits = DIR_SLOT_BITS_MIN;
	const u64 want = (u64)items * DIR_LOAD_DEN;

	while (bits < DIR_SLOT_BITS_MAX &&
	       want > (u64)(1u << bits) * DIR_LOAD_NUM)
		bits++;
	return bits;
}

/* One item waiting for a slot: a pair key or a mask key, and its entry. */
struct dir_item {
	struct dir_key key;
	u32 ent;
};

/*
 * Add @key to the publish-time item list unless an identical key is already
 * there. Identical keys are one answer -- a mask repeated by a name-hash
 * collision, or the same pair staged twice -- and the perfect table must not be
 * asked to hold two items at one position. @used is an open-addressed set of
 * item index + 1.
 */
static bool dir_item_add(struct dir_item *items, u32 *used, u32 cap, u32 *n,
			 const struct dir_key *key, u32 ent)
{
	const u32 mask = cap - 1u;
	u32 pos = (u32)(key->w0 * 0x9e3779b97f4a7c15ull) & mask;
	u32 i;

	for (i = 0; i < cap; i++) {
		const u32 cur = used[pos];

		if (cur == 0u) {
			used[pos] = *n + 1u;
			items[*n].key = *key;
			items[*n].ent = ent;
			(*n)++;
			return true;
		}
		if (items[cur - 1u].key.w0 == key->w0 &&
		    items[cur - 1u].key.w1 == key->w1)
			return true;
		pos = (pos + 1u) & mask;
	}
	return false;
}

/*
 * The cold path's direct map: one word per position, holding the first entry whose
 * stored mask hashes there. A position two entries share keeps the first; the other
 * one is answered by the perfect table below, which is why a conflict costs nothing
 * but the fallback.
 */
static void dir_mask_slot_fill(struct dir_index *ix)
{
	u32 i;

	memset(ix->mask_slot, 0,
	       (size_t)(ix->mask_pos_mask + 1u) * sizeof(u32));
	for (i = 0; i < ix->nent; i++) {
		const u32 pos = ix->mask_hash[i] & ix->mask_pos_mask;

		if (ix->mask_slot[pos] == 0u)
			ix->mask_slot[pos] = i + 1u;
	}
}

/* Fill's three answers: published, try another seed, or give up on allocation. */
#define DIR_FILL_OK 1
#define DIR_FILL_RETRY 0
#define DIR_FILL_FATAL (-1)

/*
 * Lay @set out in @ix with the seed already in ph_a1/ph_a2. Every mask (domain
 * bit set) and every pair becomes one item; the item list is deduped, buckets are
 * filled in index order, and each bucket scans displacements until all of its
 * keys reach free slots. A generation stamp keeps the in-bucket distinctness
 * test from clearing the slot array between tries.
 *
 * True means every item has a slot and the table has been verified against
 * dir_index_pos(); false means this seed could not do it and the caller tries
 * another seed, then a larger table. A false result never publishes.
 */
static int dir_index_fill(struct dir_index *ix, const struct dir_names *set,
			  const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 maxitems = npairs + nent;
	const u32 slots = 1u << ix->bits;
	const u32 buckets = 1u << ix->bucket_bits;
	u32 cap = 8u;
	struct dir_item *items = NULL;
	u32 *used = NULL; /* dedupe set, then the in-bucket stamp array */
	u32 *counts = NULL, *cursor = NULL, *order = NULL, *tmp_pos = NULL;
	u32 n = 0, i, b, gen = 0;
	bool ok = false, fatal = false;

	while (cap < maxitems * 2u && cap < (1u << 20))
		cap <<= 1u;
	/* slots <= maxitems / 0.6 < 2 * maxitems <= cap: the stamp array fits. */
	if (slots > cap) {
		fatal = true;
		goto out;
	}
	items = kvzalloc((size_t)cap * sizeof(*items), GFP_KERNEL);
	used = kvzalloc((size_t)cap * sizeof(u32), GFP_KERNEL);
	counts = kvzalloc((size_t)buckets * sizeof(u32), GFP_KERNEL);
	cursor = kvzalloc((size_t)buckets * sizeof(u32), GFP_KERNEL);
	order = kvzalloc((size_t)(maxitems != 0u ? maxitems : 1u) * sizeof(u32),
			 GFP_KERNEL);
	tmp_pos =
		kvzalloc((size_t)(maxitems != 0u ? maxitems : 1u) * sizeof(u32),
			 GFP_KERNEL);
	if (items == NULL || used == NULL || counts == NULL || cursor == NULL ||
	    order == NULL || tmp_pos == NULL) {
		fatal = true;
		goto out;
	}

	for (i = 0; i < nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask;
		struct dir_key key;

		/*
		 * The same pool the set took its mask from, asked the same way: same (hash, len), same
		 * blob, so the index and the set never disagree about what M is.
		 */
		if (dir_mask_pool_get(set, (u32)e->hash, e->len, &mask) != 0)
			goto out;
		ix->mask_len[i] = e->len;
		ix->name_hash[i] = dir_vfs_hash(parent, name, e->len);
		ix->name_key[i] = dir_key_make(set->key0, set->key1,
					       ix->name_hash[i], e->len,
					       dir_head8(name, e->len),
					       dir_tail8(name, e->len));
		ix->mask_hash[i] = dir_vfs_hash(parent, mask, e->len);
		ix->mask_ptr[i] = mask;
		key = dir_key_make(set->key0, set->key1, ix->mask_hash[i],
				   e->len, dir_head8(mask, e->len),
				   dir_tail8(mask, e->len));
		key.w1 ^= DIR_KEY_MASK_BIT;
		if (!dir_item_add(items, used, cap, &n, &key, i + 1u))
			goto out;
	}
	ix->has_wild = 0u;
	for (i = 0; i < (1u << set->pair_bits); i++) {
		const u32 pair = set->pair[i];
		struct dir_key key;
		u32 app, ent;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= nent)
			goto out; /* the set disagrees with itself: no index */
		if (app == TOSYA_APP_SPAN) {
			/*
			 * Every caller's bit, because a caller-0 record answers every
			 * caller: the query's test stays one test, and the wildcard key
			 * is still the second lookup dir_index_hidden() makes.
			 */
			ix->has_wild = 1u;
			memset(ix->callers, 0xff, DIR_CALLERS_BYTES);
		} else {
			__set_bit(app, ix->callers);
		}
		key = dir_pair_key(&ix->name_key[ent], app);
		if (!dir_item_add(items, used, cap, &n, &key, ent + 1u))
			goto out;
	}
	if (n == 0u) { /* an empty table is trivially perfect */
		ok = true;
		goto out;
	}

	memset(used, 0, (size_t)slots * sizeof(u32));
	for (i = 0; i < n; i++)
		counts[dir_index_bucket(ix, &items[i].key)]++;
	for (b = 1; b < buckets; b++)
		cursor[b] = cursor[b - 1u] + counts[b - 1u];
	for (i = 0; i < n; i++) {
		const u32 at = dir_index_bucket(ix, &items[i].key);

		order[cursor[at]++] = i;
	}
	for (b = 0; b < buckets; b++) {
		const u32 start = cursor[b] - counts[b];
		const u32 end = cursor[b];
		u32 d;

		if (start == end) {
			ix->disp[b] = 0u;
			continue;
		}
		for (d = 0; d < DIR_DISP_TRIES; d++) {
			u32 j, free = 1u;

			gen++;
			for (j = start; j < end; j++) {
				const struct dir_item *it = &items[order[j]];
				const u32 pos = dir_index_pos(ix, &it->key, d);

				if (ix->slot[pos].ent != 0u ||
				    used[pos] == gen) {
					free = 0u;
					break;
				}
				used[pos] = gen;
				tmp_pos[j - start] = pos;
			}
			if (free == 0u)
				continue;
			for (j = start; j < end; j++) {
				const struct dir_item *it = &items[order[j]];
				const u32 pos = tmp_pos[j - start];

				ix->slot[pos].key = it->key;
				ix->slot[pos].ent = it->ent;
			}
			ix->disp[b] = d;
			break;
		}
		if (d == DIR_DISP_TRIES)
			goto out;
	}
	/* Ask every item for its slot exactly the way a query does. */
	for (i = 0; i < n; i++) {
		const struct dir_item *it = &items[i];
		const u32 at = dir_index_bucket(ix, &it->key);
		const u32 pos = dir_index_pos(ix, &it->key, ix->disp[at]);
		const struct dir_slot *slot = &ix->slot[pos];

		if (slot->ent != it->ent || slot->key.w0 != it->key.w0 ||
		    slot->key.w1 != it->key.w1)
			goto out;
	}
	if ((u64)n * DIR_LOAD_DEN > (u64)slots * DIR_LOAD_NUM)
		goto out;
	dir_mask_slot_fill(ix);
	ok = true;
out:
	kvfree(tmp_pos);
	kvfree(order);
	kvfree(cursor);
	kvfree(counts);
	kvfree(used);
	kvfree(items);
	if (ok)
		return DIR_FILL_OK;
	return fatal ? DIR_FILL_FATAL : DIR_FILL_RETRY;
}

/*
 * Build one parent's index of @set. Everything here runs at publication, never in
 * a query.
 *
 * The size starts from the number of items the table must hold -- every pair
 * plus every mask -- at a load of at most 3/5. At that size each of
 * DIR_PH_SEEDS seeds gets a full displacement pass; a pass that cannot place a
 * bucket is retried with another seed, and only when every seed fails does the
 * table grow by one bit and start again. A table that cannot be built at any
 * size -- or an allocation that fails -- leaves the parent with no index: every
 * name is answered by the filesystem there, which is the only alternative to
 * answering for all of them, and it is what makes the publication fail open
 * instead of half open.
 */
struct dir_index *dir_index_build(const struct dir_names *set,
					 const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 entries = nent != 0u ? nent : 1u;
	const size_t keys = (size_t)entries * sizeof(struct dir_key);
	const size_t ptrs = (size_t)entries * sizeof(const u8 *);
	const size_t hashes = (size_t)entries * sizeof(u32);
	u32 bits;

	for (bits = dir_index_bits(npairs + nent); bits <= DIR_SLOT_BITS_MAX;
	     bits++) {
		const u32 slots = 1u << bits;
		/* At least one bucket: bits >= 3, so slots / 4 >= 2. */
		const u32 bucket_bits = bits > 3u ? bits - 2u : 1u;
		const u32 buckets = 1u << bucket_bits;
		const size_t disp = (size_t)buckets * sizeof(u32);
		struct dir_index *ix;
		u8 *p;
		size_t total;
		u32 seed;

		/*
		 * One allocation: the header, the perfect table, the cold path's
		 * direct map, the caller bitmap, the displacements, and the
		 * per-entry key and two hash arrays. A slot is the 128-bit key
		 * itself, so a lookup compares two words and never reaches into
		 * the set, and kvzalloc() leaves the bitmap and the direct map
		 * zeroed, which is their "nothing here" state.
		 */
		total = sizeof(*ix) + 8u;
		total += (size_t)slots * sizeof(struct dir_slot) + 8u;
		total += (size_t)slots * sizeof(u32) + 8u;
		total += DIR_CALLERS_BYTES + 8u;
		total += disp + 8u;
		total += keys + 8u;
		total += ptrs + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL)
			return NULL;
		p = DIR_ALIGN((u8 *)ix + sizeof(*ix));
		ix->slot = (struct dir_slot *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(struct dir_slot));
		ix->mask_slot = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(u32));
		ix->callers = (unsigned long *)p;
		p = DIR_ALIGN(p + DIR_CALLERS_BYTES);
		ix->disp = (u32 *)p;
		p = DIR_ALIGN(p + disp);
		ix->name_key = (struct dir_key *)p;
		p = DIR_ALIGN(p + keys);
		ix->mask_ptr = (const u8 **)p;
		p = DIR_ALIGN(p + ptrs);
		ix->mask_len = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->name_hash = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->mask_hash = (u32 *)p;
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->nent = nent;
		ix->bits = bits;
		ix->bucket_bits = bucket_bits;
		ix->shift1 = 64u - bucket_bits;
		ix->shift2 = 64u - bits;
		ix->mask_pos_mask = slots - 1u;
		ix->bytes = (u32)total;
		for (seed = 0; seed < DIR_PH_SEEDS; seed++) {
			int rc;

			ix->ph_a1 = dir_ph_a1[seed];
			ix->ph_a2 = dir_ph_a2[seed];
			rc = dir_index_fill(ix, set, parent);
			if (rc == DIR_FILL_OK)
				return ix;
			if (rc == DIR_FILL_FATAL) {
				kvfree(ix);
				return NULL;
			}
			/* Clear what the failed seed wrote before the next one. */
			memset(ix->slot, 0,
			       (size_t)slots * sizeof(struct dir_slot));
			memset(ix->disp, 0, disp);
		}
		/* Every seed failed at this size: grow and start over. */
		kvfree(ix);
	}
	return NULL;
}

/* Publish a new index for every registered parent; called with g_dir_sem held for writing. */
void dir_guards_index(struct dir_names *set)
{
	u32 i;

	for (i = 0; i < g_dir_guards; i++) {
		struct dir_guard *g = g_dir_guard[i];
		struct dir_index *ix, *old;

		if (g == NULL)
			continue;
		ix = set != NULL ? dir_index_build(set, g->dentry) : NULL;
		if (set != NULL && ix == NULL)
			pr_warn_once(
				"tosya: inode %llu has no name index; it hides nothing\n",
				(unsigned long long)g->ino);
		old = rcu_dereference_protected(g->idx,
						lockdep_is_held(&g_dir_sem));
		rcu_assign_pointer(g->idx, ix);
		if (old != NULL)
			dir_index_free(old);
	}
}
/* TOSYA_DIR_END */
