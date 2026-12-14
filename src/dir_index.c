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
// Single-allocation index; release after an RCU grace period.
void dir_index_free(struct dir_index *ix)
{
	if (ix != NULL)
		kvfree_rcu(ix, rcu);
}

// Multiply-shift seed pairs tried before growing the table.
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

/* Insert one (key, mask_ptr, mask_hash, ent) slot using 2-bucket cuckoo kicks. */
static bool dir_cuckoo_insert(struct dir_index *ix, struct dir_slot cur)
{
	u32 kick;

	for (kick = 0; kick < DIR_CUCKOO_KICKS; kick++) {
		const u32 p1 = dir_index_pos1(ix, &cur.key);
		const u32 p2 = dir_index_pos2(ix, &cur.key, p1);
		struct dir_slot *s1 = &ix->slot[p1];
		struct dir_slot *s2 = &ix->slot[p2];
		struct dir_slot *dst;
		struct dir_slot evicted;

		if (s1->ent == 0u ||
		    (s1->key.w0 == cur.key.w0 && s1->key.w1 == cur.key.w1)) {
			*s1 = cur;
			return true;
		}
		if (s2->ent == 0u ||
		    (s2->key.w0 == cur.key.w0 && s2->key.w1 == cur.key.w1)) {
			*s2 = cur;
			return true;
		}
		dst = (kick & 1u) ? s2 : s1;
		evicted = *dst;
		*dst = cur;
		cur = evicted;
	}
	return false;
}

/* Fill's three answers: published, try another seed, or give up on allocation. */
#define DIR_FILL_OK 1
#define DIR_FILL_RETRY 0
#define DIR_FILL_FATAL (-1)

/*
 * Lay @set out in @ix using 2-bucket cuckoo hashing with ph_a1/ph_a2.
 */
static int dir_index_fill(struct dir_index *ix, const struct dir_names *set,
			  const struct dentry *parent)
{
	const u32 nent = set->nent;
	u32 i;

	for (i = 0; i < nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask;

		if (dir_mask_pool_get(set, (u32)e->hash, e->len, &mask) != 0)
			return DIR_FILL_FATAL;
		ix->mask_len[i] = e->len;
		ix->name_hash[i] = dir_vfs_hash(parent, name, e->len);
		ix->name_key[i] = dir_key_make(set->key0, set->key1,
					       ix->name_hash[i], e->len,
					       dir_head8(name, e->len),
					       dir_tail8(name, e->len));
		ix->mask[i].hash = dir_vfs_hash(parent, mask, e->len);
		ix->mask[i].ptr = mask;
	}
	ix->has_wild = 0u;
	memset(ix->callers, 0, DIR_CALLERS_BYTES);
	for (i = 0; i < (1u << set->pair_bits); i++) {
		const u32 pair = set->pair[i];
		struct dir_slot cur;
		u32 app, ent;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= nent)
			return DIR_FILL_FATAL;
		if (app == TOSYA_APP_SPAN) {
			ix->has_wild = 1u;
			memset(ix->callers, 0xff, DIR_CALLERS_BYTES);
		} else {
			__set_bit(app, ix->callers);
		}
		cur.key = dir_pair_key(&ix->name_key[ent], app);
		cur.mask_ptr = ix->mask[ent].ptr;
		cur.mask_hash = ix->mask[ent].hash;
		cur.ent = ent + 1u;
		if (!dir_cuckoo_insert(ix, cur))
			return DIR_FILL_RETRY;
	}
	return DIR_FILL_OK;
}

/*
 * Build one parent's single-level 2-bucket cuckoo index of @set.
 */
struct dir_index *dir_index_build(const struct dir_names *set,
				  const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 entries = nent != 0u ? nent : 1u;
	const size_t keys = (size_t)entries * sizeof(struct dir_key);
	const size_t masks = (size_t)entries * sizeof(struct dir_mask_val);
	const size_t hashes = (size_t)entries * sizeof(u32);
	u32 bits;

	for (bits = dir_index_bits(npairs); bits <= DIR_SLOT_BITS_MAX; bits++) {
		const u32 slots = 1u << bits;
		struct dir_index *ix;
		u8 *p;
		size_t total;
		u32 seed;

		total = sizeof(*ix) + 32u;
		total += (size_t)slots * sizeof(struct dir_slot) + 8u;
		total += DIR_CALLERS_BYTES + 8u;
		total += keys + 8u;
		total += masks + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL)
			return NULL;
		p = (u8 *)(((unsigned long)((u8 *)ix + sizeof(*ix)) + 31ul) &
			   ~31ul);
		ix->slot = (struct dir_slot *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(struct dir_slot));
		ix->callers = (unsigned long *)p;
		p = DIR_ALIGN(p + DIR_CALLERS_BYTES);
		ix->name_key = (struct dir_key *)p;
		p = DIR_ALIGN(p + keys);
		ix->mask = (struct dir_mask_val *)p;
		p = DIR_ALIGN(p + masks);
		ix->mask_len = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->name_hash = (u32 *)p;
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->nent = nent;
		ix->bits = bits;
		ix->shift = 64u - bits;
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
			memset(ix->slot, 0,
			       (size_t)slots * sizeof(struct dir_slot));
		}
		kvfree(ix);
	}
	return NULL;
}

/* Publish a new index for every registered parent; called with g_dir_sem held for writing. */
void dir_guards_index(struct dir_names *set)
{
	u32 i;

	for (i = 0; i < g_dir_guards; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct dir_index *ix, *old;

		if (g->inode == NULL)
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
