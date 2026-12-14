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

// Odd 64-bit multiplier seeds tried before growing the bucket table.
static const u64 dir_ph_seeds[DIR_PH_SEEDS] = {
	0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull, 0x94d049bb133111ebull,
	0xd6e8feb86659fd93ull, 0xa0761d6478bd642full, 0xe7037ed1a0b428dbull,
	0x8ebc6af09c88c6e3ull, 0x589965cc75374cc3ull, 0xc2b2ae3d27d4eb4full,
	0x165667b19e3779f9ull, 0x27d4eb2f165667c5ull, 0x85ebca77c2b2ae63ull,
	0xff51afd7ed558ccdull, 0xc4ceb9fe1a85ec53ull, 0x9e3779b185ebca87ull,
	0x517cc1b727220a95ull,
};

static u32 dir_pair_count(const struct dir_names *s)
{
	const u32 slots = 1u << s->pair_bits;
	u32 i, n = 0;

	for (i = 0; i < slots; i++)
		n += s->pair[i] != 0u;
	return n;
}

/* Smallest power-of-two bucket count that keeps average load <= 0.5 items/bucket. */
static u32 dir_index_bits(u32 items)
{
	u32 bits = DIR_BUCKET_BITS_MIN;

	while (bits < DIR_BUCKET_BITS_MAX &&
	       (u64)items * 2u > (u64)(1u << bits))
		bits++;
	return bits;
}

struct dir_ent_meta {
	u64 head8;
	u64 tail8;
	u32 nh;
	u32 len;
};

/* Insert one (fp, mask_ptr, mask_hash, ent) into its single 3-way bucket. */
static bool dir_bucket_insert(struct dir_index *ix, u64 fp, const u8 *mask_ptr,
			      u32 mask_hash, u32 ent)
{
	const u32 pos = dir_bucket_pos(ix, fp);
	struct dir_bucket *bk = &ix->bucket[pos];
	u32 k;

	for (k = 0; k < DIR_BUCKET_WAYS; k++) {
		if (bk->fp[k] == fp)
			return false;
		if (bk->fp[k] == 0ull) {
			bk->fp[k] = fp;
			bk->mask_ptr[k] = mask_ptr;
			bk->mask_hash[k] = mask_hash;
#ifndef __KERNEL__
			ix->bucket_ent[pos * DIR_BUCKET_WAYS + k] = ent + 1u;
#else
			(void)ent;
#endif
			return true;
		}
	}
	return false;
}

/* Fill's three answers: published, try another seed, or give up on allocation. */
#define DIR_FILL_OK 1
#define DIR_FILL_RETRY 0
#define DIR_FILL_FATAL (-1)

static void dir_sort_u32(u32 *a, u32 n)
{
	u32 gap, i, j;

	for (gap = n >> 1; gap > 0u; gap >>= 1) {
		for (i = gap; i < n; i++) {
			const u32 v = a[i];

			for (j = i; j >= gap && a[j - gap] > v; j -= gap)
				a[j] = a[j - gap];
			a[j] = v;
		}
	}
}

struct dir_group_meta {
	u64 hash;
	u32 off;
	u32 len;
};

static u64 dir_ent_list_hash(const u32 *ents, u32 n)
{
	u64 h = 0xcbf29ce484222325ull ^ ((u64)n << 32);
	u32 i;

	for (i = 0; i < n; i++) {
		h ^= ents[i];
		h *= 0x100000001b3ull;
	}
	return h;
}

/*
 * Fold callers with identical hidden-entry sets (with wildcard entries pre-merged)
 * into shared group_ids once per published dir_names set. All protected parent
 * directories share set->group_map and set->gpairs.
 */
bool dir_names_group_build(struct dir_names *set)
{
	const u32 slots = 1u << set->pair_bits;
	const u32 npairs = dir_pair_count(set);
	u32 *raw = NULL, *wild = NULL, *merged = NULL, *gents = NULL;
	struct dir_group_meta *metas = NULL;
	u32 nraw = 0, nwild = 0, nents_used = 0, nents_cap = 0;
	u32 i, gcap = 0;
	bool ok = false;

	set->wild_group = DIR_GROUP_NONE;
	set->ngroups = 0;
	set->ngpairs = 0;
	set->gpairs = NULL;
	for (i = 0; i < TOSYA_APP_SPAN; i++)
		set->group_map[i] = DIR_GROUP_NONE;
	memset(set->caller_bm, 0, sizeof(set->caller_bm));
	if (npairs == 0u)
		return true;

	raw = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	wild = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	merged = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	if (raw == NULL || wild == NULL || merged == NULL)
		goto out;

	for (i = 0; i < slots; i++) {
		const u32 pair = set->pair[i];
		u32 app, ent;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= set->nent)
			goto out;
		if (app == TOSYA_APP_SPAN)
			wild[nwild++] = ent;
		else if (app < TOSYA_APP_SPAN)
			raw[nraw++] = DIR_PAIR_MAKE(app, ent);
	}
	if (nwild > 1u) {
		u32 w = 1u;

		dir_sort_u32(wild, nwild);
		for (i = 1u; i < nwild; i++)
			if (wild[i] != wild[w - 1u])
				wild[w++] = wild[i];
		nwild = w;
	}
	if (nraw > 1u)
		dir_sort_u32(raw, nraw);

	gcap = nraw + 1u;
	metas = kvzalloc((size_t)gcap * sizeof(*metas), GFP_KERNEL);
	nents_cap = npairs + nwild;
	if (nents_cap < 16u)
		nents_cap = 16u;
	gents = kvzalloc((size_t)nents_cap * sizeof(u32), GFP_KERNEL);
	if (metas == NULL || gents == NULL)
		goto out;

	if (nwild > 0u) {
		const u16 wg = set->ngroups++;

		metas[wg].hash = dir_ent_list_hash(wild, nwild);
		metas[wg].off = nents_used;
		metas[wg].len = nwild;
		memcpy(gents + nents_used, wild, (size_t)nwild * sizeof(u32));
		nents_used += nwild;
		set->wild_group = wg;
		for (i = 0; i < TOSYA_APP_SPAN; i++)
			set->group_map[i] = wg;
	}

	i = 0;
	while (i < nraw) {
		const u32 app = DIR_PAIR_APP(raw[i]);
		u32 j = i, a_end, nm = 0, ia, iw, g;
		u64 h;

		while (j < nraw && DIR_PAIR_APP(raw[j]) == app)
			j++;
		a_end = j;
		ia = i;
		iw = 0;
		while (ia < a_end || iw < nwild) {
			u32 v;

			if (iw >= nwild) {
				v = DIR_PAIR_ENT(raw[ia++]);
			} else if (ia >= a_end) {
				v = wild[iw++];
			} else {
				const u32 va = DIR_PAIR_ENT(raw[ia]);
				const u32 vw = wild[iw];

				if (va < vw) {
					v = va;
					ia++;
				} else if (vw < va) {
					v = vw;
					iw++;
				} else {
					v = va;
					ia++;
					iw++;
				}
			}
			if (nm == 0u || merged[nm - 1u] != v)
				merged[nm++] = v;
		}
		h = dir_ent_list_hash(merged, nm);
		for (g = 0; g < set->ngroups; g++) {
			if (metas[g].len == nm && metas[g].hash == h &&
			    memcmp(gents + metas[g].off, merged,
				   (size_t)nm * sizeof(u32)) == 0)
				break;
		}
		if (g == set->ngroups) {
			if (set->ngroups >= DIR_GROUP_NONE)
				goto out;
			if (nents_used + nm > nents_cap) {
				u32 next_cap = nents_cap * 2u;
				u32 *grown;

				while (next_cap < nents_used + nm)
					next_cap *= 2u;
				grown = kvzalloc((size_t)next_cap * sizeof(u32),
						 GFP_KERNEL);
				if (grown == NULL)
					goto out;
				memcpy(grown, gents,
				       (size_t)nents_used * sizeof(u32));
				kvfree(gents);
				gents = grown;
				nents_cap = next_cap;
			}
			metas[g].hash = h;
			metas[g].off = nents_used;
			metas[g].len = nm;
			memcpy(gents + nents_used, merged,
			       (size_t)nm * sizeof(u32));
			nents_used += nm;
			set->ngroups++;
		}
		set->group_map[app] = (u16)g;
		i = a_end;
	}

	if (nents_used > 0u) {
		u32 g, k;

		set->gpairs =
			kvzalloc((size_t)nents_used * sizeof(u32), GFP_KERNEL);
		if (set->gpairs == NULL)
			goto out;
		for (g = 0; g < set->ngroups; g++) {
			for (k = 0; k < metas[g].len; k++)
				set->gpairs[set->ngpairs++] = DIR_PAIR_MAKE(
					g, gents[metas[g].off + k] + 1u);
		}
	}
	if (set->wild_group != DIR_GROUP_NONE) {
		memset(set->caller_bm, 0xff, sizeof(set->caller_bm));
	} else {
		for (i = 0; i < TOSYA_APP_SPAN; i++) {
			if (set->group_map[i] != DIR_GROUP_NONE)
				set->caller_bm[i >> 6] |= 1ull << (i & 63u);
		}
	}
	ok = true;
out:
	kvfree(gents);
	kvfree(metas);
	kvfree(merged);
	kvfree(wild);
	kvfree(raw);
	return ok;
}

/*
 * Precompute per-entry VFS hash, edge words, and parent-salted mask hash once
 * before trying bucket seeds.
 */
static bool dir_index_prep_ents(const struct dir_names *set,
				struct dir_ent_meta *meta,
				struct dir_mask_val *masks,
				const struct dentry *parent)
{
	u32 i;

	for (i = 0; i < set->nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask;
		const u32 nh = dir_vfs_hash(parent, name, e->len);

		if (dir_mask_pool_get(set, (u32)e->hash, e->len, &mask) != 0)
			return false;
		meta[i].head8 = dir_head8(name, e->len);
		meta[i].tail8 = e->len > 8u ? dir_tail8(name, e->len) :
					      meta[i].head8;
		meta[i].nh = nh;
		meta[i].len = e->len;
		masks[i].hash = dir_vfs_hash(parent, mask, e->len);
		masks[i].ptr = mask;
	}
	return true;
}

/*
 * Lay @set out in @ix using single-cacheline 3-way buckets with @ix->ph_a over
 * the deduplicated rule-set groups already built on @set.
 */
static int dir_index_fill(struct dir_index *ix, const struct dir_names *set,
			  const struct dir_ent_meta *meta,
			  const struct dir_mask_val *masks)
{
	u32 i;

	ix->group = set->group_map;
	ix->caller_bm = set->caller_bm;
	ix->wild_group = set->wild_group;
	ix->ngroups = set->ngroups;
	for (i = 0; i < set->ngpairs; i++) {
		const u32 pair = set->gpairs[i];
		const u32 grp = DIR_PAIR_APP(pair);
		const u32 ent = DIR_PAIR_ENT(pair) - 1u;
		const struct dir_ent_meta *m = &meta[ent];
		const u64 fp = dir_fp_make(ix->key0, ix->key1, ix->ph_a, grp,
					   m->nh, m->len, m->head8, m->tail8);

		if (!dir_bucket_insert(ix, fp, masks[ent].ptr, masks[ent].hash,
				       ent))
			return DIR_FILL_RETRY;
	}
	return DIR_FILL_OK;
}

/*
 * Build one parent's single-cacheline 3-way index of @set.
 */
struct dir_index *dir_index_build(const struct dir_names *set,
				  const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 entries = nent != 0u ? nent : 1u;
	struct dir_ent_meta *meta =
		kvzalloc((size_t)entries * sizeof(*meta), GFP_KERNEL);
	struct dir_mask_val *tmp_masks =
		kvzalloc((size_t)entries * sizeof(*tmp_masks), GFP_KERNEL);
	u32 bits;

#ifdef __KERNEL__
	BUILD_BUG_ON(sizeof(struct dir_bucket) != 64);
#endif

	if (meta == NULL || tmp_masks == NULL ||
	    !dir_index_prep_ents(set, meta, tmp_masks, parent)) {
		kvfree(meta);
		kvfree(tmp_masks);
		return NULL;
	}

	for (bits = dir_index_bits(set->ngpairs); bits <= DIR_BUCKET_BITS_MAX;
	     bits++) {
		const u32 nbuckets = 1u << bits;
		const size_t buckets_bytes =
			(size_t)nbuckets * sizeof(struct dir_bucket);
		struct dir_index *ix;
		u8 *p;
		size_t total;
		u32 seed;

		total = sizeof(*ix) + 64u;
		total += buckets_bytes + 8u;
#ifndef __KERNEL__
		total += (size_t)nbuckets * DIR_BUCKET_WAYS * sizeof(u32) + 8u;
		total += (size_t)entries * sizeof(struct dir_mask_val) + 8u;
		total += (size_t)entries * sizeof(u32) + 8u;
		total += (size_t)entries * sizeof(u32) + 8u;
#endif
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL) {
			kvfree(meta);
			kvfree(tmp_masks);
			return NULL;
		}
		p = (u8 *)(((unsigned long)((u8 *)ix + sizeof(*ix)) + 63ul) &
			   ~63ul);
		ix->bucket = (struct dir_bucket *)p;
#ifndef __KERNEL__
		p = DIR_ALIGN(p + buckets_bytes);
		ix->bucket_ent = (u32 *)p;
		p = DIR_ALIGN(p +
			      (size_t)nbuckets * DIR_BUCKET_WAYS * sizeof(u32));
		ix->mask = (struct dir_mask_val *)p;
		p = DIR_ALIGN(p +
			      (size_t)entries * sizeof(struct dir_mask_val));
		ix->mask_len = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)entries * sizeof(u32));
		ix->name_hash = (u32 *)p;
		{
			u32 i;

			for (i = 0; i < nent; i++) {
				ix->mask[i] = tmp_masks[i];
				ix->mask_len[i] = meta[i].len;
				ix->name_hash[i] = meta[i].nh;
			}
		}
#endif
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->nent = nent;
		ix->bits = bits;
		ix->shift = 64u - bits;
		ix->bytes = (u32)total;
		for (seed = 0; seed < DIR_PH_SEEDS; seed++) {
			ix->ph_a = dir_ph_seeds[seed];
			if (dir_index_fill(ix, set, meta, tmp_masks) ==
			    DIR_FILL_OK) {
				kvfree(meta);
				kvfree(tmp_masks);
				return ix;
			}
			memset(ix->bucket, 0, buckets_bytes);
#ifndef __KERNEL__
			memset(ix->bucket_ent, 0,
			       (size_t)nbuckets * DIR_BUCKET_WAYS *
				       sizeof(u32));
#endif
		}
		kvfree(ix);
	}
	kvfree(meta);
	kvfree(tmp_masks);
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
