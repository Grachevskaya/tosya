// SPDX-License-Identifier: GPL-2.0
/*
 * inode_index.c - RCU-published cuckoo index for shadowed APK/library inodes.
 *
 * Every newly created inode queries tosya_index_get() in two bucket reads
 * (constant work for hit and miss alike). Stream updates stage insertions
 * under g_shadow_lock and atomically publish a rebuilt table via RCU.
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "inode_internal.h"

#ifndef TOSYA_HOST_TEST
/* TOSYA_SHADOW_BEGIN: lifted by scripts/extract_shadow.py */
static struct tosya_index __rcu *g_index;
static struct tosya_index *g_staging;

#ifdef TOSYA_SHADOW_TEST
static unsigned long g_index_reads;
#define INDEX_READ() (g_index_reads++)
#else
#define INDEX_READ() \
	do {         \
	} while (0)
#endif

static u64 index_hash(u64 dev, u64 ino)
{
	return (u64)dev * 0x9e3779b97f4a7c15ULL ^ (ino + 0x165667b19e3779f9ULL);
}

static u32 index_bucket(u64 h, u32 bits)
{
	return (u32)(h >> (64 - bits));
}

static u32 index_other(u64 h, u32 bits)
{
	return (u32)((h * 0x9e3779b97f4a7c15ULL) >> (64 - bits));
}

static struct tosya_index *index_new(u32 bits)
{
	size_t slots = (size_t)(1u << bits) * sizeof(struct tosya_index_slot);
	struct tosya_index *ix = kvzalloc(sizeof(*ix) + slots, GFP_KERNEL);

	if (ix == NULL)
		return NULL;
	ix->bits = bits;
	ix->slot = (struct tosya_index_slot *)(ix + 1);
	return ix;
}

static struct tosya_shadow *index_lookup(struct tosya_index *ix, u32 dev,
					 u64 ino)
{
	u64 h = index_hash(dev, ino);
	u32 b1 = index_bucket(h, ix->bits);
	u32 b2 = index_other(h, ix->bits);
	struct tosya_shadow *found = NULL;

	if (b2 == b1)
		b2 = b1 ^ 1u;
	INDEX_READ();
	if (ix->slot[b1].s != NULL && ix->slot[b1].dev == dev &&
	    ix->slot[b1].ino == ino)
		found = ix->slot[b1].s;
	INDEX_READ();
	if (ix->slot[b2].s != NULL && ix->slot[b2].dev == dev &&
	    ix->slot[b2].ino == ino)
		found = ix->slot[b2].s;
	return found;
}

static bool index_insert(struct tosya_index *ix, u32 dev, u64 ino,
			 struct tosya_shadow *s)
{
	struct tosya_index_slot cur = { .dev = dev, .ino = ino, .s = s };
	u64 h = index_hash(dev, ino);
	u32 b1, b2, i;
	u32 round;

	b1 = index_bucket(h, ix->bits);
	b2 = index_other(h, ix->bits);
	if (b2 == b1)
		b2 = b1 ^ 1u;
	for (i = 0; i < 2; i++) {
		struct tosya_index_slot *slot = &ix->slot[i ? b2 : b1];

		if (slot->s != NULL && slot->dev == dev && slot->ino == ino) {
			WRITE_ONCE(slot->s, s);
			return true;
		}
	}
	for (round = 0; round < TOSYA_INDEX_ROUNDS; round++) {
		b1 = index_bucket(h, ix->bits);
		b2 = index_other(h, ix->bits);

		if (b2 == b1)
			b2 = b1 ^ 1u;
		if (ix->slot[b1].s == NULL) {
			ix->slot[b1] = cur;
			ix->used++;
			return true;
		}
		if (ix->slot[b2].s == NULL) {
			ix->slot[b2] = cur;
			ix->used++;
			return true;
		}
		cur = ix->slot[b1];
		ix->slot[b1].dev = dev;
		ix->slot[b1].ino = ino;
		ix->slot[b1].s = s;
		dev = cur.dev;
		ino = cur.ino;
		s = cur.s;
		h = index_hash(dev, ino);
	}
	return false;
}

void tosya_index_rebuild_locked(void)
{
	struct tosya_index *old, *ni;
	u32 bits, i, live = 0;

	old = rcu_dereference_protected(g_index,
					lockdep_is_held(&g_shadow_lock));
	for (i = 0; i < g_shadow_n; i++)
		if (!g_shadow[i]->parked)
			live++;
	bits = TOSYA_INDEX_MIN_BITS;
	while (bits < TOSYA_INDEX_MAX_BITS && (1u << (bits - 1u)) < live * 2u)
		bits++;
	for (ni = NULL; ni == NULL && bits <= TOSYA_INDEX_MAX_BITS; bits++) {
		bool placed = true;

		ni = index_new(bits);
		if (ni == NULL)
			return;
		for (i = 0; i < g_shadow_n && placed; i++) {
			if (g_shadow[i]->parked)
				continue;
			placed = index_insert(ni, g_shadow[i]->dev,
					      g_shadow[i]->ino, g_shadow[i]);
		}
		if (!placed) {
			kvfree(ni);
			ni = NULL;
		}
	}
	if (ni == NULL) {
		pr_warn_once(
			"tosya: the apk index has no room for every record\n");
		return;
	}
	rcu_assign_pointer(g_index, ni);
	if (old != NULL)
		kvfree_rcu(old, rcu);
	kvfree(g_staging);
	g_staging = NULL;
}

struct tosya_shadow *tosya_index_get(u32 dev, u64 ino)
{
	struct tosya_index *ix;
	struct tosya_shadow *found = NULL;

	rcu_read_lock();
	ix = rcu_dereference(g_index);
	if (ix != NULL)
		found = index_lookup(ix, dev, ino);
	if (found != NULL && READ_ONCE(found->parked))
		found = NULL;
	rcu_read_unlock();
	return found;
}

struct tosya_shadow *tosya_index_get_staging(u32 dev, u64 ino)
{
	if (g_staging == NULL)
		return NULL;
	return index_lookup(g_staging, dev, ino);
}

bool tosya_index_has_staging(void)
{
	return READ_ONCE(g_staging) != NULL;
}

static bool index_put_wider(void)
{
	u32 bits;

	for (bits = g_staging->bits + 1u; bits <= TOSYA_INDEX_MAX_BITS;
	     bits++) {
		struct tosya_index *ni = index_new(bits);
		bool placed = true;
		u32 i;

		if (ni == NULL)
			return false;
		for (i = 0; i < g_shadow_n && placed; i++) {
			if (g_shadow[i]->parked)
				continue;
			placed = index_insert(ni, g_shadow[i]->dev,
					      g_shadow[i]->ino, g_shadow[i]);
		}
		if (placed) {
			kvfree(g_staging);
			g_staging = ni;
			return true;
		}
		kvfree(ni);
	}
	pr_warn_once("tosya: the apk index has no room for every record\n");
	return false;
}

bool tosya_index_put(u32 dev, u64 ino, struct tosya_shadow *s)
{
	struct tosya_index *ix = g_staging;

	if (ix == NULL) {
		ix = index_new(TOSYA_INDEX_MIN_BITS);
		if (ix == NULL)
			return false;
		g_staging = ix;
	}
	if (index_insert(ix, dev, ino, s))
		return true;
	return index_put_wider();
}

void tosya_index_free_locked(void)
{
	struct tosya_index *ix = rcu_dereference_protected(
		g_index, lockdep_is_held(&g_shadow_lock));

	rcu_assign_pointer(g_index, NULL);
	synchronize_rcu();
	kvfree(ix);
	kvfree(g_staging);
	g_staging = NULL;
}
/* TOSYA_SHADOW_END */
#endif
