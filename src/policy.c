// SPDX-License-Identifier: GPL-2.0
/*
 * policy.c - hot-path UID hiding query and immutable snapshot lifecycle.
 *
 * The table builder lives in policy_build.c. This unit owns the RCU-published
 * snapshot, the constant-shape target lookup, and untagged-caller handling.
 */
#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sort.h>
#ifndef TOSYA_HOST_BUILD
struct cred;
#endif
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/user.h>
#include <linux/vmalloc.h>

#include "policy_internal.h"

/*
 * Zeroed stand-in tables so the hot path needs no NULL check when no policy
 * is loaded.
 */
static struct uid_pair64 dummy_tgt64[POLICY_MIN_LINES * POLICY_WAY];
static struct uid_pair dummy_tgt[POLICY_MIN_LINES * POLICY_WAY];
static u64 dummy_mask_pool[POLICY_MIN_LINES * POLICY_WAY];
static u16 dummy_cid[POLICY_APP_ID_SPAN];

struct policy g_policy_empty = {
	.hot = {
		.cid = dummy_cid,
		.tgt64 = dummy_tgt64,
		.tgt = dummy_tgt,
		.mask_pool = dummy_mask_pool,
		.caller_bm = g_policy_empty.caller_bm,
		.wild = 0,
		.ngroups = 0,
		.nlines_mask = POLICY_MIN_LINES - 1,
		.nprobe = POLICY_WAY,
		.nmask_words = 1,
	},
	.tgt64 = dummy_tgt64,
	.tgt = dummy_tgt,
	.mask_pool = dummy_mask_pool,
	.cid = dummy_cid,
	.nprobe = POLICY_WAY,
	.nlines = POLICY_MIN_LINES,
	.nmask_words = 1,
};

struct policy *g_pol __rcu = &g_policy_empty;
u64 g_uid_callers[TOSYA_CALLER_LONGS];

static void policy_release(struct policy *p)
{
	if (!p || p == &g_policy_empty)
		return;
	kfree(p->tgt64);
	kfree(p->tgt);
	kfree(p->mask_pool);
	kfree(p->cid);
	kfree(p);
}

void policy_publish(struct policy *np)
{
	struct policy *old;
	u64 next_bm[TOSYA_CALLER_LONGS];
	u32 w, i;

	if (np->wild != 0u) {
		for (w = 0; w < TOSYA_CALLER_LONGS; w++)
			next_bm[w] = ~0ull;
	} else {
		for (w = 0; w < TOSYA_CALLER_LONGS; w++) {
			u64 bits = 0;
			const u32 base = w << 6;

			for (i = 0; i < 64u && base + i < POLICY_APP_ID_SPAN;
			     i++) {
				if (np->cid[base + i] != 0xffffu)
					bits |= 1ull << i;
			}
			next_bm[w] = bits;
		}
	}

	/* Make newly active callers visible before publishing @np. */
	for (w = 0; w < TOSYA_CALLER_LONGS; w++)
		WRITE_ONCE(g_uid_callers[w], g_uid_callers[w] | next_bm[w]);
	smp_wmb();

	memcpy(np->caller_bm, next_bm, sizeof(next_bm));
	np->hot.cid = np->cid;
	np->hot.tgt64 = np->tgt64;
	np->hot.tgt = np->tgt;
	np->hot.mask_pool = np->mask_pool;
	np->hot.caller_bm = np->caller_bm;
	np->hot.wild = np->wild;
	np->hot.ngroups = np->ngroups;
	np->hot.nlines_mask = np->nlines - 1u;
	np->hot.nprobe = np->nprobe;
	np->hot.nmask_words = np->nmask_words;
	old = xchg(&g_pol, np);
	synchronize_rcu();
	for (w = 0; w < TOSYA_CALLER_LONGS; w++)
		WRITE_ONCE(g_uid_callers[w], next_bm[w]);
	policy_release(old);
}

static u32 mask_bit(const u64 *m, u32 cid)
{
	const u32 w = (cid == POLICY_ID_NONE) ? 0 : (cid >> 6);

	return (u32)((m[w] >> (cid & 63)) & 1);
}

/*
 * Continue a query with the already-selected snapshot and caller id. Caller
 * holds the RCU read lock across the call.
 */
noinline u32 policy_lookup_slow(uid_t target, const struct policy_hot *hot,
				u32 cid)
{
	const struct policy *p = (const struct policy *)hot;
	u32 t = (u32)target;
	u32 hit = 0, wild = 0, k, unit, sub, eq, bit, h;
	const struct uid_pair *sl;

	h = policy_target_hash(t);
	sub = h & (POLICY_WAY - 1);
	unit = (h >> 3) & (p->nlines - 1);

	if (likely(p->tgt64 != NULL)) {
		for (k = 0; k < p->nprobe; k++) {
			const u32 line = (unit + k) & (p->nlines - 1);
			const struct uid_pair64 *s64 =
				&p->tgt64[(size_t)line * POLICY_WAY + sub];

			eq = (s64->target == t);
			bit = (u32)((s64->mask >> (cid & 63)) & 1u);
			hit |= eq & bit & (cid != POLICY_ID_NONE);
			wild |= eq & (s64->flags >> 15);
		}
	} else if (p->nprobe == 1) {
		const u64 *m;

		sl = &p->tgt[(size_t)unit * POLICY_WAY + sub];
		m = &p->mask_pool[(size_t)sl->mask_id * p->nmask_words];
		eq = (sl->target == t);
		bit = mask_bit(m, cid);
		hit = eq & bit & (cid != POLICY_ID_NONE);
		wild = eq & ((u32)sl->flags >> 15);
	} else {
		for (k = 0; k < p->nprobe; k++) {
			const u32 line = (unit + k) & (p->nlines - 1);

			sl = &p->tgt[(size_t)line * POLICY_WAY + sub];
			eq = (sl->target == t);
			bit = mask_bit(&p->mask_pool[(size_t)sl->mask_id *
						     p->nmask_words],
				       cid);
			hit |= eq & bit & (cid != POLICY_ID_NONE);
			wild |= eq & ((u32)sl->flags >> 15);
		}
	}

	return (u32)tosya_select((u64)(t | POLICY_UID_MASK_BIT), (u64)0,
				 hit | wild);
}

static noinline void tosya_warn_untagged(void)
{
	static bool warned;

	if (!warned && TOSYA_DEBUG_ON()) {
		warned = true;
		pr_info("tosya: untagged caller uid %u flags %lx comm %s\n",
			(u32)__kuid_val(current_fsuid()),
			(unsigned long)task_thread_info(current)->flags,
			current->comm);
	}
}

void noinline policy_tagless_note(void)
{
	if (tosya_tag_pending())
		tosya_tag_close();
	else
		tosya_warn_untagged();
}

u32 policy_lookup_as(uid_t caller, uid_t target)
{
	const u32 off = ((u32)caller % 100000u);
	const u32 app = off - POLICY_APP_ID_MIN;
	struct policy_hot *hot;
	u32 cid, result;

	if (off <= 1000u || (u32)caller == (u32)target)
		return 0;
	if (off < POLICY_APP_ID_MIN ||
	    off >= POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN)
		return 0;

	rcu_read_lock();
	hot = (struct policy_hot *)rcu_dereference(g_pol);
	cid = policy_cid_hot(hot, app);
	if (cid == POLICY_ID_NONE && !hot->wild) {
		rcu_read_unlock();
		return 0;
	}
	result = policy_lookup_slow(target, hot, cid);
	rcu_read_unlock();
	return result;
}

int policy_init(void)
{
	policy_publish(&g_policy_empty);
	return 0;
}

void policy_free(void)
{
	policy_publish(&g_policy_empty);
	policy_build_free();
}
