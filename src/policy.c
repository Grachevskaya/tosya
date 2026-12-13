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
static struct uid_pair dummy_tgt[POLICY_MIN_LINES * POLICY_WAY];
static u64 dummy_mask_pool[POLICY_MIN_LINES * POLICY_WAY];
static u16 dummy_cid[POLICY_APP_ID_SPAN];

struct policy g_policy_empty = {
	.hot = { .cid = dummy_cid, .wild = 0 },
	.tgt = dummy_tgt,
	.mask_pool = dummy_mask_pool,
	.cid = dummy_cid,
	.nprobe = POLICY_WAY,
	.nlines = POLICY_MIN_LINES,
	.shift = 32 - 4,
	.nmask_words = 1,
	.mirror = 0,
};

struct policy *g_pol __rcu = &g_policy_empty;
struct uid_hash g_policy_hash = { .bits = 7 };

static void policy_release(struct policy *p)
{
	if (!p || p == &g_policy_empty)
		return;
	kfree(p->tgt);
	kfree(p->mask_pool);
	kfree(p->cid);
	kfree(p);
}

void policy_publish(struct policy *np)
{
	struct policy *old;

	np->hot.cid = np->cid;
	np->hot.wild = np->wild;
	old = xchg(&g_pol, np);
	synchronize_rcu();
	policy_release(old);
}

static __always_inline const u64 *mask_pool_for(const struct policy *p,
						u16 mask_id)
{
	if (likely(p->nmask_words == 1))
		return &p->mask_pool[mask_id];
	return &p->mask_pool[(size_t)mask_id * p->nmask_words];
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
	u32 repl = 0, hit = 0, wild = 0, rk = 0, k, unit, sub, eq, bit, h;
	const struct uid_pair *sl;

	h = policy_bucket(t, g_policy_hash.bits);
	sub = h & (POLICY_WAY - 1);
	if (likely(p->mirror))
		unit = h >> 3;
	else
		unit = policy_index_own(t, p->shift);

	sl = &p->tgt[(size_t)unit * POLICY_WAY + sub];
	if (p->nprobe == 1) {
		eq = (sl->target == t);
		bit = mask_bit(mask_pool_for(p, sl->mask_id), cid);
		hit = eq & bit & (cid != POLICY_ID_NONE);
		wild = eq & ((u32)sl->repl_k >> 15);
		rk = eq ? ((u32)sl->repl_k & ((1u << POLICY_REPL_BITS) - 1)) :
			  0;
	} else if (likely(p->nmask_words == 1)) {
		for (k = 0; k < p->nprobe; k++) {
			const u32 line = (unit + k) & (p->nlines - 1);

			sl = &p->tgt[(size_t)line * POLICY_WAY + sub];
			eq = (sl->target == t);
			bit = mask_bit(&p->mask_pool[sl->mask_id], cid);
			hit |= eq & bit & (cid != POLICY_ID_NONE);
			wild |= eq & ((u32)sl->repl_k >> 15);
			rk |= eq ? ((u32)sl->repl_k &
				    ((1u << POLICY_REPL_BITS) - 1)) :
				   0;
		}
	} else {
		for (k = 0; k < p->nprobe; k++) {
			const u32 line = (unit + k) & (p->nlines - 1);

			sl = &p->tgt[(size_t)line * POLICY_WAY + sub];
			eq = (sl->target == t);
			bit = mask_bit(&p->mask_pool[(size_t)sl->mask_id *
						     p->nmask_words],
				       cid);
			hit |= eq & bit & (cid != POLICY_ID_NONE);
			wild |= eq & ((u32)sl->repl_k >> 15);
			rk |= eq ? ((u32)sl->repl_k &
				    ((1u << POLICY_REPL_BITS) - 1)) :
				   0;
		}
	}

	repl = (u32)tosya_select((u64)(POLICY_REPL_BASE + rk), (u64)0,
				 hit | wild);
	return repl;
}

static noinline void tosya_close_pending(void)
{
	tosya_tag_close();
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
		tosya_close_pending();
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
