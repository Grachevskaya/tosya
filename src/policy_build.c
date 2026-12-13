// SPDX-License-Identifier: GPL-2.0
/*
 * policy_build.c - cold-path policy table builder and snapshot publisher.
 *
 * Sorts (caller, target) pairs, detects the kernel's uidhash formula from
 * find_user(), interns distinct caller masks, lays out target slots into
 * uidhash-mirrored or own-hash cache lines, and publishes the immutable
 * snapshot via policy_publish().
 */
#ifndef TOSYA_HOST_TEST
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/user.h>
#include <linux/vmalloc.h>
#endif

#include "policy_internal.h"

struct apply_pair {
	u32 caller;
	u32 target;
};

struct layout {
	struct uid_pair *tgt;
	u64 *masks;
	u16 *cid;
	u32 nlines, shift, nmask_words, ntargets, nmasks, mirror, probe;
};

/*
 * Reusable build scratch buffers kept between serialized netlink applies.
 * Released in policy_build_free() on module exit.
 */
static u8 *g_used;
static u64 *g_scratch;
static u32 *g_mhash;
static u32 g_mhash_size;

static int pair_compare(const void *left, const void *right)
{
	const struct apply_pair *a = left;
	const struct apply_pair *b = right;

	if (a->target != b->target)
		return a->target < b->target ? -1 : 1;
	return (a->caller > b->caller) - (a->caller < b->caller);
}

static void sort_pairs(struct apply_pair *a, u32 n)
{
	sort(a, n, sizeof(*a), pair_compare, NULL);
}

static u32 uid_hash_apply(const struct uid_hash *h, u32 uid)
{
	return ((uid >> h->bits) + uid) & ((1u << h->bits) - 1);
}

static bool uid_hash_bits_ok(u32 bits)
{
	return bits == 3 || bits == 7 || bits == 8;
}

/*
 * Scan find_user() for Clang's __uidhashfn emission:
 *   add wA, wN, wN, lsr #BITS      (Rn == Rm, shift = LSR)
 */
static bool detect_uid_hash(struct uid_hash *out)
{
	const u32 *code = (const u32 *)find_user;
	u32 i;

	for (i = 0; i + 4 < 128; i++) {
		u32 w0 = READ_ONCE(code[i]);

		if ((w0 & 0xFFE00000u) == 0x0B400000u &&
		    ((w0 >> 5) & 0x1Fu) == ((w0 >> 16) & 0x1Fu)) {
			u32 bits = (w0 >> 10) & 0x3Fu;

			if (uid_hash_bits_ok(bits)) {
				out->bits = (u8)bits;
				return true;
			}
		}
	}

	return false;
}

static u32 make_replace(u32 target)
{
	const u32 bucket = uid_hash_apply(&g_policy_hash, target);
	const u32 h = (POLICY_REPL_BASE >> g_policy_hash.bits) + 1u;

	return (h << g_policy_hash.bits) +
	       ((bucket - h) & ((1u << g_policy_hash.bits) - 1u));
}

static int build_hiders(struct apply_pair *p, u32 n, u32 *hid, u32 *seen)
{
	u32 i, nh = 0;

	for (i = 0; i < n; i++) {
		const u32 c = p[i].caller % 100000u;
		const u32 mask = 1u << (c & 31u);
		u32 *word;

		if (c == 0)
			continue;
		word = &seen[c >> 5];
		if (*word & mask)
			continue;
		*word |= mask;
		if (nh == POLICY_MAX_CALLERS)
			return -1;
		hid[nh++] = c;
	}
	return (int)nh;
}

static int layout_cids(struct layout *l, const u32 *hid, u32 nh)
{
	u32 i;

	l->cid = kmalloc_array(POLICY_APP_ID_SPAN, sizeof(*l->cid), GFP_KERNEL);
	if (!l->cid)
		return -1;
	for (i = 0; i < POLICY_APP_ID_SPAN; i++)
		l->cid[i] = 0xffffu;
	for (i = 0; i < nh; i++) {
		u32 app = hid[i] % 100000u;

		if (app < POLICY_APP_ID_MIN ||
		    app >= POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN) {
			pr_warn("tosya: caller %u is not an app uid; it cannot be matched\n",
				hid[i]);
			continue;
		}
		l->cid[app - POLICY_APP_ID_MIN] = (u16)i;
	}
	return 0;
}

static u32 probe_for(u32 maxdist)
{
	return maxdist ? (maxdist < 2 ? 2 : POLICY_PROBE_MAX) : 1;
}

static bool trial_fit(const struct apply_pair *p, u32 n, u8 *used, u32 nlines,
		      u32 shift, u32 mirror, u32 *maxdist)
{
	u32 i, dist = 0;

	memset(used, 0, (size_t)nlines * POLICY_WAY);
	for (i = 0; i < n; i++) {
		u32 t = p[i].target, k;

		if (i && p[i - 1].target == t)
			continue;
		{
			u32 unit = policy_index_mode(t, mirror, shift) &
				   (nlines - 1);
			u32 sub = policy_subslot(t);

			for (k = 0; k < POLICY_PROBE_MAX; k++) {
				u8 *cell = &used[(size_t)((unit + k) &
							  (nlines - 1)) *
							 POLICY_WAY +
						 sub];

				if (!*cell) {
					*cell = 1;
					if (k > dist)
						dist = k;
					break;
				}
			}
			if (k == POLICY_PROBE_MAX)
				return false;
		}
	}
	*maxdist = dist;
	return true;
}

static u16 tosya_mask_intern(u64 *pool, u32 *hash, u32 hsize, u32 *npool,
			     const u64 *bits, u32 mw)
{
	u32 h = 0, i;
	u32 slot;

	for (i = 0; i < mw; i++)
		h = (h ^ (u32)bits[i] ^ (u32)(bits[i] >> 32)) * 2654435761u;
	h &= hsize - 1;
	for (;;) {
		slot = hash[h];
		if (slot == 0xffffffffu) {
			const u32 use = (*npool)++;

			if (use > 0xfffeu)
				return 0xffffu;
			memcpy(&pool[(size_t)use * mw], bits,
			       (size_t)mw * sizeof(u64));
			hash[h] = use;
			return (u16)use;
		}
		if (!memcmp(&pool[(size_t)slot * mw], bits,
			    (size_t)mw * sizeof(u64)))
			return (u16)slot;
		h = (h + 1) & (hsize - 1);
	}
}

static int layout_targets(struct layout *l, struct apply_pair *p, u32 n)
{
	struct uid_pair *tgt;
	u64 *masks;
	u64 *scratch;
	u32 *mhash;
	u8 *used;
	u32 i, j, k, nlines, shift, mirror, nt = 0, maxdist = 0, hsize,
					    npool = 1;
	size_t last = 0;

	_Static_assert(POLICY_WAY <= 8, "one byte of slots per line");

	{
		u32 nt_seen = 0;

		for (i = 0; i < n; i++) {
			if (i && p[i - 1].target == p[i].target)
				continue;
			nt_seen++;
		}
		for (nlines = POLICY_MIN_LINES;
		     nlines < (nt_seen + POLICY_WAY * POLICY_PROBE_MAX - 1u) /
				      (POLICY_WAY * POLICY_PROBE_MAX) &&
		     nlines < POLICY_MAX_LINES;
		     nlines <<= 1)
			;
	}
	if (g_used == NULL)
		g_used = kcalloc((size_t)POLICY_MAX_LINES * POLICY_WAY,
				 sizeof(*g_used), GFP_KERNEL);
	if (g_used == NULL)
		return -1;
	used = g_used;
	for (;;) {
		u32 dist_own = 0, dist_mine = 0;
		bool fit_own, fit_mine;

		shift = 32 - ilog2(nlines);
		fit_own = trial_fit(p, n, used, nlines, shift, 1, &dist_own);
		fit_mine = trial_fit(p, n, used, nlines, shift, 0, &dist_mine);
		if (fit_own || fit_mine) {
			mirror = fit_own && (!fit_mine ||
					     probe_for(dist_own) <=
						     probe_for(dist_mine)) ?
					 1 :
					 0;
			break;
		}
		if (nlines >= POLICY_MAX_LINES) {
			pr_warn("tosya: policy fits no line layout\n");
			return -1;
		}
		nlines <<= 1;
	}

	tgt = kcalloc((size_t)nlines * POLICY_WAY, sizeof(*tgt), GFP_KERNEL);
	hsize = 16;
	while (hsize < (u32)n * 2u && hsize < (1u << 17))
		hsize <<= 1;
	masks = kcalloc(((size_t)n + 1u) * l->nmask_words, sizeof(*masks),
			GFP_KERNEL);
	if (g_scratch == NULL)
		g_scratch = kcalloc(POLICY_MAX_CALLERS / 64 + 1u,
				    sizeof(*g_scratch), GFP_KERNEL);
	if (g_mhash == NULL || g_mhash_size < hsize) {
		kfree(g_mhash);
		g_mhash = kmalloc_array(hsize, sizeof(*g_mhash), GFP_KERNEL);
		g_mhash_size = g_mhash ? hsize : 0;
	}
	scratch = g_scratch;
	mhash = g_mhash;
	if (!tgt || !masks || !scratch || !mhash)
		goto fail;
	memset(scratch, 0, (size_t)l->nmask_words * sizeof(*scratch));
	for (j = 0; j < hsize; j++)
		mhash[j] = 0xffffffffu;

	for (i = 0; i <= n; i++) {
		u32 t, c, app;

		if (i == n || (i && p[i - 1].target != p[i].target)) {
			const u16 id = tosya_mask_intern(masks, mhash, hsize,
							 &npool, scratch,
							 l->nmask_words);

			if (id == 0xffffu) {
				pr_warn("tosya: more than 65534 distinct caller masks; policy refused\n");
				goto fail;
			}
			tgt[last].mask_id = id;
			if (i == n)
				break;
			memset(scratch, 0,
			       (size_t)l->nmask_words * sizeof(*scratch));
		}
		t = p[i].target;
		c = p[i].caller;
		if (i == 0 || p[i - 1].target != t) {
			u32 unit = policy_index_mode(t, mirror, shift) &
				   (nlines - 1),
			    placed = 0;
			u32 sub = policy_subslot(t);

			for (k = 0; k < POLICY_PROBE_MAX; k++) {
				const u32 line = (unit + k) & (nlines - 1);
				struct uid_pair *s =
					&tgt[(size_t)line * POLICY_WAY + sub];

				if (!s->target) {
					s->target = t;
					s->repl_k =
						(make_replace(t) -
						 POLICY_REPL_BASE) &
						((1u << POLICY_REPL_BITS) - 1);
					last = (size_t)line * POLICY_WAY + sub;
					if (k > maxdist)
						maxdist = k;
					placed = 1;
					nt++;
					break;
				}
			}
			if (!placed)
				goto fail;
		}

		app = c % 100000u;
		if (app == 0) {
			tgt[last].repl_k |= POLICY_WILD_FLAG;
			continue;
		}
		if (app >= POLICY_APP_ID_MIN &&
		    app < POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN) {
			j = l->cid[app - POLICY_APP_ID_MIN];
			if (j != 0xffffu)
				scratch[j >> 6] |= 1ULL << (j & 63);
		}
	}

	l->tgt = tgt;
	l->masks = masks;
	l->nmasks = npool;
	l->nlines = nlines;
	l->shift = shift;
	l->mirror = mirror;
	l->ntargets = nt;
	l->probe = probe_for(maxdist);
	return 0;

fail:
	kfree(masks);
	kfree(tgt);
	return -1;
}

int policy_apply(const u32 *pairs, u32 npairs)
{
	struct policy *np;
	struct layout l = {};
	struct apply_pair *tmp = NULL;
	u32 *hid = NULL, *seen = NULL;
	u32 i, n = 0, wild = 0;
	int nh, ok = 0, rc = 0;

	if (npairs > POLICY_MAX_PAIRS) {
		pr_err("tosya: %u pair(s) exceeds cap %u; keeping previous policy\n",
		       npairs, POLICY_MAX_PAIRS);
		return -E2BIG;
	}

	if (npairs == 0) {
		policy_publish(&g_policy_empty);
		pr_info("tosya: cleared policy\n");
		return 0;
	}

	np = kzalloc(sizeof(*np), GFP_KERNEL);
	if (!np)
		return -ENOMEM;

	tmp = kvcalloc(npairs, sizeof(*tmp), GFP_KERNEL);
	hid = kcalloc(POLICY_MAX_CALLERS, sizeof(*hid), GFP_KERNEL);
	seen = kcalloc((100000u + 31u) / 32u, sizeof(*seen), GFP_KERNEL);
	if (!tmp || !hid || !seen) {
		rc = -ENOMEM;
		goto out;
	}

	for (i = 0; i < npairs; i++) {
		u32 target = pairs[2 * i + 1];

		if (target < 10000)
			continue;
		if (pairs[2 * i] == 0)
			wild = 1;
		tmp[n].caller = pairs[2 * i];
		tmp[n].target = target;
		n++;
	}

	if (!n) {
		policy_publish(&g_policy_empty);
		pr_info("tosya: cleared policy\n");
		rc = 0;
		goto out;
	}

	{
		struct uid_hash h;

		if (detect_uid_hash(&h))
			g_policy_hash = h;
		pr_info("tosya: uid hash __uidhashfn, bits=%u\n",
			g_policy_hash.bits);
	}

	sort_pairs(tmp, n);

	nh = build_hiders(tmp, n, hid, seen);
	if (nh < 0) {
		pr_err("tosya: more than %u callers; keeping previous policy\n",
		       POLICY_MAX_CALLERS);
		rc = -ENOSPC;
	} else if (layout_cids(&l, hid, (u32)nh)) {
		pr_err("tosya: cannot lay out %d caller(s); keeping previous policy\n",
		       nh);
		rc = -ENOMEM;
	} else {
		l.nmask_words = nh ? ((u32)nh + 63) / 64 : 1;
		if (layout_targets(&l, tmp, n)) {
			pr_err("tosya: cannot lay out %u pair(s); keeping previous policy\n",
			       n);
			rc = -ENOSPC;
		} else {
			ok = 1;
		}
	}

	if (ok) {
		np->tgt = l.tgt;
		np->mask_pool = l.masks;
		np->cid = l.cid;
		np->nprobe = l.probe;
		np->nlines = l.nlines;
		np->shift = l.shift;
		np->nmask_words = l.nmask_words;
		np->npairs = n;
		np->ncallers = nh > 0 ? (u32)nh : 0;
		np->mirror = l.mirror;
		np->wild = wild;
		l.tgt = NULL;
		l.masks = NULL;
		l.cid = NULL;
		policy_publish(np);
	}

	if (ok) {
		u32 checked = 0, hits = 0;

		for (i = 0; i < n; i++) {
			if (tmp[i].caller == 0)
				continue;
			if (tmp[i].caller % 100000u == tmp[i].target % 100000u)
				continue;
			checked++;
			if (policy_lookup_as((uid_t)tmp[i].caller,
					     (uid_t)tmp[i].target))
				hits++;
		}
		if (hits != checked)
			pr_err("tosya: self-check FAILED: %u/%u pairs match\n",
			       hits, checked);
		else
			pr_info("tosya: self-check: %u/%u pairs match\n", hits,
				checked);
	}

out:
	kfree(l.masks);
	kfree(l.tgt);
	kfree(l.cid);
	kfree(seen);
	kfree(hid);
	kvfree(tmp);

	if (!ok) {
		kfree(np);
		return rc;
	}

	pr_info("tosya: injected %u pair(s), %u caller(s), %u line(s), %u mask word(s) in %u mask(s), probe %u, %s layout\n",
		npairs, np->ncallers, np->nlines, np->nmask_words, l.nmasks,
		np->nprobe, np->mirror ? "uid-hash" : "own-hash");
	return 0;
}

void policy_build_free(void)
{
	kfree(g_mhash);
	kfree(g_scratch);
	kfree(g_used);
	g_mhash = NULL;
	g_scratch = NULL;
	g_used = NULL;
	g_mhash_size = 0;
}
