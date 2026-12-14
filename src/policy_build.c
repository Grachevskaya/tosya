// SPDX-License-Identifier: GPL-2.0
/*
 * policy_build.c - cold-path policy table builder and snapshot publisher.
 *
 * Sorts (caller, target) pairs, interns distinct caller masks, lays out target
 * slots into uidhash-mirrored or own-hash cache lines, and publishes the
 * immutable snapshot via policy_publish().
 */
#ifndef TOSYA_HOST_TEST
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#endif

#include "policy_internal.h"

struct apply_pair {
	u32 caller;
	u32 target;
};

struct layout {
	struct uid_pair64 *tgt64;
	struct uid_pair *tgt;
	u64 *masks;
	u16 *cid;
	u32 nlines, nmask_words, ntargets, nmasks, probe;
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

static int app_pair_compare(const void *left, const void *right)
{
	const struct apply_pair *a = left;
	const struct apply_pair *b = right;

	if (a->caller != b->caller)
		return a->caller < b->caller ? -1 : 1;
	return (a->target > b->target) - (a->target < b->target);
}

struct group_desc {
	u64 hash;
	u32 off;
	u32 len;
};

static u64 target_list_hash(const u32 *targets, u32 n)
{
	u64 h = 0xcbf29ce484222325ull ^ ((u64)n << 32);
	u32 i;

	for (i = 0; i < n; i++) {
		h ^= targets[i];
		h *= 0x100000001b3ull;
	}
	return h;
}

/*
 * Fold callers with identical target sets into shared group ids (stored in
 * l->cid[app]). When hundreds of apps share a small number of hiding templates,
 * ngroups <= 64 keeps nmask_words == 1 and shrinks mask_pool dramatically.
 */
static int layout_caller_groups(struct layout *l, const struct apply_pair *p,
				u32 n, u32 *out_ncallers, u32 *out_ngroups)
{
	struct apply_pair *by_app = NULL;
	struct group_desc *gdesc = NULL;
	u32 *gtargets = NULL;
	u32 i, m = 0, ncallers = 0, ngroups = 0, nt_used = 0;
	int rc = -ENOMEM;

	l->cid = kmalloc_array(POLICY_APP_ID_SPAN, sizeof(*l->cid), GFP_KERNEL);
	if (!l->cid)
		return -ENOMEM;
	for (i = 0; i < POLICY_APP_ID_SPAN; i++)
		l->cid[i] = 0xffffu;

	by_app = kvcalloc(n, sizeof(*by_app), GFP_KERNEL);
	if (!by_app)
		return -ENOMEM;

	for (i = 0; i < n; i++) {
		const u32 app = p[i].caller % 100000u;

		if (app == 0)
			continue;
		if (app < POLICY_APP_ID_MIN ||
		    app >= POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN) {
			pr_warn_once(
				"tosya: caller %u is not an app uid; it cannot be matched\n",
				p[i].caller);
			continue;
		}
		by_app[m].caller = app - POLICY_APP_ID_MIN;
		by_app[m].target = p[i].target;
		m++;
	}
	if (m == 0) {
		*out_ncallers = 0;
		*out_ngroups = 0;
		kvfree(by_app);
		return 0;
	}

	sort(by_app, m, sizeof(*by_app), app_pair_compare, NULL);

	gdesc = kvcalloc(POLICY_MAX_CALLERS, sizeof(*gdesc), GFP_KERNEL);
	gtargets = kvcalloc(m, sizeof(*gtargets), GFP_KERNEL);
	if (!gdesc || !gtargets)
		goto out;

	i = 0;
	while (i < m) {
		const u32 app = by_app[i].caller;
		const u32 start = nt_used;
		u32 j = i, len, g;
		u64 h;

		while (j < m && by_app[j].caller == app) {
			const u32 t = by_app[j].target;

			if (nt_used == start || gtargets[nt_used - 1u] != t)
				gtargets[nt_used++] = t;
			j++;
		}
		len = nt_used - start;
		h = target_list_hash(gtargets + start, len);

		for (g = 0; g < ngroups; g++) {
			if (gdesc[g].len == len && gdesc[g].hash == h &&
			    memcmp(gtargets + gdesc[g].off, gtargets + start,
				   (size_t)len * sizeof(u32)) == 0)
				break;
		}
		if (g == ngroups) {
			if (ngroups >= POLICY_MAX_CALLERS) {
				rc = -ENOSPC;
				goto out;
			}
			gdesc[ngroups].hash = h;
			gdesc[ngroups].off = start;
			gdesc[ngroups].len = len;
			ngroups++;
		} else {
			/* Reclaim scratch space when matched an existing group. */
			nt_used = start;
		}
		l->cid[app] = (u16)g;
		ncallers++;
		i = j;
	}

	*out_ncallers = ncallers;
	*out_ngroups = ngroups;
	rc = 0;
out:
	kvfree(gtargets);
	kvfree(gdesc);
	kvfree(by_app);
	return rc;
}

static bool trial_fit(const struct apply_pair *p, u32 n, u8 *used, u32 nlines,
		      u32 *maxdist)
{
	u32 i, dist = 0;

	memset(used, 0, (size_t)nlines * POLICY_WAY);
	for (i = 0; i < n; i++) {
		u32 t = p[i].target, k;

		if (i && p[i - 1].target == t)
			continue;
		{
			u32 unit = policy_line(t, nlines);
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
	struct uid_pair64 *tgt64 = NULL;
	struct uid_pair *tgt = NULL;
	u64 *masks = NULL;
	u64 *scratch;
	u32 *mhash = NULL;
	u8 *used;
	u32 i, j, k, nlines, nt = 0, maxdist = 0, hsize = 0, npool = 1;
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
		u32 dist = 0;

		if (trial_fit(p, n, used, nlines, &dist))
			break;
		if (nlines >= POLICY_MAX_LINES) {
			pr_warn("tosya: policy fits no line layout\n");
			return -1;
		}
		nlines <<= 1;
	}

	if (l->nmask_words == 1u) {
		tgt64 = kcalloc((size_t)nlines * POLICY_WAY, sizeof(*tgt64),
				GFP_KERNEL);
		if (!tgt64)
			goto fail;
		for (i = 0; i < n; i++) {
			const u32 t = p[i].target;
			const u32 c = p[i].caller;
			u32 app;

			if (i == 0 || p[i - 1].target != t) {
				const u32 unit = policy_line(t, nlines);
				const u32 sub = policy_subslot(t);
				u32 placed = 0;

				for (k = 0; k < POLICY_PROBE_MAX; k++) {
					const u32 line = (unit + k) &
							 (nlines - 1);
					struct uid_pair64 *s =
						&tgt64[(size_t)line * POLICY_WAY +
						       sub];

					if (!s->target) {
						s->target = t;
						last = (size_t)line *
							       POLICY_WAY +
						       sub;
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
				tgt64[last].flags |= POLICY_WILD_FLAG;
				continue;
			}
			if (app >= POLICY_APP_ID_MIN &&
			    app < POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN) {
				j = l->cid[app - POLICY_APP_ID_MIN];
				if (j != 0xffffu)
					tgt64[last].mask |= 1ULL << (j & 63);
			}
		}
		l->tgt64 = tgt64;
		l->tgt = NULL;
		l->masks = NULL;
		l->nmasks = 0;
		l->nlines = nlines;
		l->ntargets = nt;
		l->probe = maxdist ? (maxdist < 2 ? 2 : POLICY_PROBE_MAX) : 1;
		return 0;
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
			u32 unit = policy_line(t, nlines), placed = 0;
			u32 sub = policy_subslot(t);

			for (k = 0; k < POLICY_PROBE_MAX; k++) {
				const u32 line = (unit + k) & (nlines - 1);
				struct uid_pair *s =
					&tgt[(size_t)line * POLICY_WAY + sub];

				if (!s->target) {
					s->target = t;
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
			tgt[last].flags |= POLICY_WILD_FLAG;
			continue;
		}
		if (app >= POLICY_APP_ID_MIN &&
		    app < POLICY_APP_ID_MIN + POLICY_APP_ID_SPAN) {
			j = l->cid[app - POLICY_APP_ID_MIN];
			if (j != 0xffffu)
				scratch[j >> 6] |= 1ULL << (j & 63);
		}
	}

	l->tgt64 = NULL;
	l->tgt = tgt;
	l->masks = masks;
	l->nmasks = npool;
	l->nlines = nlines;
	l->ntargets = nt;
	l->probe = maxdist ? (maxdist < 2 ? 2 : POLICY_PROBE_MAX) : 1;
	return 0;

fail:
	kfree(tgt64);
	kfree(masks);
	kfree(tgt);
	return -1;
}

int policy_apply(const u32 *pairs, u32 npairs)
{
	struct policy *np;
	struct layout l = {};
	struct apply_pair *tmp = NULL;
	u32 i, n = 0, wild = 0, ncallers = 0, ngroups = 0;
	int ok = 0, rc = 0;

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
	if (!tmp) {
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

	sort(tmp, n, sizeof(*tmp), pair_compare, NULL);

	rc = layout_caller_groups(&l, tmp, n, &ncallers, &ngroups);
	if (rc == -ENOSPC) {
		pr_err("tosya: more than %u distinct caller rule groups; keeping previous policy\n",
		       POLICY_MAX_CALLERS);
	} else if (rc != 0) {
		pr_err("tosya: cannot lay out caller groups (%d); keeping previous policy\n",
		       rc);
	} else {
		l.nmask_words = ngroups ? (ngroups + 63u) / 64u : 1u;
		if (layout_targets(&l, tmp, n)) {
			pr_err("tosya: cannot lay out %u pair(s); keeping previous policy\n",
			       n);
			rc = -ENOSPC;
		} else {
			ok = 1;
		}
	}

	if (ok) {
		np->tgt64 = l.tgt64;
		np->tgt = l.tgt;
		np->mask_pool = l.masks;
		np->cid = l.cid;
		np->nprobe = l.probe;
		np->nlines = l.nlines;
		np->nmask_words = l.nmask_words;
		np->npairs = n;
		np->ncallers = ncallers;
		np->ngroups = ngroups;
		np->wild = wild;
		l.tgt64 = NULL;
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
	kfree(l.tgt64);
	kfree(l.masks);
	kfree(l.tgt);
	kfree(l.cid);
	kvfree(tmp);

	if (!ok) {
		kfree(np);
		return rc;
	}

	pr_info("tosya: injected %u pair(s), %u caller(s) in %u group(s), %u line(s), %u mask word(s) in %u mask(s), probe %u\n",
		npairs, np->ncallers, ngroups, np->nlines, np->nmask_words,
		l.nmasks, np->nprobe);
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
