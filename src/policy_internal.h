/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_POLICY_INTERNAL_H
#define TOSYA_POLICY_INTERNAL_H

#include "tosya.h"

/*
 * One immutable policy snapshot behind an RCU pointer: a query reads the
 * pointer once and then only touches that snapshot, so it needs no lock and can
 * never see a half-applied policy.
 */
struct policy {
	struct policy_hot hot;
	struct uid_pair64 *tgt64;
	struct uid_pair *tgt;
	u64 *mask_pool;
	u16 *cid;
	u64 caller_bm[TOSYA_CALLER_LONGS];
	u32 nprobe, nlines, nmask_words, npairs, ncallers, ngroups;
	u32 wild;
};

extern struct policy g_policy_empty;

void policy_publish(struct policy *np);
void policy_build_free(void);

/*
 * Natural cache-line rhythm without knowing kernel UIDHASH_BITS: folding
 * bits [31:15] keeps 8 consecutive UIDs within a user on one 64-byte line
 * (matching uidhash_table[]'s locality) while spreading secondary users
 * (+100000) across subslots and lines.
 */
static inline u32 policy_target_hash(u32 target)
{
	return target ^ (target >> 15);
}

static inline u32 policy_bucket(u32 target, u32 bits)
{
	return ((target >> bits) + target) & ((1u << bits) - 1);
}

static inline u32 policy_subslot(u32 target)
{
	return policy_target_hash(target) & (POLICY_WAY - 1);
}

static inline u32 policy_line(u32 target, u32 nlines)
{
	return (policy_target_hash(target) >> 3) & (nlines - 1);
}

#endif
