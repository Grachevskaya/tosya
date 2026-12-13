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
	struct uid_pair *tgt;
	u64 *mask_pool;
	u16 *cid;
	u32 nprobe, nlines, shift, nmask_words, npairs, ncallers, mirror;
	u32 wild;
};

struct uid_hash {
	u8 bits;
};

extern struct policy g_policy_empty;
extern struct uid_hash g_policy_hash;

void policy_publish(struct policy *np);
void policy_build_free(void);

static inline u32 policy_hash_line(u64 key, u32 shift)
{
	key *= 0x9E3779B97F4A7C15ULL;
	return (u32)(key >> (32 + shift));
}

static inline u32 policy_hash(u32 caller, u32 target, u32 shift)
{
	return policy_hash_line(((u64)target << 32) | caller, shift);
}

static inline u32 policy_bucket(u32 target, u32 bits)
{
	return ((target >> bits) + target) & ((1u << bits) - 1);
}

static inline u32 policy_subslot(u32 target)
{
	return policy_bucket(target, g_policy_hash.bits) & (POLICY_WAY - 1);
}

static inline u32 policy_index_mirror(u32 target)
{
	return policy_bucket(target, g_policy_hash.bits) >> 3;
}

static inline u32 policy_index_own(u32 target, u32 shift)
{
	return policy_hash(0, target, shift);
}

static inline u32 policy_index_mode(u32 target, u32 mirror, u32 shift)
{
	u32 mir = policy_index_mirror(target);
	u32 own = policy_index_own(target, shift);
	u32 m = (u32)0 - mirror;

	return (mir & m) | (own & ~m);
}

#endif
