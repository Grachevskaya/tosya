/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_DIR_INTERNAL_H
#define TOSYA_DIR_INTERNAL_H

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
#define DIR_ALIGN(p) ((u8 *)(((unsigned long)(p) + 7ul) & ~7ul))

struct dir_ent {
	u64 hash;
	const u8 *mask_ptr;
	u32 len;
	u32 name_off;
};

/* Single-cacheline 3-way bucket index parameters. */
#define DIR_BUCKET_WAYS 3u
#define DIR_BUCKET_BITS_MIN 3u
#define DIR_BUCKET_BITS_MAX 19u
#define DIR_PH_SEEDS 16u
/* Group id for callers with no directory hiding rules. */
#define DIR_GROUP_NONE 0xffffu
#define DIR_GROUPS_BYTES (TOSYA_APP_SPAN * sizeof(u16))

// Packed pair slot: upper 16 bits = app id, lower 16 bits = entry index + 1 (0 = empty).
#define DIR_PAIR_APP(slot) ((slot) >> 16)
#define DIR_PAIR_ENT(slot) (0xffffu & (slot))
#define DIR_PAIR_MAKE(app, ent) ((((u32)(app)) << 16) | (u32)(ent))

#define DIR_HIT_NONE 0xffffffffu

/* Immutable published name set; released via RCU once replaced. */
struct dir_names {
	u64 key0;
	u64 key1;
	u32 nent;
	u32 pair_bits;
	u32 arena_bytes;
	u32 key_words[4];
	u32 ngpairs;
	u16 wild_group;
	u16 ngroups;
	struct dir_ent *ent; // [nent]
	u32 *pair; // [1 << pair_bits], DIR_PAIR_MAKE(app, ent + 1), 0 = empty
	u8 *arena; // name bytes + zeroed TOSYA_NAME_MAX tail
	u16 *group_map; // [TOSYA_APP_SPAN] shared across all parent dir_index instances
	u32 *gpairs; // [ngpairs] deduplicated DIR_PAIR_MAKE(group_id, ent + 1)
	u64 caller_bm[(TOSYA_APP_SPAN + 63u) /
		      64u]; // 1.25KB bitmap for single-group fast path
	struct rcu_head rcu;
};

/*
 * 64-byte cache-line-aligned 3-way bucket with inline mask_ptr, mask_hash, and
 * mask_len. Every lookup reads one cache line and compares all 3 fingerprints
 * and lengths branchlessly.
 */
struct dir_bucket {
	u64 fp[DIR_BUCKET_WAYS]; // 0 = empty, non-zero = 64-bit fingerprint
	const u8 *mask_ptr[DIR_BUCKET_WAYS];
	u32 mask_hash[DIR_BUCKET_WAYS];
	u8 mask_len[DIR_BUCKET_WAYS];
	u8 pad;
};

struct dir_mask_val {
	const u8 *ptr; // pointer into RCU-reclaimed mask pool
	u32 hash; // full_name_hash(parent, mask)
	u32 pad;
};

/*
 * Per-parent single-cacheline 3-way index (single RCU allocation).
 * Keyed by the VFS salted full_name_hash(parent, name) so fast-path queries
 * reuse nd->last.hash directly; each 64-byte bucket embeds mask_ptr, mask_hash,
 * and mask_len to avoid a second dependent memory read on hit or miss.
 */
struct dir_index {
	u64 key0;
	u64 key1;
	u64 ph_a;
	unsigned long salt; // numeric parent dentry addr used for VFS hash salt
	u32 nent;
	u32 bits;
	u32 shift;
	u32 bytes;
	u16 wild_group; // group id for caller-0 wildcard rules, or DIR_GROUP_NONE
	u16 ngroups;
	struct dir_bucket *bucket; // [1 << bits], 64-byte aligned
	const u16 *
		group; // shared [TOSYA_APP_SPAN] map owned by published dir_names
	const u64 *caller_bm; // shared 1.25KB bitmap owned by published dir_names
#ifndef __KERNEL__
	u32 *bucket_ent; // [(1 << bits) * DIR_BUCKET_WAYS], host-test only
	struct dir_mask_val *mask; // [nent] host-test inspection only
	u32 *mask_len; // [nent] host-test inspection only
	u32 *name_hash; // [nent] host-test inspection only
#endif
	struct rcu_head rcu;
};

enum dir_guard_state {
	DIR_GUARD_FREE = 0,
	DIR_GUARD_LIVE,
	DIR_GUARD_DORMANT,
	DIR_GUARD_RETIRING,
};

struct dir_guard {
	struct inode_operations
		iop; // per-parent copy (offset 0 so (dir_guard *)i_op == g)
	struct dir_index __rcu *idx;
	struct inode *inode; // observed pointer while LIVE, no igrab()
	const struct inode_operations *orig;
	unsigned long salt; // observed numeric parent dentry addr, no dget()
	unsigned long pending_salt; // observed drift addr queued for rebuild
	u64 ino;
	dev_t dev;
	u32 state; // enum dir_guard_state
};

// One record waiting for the end of its stream.
struct dir_stage {
	u32 app;
	u32 len;
	u64 hash;
	u32 off;
};

struct dir_mask_blob {
	u64 key0;
	u64 key1;
	u64 hash; // full 64-bit dir_hash(orig_name, len)
	u64 last_gen;
	u32 len;
	u32 live;
	u8 *bytes; // [len + 1] NUL-terminated mask, followed by [len] orig_name
};

extern struct dir_names __rcu *g_dir_names;
extern struct dir_guard g_dir_pool[TOSYA_DIR_MAX];
extern unsigned long g_dir_pool_bytes;
extern u32 g_dir_pool_hwm;
extern u32 g_dir_live_count;
extern u32 g_dir_dormant_n;
extern bool g_dir_pinned;
#ifdef __KERNEL__
extern struct mutex g_dir_lock;
extern struct rw_semaphore g_dir_sem;
#endif
extern u32 *g_uid_pairs;
extern u32 g_uid_pairs_n;
extern struct dir_stage *g_dir_stage;
extern u32 g_dir_stage_n, g_dir_stage_cap;
extern u8 *g_dir_stage_names;
extern u32 g_dir_stage_names_n, g_dir_stage_names_cap;
extern u32 g_dir_stage_stream_n;
extern u32 g_dir_stage_stream_names_n;
extern bool g_dir_stage_published;

extern struct dir_mask_blob *g_mask_tab;
extern u32 g_mask_tab_slots;
extern u32 g_mask_tab_n;
extern u32 g_mask_bytes;
extern u32 g_mask_handed;
extern u64 g_mask_gen;

/*
 * Caller app id matching lookup_fast()/d_lookup() semantics:
 *   - root fsuid == 0 is always exempt (POLICY_ID_NONE)
 *   - tagged app -> 0 .. TOSYA_APP_SPAN - 1
 *   - untagged pending isolated child -> TOSYA_APP_SPAN (wildcard rules)
 */
static inline u32 dir_caller_app(void)
{
	u32 tag;

	if (__kuid_val(current_fsuid()) == 0u)
		return POLICY_ID_NONE;
	tag = tosya_tag_app();
	if (tag == 0u)
		return tosya_tag_pending() ? TOSYA_APP_SPAN : POLICY_ID_NONE;
	return (tag - 1u) < TOSYA_APP_SPAN ? (tag - 1u) : POLICY_ID_NONE;
}

// The caller a record names: 0 is every caller, anything else an app uid.
static inline int dir_caller_app_of(u32 caller, u32 *app)
{
	u32 a;

	if (caller == 0) {
		*app = TOSYA_APP_SPAN;
		return 0;
	}
	a = caller % 100000u;
	if (a < TOSYA_APP_MIN || a >= TOSYA_APP_MIN + TOSYA_APP_SPAN)
		return -EINVAL;
	*app = a - TOSYA_APP_MIN;
	return 0;
}

static inline bool dir_name_is_mask_syntax(const u8 *name, u32 len)
{
	static const char sym1[16] = "~!@#$%^&*()+=[]{";
	u32 i;

	if (len == 0u || name == NULL)
		return false;
	if (len == 1u) {
		for (i = 0u; i < 16u; i++) {
			if (name[0] == (u8)sym1[i])
				return true;
		}
		return false;
	}
	if (name[0] == '~')
		return true;
	if (len >= 5u && name[0] == 'u' && name[1] == 'i' && name[2] == 'd' &&
	    name[3] == '_' && name[4] == '~')
		return true;
	return false;
}

static inline u64 dir_mix64(u64 x)
{
	x += 0x9e3779b97f4a7c15ull;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
	return x ^ (x >> 31);
}

/*
 * Fixed-trip fold over middle bytes [8, len - 8) when 16 < len <= TOSYA_NAME_MAX.
 * Iteration count depends strictly on @len, independent of name contents.
 */
static inline u64 dir_mid_fold(const u8 *name, u32 len, u64 seed)
{
	u64 acc;
	u32 pos;

	if (len <= 16u || unlikely(len > TOSYA_NAME_MAX))
		return 0ull;
	acc = seed ^ ((u64)len * 0x9e3779b97f4a7c15ull);
	for (pos = 8u; pos + 8u <= len - 8u; pos += 8u) {
		u64 w;

		memcpy(&w, name + pos, sizeof(w));
		acc = dir_mix64(acc ^ w);
	}
	if (pos < len - 8u) {
		u64 w;

		memcpy(&w, name + len - 16u, sizeof(w));
		acc = dir_mix64(acc ^ w ^ 0xbf58476d1ce4e5b9ull);
	}
	return acc;
}

// Fold (token, seed, grp, VFS hash, len, head8, tail8, mid) into a non-zero 64-bit fingerprint.
static inline u64 dir_fp_make(u64 key0, u64 key1, u64 ph_a, u32 grp, u32 hash,
			      u32 len, u64 head8, u64 tail8, u64 mid)
{
	const u64 hl = ((u64)len << 32) | hash;
	const u64 a_in = ((key0 ^ head8) * 0x9e3779b97f4a7c15ull) ^ hl ^
			 ((tail8 << 17) | (tail8 >> 47)) ^
			 ((u64)(grp + 1u) * ph_a) ^ mid;
	const u64 b_in =
		((key1 ^ tail8) * 0xbf58476d1ce4e5b9ull) ^
		(hl * 0x94d049bb133111ebull) ^ ((head8 << 31) | (head8 >> 33)) ^
		(ph_a ^ ((u64)(grp + 1u) << 32)) ^ ((mid << 13) | (mid >> 51));
	const u64 a = dir_mix64(a_in) | 1ull;
	const u64 b = dir_mix64(b_in) | 1ull;
	const unsigned __int128 prod =
		(unsigned __int128)a * (unsigned __int128)b;
	const u64 fp = (u64)prod ^ (u64)(prod >> 64);

	return fp != 0ull ? fp : 1ull;
}

// Read up to 8 leading (or trailing if @tail) bytes as a little-endian word.
static inline u64 dir_edge8(const u8 *name, u32 len, bool tail)
{
	u64 v = 0;
	u32 i;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	if (likely(len >= 8u)) {
		if (tail)
			name += len - 8u;
		memcpy(&v, name, sizeof(v));
		return v;
	}
#endif
	for (i = 0; i < len && i < 8u; i++)
		v |= (u64)name[i] << (i * 8u);
	return v;
}

static inline u64 dir_head8(const u8 *name, u32 len)
{
	return dir_edge8(name, len, false);
}

static inline u64 dir_tail8(const u8 *name, u32 len)
{
	return dir_edge8(name, len, true);
}

u64 dir_hash(const u8 *name, u32 len);
void dir_mask_make(const u32 key[4], u64 name_hash, const u8 *name, u32 len,
		   u8 *out);
int dir_mask_pool_get(const struct dir_names *set, u64 hash, const u8 *name,
		      u32 len, u64 gen, const u8 **out);
void dir_mask_pool_retire_old(u64 live_gen, u8 ***out_ptrs, u32 *out_n);
u32 dir_vfs_hash(const struct dentry *parent, const u8 *name, u32 len);
u32 dir_pair_hash(u32 app, u64 hash, u32 len);

static inline bool dir_index_caller(const struct dir_index *ix, u32 app)
{
	if (app < TOSYA_APP_SPAN)
		return ix->group[app] != DIR_GROUP_NONE;
	return ix->wild_group != DIR_GROUP_NONE;
}

static inline u32 dir_bucket_pos(const struct dir_index *ix, u64 fp)
{
	return (u32)((fp * 0xbf58476d1ce4e5b9ull) >> ix->shift);
}

/*
 * Branchless single-cacheline 3-way lookup: matches (fp, mask_len) and selects
 * mask_ptr and mask_hash from the 64-byte bucket (returns 1 on hit, 0 on miss).
 */
static inline u32 dir_index_lookup_mask(const struct dir_index *ix, u32 grp,
					u32 hash, u32 len, u64 head8, u64 tail8,
					u64 mid, const u8 *orig_name,
					u32 orig_hash, const u8 **mask_bytes,
					u32 *mask_hash)
{
	const u64 fp = dir_fp_make(ix->key0, ix->key1, ix->ph_a, grp, hash, len,
				   head8, tail8, mid);
	const struct dir_bucket *bk = &ix->bucket[dir_bucket_pos(ix, fp)];
	const unsigned long m0 = 0ul - (unsigned long)(bk->fp[0] == fp);
	const unsigned long m1 = 0ul - (unsigned long)(bk->fp[1] == fp);
	const unsigned long m2 = 0ul - (unsigned long)(bk->fp[2] == fp);
	const unsigned long w0 =
		m0 & (0ul - (unsigned long)((u32)bk->mask_len[0] == len));
	const unsigned long w1 =
		m1 & (0ul - (unsigned long)((u32)bk->mask_len[1] == len));
	const unsigned long w2 =
		m2 & (0ul - (unsigned long)((u32)bk->mask_len[2] == len));
	const unsigned long hit = w0 | w1 | w2;

	*mask_bytes = (const u8 *)(((unsigned long)bk->mask_ptr[0] & w0) |
				   ((unsigned long)bk->mask_ptr[1] & w1) |
				   ((unsigned long)bk->mask_ptr[2] & w2) |
				   ((unsigned long)orig_name & ~hit));
	*mask_hash = (bk->mask_hash[0] & (u32)w0) |
		     (bk->mask_hash[1] & (u32)w1) |
		     (bk->mask_hash[2] & (u32)w2) | (orig_hash & ~(u32)hit);
	return (u32)(hit != 0ul);
}

#ifndef __KERNEL__
/* Host-test entry index lookup; returns entry index or DIR_HIT_NONE. */
static inline u32 dir_index_lookup(const struct dir_index *ix, u64 fp, u32 len)
{
	const u32 pos = dir_bucket_pos(ix, fp);
	const struct dir_bucket *bk = &ix->bucket[pos];
	const u32 *ents = &ix->bucket_ent[pos * DIR_BUCKET_WAYS];
	u32 k;

	for (k = 0; k < DIR_BUCKET_WAYS; k++) {
		if (bk->fp[k] == fp && (u32)bk->mask_len[k] == len)
			return ents[k] - 1u;
	}
	return DIR_HIT_NONE;
}

/* Return hidden entry index for (@app, name), or DIR_HIT_NONE. */
static inline u32 dir_index_hidden(const struct dir_index *ix, u32 app,
				   u32 hash, u32 len, u64 head8, u64 tail8,
				   u64 mid)
{
	const u16 grp = (app < TOSYA_APP_SPAN) ? ix->group[app] :
						 ix->wild_group;

	if (grp == DIR_GROUP_NONE)
		return DIR_HIT_NONE;
	return dir_index_lookup(ix,
				dir_fp_make(ix->key0, ix->key1, ix->ph_a, grp,
					    hash, len, head8, tail8, mid),
				len);
}
#endif

void dir_index_free(struct dir_index *ix);
bool dir_names_group_build(struct dir_names *set);
struct dir_index *dir_index_build(const struct dir_names *set,
				  const struct dentry *parent);

int dir_guard_add_inode(struct inode *inode, struct dentry *dentry);
void dir_rebuild_pending(void);
void dir_stage_reset(void);
int dir_stage_add(u32 app, const u8 *name, u32 len);
int dir_names_apply(void);
void dir_guard_remove_all(void);
u32 dir_name_count(void);
u32 dir_guard_count(void);
void dir_guard_counts(u32 *live, u32 *dormant);
bool tosya_dir_rename_forbidden(struct dentry *old_dentry,
				struct dentry *new_dentry);
/* TOSYA_DIR_END */

#endif
