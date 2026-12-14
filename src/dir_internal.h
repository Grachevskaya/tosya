/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_DIR_INTERNAL_H
#define TOSYA_DIR_INTERNAL_H

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
#define DIR_ALIGN(p) ((u8 *)(((unsigned long)(p) + 7ul) & ~7ul))

struct dir_ent {
	u64 hash;
	u32 len;
	u32 name_off;
	u32 mask_hash; // precomputed hash(M)
};

/* Two-level perfect hash table parameters (kept <= 3/5 full). */
#define DIR_LOAD_NUM 3u
#define DIR_LOAD_DEN 5u
#define DIR_SLOT_BITS_MIN 3u
#define DIR_SLOT_BITS_MAX 20u
#define DIR_DISP_TRIES 1024u
#define DIR_PH_SEEDS 8u
// Domain bit distinguishing stored mask keys from name keys in the same table.
#define DIR_KEY_MASK_BIT 0x8000000000000000ull
#define DIR_CALLERS_BYTES \
	(BITS_TO_LONGS(TOSYA_APP_SPAN) * sizeof(unsigned long))

// Packed pair slot: upper 16 bits = app id, lower 16 bits = entry index + 1 (0 = empty).
#define DIR_PAIR_APP(slot) ((slot) >> 16)
#define DIR_PAIR_ENT(slot) ((slot) & 0xffffu)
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
	struct dir_ent *ent; // [nent]
	u32 *pair; // [1 << pair_bits], DIR_PAIR_MAKE(app, ent + 1), 0 = empty
	u8 *arena; // name bytes + zeroed TOSYA_NAME_MAX tail
	struct rcu_head rcu;
};

struct dir_key {
	u64 w0;
	u64 w1;
};

struct dir_slot {
	struct dir_key key;
	u32 ent; // entry index + 1, 0 = empty
	u32 pad;
};

struct dir_mask_val {
	const u8 *ptr; // pointer into module-lifetime mask pool
	u32 hash; // full_name_hash(parent, mask)
	u32 pad;
};

/*
 * Per-parent perfect hash index of the published set (single RCU allocation).
 * Keyed by the VFS salted full_name_hash(parent, name) so fast-path queries
 * reuse nd->last.hash directly; @callers filters untagged/unlisted callers in
 * one bit test and @mask_slot direct-maps stored masks on the slow path.
 */
struct dir_index {
	u64 key0;
	u64 key1;
	u64 ph_a1;
	u64 ph_a2;
	u32 nent;
	u32 bits;
	u32 bucket_bits;
	u32 shift1;
	u32 shift2;
	u32 has_wild;
	u32 mask_pos_mask;
	u32 bytes;
	struct dir_slot *slot; // [1 << bits]
	u32 *mask_slot; // [1 << bits] direct map for stored masks (ent + 1)
	unsigned long *callers; // [BITS_TO_LONGS(TOSYA_APP_SPAN)]
	u32 *disp; // [1 << bucket_bits]
	struct dir_key *name_key; // [nent]
	struct dir_mask_val *mask; // [nent] stored mask pointer + hash(M)
	u32 *mask_len; // [nent]
	u32 *name_hash; // [nent] full_name_hash(parent, name)
	struct rcu_head rcu;
};

struct dir_guard {
	struct dir_index __rcu *idx;
	struct inode *inode;
	struct dentry *dentry;
	const struct inode_operations *orig;
	const struct inode_operations
		*iop; // per-fs copy with ->lookup = tosya_lookup
	u64 ino;
	dev_t dev;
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
	u32 hash;
	u32 len;
	u32 live;
	u8 *bytes;
};

extern struct dir_names __rcu *g_dir_names;
extern struct inode_operations g_dir_iop[TOSYA_DIR_MAX];
extern const struct inode_operations *g_dir_iop_orig[TOSYA_DIR_MAX];
extern struct super_block *g_dir_iop_sb[TOSYA_DIR_MAX];
extern u32 g_dir_fs;
extern struct dir_guard *g_dir_guard[TOSYA_DIR_MAX];
extern u32 g_dir_guards;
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

// The caller's app id, the way policy_query() reads it: the birth tag, not the uid.
static inline u32 dir_caller_app(void)
{
	const u32 tag = tosya_tag_app();
	const u32 app = tag - 1u;

	if (tag == 0)
		return POLICY_ID_NONE;
	return app < TOSYA_APP_SPAN ? app : POLICY_ID_NONE;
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

static inline u64 dir_mix64(u64 x)
{
	x += 0x9e3779b97f4a7c15ull;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
	return x ^ (x >> 31);
}

// Fold (token, VFS hash, len, head8, tail8) into a 128-bit key (2 parallel mixes).
static inline struct dir_key dir_key_make(u64 key0, u64 key1, u32 hash, u32 len,
					  u64 head8, u64 tail8)
{
	struct dir_key k;
	const u64 hl = ((u64)len << 32) | hash;
	const u64 h = head8 ^ ((head8 << 1) | (head8 >> 63));
	const u64 t = tail8 ^ ((tail8 << 32) | (tail8 >> 32));

	k.w0 = dir_mix64(key0 ^ hl ^ h ^ t);
	k.w1 = dir_mix64(key1 ^ (hl + h) ^ t);
	return k;
}

// Mix caller app id (+1 so empty zeroed slots never match) into a name key.
static inline struct dir_key dir_pair_key(const struct dir_key *name, u32 app)
{
	const u64 a = (u64)app + 1u;
	struct dir_key k;

	k.w0 = name->w0 ^ (a * 0x9e3779b97f4a7c15ull);
	k.w1 = name->w1 ^ (a * 0xc2b2ae3d27d4eb4full) ^ (name->w0 >> 17);
	return k;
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
void dir_mask_make(const u32 key[4], u64 name_hash, u32 len, u8 *out);
u32 dir_mask_hash(const u8 *mask, u32 len);
int dir_mask_pool_get(const struct dir_names *set, u32 hash, u32 len,
		      const u8 **out);
int dir_mask_pool_get_words(const u32 key[4], u32 hash, u32 len,
			    const u8 **out);
u32 dir_vfs_hash(const struct dentry *parent, const u8 *name, u32 len);
u32 dir_pair_hash(u32 app, u64 hash, u32 len);

static inline bool dir_index_caller(const struct dir_index *ix, u32 app)
{
	if (app < TOSYA_APP_SPAN)
		return test_bit(app, ix->callers) != 0;
	return ix->has_wild != 0u;
}

static inline u32 dir_index_bucket(const struct dir_index *ix,
				   const struct dir_key *key)
{
	return (u32)((key->w0 * ix->ph_a1) >> ix->shift1);
}

static inline u32 dir_index_pos(const struct dir_index *ix,
				const struct dir_key *key, u32 disp)
{
	const u64 spread = (u64)disp | ((u64)disp << 32);
	const u64 x = key->w0 ^ key->w1 ^ (key->w1 >> 29) ^ spread;

	return (u32)((x * ix->ph_a2) >> ix->shift2);
}

/* Branchless single-slot lookup; empty slots have ent == 0 -> DIR_HIT_NONE. */
static inline u32 dir_index_lookup(const struct dir_index *ix,
				   const struct dir_key *key)
{
	const u32 b = dir_index_bucket(ix, key);
	const u32 pos = dir_index_pos(ix, key, ix->disp[b]);
	const struct dir_slot *slot = &ix->slot[pos];
	const u64 diff = (slot->key.w0 ^ key->w0) | (slot->key.w1 ^ key->w1);
	const u32 same = (u32)(diff == 0u);

	return (slot->ent - 1u) | (0u - (same ^ 1u));
}

/* Return hidden entry index for (@app, name), or DIR_HIT_NONE. */
static inline u32 dir_index_hidden(const struct dir_index *ix, u32 app,
				   u32 hash, u32 len, u64 head8, u64 tail8)
{
	const u32 own_app = app < TOSYA_APP_SPAN ? app : TOSYA_APP_SPAN;
	struct dir_key name, key;
	u32 hit;

	if (!dir_index_caller(ix, own_app))
		return DIR_HIT_NONE;
	name = dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);
	key = dir_pair_key(&name, own_app);
	hit = dir_index_lookup(ix, &key);

	if (ix->has_wild != 0u && own_app != TOSYA_APP_SPAN) {
		const struct dir_key wild = dir_pair_key(&name, TOSYA_APP_SPAN);
		const u32 w = dir_index_lookup(ix, &wild);
		const u32 use = 0u - (u32)(w != DIR_HIT_NONE);

		hit = (hit & ~use) | (w & use);
	}
	return hit;
}

void dir_index_free(struct dir_index *ix);
u32 dir_index_mask(const struct dir_index *ix, u32 hash, u32 len, u64 head8,
		   u64 tail8);
struct dir_index *dir_index_build(const struct dir_names *set,
				  const struct dentry *parent);
void dir_guards_index(struct dir_names *set);

int dir_guard_add_inode(struct inode *inode, struct dentry *dentry);
void dir_stage_reset(void);
int dir_stage_add(u32 app, const u8 *name, u32 len);
int dir_names_apply(void);
void dir_guard_remove_all(void);
u32 dir_name_count(void);
u32 dir_guard_count(void);
/* TOSYA_DIR_END */

#endif
