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

/* Single-level 2-bucket cuckoo table parameters (kept <= 1/2 full). */
#define DIR_LOAD_NUM 1u
#define DIR_LOAD_DEN 2u
#define DIR_SLOT_BITS_MIN 3u
#define DIR_SLOT_BITS_MAX 20u
#define DIR_CUCKOO_KICKS 64u
#define DIR_PH_SEEDS 8u
/* Group id for callers with no directory hiding rules. */
#define DIR_GROUP_NONE 0xffffu
#define DIR_GROUPS_BYTES (TOSYA_APP_SPAN * sizeof(u16))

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
	u32 ngpairs;
	u16 wild_group;
	u16 ngroups;
	struct dir_ent *ent; // [nent]
	u32 *pair; // [1 << pair_bits], DIR_PAIR_MAKE(app, ent + 1), 0 = empty
	u8 *arena; // name bytes + zeroed TOSYA_NAME_MAX tail
	u16 *group_map; // [TOSYA_APP_SPAN] shared across all parent dir_index instances
	u32 *gpairs; // [ngpairs] deduplicated DIR_PAIR_MAKE(group_id, ent + 1)
	struct rcu_head rcu;
};

struct dir_key {
	u64 w0;
	u64 w1;
};

/* 32-byte slot (2 slots per 64-byte cache line) with inline mask_ptr/mask_hash. */
struct dir_slot {
	struct dir_key key;
	const u8 *mask_ptr;
	u32 mask_hash;
	u32 ent; // entry index + 1, 0 = empty
};

struct dir_mask_val {
	const u8 *ptr; // pointer into module-lifetime mask pool
	u32 hash; // full_name_hash(parent, mask)
	u32 pad;
};

/*
 * Per-parent single-level 2-bucket cuckoo index (single RCU allocation).
 * Keyed by the VFS salted full_name_hash(parent, name) so fast-path queries
 * reuse nd->last.hash directly; @callers filters unlisted callers in one bit
 * test and each 32-byte slot embeds mask_ptr + mask_hash to avoid a second
 * dependent memory read on hit.
 */
struct dir_index {
	u64 key0;
	u64 key1;
	u64 ph_a1;
	u64 ph_a2;
	u32 nent;
	u32 bits;
	u32 shift;
	u32 bytes;
	u16 wild_group; // group id for caller-0 wildcard rules, or DIR_GROUP_NONE
	u16 ngroups;
	struct dir_slot *slot; // [1 << bits]
	const u16 *
		group; // shared [TOSYA_APP_SPAN] map owned by published dir_names
#ifndef __KERNEL__
	struct dir_key *name_key; // [nent] host-test inspection only
	struct dir_mask_val *mask; // [nent] host-test inspection only
	u32 *mask_len; // [nent] host-test inspection only
	u32 *name_hash; // [nent] host-test inspection only
#endif
	struct rcu_head rcu;
};

struct dir_guard {
	struct inode_operations
		iop; // per-parent copy (offset 0 so (dir_guard *)i_op == g)
	struct dir_index __rcu *idx;
	struct inode *inode;
	struct dentry *dentry;
	const struct inode_operations *orig;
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
extern struct dir_guard g_dir_pool[TOSYA_DIR_MAX];
extern unsigned long g_dir_pool_bytes;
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
		return ix->group[app] != DIR_GROUP_NONE;
	return ix->wild_group != DIR_GROUP_NONE;
}

static inline u32 dir_index_pos1(const struct dir_index *ix,
				 const struct dir_key *key)
{
	return (u32)((key->w0 * ix->ph_a1) >> ix->shift);
}

static inline u32 dir_index_pos2(const struct dir_index *ix,
				 const struct dir_key *key, u32 p1)
{
	const u32 p2 = (u32)((key->w1 * ix->ph_a2) >> ix->shift);

	return p2 == p1 ? (p2 ^ 1u) : p2;
}

/* Branchless 2-bucket cuckoo lookup; returns matched slot or NULL. */
static inline const struct dir_slot *
dir_index_lookup_slot(const struct dir_index *ix, const struct dir_key *key)
{
	const u32 p1 = dir_index_pos1(ix, key);
	const u32 p2 = dir_index_pos2(ix, key, p1);
	const struct dir_slot *s1 = &ix->slot[p1];
	const struct dir_slot *s2 = &ix->slot[p2];
	const u64 d1 = (s1->key.w0 ^ key->w0) | (s1->key.w1 ^ key->w1);
	const u64 d2 = (s2->key.w0 ^ key->w0) | (s2->key.w1 ^ key->w1);
	const u32 h1 = (u32)(d1 == 0u) & (u32)(s1->ent != 0u);
	const u32 h2 = (u32)(d2 == 0u) & (u32)(s2->ent != 0u);
	const unsigned long m1 = 0ul - (unsigned long)h1;
	const unsigned long m2 = 0ul - (unsigned long)h2;

	return (const struct dir_slot *)(((unsigned long)s1 & m1) |
					 ((unsigned long)s2 & m2));
}

/* Branchless slot index lookup; returns entry index or DIR_HIT_NONE. */
static inline u32 dir_index_lookup(const struct dir_index *ix,
				   const struct dir_key *key)
{
	const struct dir_slot *s = dir_index_lookup_slot(ix, key);

	return s != NULL ? s->ent - 1u : DIR_HIT_NONE;
}

/* Return matched slot for (@app, name), or NULL. */
static inline const struct dir_slot *
dir_index_hidden_slot(const struct dir_index *ix, u32 app, u32 hash, u32 len,
		      u64 head8, u64 tail8)
{
	const u16 grp = (app < TOSYA_APP_SPAN) ? ix->group[app] :
						 ix->wild_group;
	struct dir_key name, key;

	if (grp == DIR_GROUP_NONE)
		return NULL;
	name = dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);
	key = dir_pair_key(&name, grp);
	return dir_index_lookup_slot(ix, &key);
}

/* Return hidden entry index for (@app, name), or DIR_HIT_NONE. */
static inline u32 dir_index_hidden(const struct dir_index *ix, u32 app,
				   u32 hash, u32 len, u64 head8, u64 tail8)
{
	const struct dir_slot *s =
		dir_index_hidden_slot(ix, app, hash, len, head8, tail8);

	return s != NULL ? s->ent - 1u : DIR_HIT_NONE;
}

void dir_index_free(struct dir_index *ix);
bool dir_names_group_build(struct dir_names *set);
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
