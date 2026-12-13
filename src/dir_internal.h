/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_DIR_INTERNAL_H
#define TOSYA_DIR_INTERNAL_H

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
#define DIR_ALIGN(p) ((u8 *)(((unsigned long)(p) + 7ul) & ~7ul))

/*
 * One name in the published set: hashed for the pair table, kept in the arena,
 * and carrying hash(M) computed at publication. Mask bytes live in the
 * module-lifetime mask pool (dir_mask.c) so they outlive every set.
 */
struct dir_ent {
	u64 hash; // the name's hash, for the pair table
	u32 len;
	u32 name_off;
	u32 mask_hash; // hash(M), precomputed at publication
};

/*
 * The two-level perfect table a published index holds. The first level sends a
 * key to one of 1 << bucket_bits buckets; publication gives each bucket a
 * displacement such that every key in it lands on a slot of its own in the
 * second level. A query reads that displacement, computes one slot from its own
 * key, and compares the slot it lands on: one table read, no probe run, and no
 * retry after a miss. The table is kept at most 3/5 full, which is what makes a
 * displacement cheap to find and keeps the table smaller than the four-slots-
 * per-pair table it replaces.
 */
#define DIR_LOAD_NUM 3u
#define DIR_LOAD_DEN 5u
#define DIR_SLOT_BITS_MIN 3u
#define DIR_SLOT_BITS_MAX 20u
/* Displacements tried for one bucket before the seed changes. */
#define DIR_DISP_TRIES 1024u
/* Seeds tried at one size before the table grows. */
#define DIR_PH_SEEDS 8u
/* Domain bit: a stored mask is in the same table as the names, and never aliases one. */
#define DIR_KEY_MASK_BIT 0x8000000000000000ull
/*
 * The caller bitmap: one bit per app id, which is what makes dir_index_caller() one
 * load and one test. The wildcard id has no bit of its own -- a caller-0 record is a
 * pair for every caller, so publication sets every bit for it.
 */
#define DIR_CALLERS_BYTES \
	(BITS_TO_LONGS(TOSYA_APP_SPAN) * sizeof(unsigned long))

/*
 * A pair slot is the caller and the entry index + 1, packed into one word: the
 * entry only holds the name, and the same name is a different pair for every
 * caller. The caller is an app id (< TOSYA_APP_SPAN = 10000) and the entry
 * index is below TOSYA_HIDDEN_MAX = 8192, so sixteen bits hold each; zero is
 * "empty", which the + 1 keeps out of the entry field.
 */
#define DIR_PAIR_APP(slot) ((slot) >> 16)
#define DIR_PAIR_ENT(slot) ((slot) & 0xffffu)
#define DIR_PAIR_MAKE(app, ent) ((((u32)(app)) << 16) | (u32)(ent))

/* dir_hidden_probe()'s answer for a name that is not hidden: no entry index. */
#define DIR_HIT_NONE 0xffffffffu

/*
 * The published set. It is never written after it is handed over: publication
 * builds it, copies what a query needs into each parent's index, and publishes
 * one pointer. Nothing holds a pointer into a set once its index is built -- the
 * mask bytes a walk can carry live in the pool, and the name bytes are read only
 * while the set is laid out -- so a replaced set is released after a grace period
 * like any other RCU data.
 */
struct dir_names {
	u64 key0; // this set's token, mixed into every key
	u64 key1;
	u32 nent; // distinct names
	u32 pair_bits; // pair table: 1 << pair_bits slots
	u32 arena_bytes;
	u32 key_words[4]; // the token in the form dir_mask_make() takes
	struct dir_ent *ent; // [nent] distinct names
	u32 *pair; // [1 << pair_bits], DIR_PAIR_MAKE(caller, ent + 1), 0 = empty
	u8 *arena; // the names, then a zeroed TOSYA_NAME_MAX tail
	struct rcu_head rcu; // the set is released by a grace period
};

/*
 * One key: the name's hash, length, head8 and tail8 folded into 128 bits by
 * dir_key_make(). A probe compares w0 and w1 and nothing else -- no bytes, no
 * length and no second hash.
 */
struct dir_key {
	u64 w0;
	u64 w1;
};

/*
 * One slot of the perfect table: the key and the entry it answers with. The
 * entry index is stored beside the key, not in it: all 128 bits stay available
 * for the comparison, and zero in @ent is the empty slot.
 */
struct dir_slot {
	struct dir_key key;
	u32 ent; // entry index + 1, 0 = empty
	u32 pad;
};

/*
 * One parent's index of the published set.
 *
 * The VFS hashes a name with the directory it is looked up in as salt, and that number is already in
 * nd->last.hash when the walk hook runs. It is per parent because the salt is, and it is built at
 * publication, so a query compares the number the kernel computed instead of hashing the name again:
 * nothing in the fast path depends on how long the name is.
 *
 * It is one allocation: the header, the slots, the mask's direct map, the caller bitmap, the
 * displacements and the per-entry arrays sit behind the pointers below and are released with the
 * header, after a grace period. A reader takes the pointer with rcu_dereference() inside
 * rcu_read_lock() and reads the arrays through it, so the arrays have to outlive exactly what the
 * header does.
 *
 * Two of those arrays carry the query out of the table entirely. @callers holds one bit per app id,
 * set at publication for every caller a pair names, so a caller no pair names is answered "nothing
 * is hidden" by one bit test and never reaches dir_key_make(). @mask_slot is the cold path's direct
 * map: a stored mask's own hash, masked to the table's size, points straight at its entry, so the
 * slow path reads one word where it used to multiply its key through the perfect table again.
 */
struct dir_index {
	u64 key0; // the set's token, copied so a query loads it from here
	u64 key1;
	u64 ph_a1; // first level: multiply-shift into a bucket
	u64 ph_a2; // second level: multiply-shift into a slot
	u32 nent;
	u32 bits; // second level: 1 << bits slots
	u32 bucket_bits; // first level: 1 << bucket_bits buckets
	u32 shift1; // 64 - bucket_bits
	u32 shift2; // 64 - bits
	u32 has_wild; // this set has a caller-0 pair
	u32 mask_pos_mask; // @mask_slot's size: (1 << bits) - 1
	u32 bytes; // the whole allocation, so a test can print it
	struct dir_slot *slot; // [1 << bits] keyed by the caller and the name
	u32 *mask_slot; // [1 << bits] a stored mask's entry index + 1
	unsigned long *callers; // [BITS_TO_LONGS(span)] the app ids a pair names
	u32 *disp; // [1 << bucket_bits] displacement per bucket
	struct dir_key *name_key; // [nent] the name's 128-bit key
	const u8 **mask_ptr; // [nent] into the mask pool, one load from a hit
	u32 *mask_len; // [nent] the mask's length, which is the name's
	u32 *name_hash; // [nent] full_name_hash(parent, name)
	u32 *mask_hash; // [nent] full_name_hash(parent, mask)
	struct rcu_head rcu;
};

/*
 * One protected parent: the inode, the dentry the cache is asked through, the
 * table it had, and its index of the published set. The numbers are the record's
 * identity in a report; a lookup finds it by its inode, after one pointer compare
 * against the copy its filesystem was given.
 */
struct dir_guard {
	struct inode *inode;
	struct dentry *dentry;
	const struct inode_operations *orig;
	const struct inode_operations *iop; // the copy this parent points at
	u64 ino;
	dev_t dev;
	struct dir_index __rcu *idx; // this parent's index of the published set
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

/*
 * Mixing for the mask bytes and for the pair table. Nothing here is random per
 * call: the same name and the same token give the same mask, so a published set
 * keeps the bytes and hash it was built with, and a new token gives every name a
 * new mask.
 */
static inline u64 dir_mix64(u64 x)
{
	x += 0x9e3779b97f4a7c15ull;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
	return x ^ (x >> 31);
}

/*
 * One name's key, made by the same function at publication and at query. The four
 * values a query has -- the VFS hash, the length, the first and last eight bytes --
 * are folded through a splitmix64 chain with the module's token; the result is two
 * words that a probe compares and nothing else. With the token unknown, a name that
 * matches both words is a 128-bit target, not a 32-bit hash.
 */
static inline struct dir_key dir_key_make(u64 key0, u64 key1, u32 hash, u32 len,
					  u64 head8, u64 tail8)
{
	struct dir_key k;
	const u64 hl = ((u64)len << 32) | hash;
	const u64 h = head8 ^ ((head8 << 1) | (head8 >> 63));
	const u64 t = tail8 ^ ((tail8 << 32) | (tail8 >> 32));

	k.w0 = dir_mix64(key0 ^ hl);
	k.w0 = dir_mix64(k.w0 ^ h ^ t);
	k.w1 = dir_mix64(key1 ^ hl ^ h);
	k.w1 = dir_mix64(k.w1 ^ t ^ k.w0);
	return k;
}

/*
 * The key a pair slot holds: the name's key with the caller mixed in. Zero is not
 * a caller -- app ids start at zero but the reserved wildcard is TOSYA_APP_SPAN --
 * so the + 1 keeps the empty slot's zeroed key from ever naming a pair. Two odd
 * multipliers put the caller into both words: for one name distinct callers give
 * distinct words, and a probe still compares only the two words.
 */
static inline struct dir_key dir_pair_key(const struct dir_key *name, u32 app)
{
	const u64 a = (u64)app + 1u;
	struct dir_key k;

	k.w0 = name->w0 ^ (a * 0x9e3779b97f4a7c15ull);
	k.w1 = name->w1 ^ (a * 0xc2b2ae3d27d4eb4full) ^ (name->w0 >> 17);
	return k;
}

/*
 * The first -- or, with @tail, the last -- eight bytes of a name as one
 * little-endian word. Only min(len, 8) bytes are read, never past either end,
 * and the loop is bounded by eight rather than by len: a query's work does not
 * grow with the name. For len <= 8 both ends are the same word, which is what
 * publication stores in both fields.
 */
static inline u64 dir_edge8(const u8 *name, u32 len, bool tail)
{
	const u32 n = len < 8u ? len : 8u;
	u64 v = 0;
	u32 i;

	if (tail && len > 8u)
		name += len - 8u;
	/*
	 * A full edge is one load, not eight iterations: with len >= 8 the loop
	 * below would read exactly these bytes anyway.  The kernel and the host
	 * tests are little-endian; the loop is the definition the load matches.
	 */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	if (n == 8u) {
		memcpy(&v, name, sizeof(v));
		return v;
	}
#endif
	for (i = 0; i < n; i++)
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

void dir_index_free(struct dir_index *ix);
u32 dir_index_hidden(const struct dir_index *ix, u32 app, u32 hash, u32 len,
		     u64 head8, u64 tail8);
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
