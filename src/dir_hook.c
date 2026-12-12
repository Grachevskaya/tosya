// SPDX-License-Identifier: GPL-2.0
/*
 * dir_hook.c - the data directories a package is not supposed to have.
 *
 * A package's data lives in directories whose names are known before anything is
 * looked up: /data/user/<u>/<pkg> (which /data/data/<pkg> is the same inode as)
 * and /data/user_de/<u>/<pkg>. Hiding those names is therefore a question about one
 * dentry name, asked inside the parent: the first parent's i_op is copied once --
 * everything but ->lookup unchanged, so no shared const table is touched -- and every
 * protected inode points at that one copy, whose ->lookup is tosya_lookup(). One
 * address for all of them is what makes a walk's first test one pointer compare, and
 * each record keeps the table its inode had, to answer with and to give back.
 *
 * The answer depends on who is asking, and the dcache is shared by everyone: a
 * name can be hidden from one caller and visible to the next. One inline hook,
 * on lookup_fast(struct nameidata *), makes the whole difference: before the
 * VFS asks the dcache, it looks the published set up in a perfect table built at
 * publication, then selects -- with conditional selects, not branches -- the
 * entry's stored mask bytes and precomputed hash(M), or the original bytes and
 * hash. The mask is generated once at publication and kept in the entry; the
 * hook never hashes or builds it. Publication folds the hash the VFS already
 * computed, the length and the name's first and last eight bytes into one
 * 128-bit key; a query makes the same key from the same four values, reads one
 * displacement and one slot, and compares two 64-bit words. There is no probe
 * run and no retry: a published pair is at the slot the query computes. Reading
 * the edges is at most eight iterations each, never len. Before any of that a
 * query tests one bit of publication's caller bitmap -- a caller no pair names is
 * answered by that bit alone and never makes a key.
 *
 * A mask that the dcache does not have takes the ordinary slow path. The
 * replaced ->lookup finds the entry in the cold path's direct map -- a stored
 * mask's own hash, masked to the table's size, points at it, so that is one load --
 * or, when the map cannot answer, by one more lookup in the perfect table; either
 * way the mask is then handed to the original lookup: the filesystem looks it up,
 * finds nothing, and leaves the negative dentry an absent name leaves, with the
 * revalidation state it gives its own entries. The first walk of a hidden name
 * therefore costs what the first walk of an absent one costs, and every walk
 * after it finds the same kind of entry. Every other name goes to the original
 * lookup unchanged.
 *
 * The caller is the same identity the uid policy uses: the app id a process was
 * born with (tosya_tag_app()), never the uid it happens to run as now.
 */
#include <linux/bitops.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "kaux.h"

/* TOSYA_DIR_BEGIN: scripts/extract_dir.py lifts this block into the host test */

#define DIR_ALIGN(p) ((u8 *)(((unsigned long)(p) + 7ul) & ~7ul))

/*
 * One name in the published set: hashed for the pair table, kept in the arena,
 * and carrying hash(M) that publication computed. The mask bytes themselves are
 * in the pool above, not here: they outlive every set.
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

static struct dir_names __rcu *g_dir_names;

/*
 * The operations a protected inode answers with: its own filesystem's table with ->lookup replaced.
 *
 * One copy per filesystem, and the copies are one array, because a walk's first test has to stay one
 * comparison: an inode is ours when its table is inside this array. The array is what a per-filesystem
 * copy needs and what a single shared copy cannot do -- the parents are not all on one filesystem. On
 * this device /data/user/<u> is on the data filesystem and the cgroup trees are kernfs; giving a kernfs
 * directory the data filesystem's table would leave every other operation in it -- mkdir, rmdir,
 * setattr, permission -- pointing at functions that expect an ext4 inode, and a started process touches
 * exactly those when it is put into a cgroup.
 *
 * Each copy keeps the table it was made from, so the filesystem's own lookup is still the one that
 * answers, including for a record that is no longer in the table.
 */
static struct inode_operations g_dir_iop[TOSYA_DIR_MAX];
static const struct inode_operations *g_dir_iop_orig[TOSYA_DIR_MAX];
static struct super_block *g_dir_iop_sb[TOSYA_DIR_MAX];
static u32 g_dir_fs;
static struct dir_guard *g_dir_guard[TOSYA_DIR_MAX];
static u32 g_dir_guards;
/*
 * A module reference taken with the first record. i_op has no owner the VFS
 * could get a reference on, so without this a task that read ->lookup just
 * before unload could enter freed module text. Armed, the module refuses to
 * unload; the module already takes its own name off the module list, so this
 * changes no workflow.
 */
static bool g_dir_pinned;

static DEFINE_MUTEX(g_dir_lock);
static DECLARE_RWSEM(g_dir_sem);

/*
 * The (caller, target uid) pairs the policy stream carried. They are what "hidden from a caller" means,
 * so the directory half derives from them the names that are only about a uid: a cgroup lists a running
 * package as uid_<n>, and that name has to answer as absent for the callers that hide n. Deriving them
 * here keeps one source of truth -- a second half that had to publish them could drift from the policy.
 */
static u32 *g_uid_pairs;
static u32 g_uid_pairs_n;

static struct dir_stage *g_dir_stage;
static u32 g_dir_stage_n, g_dir_stage_cap;
static u8 *g_dir_stage_names;
static u32 g_dir_stage_names_n, g_dir_stage_names_cap;

/*
 * What the last names stream staged, and whether the set built from it is the one being answered:
 * the records the stream carried are kept after publication (the uid names are appended after them),
 * so a policy that changes afterwards can lay the same set out again with the names the new pairs
 * imply. dir_stage_reset() is the only thing that drops it.
 */
static u32 g_dir_stage_stream_n;
static u32 g_dir_stage_stream_names_n;
static bool g_dir_stage_published;

/*
 * The name's hash for our own tables: it selects a name bucket and, mixed with
 * the caller, a pair slot. Every match is still decided by the bytes.
 */
static u64 dir_hash(const u8 *name, u32 len)
{
	u64 h = 0xcbf29ce484222325ull;

	while (len--) {
		h ^= *name++;
		h *= 0x100000001b3ull;
	}
	return h;
}

// The caller's app id, the way policy_query() reads it: the birth tag, not the uid.
static u32 dir_caller_app(void)
{
	const u32 tag = tosya_tag_app();
	const u32 app = tag - 1u;

	if (tag == 0)
		return POLICY_ID_NONE;
	return app < TOSYA_APP_SPAN ? app : POLICY_ID_NONE;
}

// The caller a record names: 0 is every caller, anything else an app uid.
static int dir_caller_app_of(u32 caller, u32 *app)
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

static bool dir_ent_is(const struct dir_names *s, u32 idx, const u8 *name,
		       u32 len, u64 hash)
{
	const struct dir_ent *e = &s->ent[idx];

	return e->hash == hash && e->len == len &&
	       memcmp(s->arena + e->name_off, name, len) == 0;
}

/*
 * Mixing for the mask bytes and for the pair table. Nothing here is random per
 * call: the same name and the same token give the same mask, so a published set
 * keeps the bytes and hash it was built with, and a new token gives every name a
 * new mask.
 */
static u64 dir_mix64(u64 x)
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
 * The mask bytes for one name, made at publication and then stored in the
 * entry. Four 64-bit mixing rounds per eight bytes: one round per word of the
 * 128-bit token, started from the name's own hash and block index. Every output
 * byte has its top bit set, so the mask lies outside the package-name alphabet
 * and outside any name a directory on the device can hold.
 */
static void dir_mask_make(const u32 key[4], u64 name_hash, u32 len, u8 *out)
{
	const u64 k0 = ((u64)key[0] << 32) | key[1];
	const u64 k1 = ((u64)key[2] << 32) | key[3];
	const u64 k2 = ((u64)key[0] << 32) | key[2];
	const u64 k3 = ((u64)key[1] << 32) | key[3];
	u32 at;

	for (at = 0; at < len; at += 8u) {
		u64 x = dir_mix64(name_hash ^ ((u64)at << 32));
		u32 i;

		x = dir_mix64(x ^ k0);
		x = dir_mix64(x ^ k1);
		x = dir_mix64(x ^ k2);
		x = dir_mix64(x ^ k3);
		for (i = 0; i < 8u && at + i < len; i++)
			out[at + i] = (u8)(0x80u | ((x >> (8u * i)) & 0x7fu));
	}
}

/*
 * hash(M): our own FNV over the stored mask bytes, mixed with the length. It is
 * the word the walk puts in nd->last.hash and the word the negative dentry is
 * cached under; it does not have to equal the VFS's full_name_hash(parent, M),
 * only to be the same value on both sides.
 */
static u32 dir_mask_hash(const u8 *mask, u32 len)
{
	return (u32)dir_hash(mask, len) ^ (len * 0x9e3779b9u);
}

/*
 * The first -- or, with @tail, the last -- eight bytes of a name as one
 * little-endian word. Only min(len, 8) bytes are read, never past either end,
 * and the loop is bounded by eight rather than by len: a query's work does not
 * grow with the name. For len <= 8 both ends are the same word, which is what
 * publication stores in both fields.
 */
static u64 dir_edge8(const u8 *name, u32 len, bool tail)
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

/*
 * The mask bytes every published set points at.
 *
 * The walk puts a pointer to one of these in nd->last.name, and the VFS can carry that pointer through
 * lookup_slow(), which sleeps: no grace period covers the walk holding it. That is why these bytes cannot belong to
 * the set they were published with. They live here instead, once per (hash, len), for as long as the module is
 * loaded -- one small allocation each, so a pointer handed out never moves -- and the pool grows with the names this
 * device has hidden, not with how often the policy changed. It is what lets a replaced set be released like any
 * other RCU data.
 */
struct dir_mask_blob {
	u64 key0; // the token it was made with: a new token makes a new mask
	u64 key1;
	u32 hash;
	u32 len;
	u32 live; // 1 = this slot holds a blob
	u8 *bytes;
};
static struct dir_mask_blob *g_mask_tab;
static u32 g_mask_tab_slots; // power of two
static u32 g_mask_tab_n;
static u32 g_mask_bytes; // what the pool holds, so a report can say
static u32 g_mask_handed; // non-zero once any walk was given a mask pointer

static u32 dir_mask_tab_pos(const struct dir_mask_blob *tab, u32 slots,
			    u64 key0, u64 key1, u32 hash, u32 len)
{
	u32 pos = (u32)(dir_mix64(key0 ^ key1 ^ ((u64)hash << 32) ^ (u64)len)) &
		  (slots - 1u);

	while (tab[pos].live != 0u &&
	       (tab[pos].key0 != key0 || tab[pos].key1 != key1 ||
		tab[pos].hash != hash || tab[pos].len != len))
		pos = (pos + 1u) & (slots - 1u);
	return pos;
}

static int dir_mask_tab_grow(void)
{
	const u32 slots = g_mask_tab_slots != 0u ? g_mask_tab_slots * 2u : 64u;
	struct dir_mask_blob *tab;
	u32 i;

	if (slots > (1u << 21))
		return -ENOMEM;
	tab = kvzalloc((size_t)slots * sizeof(*tab), GFP_KERNEL);
	if (tab == NULL)
		return -ENOMEM;
	for (i = 0; i < g_mask_tab_slots; i++) {
		if (g_mask_tab[i].live == 0u)
			continue;
		tab[dir_mask_tab_pos(tab, slots, g_mask_tab[i].key0,
				     g_mask_tab[i].key1, g_mask_tab[i].hash,
				     g_mask_tab[i].len)] = g_mask_tab[i];
	}
	kvfree(g_mask_tab);
	g_mask_tab = tab;
	g_mask_tab_slots = slots;
	return 0;
}

// The stored mask for this name, made once per (token, name) and kept for the module's life.
static int dir_mask_pool_get_words(const u32 key[4], u32 hash, u32 len,
				   const u8 **out);

/* The same pool, asked with the token a set carries: a new token makes a new mask. */
static int dir_mask_pool_get(const struct dir_names *set, u32 hash, u32 len,
			     const u8 **out)
{
	return dir_mask_pool_get_words(set->key_words, hash, len, out);
}

static int dir_mask_pool_get_words(const u32 key[4], u32 hash, u32 len,
				   const u8 **out)
{
	const u64 key0 = ((u64)key[0] << 32) | key[1];
	const u64 key1 = ((u64)key[2] << 32) | key[3];
	struct dir_mask_blob *blob;
	u8 *bytes;
	u32 pos;

	if (g_mask_tab_slots != 0u) {
		pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1,
				       hash, len);
		if (g_mask_tab[pos].live != 0u) {
			*out = g_mask_tab[pos].bytes;
			return 0;
		}
	}
	if ((g_mask_tab_n + 1u) * 2u > g_mask_tab_slots &&
	    dir_mask_tab_grow() != 0)
		return -ENOMEM;
	bytes = kvzalloc(len, GFP_KERNEL);
	if (bytes == NULL)
		return -ENOMEM;
	dir_mask_make(key, hash, len, bytes);
	pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1, hash,
			       len);
	blob = &g_mask_tab[pos];
	blob->key0 = key0;
	blob->key1 = key1;
	blob->hash = hash;
	blob->len = len;
	blob->live = 1u;
	blob->bytes = bytes;
	g_mask_tab_n++;
	g_mask_bytes += len;
	*out = bytes;
	return 0;
}

static u32 dir_pair_hash(u32 app, u64 hash, u32 len);
static struct dir_guard *dir_guard_of(struct inode *dir);
static struct dentry *tosya_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags);

/* The hash the VFS gives this name under this parent: the value nd->last.hash carries. */
static u32 dir_vfs_hash(const struct dentry *parent, const u8 *name, u32 len)
{
	return full_name_hash(parent, (const char *)name, len);
}

/*
 * Release a published index after a grace period. The arrays are what a reader inside
 * rcu_read_lock() is looking at (ix->slot, ix->disp, ix->name_key), so they cannot be freed with
 * the publication that replaces them: every names stream application replaces the index of every
 * parent, and a walk that took the pointer a moment earlier is still reading it. One kvfree_rcu()
 * releases the header and the arrays, because they are one allocation.
 */
static void dir_index_free(struct dir_index *ix)
{
	if (ix != NULL)
		kvfree_rcu(ix, rcu);
}

/*
 * The two multiply-shift constants. A seed picks a pair of them, so a table that
 * cannot be displaced with one seed is tried with another before it grows; the
 * query loads the pair from the index and multiplies exactly twice.
 */
static const u64 dir_ph_a1[DIR_PH_SEEDS] = {
	0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull, 0x94d049bb133111ebull,
	0xd6e8feb86659fd93ull, 0xa0761d6478bd642full, 0xe7037ed1a0b428dbull,
	0x8ebc6af09c88c6e3ull, 0x589965cc75374cc3ull,
};
static const u64 dir_ph_a2[DIR_PH_SEEDS] = {
	0xc2b2ae3d27d4eb4full, 0x165667b19e3779f9ull, 0x27d4eb2f165667c5ull,
	0x85ebca77c2b2ae63ull, 0xff51afd7ed558ccdull, 0xc4ceb9fe1a85ec53ull,
	0x9e3779b185ebca87ull, 0xbf58476d1ce4e5b9ull,
};

/* The first level: one multiply-shift, read from the index so a seed can change it. */
static inline u32 dir_index_bucket(const struct dir_index *ix,
				   const struct dir_key *key)
{
	return (u32)((key->w0 * ix->ph_a1) >> ix->shift1);
}

/* The second level: the bucket's displacement folded in, one multiply-shift. */
static inline u32 dir_index_pos(const struct dir_index *ix,
				const struct dir_key *key, u32 disp)
{
	const u64 spread = (u64)disp | ((u64)disp << 32);
	const u64 x = key->w0 ^ key->w1 ^ (key->w1 >> 29) ^ spread;

	return (u32)((x * ix->ph_a2) >> ix->shift2);
}

/*
 * One direct lookup: a bucket, its displacement, one slot, two 64-bit compares.
 * The empty-slot test and the miss select are branchless, and there is no second
 * attempt: publication put every item at the slot this function computes.
 */
static inline u32 dir_index_lookup(const struct dir_index *ix,
				   const struct dir_key *key)
{
	const u32 b = dir_index_bucket(ix, key);
	const u32 pos = dir_index_pos(ix, key, ix->disp[b]);
	const struct dir_slot *slot = &ix->slot[pos];
	const u64 diff = (slot->key.w0 ^ key->w0) | (slot->key.w1 ^ key->w1);
	const u32 same = (u32)(diff == 0u);

	/*
	 * An empty slot has ent == 0, so (ent - 1) is DIR_HIT_NONE whether its
	 * zeroed key matches or not: no separate empty test is needed.
	 */
	return (slot->ent - 1u) | (0u - (same ^ 1u));
}

/*
 * Whether this index can answer for @app at all. One bit per app id, set at
 * publication for every caller a pair names; a caller-0 record is a pair for every
 * caller, so a set that has one has every bit set. The id is bounded before the
 * load: a number no app id is -- POLICY_ID_NONE, or the wildcard id the pairs use --
 * has no bit of its own, and only a wildcard record can answer it.
 */
static inline bool dir_index_caller(const struct dir_index *ix, u32 app)
{
	if (app < TOSYA_APP_SPAN)
		return test_bit(app, ix->callers) != 0;
	return ix->has_wild != 0u;
}

/*
 * The entry this caller hides, or DIR_HIT_NONE. The caller's bit first: a caller no
 * pair in this index names cannot be answered here, and no key is made for it. Then
 * one key from the values the walk already has and one direct lookup answer the
 * caller's own pair. A caller-0 record is the only pair a caller does not name
 * itself, so a set that has one is flagged at publication and its wildcard key is a
 * second direct lookup -- not a retry of the first, and not a scan: both keys are in
 * the table and each answers at its own slot.
 */
static u32 dir_index_hidden(const struct dir_index *ix, u32 app, u32 hash,
			    u32 len, u64 head8, u64 tail8)
{
	const u32 own_app = app < TOSYA_APP_SPAN ? app : TOSYA_APP_SPAN;
	struct dir_key name, key;
	u32 hit;

	/* One compare, one load, one test, one branch: a caller the set does not name. */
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

/*
 * The mask direct map's "the table has to answer": not an entry index (those are
 * below TOSYA_HIDDEN_MAX) and not DIR_HIT_NONE, which is a real answer.
 */
#define DIR_MASK_SLOT_MISS 0xfffffffeu

/*
 * The cold path's first attempt. Publication put the first stored mask whose hash
 * lands on a position in that position, so one load and one compare find the mask a
 * dentry carries: the four values the key is made from are the four it stored. A
 * position another mask's hash already took, or one the four values do not confirm,
 * is left to the perfect table -- which is exact for every input, so this is only
 * ever a shortcut to the entry that table would name.
 */
static inline u32 dir_index_mask_slot(const struct dir_index *ix, u32 hash,
				      u32 len, u64 head8, u64 tail8)
{
	const u32 v = ix->mask_slot[hash & ix->mask_pos_mask];
	const u32 e = v - 1u;

	if (v == 0u)
		return DIR_MASK_SLOT_MISS;
	/*
	 * The entry's own four values, compared with the query's: equal means the
	 * table would answer with this entry, because the first entry a position
	 * took is also the first the perfect table was given for that key.
	 */
	if (ix->mask_hash[e] != hash || ix->mask_len[e] != len ||
	    dir_head8(ix->mask_ptr[e], len) != head8 ||
	    dir_tail8(ix->mask_ptr[e], len) != tail8)
		return DIR_MASK_SLOT_MISS;
	return e;
}

/*
 * The table's own answer: the mask lives in the same table as the names, under a key
 * with the mask domain bit, so this is one direct lookup.
 */
static u32 dir_index_mask_perfect(const struct dir_index *ix, u32 hash, u32 len,
				  u64 head8, u64 tail8)
{
	struct dir_key key =
		dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);

	key.w1 ^= DIR_KEY_MASK_BIT;
	return dir_index_lookup(ix, &key);
}

/*
 * The entry whose stored mask the dentry carries, when the slow path is handed one:
 * the direct map first, the perfect table when it cannot answer.
 */
static u32 dir_index_mask(const struct dir_index *ix, u32 hash, u32 len,
			  u64 head8, u64 tail8)
{
	const u32 e = dir_index_mask_slot(ix, hash, len, head8, tail8);

	if (e != DIR_MASK_SLOT_MISS)
		return e;
	return dir_index_mask_perfect(ix, hash, len, head8, tail8);
}

/*
 * How many (caller, name) pairs the published set holds. A pair is what the index answers, so this -- not
 * the number of distinct names -- is what sizes it: a policy names a few uids and hides each of them from
 * many callers, and a table sized by the names would answer for a prefix of the pairs and drop the rest.
 */
static u32 dir_pair_count(const struct dir_names *s)
{
	const u32 slots = 1u << s->pair_bits;
	u32 i, n = 0;

	for (i = 0; i < slots; i++)
		n += s->pair[i] != 0u;
	return n;
}

/* Smallest power-of-two slot count that keeps items / slots <= 3/5. */
static u32 dir_index_bits(u32 items)
{
	u32 bits = DIR_SLOT_BITS_MIN;
	const u64 want = (u64)items * DIR_LOAD_DEN;

	while (bits < DIR_SLOT_BITS_MAX &&
	       want > (u64)(1u << bits) * DIR_LOAD_NUM)
		bits++;
	return bits;
}

/* One item waiting for a slot: a pair key or a mask key, and its entry. */
struct dir_item {
	struct dir_key key;
	u32 ent;
};

/*
 * Add @key to the publish-time item list unless an identical key is already
 * there. Identical keys are one answer -- a mask repeated by a name-hash
 * collision, or the same pair staged twice -- and the perfect table must not be
 * asked to hold two items at one position. @used is an open-addressed set of
 * item index + 1.
 */
static bool dir_item_add(struct dir_item *items, u32 *used, u32 cap, u32 *n,
			 const struct dir_key *key, u32 ent)
{
	const u32 mask = cap - 1u;
	u32 pos = (u32)(key->w0 * 0x9e3779b97f4a7c15ull) & mask;
	u32 i;

	for (i = 0; i < cap; i++) {
		const u32 cur = used[pos];

		if (cur == 0u) {
			used[pos] = *n + 1u;
			items[*n].key = *key;
			items[*n].ent = ent;
			(*n)++;
			return true;
		}
		if (items[cur - 1u].key.w0 == key->w0 &&
		    items[cur - 1u].key.w1 == key->w1)
			return true;
		pos = (pos + 1u) & mask;
	}
	return false;
}

/*
 * The cold path's direct map: one word per position, holding the first entry whose
 * stored mask hashes there. A position two entries share keeps the first; the other
 * one is answered by the perfect table below, which is why a conflict costs nothing
 * but the fallback.
 */
static void dir_mask_slot_fill(struct dir_index *ix)
{
	u32 i;

	memset(ix->mask_slot, 0,
	       (size_t)(ix->mask_pos_mask + 1u) * sizeof(u32));
	for (i = 0; i < ix->nent; i++) {
		const u32 pos = ix->mask_hash[i] & ix->mask_pos_mask;

		if (ix->mask_slot[pos] == 0u)
			ix->mask_slot[pos] = i + 1u;
	}
}

/* Fill's three answers: published, try another seed, or give up on allocation. */
#define DIR_FILL_OK 1
#define DIR_FILL_RETRY 0
#define DIR_FILL_FATAL (-1)

/*
 * Lay @set out in @ix with the seed already in ph_a1/ph_a2. Every mask (domain
 * bit set) and every pair becomes one item; the item list is deduped, buckets are
 * filled in index order, and each bucket scans displacements until all of its
 * keys reach free slots. A generation stamp keeps the in-bucket distinctness
 * test from clearing the slot array between tries.
 *
 * True means every item has a slot and the table has been verified against
 * dir_index_pos(); false means this seed could not do it and the caller tries
 * another seed, then a larger table. A false result never publishes.
 */
static int dir_index_fill(struct dir_index *ix, const struct dir_names *set,
			  const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 maxitems = npairs + nent;
	const u32 slots = 1u << ix->bits;
	const u32 buckets = 1u << ix->bucket_bits;
	u32 cap = 8u;
	struct dir_item *items = NULL;
	u32 *used = NULL; /* dedupe set, then the in-bucket stamp array */
	u32 *counts = NULL, *cursor = NULL, *order = NULL, *tmp_pos = NULL;
	u32 n = 0, i, b, gen = 0;
	bool ok = false, fatal = false;

	while (cap < maxitems * 2u && cap < (1u << 20))
		cap <<= 1u;
	/* slots <= maxitems / 0.6 < 2 * maxitems <= cap: the stamp array fits. */
	if (slots > cap) {
		fatal = true;
		goto out;
	}
	items = kvzalloc((size_t)cap * sizeof(*items), GFP_KERNEL);
	used = kvzalloc((size_t)cap * sizeof(u32), GFP_KERNEL);
	counts = kvzalloc((size_t)buckets * sizeof(u32), GFP_KERNEL);
	cursor = kvzalloc((size_t)buckets * sizeof(u32), GFP_KERNEL);
	order = kvzalloc((size_t)(maxitems != 0u ? maxitems : 1u) * sizeof(u32),
			 GFP_KERNEL);
	tmp_pos =
		kvzalloc((size_t)(maxitems != 0u ? maxitems : 1u) * sizeof(u32),
			 GFP_KERNEL);
	if (items == NULL || used == NULL || counts == NULL || cursor == NULL ||
	    order == NULL || tmp_pos == NULL) {
		fatal = true;
		goto out;
	}

	for (i = 0; i < nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask;
		struct dir_key key;

		/*
		 * The same pool the set took its mask from, asked the same way: same (hash, len), same
		 * blob, so the index and the set never disagree about what M is.
		 */
		if (dir_mask_pool_get(set, (u32)e->hash, e->len, &mask) != 0)
			goto out;
		ix->mask_len[i] = e->len;
		ix->name_hash[i] = dir_vfs_hash(parent, name, e->len);
		ix->name_key[i] = dir_key_make(set->key0, set->key1,
					       ix->name_hash[i], e->len,
					       dir_head8(name, e->len),
					       dir_tail8(name, e->len));
		ix->mask_hash[i] = dir_vfs_hash(parent, mask, e->len);
		ix->mask_ptr[i] = mask;
		key = dir_key_make(set->key0, set->key1, ix->mask_hash[i],
				   e->len, dir_head8(mask, e->len),
				   dir_tail8(mask, e->len));
		key.w1 ^= DIR_KEY_MASK_BIT;
		if (!dir_item_add(items, used, cap, &n, &key, i + 1u))
			goto out;
	}
	ix->has_wild = 0u;
	for (i = 0; i < (1u << set->pair_bits); i++) {
		const u32 pair = set->pair[i];
		struct dir_key key;
		u32 app, ent;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= nent)
			goto out; /* the set disagrees with itself: no index */
		if (app == TOSYA_APP_SPAN) {
			/*
			 * Every caller's bit, because a caller-0 record answers every
			 * caller: the query's test stays one test, and the wildcard key
			 * is still the second lookup dir_index_hidden() makes.
			 */
			ix->has_wild = 1u;
			memset(ix->callers, 0xff, DIR_CALLERS_BYTES);
		} else {
			__set_bit(app, ix->callers);
		}
		key = dir_pair_key(&ix->name_key[ent], app);
		if (!dir_item_add(items, used, cap, &n, &key, ent + 1u))
			goto out;
	}
	if (n == 0u) { /* an empty table is trivially perfect */
		ok = true;
		goto out;
	}

	memset(used, 0, (size_t)slots * sizeof(u32));
	for (i = 0; i < n; i++)
		counts[dir_index_bucket(ix, &items[i].key)]++;
	for (b = 1; b < buckets; b++)
		cursor[b] = cursor[b - 1u] + counts[b - 1u];
	for (i = 0; i < n; i++) {
		const u32 at = dir_index_bucket(ix, &items[i].key);

		order[cursor[at]++] = i;
	}
	for (b = 0; b < buckets; b++) {
		const u32 start = cursor[b] - counts[b];
		const u32 end = cursor[b];
		u32 d;

		if (start == end) {
			ix->disp[b] = 0u;
			continue;
		}
		for (d = 0; d < DIR_DISP_TRIES; d++) {
			u32 j, free = 1u;

			gen++;
			for (j = start; j < end; j++) {
				const struct dir_item *it = &items[order[j]];
				const u32 pos = dir_index_pos(ix, &it->key, d);

				if (ix->slot[pos].ent != 0u ||
				    used[pos] == gen) {
					free = 0u;
					break;
				}
				used[pos] = gen;
				tmp_pos[j - start] = pos;
			}
			if (free == 0u)
				continue;
			for (j = start; j < end; j++) {
				const struct dir_item *it = &items[order[j]];
				const u32 pos = tmp_pos[j - start];

				ix->slot[pos].key = it->key;
				ix->slot[pos].ent = it->ent;
			}
			ix->disp[b] = d;
			break;
		}
		if (d == DIR_DISP_TRIES)
			goto out;
	}
	/* Ask every item for its slot exactly the way a query does. */
	for (i = 0; i < n; i++) {
		const struct dir_item *it = &items[i];
		const u32 at = dir_index_bucket(ix, &it->key);
		const u32 pos = dir_index_pos(ix, &it->key, ix->disp[at]);
		const struct dir_slot *slot = &ix->slot[pos];

		if (slot->ent != it->ent || slot->key.w0 != it->key.w0 ||
		    slot->key.w1 != it->key.w1)
			goto out;
	}
	if ((u64)n * DIR_LOAD_DEN > (u64)slots * DIR_LOAD_NUM)
		goto out;
	dir_mask_slot_fill(ix);
	ok = true;
out:
	kvfree(tmp_pos);
	kvfree(order);
	kvfree(cursor);
	kvfree(counts);
	kvfree(used);
	kvfree(items);
	if (ok)
		return DIR_FILL_OK;
	return fatal ? DIR_FILL_FATAL : DIR_FILL_RETRY;
}

/*
 * Build one parent's index of @set. Everything here runs at publication, never in
 * a query.
 *
 * The size starts from the number of items the table must hold -- every pair
 * plus every mask -- at a load of at most 3/5. At that size each of
 * DIR_PH_SEEDS seeds gets a full displacement pass; a pass that cannot place a
 * bucket is retried with another seed, and only when every seed fails does the
 * table grow by one bit and start again. A table that cannot be built at any
 * size -- or an allocation that fails -- leaves the parent with no index: every
 * name is answered by the filesystem there, which is the only alternative to
 * answering for all of them, and it is what makes the publication fail open
 * instead of half open.
 */
static struct dir_index *dir_index_build(const struct dir_names *set,
					 const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 entries = nent != 0u ? nent : 1u;
	const size_t keys = (size_t)entries * sizeof(struct dir_key);
	const size_t ptrs = (size_t)entries * sizeof(const u8 *);
	const size_t hashes = (size_t)entries * sizeof(u32);
	u32 bits;

	for (bits = dir_index_bits(npairs + nent); bits <= DIR_SLOT_BITS_MAX;
	     bits++) {
		const u32 slots = 1u << bits;
		/* At least one bucket: bits >= 3, so slots / 4 >= 2. */
		const u32 bucket_bits = bits > 3u ? bits - 2u : 1u;
		const u32 buckets = 1u << bucket_bits;
		const size_t disp = (size_t)buckets * sizeof(u32);
		struct dir_index *ix;
		u8 *p;
		size_t total;
		u32 seed;

		/*
		 * One allocation: the header, the perfect table, the cold path's
		 * direct map, the caller bitmap, the displacements, and the
		 * per-entry key and two hash arrays. A slot is the 128-bit key
		 * itself, so a lookup compares two words and never reaches into
		 * the set, and kvzalloc() leaves the bitmap and the direct map
		 * zeroed, which is their "nothing here" state.
		 */
		total = sizeof(*ix) + 8u;
		total += (size_t)slots * sizeof(struct dir_slot) + 8u;
		total += (size_t)slots * sizeof(u32) + 8u;
		total += DIR_CALLERS_BYTES + 8u;
		total += disp + 8u;
		total += keys + 8u;
		total += ptrs + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL)
			return NULL;
		p = DIR_ALIGN((u8 *)ix + sizeof(*ix));
		ix->slot = (struct dir_slot *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(struct dir_slot));
		ix->mask_slot = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(u32));
		ix->callers = (unsigned long *)p;
		p = DIR_ALIGN(p + DIR_CALLERS_BYTES);
		ix->disp = (u32 *)p;
		p = DIR_ALIGN(p + disp);
		ix->name_key = (struct dir_key *)p;
		p = DIR_ALIGN(p + keys);
		ix->mask_ptr = (const u8 **)p;
		p = DIR_ALIGN(p + ptrs);
		ix->mask_len = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->name_hash = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->mask_hash = (u32 *)p;
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->nent = nent;
		ix->bits = bits;
		ix->bucket_bits = bucket_bits;
		ix->shift1 = 64u - bucket_bits;
		ix->shift2 = 64u - bits;
		ix->mask_pos_mask = slots - 1u;
		ix->bytes = (u32)total;
		for (seed = 0; seed < DIR_PH_SEEDS; seed++) {
			int rc;

			ix->ph_a1 = dir_ph_a1[seed];
			ix->ph_a2 = dir_ph_a2[seed];
			rc = dir_index_fill(ix, set, parent);
			if (rc == DIR_FILL_OK)
				return ix;
			if (rc == DIR_FILL_FATAL) {
				kvfree(ix);
				return NULL;
			}
			/* Clear what the failed seed wrote before the next one. */
			memset(ix->slot, 0,
			       (size_t)slots * sizeof(struct dir_slot));
			memset(ix->disp, 0, disp);
		}
		/* Every seed failed at this size: grow and start over. */
		kvfree(ix);
	}
	return NULL;
}

/* Publish a new index for every registered parent; called with g_dir_sem held for writing. */
static void dir_guards_index(struct dir_names *set)
{
	u32 i;

	for (i = 0; i < g_dir_guards; i++) {
		struct dir_guard *g = g_dir_guard[i];
		struct dir_index *ix, *old;

		if (g == NULL)
			continue;
		ix = set != NULL ? dir_index_build(set, g->dentry) : NULL;
		if (set != NULL && ix == NULL)
			pr_warn_once(
				"tosya: inode %llu has no name index; it hides nothing\n",
				(unsigned long long)g->ino);
		old = rcu_dereference_protected(g->idx,
						lockdep_is_held(&g_dir_sem));
		rcu_assign_pointer(g->idx, ix);
		if (old != NULL)
			dir_index_free(old);
	}
}

// One slot index for a (caller, name) pair: 32 bits are enough for the table.
static u32 dir_pair_hash(u32 app, u64 hash, u32 len)
{
	return (u32)dir_mix64(((u64)app << 32) ^ hash ^
			      ((u64)len * 0x9e3779b97f4a7c15ull));
}

/*
 * One fixed probe of the published set: the only table read the fast walk does.
 * Both paths run it the same number of times, with the same number of slot
 * reads and 128-bit key comparisons. It reports the hit, the entry's stored
 * mask bytes and the parent's hash(M); the hook turns those into two csel
 * choices, and the length is never touched.
 *
 * The mask pointer lives in the module-lifetime mask pool so nd->last remains
 * valid if lookup_slow() sleeps after this hook has returned; replaced sets
 * themselves are released via RCU.
 */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash)
{
	struct dir_guard *g;
	const struct dir_index *ix;
	u32 app, idx, hit;

	g = dir_guard_of(d_backing_inode(parent));
	if (g == NULL)
		return false;
	app = dir_caller_app();
	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	ix = rcu_dereference(g->idx);
	if (ix != NULL) {
		const u64 head8 = dir_head8(last->name, last->len);
		const u64 tail8 = last->len > 8u ?
					  dir_tail8(last->name, last->len) :
					  head8;

		idx = dir_index_hidden(ix, app, last->hash, last->len, head8,
				       tail8);
	} else {
		idx = DIR_HIT_NONE;
	}
	hit = (u32)(idx != DIR_HIT_NONE);
	if (hit) {
		*mask_bytes = ix->mask_ptr[idx];
		*mask_hash = ix->mask_hash[idx];
		/*
		 * A pointer into the pool has now escaped into a nameidata, and the VFS may carry it through
		 * lookup_slow() (d_alloc_parallel() copies it into a dentry, and sleeps waiting for one). This is
		 * the one fact that decides whether the pool can be given back at teardown.
		 */
		if (READ_ONCE(g_mask_handed) == 0u)
			WRITE_ONCE(g_mask_handed, 1u);
	}
	rcu_read_unlock();
	return hit != 0u;
}

/*
 * The record of one protected inode. One load and one compare come first: every inode
 * this module protects points at the module's one table, and no other inode does, so a
 * parent that was never registered leaves here -- the record scan below is only reached
 * by an inode that is one of ours, and a walk of any other directory costs one compare.
 */
/* Whether this table is one of the copies this module installs: one range check on a contiguous array. */
static inline bool dir_iop_is_ours(const struct inode_operations *iop)
{
	return iop >= &g_dir_iop[0] && iop < &g_dir_iop[g_dir_fs];
}

/* The filesystem table a copy was made from, for the answer a walk gets when its record is gone. */
static inline const struct inode_operations *
dir_iop_original(const struct inode_operations *iop)
{
	if (!dir_iop_is_ours(iop))
		return NULL;
	return READ_ONCE(g_dir_iop_orig[iop - &g_dir_iop[0]]);
}

/*
 * The copy for this filesystem, made the first time a parent on it is registered. Two parents on one
 * filesystem share it, which is what keeps the walk's test a comparison against an address inside the
 * array rather than a per-inode scan; parents on different filesystems get different copies, which is
 * what keeps every operation but ->lookup the one their own filesystem wrote.
 */
static const struct inode_operations *
dir_iop_for(struct super_block *sb, const struct inode_operations *orig)
{
	u32 i;

	for (i = 0; i < g_dir_fs; i++) {
		if (READ_ONCE(g_dir_iop_sb[i]) == sb)
			return &g_dir_iop[i];
	}
	if (g_dir_fs >= TOSYA_DIR_MAX)
		return NULL;
	g_dir_iop[g_dir_fs] = *orig;
	g_dir_iop[g_dir_fs].lookup = tosya_lookup;
	WRITE_ONCE(g_dir_iop_orig[g_dir_fs], orig);
	WRITE_ONCE(g_dir_iop_sb[g_dir_fs], sb);
	smp_store_release(&g_dir_fs, g_dir_fs + 1u);
	return &g_dir_iop[g_dir_fs - 1u];
}

static struct dir_guard *dir_guard_of(struct inode *dir)
{
	u32 i, n;

	if (dir == NULL || !dir_iop_is_ours(READ_ONCE(dir->i_op)))
		return NULL;
	n = smp_load_acquire(&g_dir_guards);
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g != NULL && g->inode == dir)
			return g;
	}
	return NULL;
}

/*
 * The copy's ->lookup.
 *
 * The fast walk has already turned a hidden name N into its mask M and put
 * hash(M) in nd->last; when the dcache had no entry for that pair, this is the
 * cold path that leaves one behind. The dentry it receives is a copy of M with
 * the entry's hash(M). The mask table finds the entry by that hash and the
 * stored mask bytes confirm it -- and the name is then handed to the table this
 * inode had, like any other: the filesystem looks the mask up, finds nothing, and
 * leaves the negative entry itself, so the first walk of a hidden name costs what
 * the first walk of a name that was never installed costs. Nothing here marks that
 * entry or second-guesses its revalidation: it is the filesystem's own, which is
 * what keeps the two names on one path on every walk.
 *
 * Any other name goes to the same table, unchanged.
 */
static struct dentry *tosya_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	const u32 len = dentry->d_name.len;
	struct dir_guard *g;
	struct dentry *res;
	bool mask = false;

	down_read(&g_dir_sem);
	g = dir_guard_of(dir);
	if (unlikely(g == NULL)) {
		/*
		 * The record is gone but this inode still points at a copy of the operations, so the walk
		 * must not be told the name does not exist: it is answered by the filesystem itself, the
		 * way it would have been before this module registered the directory.
		 */
		const struct inode_operations *fallback =
			dir_iop_original(READ_ONCE(dir->i_op));

		up_read(&g_dir_sem);
		if (fallback != NULL && fallback->lookup != NULL)
			return fallback->lookup(dir, dentry, flags);
		return ERR_PTR(-EAGAIN);
	}
	if (len != 0 && len <= TOSYA_NAME_MAX) {
		const struct dir_index *ix;
		const u8 *name = dentry->d_name.name;
		const u32 app = dir_caller_app();

		rcu_read_lock();
		ix = rcu_dereference(g->idx);
		/*
		 * The caller's bit first, as in the fast walk: a caller no pair in
		 * this index names cannot be holding a mask of ours, and the key is
		 * never made for it.
		 */
		if (ix != NULL && dir_index_caller(ix, app))
			mask = dir_index_mask(ix, dentry->d_name.hash, len,
					      dir_head8(name, len),
					      dir_tail8(name, len)) !=
			       DIR_HIT_NONE;
		rcu_read_unlock();
	}
	if (mask) {
		/*
		 * A mask is a name no directory can hold, so the filesystem finds
		 * nothing -- and it is the filesystem that leaves the negative entry,
		 * after the same htree or tree lookup it makes for a name that was never
		 * installed, and with the state its own revalidation needs. Answering a
		 * mask here instead, with a negative dentry of this module's own, is what
		 * made the first walk of a hidden name cheaper than the first walk of an
		 * absent one; the answer is the filesystem's, exactly as it is for every
		 * other name.
		 */
		res = g->orig->lookup(dir, dentry, flags);
		up_read(&g_dir_sem);
		return res;
	}
	res = g->orig->lookup(dir, dentry, flags);
	up_read(&g_dir_sem);
	return res;
}

/*
 * One protected parent. The inode is pointed at the module's one copy of the table,
 * which the first registration makes; nothing that was not registered changes, because
 * an inode reaches the copy only by being given it here. Called under g_dir_sem
 * (writing) and g_dir_lock.
 */
static int dir_guard_add_inode(struct inode *inode, struct dentry *dentry)
{
	const struct inode_operations *orig;
	const struct inode_operations *iop;
	struct dir_guard *g;
	u32 i, n;

	if (inode == NULL || dentry == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return -EOPNOTSUPP;
	iop = dir_iop_for(inode->i_sb, orig);
	if (iop == NULL)
		return -ENOSPC;
	n = smp_load_acquire(&g_dir_guards);
	for (i = 0; i < n; i++) {
		g = READ_ONCE(g_dir_guard[i]);
		if (g != NULL && g->inode == inode)
			return 0;
	}
	if (n >= TOSYA_DIR_MAX) {
		pr_warn_once("tosya: no room for more protected directories\n");
		return -ENOSPC;
	}
	if (!g_dir_pinned) {
		if (!try_module_get(THIS_MODULE))
			return -ENODEV;
		g_dir_pinned = true;
	}
	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (g == NULL)
		return -ENOMEM;
	g->inode = igrab(inode);
	if (g->inode == NULL) {
		kfree(g);
		return -ENOENT;
	}
	g->dentry = dget(dentry);
	g->orig = orig;
	g->iop = iop;
	g->dev = inode->i_sb->s_dev;
	g->ino = inode->i_ino;
	/*
	 * If a names set is already live (e.g. KAUX_CMD_REFRESH after a new
	 * user was added), build this parent's index immediately so lookups
	 * into the new directory are hidden right away rather than waiting
	 * for the next names stream.
	 */
	{
		struct dir_names *cur = rcu_dereference_protected(
			g_dir_names, lockdep_is_held(&g_dir_lock));

		if (cur != NULL) {
			struct dir_index *ix = dir_index_build(cur, dentry);

			if (ix != NULL)
				rcu_assign_pointer(g->idx, ix);
			else
				pr_warn_once(
					"tosya: inode %llu has no name index; it hides nothing\n",
					(unsigned long long)g->ino);
		}
	}
	/*
	 * The table is complete before any inode can point at it, and the record
	 * is complete before a lookup can find it.
	 */
	WRITE_ONCE(g_dir_guard[n], g);
	smp_store_release(&g_dir_guards, n + 1u);
	WRITE_ONCE(inode->i_op, iop);
	return 0;
}

// One allocation, one grace period: the arrays are laid out behind the header.
static struct dir_names *dir_names_alloc(u32 pair_bits)
{
	const u32 n = g_dir_stage_n;
	const u32 ent_n = n + 1u; // entry 0 is readable even when n == 0
	struct dir_names *s;
	size_t total;
	u8 *p;

	/* The names, a zeroed TOSYA_NAME_MAX tail, and the publish-time pair table. */
	total = sizeof(*s) + 8u;
	total += (size_t)ent_n * sizeof(struct dir_ent) + 8u;
	total += (size_t)(1u << pair_bits) * sizeof(u32) + 8u;
	total += (size_t)g_dir_stage_names_n + TOSYA_NAME_MAX + 8u;
	s = kvzalloc(total, GFP_KERNEL);
	if (s == NULL)
		return NULL;
	p = DIR_ALIGN((u8 *)s + sizeof(*s));
	s->ent = (struct dir_ent *)p;
	p = DIR_ALIGN(p + (size_t)ent_n * sizeof(struct dir_ent));
	s->pair = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << pair_bits) * sizeof(u32));
	s->arena = p;
	s->pair_bits = pair_bits;
	s->arena_bytes = g_dir_stage_names_n;
	if (g_dir_stage_names_n != 0)
		memcpy(s->arena, g_dir_stage_names, g_dir_stage_names_n);
	return s;
}

/*
 * Lay the staged records out: one entry per distinct name, one pair-table slot
 * per (caller, name), duplicate pairs included once, and the hash of the mask
 * each name will build. This table is read only at publication, to enumerate the
 * pairs, so it may fill a slot by probing until it finds one; the fixed probe
 * budget belongs to the per-parent index, not here. False means an insertion the
 * table cannot undo failed, and the set is refused rather than published short.
 */
static bool dir_names_fill(struct dir_names *s)
{
	const u32 n = g_dir_stage_n;
	const u32 pair_mask = (1u << s->pair_bits) - 1u;
	const u32 names_bytes = g_dir_stage_names_n;
	u32 bits = 4;
	u32 *seen;
	u32 i, nent = 0;
	u32 key[4];

	while ((1u << bits) < (n != 0 ? n * 2u : 1u) && bits < 20)
		bits++;
	seen = kvzalloc((size_t)(1u << bits) * sizeof(u32), GFP_KERNEL);
	if (seen == NULL)
		return false;
	tosya_token_get(key);
	s->key_words[0] = key[0];
	s->key_words[1] = key[1];
	s->key_words[2] = key[2];
	s->key_words[3] = key[3];
	s->key0 = ((u64)key[0] << 32) | key[1];
	s->key1 = ((u64)key[2] << 32) | key[3];

	for (i = 0; i < n; i++) {
		const struct dir_stage *st = &g_dir_stage[i];
		const u8 *name = g_dir_stage_names + st->off;
		const u32 name_mask = (1u << bits) - 1u;
		u32 pos = (u32)(st->hash ^
				((u64)st->len * 0x9e3779b97f4a7c15ull)) &
			  name_mask;
		u32 e = 0;
		u32 probe;

		for (probe = 0; probe <= name_mask; probe++) {
			const u32 cur = seen[pos];

			if (cur == 0)
				break;
			if (dir_ent_is(s, cur - 1, name, st->len, st->hash)) {
				e = cur;
				break;
			}
			pos = (pos + 1u) & name_mask;
		}
		if (e == 0) {
			struct dir_ent *ent;
			const u8 *mask;

			e = ++nent;
			ent = &s->ent[e - 1];
			ent->hash = st->hash;
			ent->len = st->len;
			ent->name_off = st->off;
			/*
			 * The mask is made once, in the pool, and its hash is stored
			 * here: the walk only reads the bytes and the word, and the
			 * cold path does the same. The bytes outlive this set.
			 */
			if (dir_mask_pool_get(s, (u32)st->hash, st->len,
					      &mask) != 0) {
				kvfree(seen);
				return false;
			}
			ent->mask_hash = dir_mask_hash(mask, st->len);
			seen[pos] = e;
		}
		pos = dir_pair_hash(st->app, st->hash, st->len) & pair_mask;
		for (probe = 0; probe <= pair_mask; probe++) {
			const u32 cur = s->pair[pos];
			const u32 pair = DIR_PAIR_MAKE(st->app, e);

			if (cur == 0) {
				s->pair[pos] = pair;
				break;
			}
			if (cur == pair)
				break;
			pos = (pos + 1u) & pair_mask;
		}
		if (probe > pair_mask) {
			kvfree(seen);
			return false;
		}
	}
	kvfree(seen);
	s->nent = nent;
	s->arena_bytes = names_bytes;
	return true;
}

static struct dir_names *dir_names_build(void)
{
	u32 pair_bits = 4;

	/*
	 * Half full is enough now. The set's pair table is read only while a set is being published -- the query reads
	 * the perfect table instead -- and an insertion that cannot find a slot in the table at all refuses the set,
	 * so the load factor governs memory here, not the probe budget of a walk. This table stays in memory for as
	 * long as the set is kept, so the difference is what every policy change costs: at one eighth full a set of
	 * 585 pairs held 32 KB of pair table for a table nothing queries.
	 */
	while ((1u << pair_bits) <
		       (g_dir_stage_n != 0 ? g_dir_stage_n * 2u : 1u) &&
	       pair_bits < 20)
		pair_bits++;
	while (pair_bits <= 20) {
		struct dir_names *s = dir_names_alloc(pair_bits);

		if (s == NULL)
			return NULL;
		if (dir_names_fill(s))
			return s;
		kvfree(s);
		pair_bits++;
	}
	return NULL;
}

static void dir_stage_reset(void)
{
	kvfree(g_dir_stage);
	kvfree(g_dir_stage_names);
	g_dir_stage = NULL;
	g_dir_stage_n = 0;
	g_dir_stage_cap = 0;
	g_dir_stage_names = NULL;
	g_dir_stage_names_n = 0;
	g_dir_stage_names_cap = 0;
	g_dir_stage_stream_n = 0;
	g_dir_stage_stream_names_n = 0;
	g_dir_stage_published = false;
}

// app is an app id, or TOSYA_APP_SPAN for every caller.
static int dir_stage_add(u32 app, const u8 *name, u32 len)
{
	if (app > TOSYA_APP_SPAN || len == 0 || len > TOSYA_NAME_MAX)
		return -EINVAL;
	if (g_dir_stage_n >= TOSYA_HIDDEN_MAX)
		return -ENOSPC;
	if (g_dir_stage_n == g_dir_stage_cap) {
		const u32 cap = g_dir_stage_cap != 0 ? g_dir_stage_cap * 2u :
						       64u;
		struct dir_stage *grown;

		grown = kvzalloc((size_t)cap * sizeof(*grown), GFP_KERNEL);
		if (grown == NULL)
			return -ENOMEM;
		if (g_dir_stage_n != 0)
			memcpy(grown, g_dir_stage,
			       (size_t)g_dir_stage_n * sizeof(*grown));
		kvfree(g_dir_stage);
		g_dir_stage = grown;
		g_dir_stage_cap = cap;
	}
	if (g_dir_stage_names_n + len > g_dir_stage_names_cap) {
		u32 cap = g_dir_stage_names_cap != 0 ?
				  g_dir_stage_names_cap * 2u :
				  4096u;
		u8 *grown;

		while (cap < g_dir_stage_names_n + len)
			cap *= 2u;
		grown = kvzalloc(cap, GFP_KERNEL);
		if (grown == NULL)
			return -ENOMEM;
		if (g_dir_stage_names_n != 0)
			memcpy(grown, g_dir_stage_names, g_dir_stage_names_n);
		kvfree(g_dir_stage_names);
		g_dir_stage_names = grown;
		g_dir_stage_names_cap = cap;
	}
	g_dir_stage[g_dir_stage_n].app = app;
	g_dir_stage[g_dir_stage_n].len = len;
	g_dir_stage[g_dir_stage_n].hash = dir_hash(name, len);
	g_dir_stage[g_dir_stage_n].off = g_dir_stage_names_n;
	memcpy(g_dir_stage_names + g_dir_stage_names_n, name, len);
	g_dir_stage_names_n += len;
	g_dir_stage_n++;
	return 0;
}

static int dir_names_apply(void)
{
	struct dir_names *s, *old;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	s = dir_names_build();
	if (s == NULL) {
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);
		return -ENOMEM;
	}
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, s);
	dir_guards_index(s);
	/*
	 * The replaced set holds nothing a walk can still be reading: the mask bytes are in the pool, the
	 * name bytes were only read while this set was being laid out, and the index a walk uses points at
	 * neither. One grace period is therefore all it takes, and the cost of a policy change stops being
	 * permanent.
	 */
	if (old != NULL)
		kvfree_rcu(old, rcu);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	/*
	 * The records stay: they are what a later policy re-lays out. A stream that replaces this set
	 * resets them when it begins, and teardown resets them at exit.
	 */
	return 0;
}

static void dir_guard_remove_all(void)
{
	struct dir_names *old;
	u32 i, n;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	n = smp_load_acquire(&g_dir_guards);
	/* With the count at zero no new lookup can find a record. */
	smp_store_release(&g_dir_guards, 0);
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g == NULL)
			continue;
		if (g->inode != NULL && READ_ONCE(g->inode->i_op) == g->iop)
			WRITE_ONCE(g->inode->i_op, g->orig);
	}
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, NULL);
	if (old != NULL)
		kvfree_rcu(old, rcu);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	/*
	 * The fast walk enters under RCU, and the replaced lookup is kept out by
	 * g_dir_sem, so one grace period after the count and the set are gone no
	 * reader can still be inside a record.
	 */
	synchronize_rcu();
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g == NULL)
			continue;
		iput(g->inode);
		dput(g->dentry);
		/*
		 * All readers have drained past synchronize_rcu() and no writers run during
		 * teardown, so the index pointer is exclusively owned here and freed via RCU.
		 */
		dir_index_free(rcu_dereference_protected(g->idx, 1));
		kfree(g);
		g_dir_guard[i] = NULL;
	}
	dir_stage_reset();
	/*
	 * The (caller, uid) pairs are read only while a stream is applied, and no stream arrives after the teardown
	 * above; holding them past this point would be a leak in the one path that can reach it.
	 */
	kvfree(g_uid_pairs);
	g_uid_pairs = NULL;
	g_uid_pairs_n = 0;
	/*
	 * The mask pool goes back only when no walk was ever handed a pointer into it: with one outstanding, a task
	 * may be asleep in d_alloc_parallel() with nd->last.name pointing here, and no grace period covers that. A
	 * device never reaches this teardown -- a protected parent keeps the module pinned -- and if one ever does
	 * with walks outstanding, the pool is a few bytes per name and is reported rather than freed under a reader.
	 */
	if (g_mask_handed == 0u) {
		u32 i;

		for (i = 0; i < g_mask_tab_slots; i++)
			if (g_mask_tab[i].live != 0u)
				kvfree(g_mask_tab[i].bytes);
		kvfree(g_mask_tab);
		g_mask_tab = NULL;
		g_mask_tab_slots = 0u;
		g_mask_tab_n = 0u;
		g_mask_bytes = 0u;
	} else {
		pr_info("tosya: %u mask name(s), %u byte(s), kept: a walk may still read them\n",
			g_mask_tab_n, g_mask_bytes);
	}
	if (g_dir_pinned) {
		module_put(THIS_MODULE);
		g_dir_pinned = false;
	}
}

static u32 dir_name_count(void)
{
	const struct dir_names *s;
	u32 n;

	rcu_read_lock();
	s = rcu_dereference(g_dir_names);
	n = s != NULL ? s->nent : 0;
	rcu_read_unlock();
	return n;
}

static u32 dir_guard_count(void)
{
	return smp_load_acquire(&g_dir_guards);
}

/* TOSYA_DIR_END */

#define DIR_PATH_MAX 160
#define DIR_SCAN_MAX 64

static DEFINE_MUTEX(g_dir_refresh_lock);

static int dir_register_path(const char *path)
{
	struct inode *inode;
	struct path p;
	int rc;

	rc = kern_path(path, LOOKUP_FOLLOW, &p);
	if (rc != 0)
		return rc;
	inode = d_backing_inode(p.dentry);
	if (inode == NULL || !S_ISDIR(inode->i_mode)) {
		path_put(&p);
		return -ENOTDIR;
	}
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	rc = dir_guard_add_inode(inode, p.dentry);
	if (rc != 0)
		pr_info("tosya: parent %s not protected: %d\n", path, rc);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	path_put(&p);
	return rc;
}

struct dir_scan {
	struct dir_context ctx;
	char name[DIR_SCAN_MAX][12];
	u32 n;
};

/*
 * filldir_t returns int (0 = keep going) before 6.0 and bool (true = keep going)
 * from 6.0 on. This actor only ever asks to go on: the list is short and a name
 * that is not a user id is skipped, not a reason to stop.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
typedef bool dir_scan_ret;
#define DIR_SCAN_MORE true
#else
typedef int dir_scan_ret;
#define DIR_SCAN_MORE 0
#endif

static dir_scan_ret dir_scan_actor(struct dir_context *ctx, const char *name,
				   int len, loff_t pos, u64 ino, unsigned type)
{
	struct dir_scan *s = container_of(ctx, struct dir_scan, ctx);
	int i;

	(void)pos;
	(void)ino;
	(void)type;
	if (len <= 0 || len > 8 || s->n >= DIR_SCAN_MAX)
		return DIR_SCAN_MORE;
	for (i = 0; i < len; i++)
		if (name[i] < '0' || name[i] > '9')
			return DIR_SCAN_MORE;
	memcpy(s->name[s->n], name, len);
	s->name[s->n][len] = '\0';
	s->n++;
	return DIR_SCAN_MORE;
}

/*
 * Every numeric entry under root is a user id, and the directory named after it is
 * what gets registered.
 */
static void dir_scan_users(const char *root)
{
	struct dir_scan s;
	struct file *f;
	char path[DIR_PATH_MAX];
	u32 i;

	memset(&s, 0, sizeof(s));
	s.ctx.actor = dir_scan_actor;
	f = filp_open(root, O_RDONLY | O_DIRECTORY, 0);
	if (IS_ERR(f))
		return;
	iterate_dir(f, &s.ctx);
	filp_close(f, NULL);

	for (i = 0; i < s.n; i++) {
		snprintf(path, sizeof(path), "%s/%s", root, s.name[i]);
		dir_register_path(path);
	}
}

/*
 * Resolve the parents again. A user added since the last pass gets its
 * directories, and a directory already registered is left alone: its record
 * stays for the module's life, because the inode may still be pointing at the
 * copy and an unregistered parent cannot be given one back safely.
 */
void tosya_dir_refresh(void)
{
	mutex_lock(&g_dir_refresh_lock);
	dir_scan_users("/data/user");
	dir_scan_users("/data/user_de");
	/*
	 * The cgroup trees a running package is listed under. The entries there are uid_<n>, and the name
	 * is what leaks -- an app zygote reaches them with search only. Registering the directory makes the
	 * same name set answer them, and the index is the parent's, so the kernel's own hash is compared.
	 */
	dir_register_path("/sys/fs/cgroup/apps");
	dir_register_path("/sys/fs/cgroup/system");
	mutex_unlock(&g_dir_refresh_lock);
	tosya_status_set_hidden(dir_name_count(), dir_guard_count());
	pr_info("tosya: %u directory(ies) protected, %u hidden name(s)\n",
		dir_guard_count(), dir_name_count());
}

void tosya_dir_names_reset(void)
{
	dir_stage_reset();
}

/*
 * One record of a names stream. caller is 0 for every caller, otherwise an app
 * uid; the app id inside it is what the query is keyed by, exactly as the uid
 * policy is.
 */
int tosya_dir_name_add(u32 op, u32 caller, const u8 *name, u32 len)
{
	u32 app;
	int rc;

	// A names stream is the whole set: END replaces what the kernel holds.
	if (op != KAUX_OP_ADD)
		return -EINVAL;
	if (len == 0 || len > TOSYA_NAME_MAX ||
	    !tosya_package_name_ok(name, len))
		return -EINVAL;
	rc = dir_caller_app_of(caller, &app);
	if (rc != 0)
		return rc;
	return dir_stage_add(app, name, len);
}

/* "uid_<decimal>": the name a cgroup gives the directory of one uid. */
static u32 dir_uid_name(u32 uid, u8 *out)
{
	u8 digits[10];
	u32 n = 0, i;

	do {
		digits[n++] = (u8)('0' + (uid % 10u));
		uid /= 10u;
	} while (uid != 0u && n < sizeof(digits));
	out[0] = 'u';
	out[1] = 'i';
	out[2] = 'd';
	out[3] = '_';
	for (i = 0; i < n; i++)
		out[4 + i] = digits[n - 1u - i];
	return 4u + n;
}

/* Stage the names a hidden uid owns outside the data trees, from the pairs the policy carried. */
static void dir_stage_uid_names(void)
{
	u32 i;

	for (i = 0; i + 1u < g_uid_pairs_n; i += 2u) {
		u8 name[16];
		u32 app, len;

		if (dir_caller_app_of(g_uid_pairs[i], &app) != 0)
			continue;
		len = dir_uid_name(g_uid_pairs[i + 1u], name);
		(void)dir_stage_add(app, name, len);
	}
}

/**
 * tosya_dir_uid_pairs - keep the pairs the policy stream carried.
 * @pairs: caller uid and target uid, two words per pair
 * @words: how many words
 */
void tosya_dir_uid_pairs(const u32 *pairs, u32 words)
{
	u32 *copy = NULL;

	if (pairs != NULL && words != 0u) {
		copy = kvzalloc((size_t)words * sizeof(u32), GFP_KERNEL);
		if (copy == NULL)
			return;
		memcpy(copy, pairs, (size_t)words * sizeof(u32));
	}
	kvfree(g_uid_pairs);
	g_uid_pairs = copy;
	g_uid_pairs_n = copy != NULL ? words : 0u;
}

/*
 * The masks a stream will need, made before the publication lock is taken.
 *
 * A mask is one small allocation per distinct name, and it used to be made inside the write side of g_dir_sem --
 * which is also the lock every lookup into a protected parent takes for its read side. An allocation there can wait
 * on reclaim, reclaim can touch the filesystem, and a lookup it makes into a protected directory then waits for a
 * read side the writer is holding: a stall that looks like a freeze. Made here, with no lock held, the locked side is
 * left with the layout and the stores.
 *
 * A blob is keyed by the name's hash and length, so asking twice for one costs a probe.
 */
static void dir_mask_pool_prepare(void)
{
	u32 key[4];
	u32 i;

	if (g_dir_stage_n == 0u)
		return;
	tosya_token_get(key);
	for (i = 0; i < g_dir_stage_n; i++) {
		const struct dir_stage *st = &g_dir_stage[i];
		const u8 *made;

		(void)dir_mask_pool_get_words(key, st->hash, st->len, &made);
	}
}

int tosya_dir_names_apply(void)
{
	int rc;

	/*
	 * The parents are looked for again here. A module loaded before /data is complete finds only the
	 * directories that exist then, and a stream that arrives later is the moment the rest can be taken:
	 * a parent that is not registered answers walks like any other directory, which is how the
	 * device-encrypted tree stayed unprotected while the credential-encrypted one did not.
	 */
	tosya_dir_refresh();
	/* Where the stream's own records end: the uid names are appended after them, and a later
	 * policy rebuild cuts the staging back to this point before adding the ones it implies. */
	g_dir_stage_stream_n = g_dir_stage_n;
	g_dir_stage_stream_names_n = g_dir_stage_names_n;
	dir_stage_uid_names();
	dir_mask_pool_prepare();
	rc = dir_names_apply();
	g_dir_stage_published = rc == 0;
	return rc;
}

/*
 * The cgroup names a hidden uid owns are derived from the pairs the policy stream carried, so a policy
 * that changes on its own -- a package added, an app id that moved -- would leave every one of them
 * answered from pairs the kernel no longer holds. The set is laid out again here from the records the
 * last names stream carried plus the uid names the current pairs imply, which is one step for both
 * halves and needs nothing from the other side.
 *
 * A set that was never published has nothing to rebuild: the next names stream decides it whole.
 */
int tosya_dir_names_reapply(void)
{
	int rc;

	if (!g_dir_stage_published)
		return 0;
	g_dir_stage_n = g_dir_stage_stream_n;
	g_dir_stage_names_n = g_dir_stage_stream_names_n;
	tosya_dir_refresh();
	dir_stage_uid_names();
	dir_mask_pool_prepare();
	rc = dir_names_apply();
	g_dir_stage_published = rc == 0;
	if (rc == 0 && TOSYA_DEBUG_ON())
		pr_info("tosya: names laid out again for %u pair(s)\n",
			g_uid_pairs_n / 2u);
	return rc;
}

u32 tosya_dir_name_count(void)
{
	return dir_name_count();
}

u32 tosya_dir_guard_count(void)
{
	return dir_guard_count();
}

int tosya_dir_init(void)
{
	tosya_dir_refresh();
	return 0;
}

void tosya_dir_exit(void)
{
	dir_guard_remove_all();
}
