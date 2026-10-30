// SPDX-License-Identifier: GPL-2.0
/*
 * dir_hook.c - the data directories a package is not supposed to have.
 *
 * A package's data lives in directories whose names are known before anything is
 * looked up: /data/user/<u>/<pkg> (which /data/data/<pkg> is the same inode as)
 * and /data/user_de/<u>/<pkg>. Hiding those names is therefore a question about one
 * dentry name, asked inside the parent: the parent inode's
 * i_op is copied -- one copy per inode, everything but ->lookup unchanged, so no
 * other inode and no shared const table is touched -- and the copy's ->lookup is
 * tosya_lookup().
 *
 * The answer depends on who is asking, and the dcache is shared by everyone: a
 * name can be hidden from one caller and visible to the next. One inline hook,
 * on lookup_fast(struct nameidata *), makes the whole difference: before the
 * VFS asks the dcache, it probes the published set the same fixed number of
 * times for every name, then selects -- with conditional selects, not branches
 * -- the entry's stored mask bytes and precomputed hash(M), or the original
 * bytes and hash. The mask is generated once at publication and kept in the
 * entry; the hook never hashes or builds it. Publication folds the hash the
 * VFS already computed, the length and the name's first and last eight bytes
 * into one 128-bit key; a query makes the same key from the same four values
 * and compares two 64-bit words. Reading the edges is at most eight iterations
 * each, never len.
 *
 * A mask that the dcache does not have takes the ordinary slow path. The
 * replaced ->lookup finds the entry by the dentry's hash and its stored mask
 * bytes and hands the mask to the original lookup: the filesystem looks it up,
 * finds nothing, and leaves the negative dentry an absent name leaves, with the
 * revalidation state it gives its own entries. The first walk of a hidden name
 * therefore costs what the first walk of an absent one costs, and every walk
 * after it finds the same kind of entry. Every other name goes to the original
 * lookup unchanged.
 *
 * The caller is the same identity the uid policy uses: the app id a process was
 * born with (tosya_tag_app()), never the uid it happens to run as now.
 */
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
 * One name in the published set: hashed for the pair table, kept in the arena
 * twice -- the original bytes a candidate is compared by, and the mask bytes
 * the walk puts in nd->last. The entry also carries hash(M), precomputed at
 * publication so the walk never has to hash the mask again.
 */
struct dir_ent {
	u64 hash; // the name's hash, for the pair table
	u32 len;
	u32 name_off;
	u32 mask_off; // the stored mask bytes, one per name byte
	u32 mask_hash; // hash(M), precomputed at publication
};

/*
 * How many pair slots one query reads. Each pair has a direct home slot (its key's
 * w0 selects it), and the table is kept at most a quarter full, so the first probe
 * is the one that answers almost always; a short linear run covers the rest, and
 * publication proves every pair is inside it. A query still walks exactly this
 * many slots and never stops early, so a hidden name and a name that is not in the
 * set cost the same number of probes.
 */
#define DIR_PAIR_PROBES 4u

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
 * The published set. It is never written after it is handed over: a lookup
 * reads the pointer once, inside its own RCU read side, and then only touches
 * this object. A replacement is built on the side and published with one store;
 * the one it replaces is kept on a retired list rather than freed, because a
 * walk can still be using a pointer into its mask bytes.
 */
struct dir_names {
	u64 key0; // this set's token, mixed into every key
	u64 key1;
	u32 nent; // distinct names
	u32 pair_bits; // pair table: 1 << pair_bits slots
	u32 mask_bits; // cold-path mask table: 1 << mask_bits slots
	u32 arena_bytes;
	struct dir_ent *ent; // [nent] distinct names
	u32 *pair; // [1 << pair_bits], DIR_PAIR_MAKE(caller, ent + 1), 0 = empty
	u32 *mask_slot; // [1 << mask_bits], entry index + 1, 0 = empty
	u8 *arena; // the names, then the masks, then a zeroed TOSYA_NAME_MAX tail
	struct dir_names *retired; // kept alive: nd->last may still point into it
};

/*
 * One protected parent: the inode, the dentry the cache is asked through, the
 * table it had, and the copy the inode points at now. The numbers are the
 * record's identity in a report; the pointer comparison in tosya_lookup() is
 * what finds it, because each inode has a copy of its own.
 */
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
 * One pair slot: the caller-and-name key and the entry it answers with. The
 * entry index is stored beside the key, not in it: all 128 bits stay available
 * for the comparison, and zero in @ent is the empty slot.
 */
struct dir_pair {
	struct dir_key key;
	u32 ent; // entry index + 1, 0 = empty
};

/*
 * One parent's index of the published set.
 *
 * The VFS hashes a name with the directory it is looked up in as salt, and that number is already in
 * nd->last.hash when the walk hook runs. It is per parent because the salt is, and it is built at
 * publication, so a query compares the number the kernel computed instead of hashing the name again:
 * nothing in the fast path depends on how long the name is.
 *
 * It is one allocation: the header, the pair table, the cold path's mask table and the two key arrays
 * sit behind the pointers below and are released with the header, after a grace period. A reader takes
 * the pointer with rcu_dereference() inside rcu_read_lock() and reads the arrays through it, so the
 * arrays have to outlive exactly what the header does.
 */
struct dir_index {
	const struct dir_names *set;
	u64 key0; // the set's token, copied so a query loads it from here
	u64 key1;
	u32 nent;
	u32 bits;
	struct dir_pair *pair; // [1 << bits] keyed by the caller and the name
	u32 *mask_slot; // [1 << bits] entry index + 1
	struct dir_key *name_key; // [nent] the name's 128-bit key
	struct dir_key *mask_key; // [nent] the mask's 128-bit key
	u32 *name_hash; // [nent] full_name_hash(parent, name)
	u32 *mask_hash; // [nent] full_name_hash(parent, mask)
	struct rcu_head rcu;
};

struct dir_guard {
	struct inode_operations iop;
	struct inode *inode;
	struct dentry *dentry;
	const struct inode_operations *orig;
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
 * Replaced sets are kept, not freed: a walk that is past the fast hook can
 * still hold a pointer into one (nd->last.name), and the cold path reads it.
 * The module is pinned once the inline hook is installed, so this retention
 * ends with the boot; at teardown the whole chain is freed after a grace
 * period.
 */
static struct dir_names *g_dir_retired;

/*
 * The operations the filesystem itself uses for a protected parent. Every parent is on the same
 * filesystem, so one copy answers for the walk of a record that is no longer in the table -- and an
 * answer is what the caller needs: a lookup that reports "no such file" because this module lost track
 * of a directory would take the directory away from every process on the device.
 */
static const struct inode_operations *g_dir_fallback;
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

#ifdef TOSYA_DIR_TEST
/*
 * What one walk did, for the host tests. The counters are bumped by the same
 * code the kernel runs, so a test can compare the hidden path and the ordinary
 * path instead of assuming they match from the source.
 */
static u32 g_dir_test_hash_calls;
static u32 g_dir_test_hash_iters;
static u32 g_dir_test_probes;
static u32 g_dir_test_probe_slots;
static u32 g_dir_test_walk_hits;
#endif

/*
 * The name's hash for our own tables: it selects a name bucket and, mixed with
 * the caller, a pair slot. Every match is still decided by the bytes.
 */
static u64 dir_hash(const u8 *name, u32 len)
{
	u64 h = 0xcbf29ce484222325ull;

#ifdef TOSYA_DIR_TEST
	g_dir_test_hash_calls++;
	g_dir_test_hash_iters += len;
#endif
	while (len--) {
		h ^= *name++;
		h *= 0x100000001b3ull;
	}
	return h;
}

// The caller's app id, the way policy_query() reads it: the birth tag, not the uid.
static u32 dir_caller_app(void)
{
#ifdef TOSYA_DIR_TEST
	return g_dir_test_app;
#else
	const u32 tag = tosya_tag_app();
	const u32 app = tag - 1u;

	if (tag == 0)
		return POLICY_ID_NONE;
	return app < TOSYA_APP_SPAN ? app : POLICY_ID_NONE;
#endif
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
 * so the + 1 keeps the empty slot's zeroed key from ever naming a pair. For one
 * name, distinct callers give distinct w1 (an odd multiplier) and distinct w0 (the
 * splitmix64 chain is a bijection), so a probe never has to compare the caller.
 */
static inline struct dir_key dir_pair_key(const struct dir_key *name, u32 app)
{
	const u64 a = (u64)app + 1u;
	struct dir_key k;

	k.w0 = name->w0 ^ dir_mix64(a ^ name->w1);
	k.w1 = name->w1 ^ (a * 0x9e3779b97f4a7c15ull) ^ (name->w0 >> 17);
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
 * The cold path's mask table: mask_hash -> entry index + 1. It is not the fast
 * probe run (that one is keyed by the original name), so it only has to find a
 * stored mask quickly. Open addressing, with the table sized above the name
 * count; the query compares the stored bytes before believing the hash.
 */
static bool dir_mask_insert(struct dir_names *s, u32 idx)
{
	const struct dir_ent *e = &s->ent[idx];
	const u32 slot_mask = (1u << s->mask_bits) - 1u;
	u32 pos = dir_mix64(e->mask_hash) & slot_mask;
	u32 i;

	for (i = 0; i <= slot_mask; i++) {
		const u32 cur = s->mask_slot[pos];

		if (cur == 0u) {
			s->mask_slot[pos] = idx + 1u;
			return true;
		}
		if (cur == idx + 1u)
			return true;
		pos = (pos + 1u) & slot_mask;
	}
	return false;
}

static u32 dir_pair_hash(u32 app, u64 hash, u32 len);
static struct dir_guard *dir_guard_of(struct inode *dir);

/* The hash the VFS gives this name under this parent: the value nd->last.hash carries. */
static u32 dir_vfs_hash(const struct dentry *parent, const u8 *name, u32 len)
{
	return full_name_hash(parent, (const char *)name, len);
}

/*
 * Release a published index after a grace period. The arrays are what a reader inside
 * rcu_read_lock() is looking at (ix->pair, ix->name_key, ix->mask_key), so they cannot be freed with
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
 * The entry this caller hides, or DIR_HIT_NONE. One key is made from the values
 * the walk already has; the caller's own pair and the wildcard pair each start at
 * their direct home slot and walk the fixed run. Every probe compares only the two
 * 64-bit words of the pair key (and whether the slot is empty), and the hit is a
 * conditional select, so a hidden name and a name that is not in the set execute
 * the same instructions.
 */
static u32 dir_index_hidden(const struct dir_index *ix, u32 app, u32 hash,
			    u32 len, u64 head8, u64 tail8)
{
	const u32 slot_mask = (1u << ix->bits) - 1u;
	const u32 own_app = app < TOSYA_APP_SPAN ? app : TOSYA_APP_SPAN;
	const u32 who[2] = { own_app, TOSYA_APP_SPAN };
	const struct dir_key name =
		dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);
	u32 hit = DIR_HIT_NONE;
	u32 k, i;

	for (k = 0; k < 2u; k++) {
		const struct dir_key key = dir_pair_key(&name, who[k]);
		u32 pos = (u32)key.w0 & slot_mask;

		for (i = 0; i < DIR_PAIR_PROBES; i++) {
			const struct dir_pair *pair = &ix->pair[pos];
			const u32 live = 0u - (u32)(pair->ent != 0u);
			const u32 at = (pair->ent - 1u) & live;
			const u64 diff = (pair->key.w0 ^ key.w0) |
					 (pair->key.w1 ^ key.w1);
			const bool same = (pair->ent != 0u) & (diff == 0u);

			hit = same ? at : hit;
			pos = (pos + 1u) & slot_mask;
		}
	}
	return hit;
}

/* The entry whose stored mask the dentry carries, when the slow path is handed one. */
static u32 dir_index_mask(const struct dir_index *ix, u32 hash, u32 len,
			  u64 head8, u64 tail8)
{
	const u32 slot_mask = (1u << ix->bits) - 1u;
	const struct dir_key key =
		dir_key_make(ix->key0, ix->key1, hash, len, head8, tail8);
	u32 pos = (u32)key.w0 & slot_mask;
	u32 i;

	for (i = 0; i <= slot_mask; i++) {
		const u32 cur = ix->mask_slot[pos];
		const struct dir_key *stored;

		if (cur == 0u)
			return DIR_HIT_NONE;
		stored = &ix->mask_key[cur - 1u];
		if (stored->w0 == key.w0 && stored->w1 == key.w1)
			return cur - 1u;
		pos = (pos + 1u) & slot_mask;
	}
	return DIR_HIT_NONE;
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

/*
 * Lay @set out in @ix: one slot per pair, and every hash(M) in the cold path's table. False means this
 * table cannot hold them within the fixed DIR_PAIR_PROBES run a query makes, and the caller builds a
 * larger one. A pair is never dropped: a parent without an index hides nothing, while a parent whose
 * index lost a pair would hide that name from the callers that fit and show it to the ones that did not.
 */
static bool dir_index_fill(struct dir_index *ix, const struct dir_names *set,
			   const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 slots = 1u << ix->bits;
	const u32 slot_mask = slots - 1u;
	u32 i;

	for (i = 0; i < nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask = set->arena + e->mask_off;
		u32 pos, probe;

		ix->name_hash[i] = dir_vfs_hash(parent, name, e->len);
		ix->name_key[i] = dir_key_make(set->key0, set->key1,
					       ix->name_hash[i], e->len,
					       dir_head8(name, e->len),
					       dir_tail8(name, e->len));
		ix->mask_hash[i] = dir_vfs_hash(parent, mask, e->len);
		ix->mask_key[i] = dir_key_make(set->key0, set->key1,
					       ix->mask_hash[i], e->len,
					       dir_head8(mask, e->len),
					       dir_tail8(mask, e->len));
		pos = (u32)ix->mask_key[i].w0 & slot_mask;
		for (probe = 0; probe < slots; probe++) {
			if (ix->mask_slot[pos] == 0u) {
				ix->mask_slot[pos] = i + 1u;
				break;
			}
			pos = (pos + 1u) & slot_mask;
		}
		if (probe == slots)
			return false;
	}
	for (i = 0; i < (1u << set->pair_bits); i++) {
		const u32 pair = set->pair[i];
		struct dir_key key;
		u32 app, ent, pos, probe;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= nent)
			return false; /* the set disagrees with itself: no index */
		key = dir_pair_key(&ix->name_key[ent], app);
		pos = (u32)key.w0 & slot_mask;
		for (probe = 0; probe < DIR_PAIR_PROBES; probe++) {
			if (ix->pair[pos].ent == 0u) {
				ix->pair[pos].key = key;
				ix->pair[pos].ent = ent + 1u;
				break;
			}
			pos = (pos + 1u) & slot_mask;
		}
		if (probe == DIR_PAIR_PROBES)
			return false;
	}
	/*
	 * Proven against the query, not assumed to agree with it: every slot the table holds is asked for
	 * from the place a query starts at -- the slot's own key, exactly as a query derives it -- and has
	 * to answer inside the one fixed run.
	 */
	for (i = 0; i < slots; i++) {
		const struct dir_pair *pair = &ix->pair[i];
		u32 pos, probe;

		if (pair->ent == 0u)
			continue;
		if (pair->ent > nent)
			return false;
		pos = (u32)pair->key.w0 & slot_mask;
		for (probe = 0; probe < DIR_PAIR_PROBES; probe++) {
			const struct dir_pair *cur = &ix->pair[pos];

			if (cur->ent == pair->ent &&
			    cur->key.w0 == pair->key.w0 &&
			    cur->key.w1 == pair->key.w1)
				break;
			pos = (pos + 1u) & slot_mask;
		}
		if (probe == DIR_PAIR_PROBES)
			return false;
	}
	return true;
}

/*
 * Build one parent's index of @set. Everything here runs at publication, never in a query.
 *
 * Sized from the pairs and filled to at most a quarter, so a pair's direct home slot is usually the one
 * that answers and the short run a query always makes is a bound that holds for every pair. A table that
 * cannot be built -- a pair outside that run, or an allocation that fails -- leaves the parent with no
 * index: every name is answered by the filesystem there, which is the only alternative to answering for
 * all of them, and it is what makes the publication fail open instead of half open.
 */
static struct dir_index *dir_index_build(const struct dir_names *set,
					 const struct dentry *parent)
{
	const u32 nent = set->nent;
	const u32 npairs = dir_pair_count(set);
	const u32 need = npairs * 4u > DIR_PAIR_PROBES * 2u ?
				 npairs * 4u :
				 DIR_PAIR_PROBES * 2u;
	const u32 entries = nent != 0u ? nent : 1u;
	const size_t keys = (size_t)entries * sizeof(struct dir_key);
	const size_t hashes = (size_t)entries * sizeof(u32);
	u32 bits;

	/* next_pow2(max(npairs * 4, 2 * DIR_PAIR_PROBES)); 8 slots is the floor. */
	for (bits = 3; bits < 20 && (1u << bits) < need; bits++)
		;
	for (; bits <= 20; bits++) {
		const u32 slots = 1u << bits;
		struct dir_index *ix;
		u8 *p;
		size_t total;

		/*
		 * One allocation: the header, the pair table, the cold
		 * path's mask table, the two key arrays and the two raw hash
		 * arrays a reader reaches through it. A pair slot is the
		 * 128-bit key itself, so a probe compares two words and never
		 * reaches into the set.
		 */
		total = sizeof(*ix) + 8u;
		total += (size_t)slots * sizeof(struct dir_pair) + 8u;
		total += (size_t)slots * sizeof(u32) + 8u;
		total += keys + 8u;
		total += keys + 8u;
		total += hashes + 8u;
		total += hashes + 8u;
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL)
			return NULL;
		p = DIR_ALIGN((u8 *)ix + sizeof(*ix));
		ix->pair = (struct dir_pair *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(struct dir_pair));
		ix->mask_slot = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)slots * sizeof(u32));
		ix->name_key = (struct dir_key *)p;
		p = DIR_ALIGN(p + keys);
		ix->mask_key = (struct dir_key *)p;
		p = DIR_ALIGN(p + keys);
		ix->name_hash = (u32 *)p;
		p = DIR_ALIGN(p + hashes);
		ix->mask_hash = (u32 *)p;
		ix->set = set;
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->nent = nent;
		ix->bits = bits;
		if (dir_index_fill(ix, set, parent))
			return ix;
		/* Never published, so no reader can hold it: no grace period to wait for. */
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
 * The mask pointer is into the published set. Replaced sets are retained, not
 * freed, because nd->last may still point at their bytes when lookup_slow()
 * reads it after this function (and the hook) has returned.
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
		*mask_bytes = ix->set->arena + ix->set->ent[idx].mask_off;
		*mask_hash = ix->mask_hash[idx];
	}
	rcu_read_unlock();
#ifdef TOSYA_DIR_TEST
	g_dir_test_walk_hits += hit;
#endif
	return hit != 0u;
}

static struct dir_guard *dir_guard_of(struct inode *dir)
{
	const u32 n = smp_load_acquire(&g_dir_guards);
	u32 i;

	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g != NULL && g->inode == dir && dir->i_op == &g->iop)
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
			READ_ONCE(g_dir_fallback);

		up_read(&g_dir_sem);
		if (fallback != NULL && fallback->lookup != NULL)
			return fallback->lookup(dir, dentry, flags);
		return ERR_PTR(-EAGAIN);
	}
	if (len != 0 && len <= TOSYA_NAME_MAX) {
		const struct dir_index *ix;
		const u8 *name = dentry->d_name.name;

		rcu_read_lock();
		ix = rcu_dereference(g->idx);
		if (ix != NULL)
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
 * One protected parent. The copy is the inode's own: two directories of the
 * same filesystem get two copies, so nothing that was not registered changes.
 * Called under g_dir_sem (writing) and g_dir_lock.
 */
static int dir_guard_add_inode(struct inode *inode, struct dentry *dentry)
{
	const struct inode_operations *orig;
	struct dir_guard *g;
	u32 i, n;

	if (inode == NULL || dentry == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return -EOPNOTSUPP;
	if (g_dir_fallback == NULL)
		g_dir_fallback = orig;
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
	g->dev = inode->i_sb->s_dev;
	g->ino = inode->i_ino;
	g->iop = *orig;
	g->iop.lookup = tosya_lookup;
	/*
	 * The copy is complete before the inode can point at it, and the record
	 * is complete before it can be found by a lookup.
	 */
	WRITE_ONCE(g_dir_guard[n], g);
	smp_store_release(&g_dir_guards, n + 1u);
	WRITE_ONCE(inode->i_op, &g->iop);
	return 0;
}

// One allocation, one grace period: the arrays are laid out behind the header.
static struct dir_names *dir_names_alloc(u32 pair_bits, u32 mask_bits)
{
	const u32 n = g_dir_stage_n;
	const u32 ent_n = n + 1u; // entry 0 is readable even when n == 0
	struct dir_names *s;
	size_t total;
	u8 *p;

	/*
	 * The names, one stored mask per distinct name, a zeroed TOSYA_NAME_MAX
	 * tail for the fixed probe run, and both lookup tables.
	 */
	total = sizeof(*s) + 8u;
	total += (size_t)ent_n * sizeof(struct dir_ent) + 8u;
	total += (size_t)(1u << pair_bits) * sizeof(u32) + 8u;
	total += (size_t)(1u << mask_bits) * sizeof(u32) + 8u;
	total += 2u * (size_t)g_dir_stage_names_n + TOSYA_NAME_MAX + 8u;
	s = kvzalloc(total, GFP_KERNEL);
	if (s == NULL)
		return NULL;
	p = DIR_ALIGN((u8 *)s + sizeof(*s));
	s->ent = (struct dir_ent *)p;
	p = DIR_ALIGN(p + (size_t)ent_n * sizeof(struct dir_ent));
	s->pair = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << pair_bits) * sizeof(u32));
	s->mask_slot = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << mask_bits) * sizeof(u32));
	s->arena = p;
	s->pair_bits = pair_bits;
	s->mask_bits = mask_bits;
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
	u32 i, nent = 0, mask_bytes = 0;
	u32 key[4];

	while ((1u << bits) < (n != 0 ? n * 2u : 1u) && bits < 20)
		bits++;
	seen = kvzalloc((size_t)(1u << bits) * sizeof(u32), GFP_KERNEL);
	if (seen == NULL)
		return false;
	tosya_token_get(key);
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
			u8 *mask;

			e = ++nent;
			ent = &s->ent[e - 1];
			ent->hash = st->hash;
			ent->len = st->len;
			ent->name_off = st->off;
			ent->mask_off = names_bytes + mask_bytes;
			mask = s->arena + ent->mask_off;
			/*
			 * The mask is generated here, once, and stored: the walk
			 * only reads it. Its hash is stored too, so neither the
			 * hook nor the cold path recomputes anything.
			 */
			dir_mask_make(key, st->hash, st->len, mask);
			ent->mask_hash = dir_mask_hash(mask, st->len);
			if (!dir_mask_insert(s, e - 1u)) {
				kvfree(seen);
				return false;
			}
			mask_bytes += st->len;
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
	s->arena_bytes = names_bytes + mask_bytes;
	return true;
}

static struct dir_names *dir_names_build(void)
{
	u32 pair_bits = 4;
	u32 mask_bits = 4;

	/*
	 * At one eighth full, a pair is reachable in a handful of probes. The
	 * table grows if the staged names, hashed with this boot's token, do not
	 * fit that budget; a set that cannot be laid out is refused rather than
	 * published with a name dir_hidden_probe() could not find.
	 */
	while ((1u << pair_bits) <
		       (g_dir_stage_n != 0 ? g_dir_stage_n * 8u : 1u) &&
	       pair_bits < 20)
		pair_bits++;
	/*
	 * The cold path's mask table is open-addressed; keeping it at most half
	 * full means a probe always finds an empty slot, so insertion cannot fail
	 * for lack of room.
	 */
	while ((1u << mask_bits) <
		       (g_dir_stage_n != 0 ? g_dir_stage_n * 2u : 1u) &&
	       mask_bits < 20)
		mask_bits++;
	while (pair_bits <= 20 && mask_bits <= 20) {
		struct dir_names *s = dir_names_alloc(pair_bits, mask_bits);

		if (s == NULL)
			return NULL;
		if (dir_names_fill(s))
			return s;
		kvfree(s);
		if (mask_bits < 20)
			mask_bits++;
		else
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
	if (old != NULL) {
		old->retired = g_dir_retired;
		g_dir_retired = old;
	}
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	dir_stage_reset();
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
		if (g->inode != NULL && READ_ONCE(g->inode->i_op) == &g->iop)
			WRITE_ONCE(g->inode->i_op, g->orig);
	}
	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, NULL);
	if (old != NULL) {
		old->retired = g_dir_retired;
		g_dir_retired = old;
	}
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	/*
	 * The fast walk enters under RCU, and the replaced lookup is kept out by
	 * g_dir_sem, so one grace period after the count and the set are gone no
	 * reader can still be inside a record.
	 *
	 * The sets themselves stay. A walk that has passed the fast hook can still
	 * be on its way to the slow path with nd->last.name pointing into an arena,
	 * and lookup_slow() sleeps there: no grace period covers a task that is not
	 * in a read side. One boot's worth of names is what never reading a freed
	 * name costs, and a protected parent pins the module, so a running device
	 * does not reach this teardown at all.
	 */
	synchronize_rcu();
	for (i = 0; i < n; i++) {
		struct dir_guard *g = READ_ONCE(g_dir_guard[i]);

		if (g == NULL)
			continue;
		iput(g->inode);
		dput(g->dentry);
		/*
		 * The index a lookup could still be reading is waiting for a grace
		 * period of its own, not freed here.
		 */
		dir_index_free(rcu_dereference_protected(
			g->idx, lockdep_is_held(&g_dir_sem)));
		kfree(g);
		g_dir_guard[i] = NULL;
	}
	dir_stage_reset();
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
	/*
	 * A caller that can create an entry here could see the answer change for a name it made itself, and a
	 * name it made itself is the one thing that would let it probe what is hidden. Every parent this module
	 * protects is root-owned and closed to writing by anyone else; one that is not is refused instead, since
	 * hiding less is better than answering questions.
	 */
	if ((inode->i_mode & S_IWOTH) != 0 || inode->i_uid.val != 0) {
		path_put(&p);
		return -EPERM;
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

int tosya_dir_names_apply(void)
{
	/*
	 * The parents are looked for again here. A module loaded before /data is complete finds only the
	 * directories that exist then, and a stream that arrives later is the moment the rest can be taken:
	 * a parent that is not registered answers walks like any other directory, which is how the
	 * device-encrypted tree stayed unprotected while the credential-encrypted one did not.
	 */
	tosya_dir_refresh();
	dir_stage_uid_names();
	return dir_names_apply();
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
