/*
 * Host test for the directory guard of src/dir_hook.c.
 *
 * The block needs an inode and a dcache, so scripts/extract_dir.py lifts it out
 * of the module and this file gives it both. What it pins down is the design's
 * two halves:
 *
 *   - the one walk preparation (tosya_dir_walk_last) probes the fixed run and
 *     reports the entry's stored mask bytes and hash(M), or the original qstr;
 *   - the cold path (the replaced ->lookup) checks the precomputed hash(M) and
 *     hands the mask to the original lookup, which finds nothing and leaves the
 *     negative dentry itself; every other name reaches that same lookup unchanged.
 *
 * The counters are bumped by the block itself under TOSYA_DIR_TEST, so the
 * "same work on both paths" assertions measure the code the kernel runs.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define TOSYA_DIR_MAX 8u
#define TOSYA_HIDDEN_MAX 64u
#define TOSYA_NAME_MAX 255u
#define TOSYA_APP_MIN 10000u
#define TOSYA_APP_SPAN 10000u
#define POLICY_ID_NONE 0xffffffffu
#define GFP_KERNEL 0u
#define DCACHE_OP_HASH 0x1000u

struct module;
struct rcu_head {
	int unused;
};
struct dentry;
struct inode;

struct qstr {
	const unsigned char *name;
	u32 len;
	u32 hash;
};
struct dentry_operations {
	int (*d_hash)(const struct dentry *, struct qstr *);
};
struct inode_operations {
	struct dentry *(*lookup)(struct inode *, struct dentry *, unsigned int);
	int (*permission)(struct inode *, int);
	const char *(*get_link)(struct dentry *, struct inode *, void *);
	unsigned long magic; // must survive the copy to the inode
};
struct super_block {
	dev_t s_dev;
};
struct inode {
	const struct inode_operations *i_op;
	struct super_block *i_sb;
	unsigned long i_ino;
	int refs;
};
struct dentry {
	struct qstr d_name;
	struct inode *d_inode;
	struct dentry *d_parent;
	unsigned int d_flags;
	const struct dentry_operations *d_op;
	int refs;
};

#define __rcu
#define unlikely(x) (x)
#define likely(x) (x)
#define MAX_ERRNO 4095
static inline bool is_err(const void *p)
{
	return (unsigned long)p >= (unsigned long)-MAX_ERRNO;
}
#define IS_ERR(p) is_err((const void *)(p))
#define ERR_PTR(e) ((void *)(long)(e))
#define PTR_ERR(p) ((long)(p))
#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

static void *kzalloc(size_t n, int flags)
{
	(void)flags;
	return calloc(1, n);
}
#define kvzalloc(n, flags) kzalloc((n), (flags))
static void kfree_p(const void *p)
{
	free((void *)p);
}
#define kfree(p) kfree_p(p)
#define kvfree(p) kfree_p(p)

static bool try_module_get(struct module *m)
{
	(void)m;
	return true;
}
static void module_put(struct module *m)
{
	(void)m;
}
#define THIS_MODULE ((struct module *)0)
#define noinline __attribute__((noinline))

#define DEFINE_MUTEX(x) int x
#define mutex_lock(x)      \
	do {               \
		(void)(x); \
	} while (0)
#define mutex_unlock(x)    \
	do {               \
		(void)(x); \
	} while (0)
#define DECLARE_RWSEM(x) int x
#define down_read(x)       \
	do {               \
		(void)(x); \
	} while (0)
#define up_read(x)         \
	do {               \
		(void)(x); \
	} while (0)
#define down_write(x)      \
	do {               \
		(void)(x); \
	} while (0)
#define up_write(x)        \
	do {               \
		(void)(x); \
	} while (0)

#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) (*(p) = (v))
#define rcu_read_lock() \
	do {            \
	} while (0)
#define rcu_read_unlock() \
	do {              \
	} while (0)
#define rcu_dereference(p) (p)
#define rcu_assign_pointer(p, v) ((p) = (v))
#define rcu_dereference_protected(p, c) ((void)(c), (p))
#define lockdep_is_held(l) 1
#define kvfree_rcu(p, member) kvfree(p)
#define kfree_rcu(p, member) kfree(p)
#define synchronize_rcu() \
	do {              \
	} while (0)

static int g_warned;
#define pr_warn_once(fmt, ...) \
	do {                   \
		(void)(fmt);   \
		g_warned++;    \
	} while (0)

static u32 g_dir_test_app;

/*
 * The token the masks are derived from. A test changes it to show that a new
 * token gives every name a new mask.
 */
static const u32 g_default_token[4] = { 0x11111111u, 0x22222222u, 0x33333333u,
					0x44444444u };
static u32 g_test_token[4] = { 0x11111111u, 0x22222222u, 0x33333333u,
			       0x44444444u };
void tosya_token_get(u32 out[4]);

/* What the cold path's d_add() did, recorded by the shim below. */
static int g_d_add_calls;
static u32 g_d_add_hash;
static u32 g_d_add_len;
static unsigned char g_d_add_name[TOSYA_NAME_MAX + 1];

#define TOSYA_DIR_TEST 1
static void d_add(struct dentry *dentry, struct inode *inode)
{
	g_d_add_calls++;
	g_d_add_hash = dentry->d_name.hash;
	g_d_add_len = dentry->d_name.len;
	memcpy(g_d_add_name, dentry->d_name.name, dentry->d_name.len);
	g_d_add_name[dentry->d_name.len] = '\0';
	dentry->d_inode = inode;
}

static struct dentry *dget(struct dentry *d)
{
	return d;
}
static void dput(struct dentry *d)
{
}
static struct inode *igrab(struct inode *i)
{
	i->refs++;
	return i;
}
static void iput(struct inode *i)
{
	i->refs--;
}

/*
 * The VFS hashes a name with the directory it is looked up in as the salt --
 * fs/namei.c calls full_name_hash(parent, ...) -- and the block builds each
 * parent's index with exactly that call. The host has no VFS, so the salt here
 * is the parent dentry itself, the same pointer the block hands over, and the
 * hash is FNV-1a over the salt's bytes and then the name's: two parents do
 * not give the same name the same hash, which is what the per-parent indexes
 * are built on.
 */
static u32 full_name_hash(const void *salt, const char *name, unsigned int len)
{
	const unsigned char *s = (const unsigned char *)&salt;
	u32 h = 0x811c9dc5u;
	unsigned int i;

	for (i = 0; i < sizeof(salt); i++)
		h = (h ^ (u32)s[i]) * 0x01000193u;
	for (i = 0; i < len; i++)
		h = (h ^ (u32)(unsigned char)name[i]) * 0x01000193u;
	return h;
}

/* The block reaches the inode through the dentry it was handed. */
#define d_backing_inode(d) ((d)->d_inode)
/*
 * <linux/bitops.h>: the index keeps one bit per app id, and one test of it is what
 * a query does before it makes a key.
 */
#define BITS_TO_LONGS(nr) (((nr) + 63u) / 64u)
static inline int test_bit(unsigned int nr, const volatile unsigned long *addr)
{
	return (int)((addr[nr / 64u] >> (nr % 64u)) & 1ul);
}
static inline void __set_bit(unsigned int nr, unsigned long *addr)
{
	addr[nr / 64u] |= 1ul << (nr % 64u);
}

/* One allocation for an index array, the way the block calls kvcalloc(). */
#define kvcalloc(n, size, flags) kzalloc((size_t)(n) * (size_t)(size), (flags))

#include "dir_block.inc"

void tosya_token_get(u32 out[4])
{
	memcpy(out, g_test_token, sizeof(g_test_token));
}

static int g_fail;

#define CHECK(cond, what)                                             \
	do {                                                          \
		if (!(cond)) {                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, \
				__LINE__, what);                      \
			g_fail++;                                     \
		}                                                     \
	} while (0)

#define NPARENT 3

static struct super_block g_sb;
static struct inode g_parent[NPARENT + 1];
static struct dentry g_pdent[NPARENT + 1];
static struct inode_operations g_orig[NPARENT + 1];
static struct inode g_child;
static int g_orig_calls;
static unsigned char g_orig_name[TOSYA_NAME_MAX + 1];
static u32 g_orig_len;
static u32 g_orig_hash;

static int perm_stub(struct inode *inode, int mask)
{
	(void)inode;
	return mask;
}

static const char *link_stub(struct dentry *dentry, struct inode *inode,
			     void *done)
{
	(void)dentry;
	(void)inode;
	(void)done;
	return NULL;
}

static const struct dir_index *guard_index(int parent);

/*
 * The filesystem's own ->lookup, modelled the way ext4, f2fs and kernfs answer:
 * a name the directory holds is the visible child, and a name it does not hold is
 * left as a negative entry by the filesystem itself (d_splice_alias(NULL, ...)).
 * A mask is a name no directory can hold, so it is that second case.
 */
static struct dentry *orig_lookup(struct inode *dir, struct dentry *dentry,
				  unsigned int flags)
{
	const struct dir_index *ix = NULL;
	int p;

	(void)flags;
	g_orig_calls++;
	g_orig_len = dentry->d_name.len;
	g_orig_hash = dentry->d_name.hash;
	memcpy(g_orig_name, dentry->d_name.name, dentry->d_name.len);
	g_orig_name[dentry->d_name.len] = '\0';
	for (p = 0; p < NPARENT; p++)
		if (&g_parent[p] == dir) {
			ix = guard_index(p);
			break;
		}
	if (ix != NULL &&
	    dir_index_mask(ix, dentry->d_name.hash, dentry->d_name.len,
			   dir_head8(dentry->d_name.name, dentry->d_name.len),
			   dir_tail8(dentry->d_name.name,
				     dentry->d_name.len)) != DIR_HIT_NONE) {
		d_add(dentry, NULL);
		return NULL;
	}
	dentry->d_inode = &g_child;
	return NULL;
}

static void setup_parents(void)
{
	int i;

	memset(&g_sb, 0, sizeof(g_sb));
	g_sb.s_dev = 0x1234;
	memset(&g_child, 0, sizeof(g_child));
	g_child.i_ino = 4242;
	for (i = 0; i < NPARENT; i++) {
		memset(&g_orig[i], 0, sizeof(g_orig[i]));
		g_orig[i].lookup = orig_lookup;
		g_orig[i].permission = perm_stub;
		g_orig[i].get_link = link_stub;
		g_orig[i].magic = 0xa5a50000ul + (unsigned long)i;

		memset(&g_parent[i], 0, sizeof(g_parent[i]));
		g_parent[i].i_op = &g_orig[i];
		g_parent[i].i_sb = &g_sb;
		g_parent[i].i_ino = 1000ul + (unsigned long)i;
		g_parent[i].refs = 1;

		memset(&g_pdent[i], 0, sizeof(g_pdent[i]));
		g_pdent[i].d_name.name = (const unsigned char *)"parent";
		g_pdent[i].d_name.len = 6;
		g_pdent[i].d_inode = &g_parent[i];
		g_pdent[i].refs = 1;
	}

	// Never registered: its i_op and its lookup must stay exactly as they were.
	memset(&g_orig[NPARENT], 0, sizeof(g_orig[NPARENT]));
	g_orig[NPARENT].lookup = orig_lookup;
	g_orig[NPARENT].magic = 0xdead;
	memset(&g_parent[NPARENT], 0, sizeof(g_parent[NPARENT]));
	g_parent[NPARENT].i_op = &g_orig[NPARENT];
	g_parent[NPARENT].i_sb = &g_sb;
	g_parent[NPARENT].i_ino = 2000;
}

static int register_all(void)
{
	int i, rc = 0;

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	for (i = 0; i < NPARENT; i++) {
		rc = dir_guard_add_inode(&g_parent[i], &g_pdent[i]);
		if (rc != 0)
			break;
	}
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	return rc;
}

static void add_name(u32 caller, const char *name)
{
	u32 app = 0;
	int rc = dir_caller_app_of(caller, &app);

	CHECK(rc == 0, "caller maps to an app id");
	if (rc != 0)
		return;
	rc = dir_stage_add(app, (const u8 *)name, (u32)strlen(name));
	CHECK(rc == 0, "name is staged");
}

/* ---- one walk, without and with the cold path -------------------------- */

/*
 * The hash the VFS would have put in nd->last for this name under this parent.
 * That number is what the walk is handed now: it no longer hashes the name.
 */
static u32 parent_hash(int parent, const u8 *name, u32 len)
{
	return full_name_hash(&g_pdent[parent], (const char *)name, len);
}

struct walk {
	int hit; /* the preparation selected the mask */
	u32 len;
	u32 hash; /* the qstr hash after the preparation */
	unsigned char name[TOSYA_NAME_MAX + 1];
	int original; /* the qstr still points at the walk's own buffer */
	struct dentry *res;
	int orig_calls;
	int d_add_calls;
	u32 slow_hash;
};

/*
 * The two layers fs/namei.c runs: the preparation lookup_fast's hook makes,
 * then -- when the preparation produced something the (empty) dcache does not
 * have -- __lookup_slow's call into the replaced ->lookup. The dcache is empty
 * here, so every first walk takes the cold path; that is what this checks.
 */
static void walk_one(int parent, const char *name, struct walk *w, int slow)
{
	unsigned char copy[TOSYA_NAME_MAX + 1];
	struct qstr last;
	struct dentry d;
	const u8 *mask_bytes;
	u32 len = (u32)strlen(name);
	u32 mask_hash;

	memset(w, 0, sizeof(*w));
	memcpy(copy, name, len + 1);
	last.name = copy;
	last.len = len;
	last.hash = parent_hash(parent, copy, len);
	w->hit = tosya_dir_walk_last(&g_pdent[parent], &last, &mask_bytes,
				     &mask_hash);
	last.name = w->hit ? mask_bytes : last.name;
	last.hash = w->hit ? mask_hash : last.hash;
	w->original = last.name == copy;
	memcpy(w->name, last.name, len);
	w->name[len] = '\0';
	w->len = len;
	w->hash = last.hash;

	if (!slow)
		return;

	memset(&d, 0, sizeof(d));
	d.d_name = last;
	d.d_parent = &g_pdent[parent];
	g_orig_calls = 0;
	g_d_add_calls = 0;
	memset(g_orig_name, 0, sizeof(g_orig_name));
	memset(g_d_add_name, 0, sizeof(g_d_add_name));
	w->res = g_parent[parent].i_op->lookup(&g_parent[parent], &d, 0);
	w->orig_calls = g_orig_calls;
	w->d_add_calls = g_d_add_calls;
	w->slow_hash = d.d_name.hash;
	if (d.d_inode == NULL)
		w->res = NULL;
}

/* Only the preparation lookup_fast's hook makes, without the cold path. */
static void walk_prepare(const char *name, struct walk *w)
{
	walk_one(0, name, w, 0);
}

/* One registered parent's published index: the field the walk reads. */
static const struct dir_index *guard_index(int parent)
{
	struct dir_guard *g;

	if (parent < 0 || (u32)parent >= dir_guard_count())
		return NULL;
	g = g_dir_guard[parent];
	return g != NULL ? g->idx : NULL;
}

/* What that index answers for one caller and one name. */
struct hit {
	const struct dir_index *ix; /* the parent's index, or NULL */
	const struct dir_ent *ent; /* the entry, NULL for a miss */
	u32 idx; /* the entry number, DIR_HIT_NONE for a miss */
	u32 hash; /* the query hash: full_name_hash(parent, name) */
};

/*
 * Ask the parent's index what the walk asks it. nd->last.hash is what the VFS
 * computed with the parent as salt, so the hash is computed here the same way
 * and the block itself never hashes the name.
 */
static struct hit guard_hit(int parent, u32 app, const char *name, u32 len)
{
	struct hit h = { NULL, NULL, DIR_HIT_NONE, 0u };

	h.ix = guard_index(parent);
	if (h.ix == NULL)
		return h;
	h.hash = parent_hash(parent, (const u8 *)name, len);
	h.idx = dir_index_hidden(h.ix, app, h.hash, len,
				 dir_head8((const u8 *)name, len),
				 dir_tail8((const u8 *)name, len));
	if (h.idx != DIR_HIT_NONE)
		h.ent = &h.ix->set->ent[h.idx];
	return h;
}

/* ---- the assertions ---------------------------------------------------- */

/*
 * Every protected inode points at the module's one table: that identity is what the
 * fast path compares, so three parents must be three pointers to the same copy, made
 * from the first parent's table. Teardown gives each inode its own table back.
 */
static void check_copies(void)
{
	int i;

	for (i = 0; i < NPARENT; i++) {
		CHECK(g_parent[i].i_op == &g_dir_iop,
		      "every protected inode points at the one table");
		CHECK(g_parent[i].i_op->lookup == tosya_lookup,
		      "the table's lookup is the cold path");
		CHECK(g_parent[i].i_op->permission == g_orig[0].permission,
		      "permission is the first parent's, unchanged");
		CHECK(g_parent[i].i_op->get_link == g_orig[0].get_link,
		      "get_link is the first parent's, unchanged");
		CHECK(g_parent[i].i_op->magic == g_orig[0].magic,
		      "the rest of the table is that copy, not a template");
		if (i > 0)
			CHECK(g_parent[i].i_op == g_parent[0].i_op,
			      "two parents share one table");
	}
	CHECK(g_parent[NPARENT].i_op == &g_orig[NPARENT],
	      "an unregistered inode keeps its table");
}

static void check_mapping(void)
{
	u32 app = 0;

	CHECK(dir_caller_app_of(10123u, &app) == 0 && app == 123u,
	      "an app uid maps to its app id");
	CHECK(dir_caller_app_of(110123u, &app) == 0 && app == 123u,
	      "a secondary user's app maps to the same app id");
	CHECK(dir_caller_app_of(0u, &app) == 0 && app == TOSYA_APP_SPAN,
	      "caller 0 is the wildcard");
	CHECK(dir_caller_app_of(1000u, &app) != 0, "a system uid is refused");
	CHECK(dir_caller_app_of(90042u, &app) != 0,
	      "an isolated uid is refused");
}

static const struct expect {
	u32 caller;
	const char *name;
	int hidden;
} g_cases[] = {
	{ 10123, "com.hidden.one", 1 },
	{ 10123, "com.hidden.two", 1 },
	{ 10123, "com.hidden.all", 1 },
	{ 10124, "com.hidden.one", 0 },
	{ 10124, "com.hidden.two", 1 },
	{ 10124, "com.hidden.all", 1 },
	{ 10125, "com.hidden.one", 0 },
	{ 10125, "com.hidden.two", 0 },
	{ 10125, "com.hidden.all", 1 },
	{ 10123, "com.visible", 0 },
	{ POLICY_ID_NONE, "com.hidden.one", 0 },
	{ POLICY_ID_NONE, "com.hidden.all", 0 },
};

static void check_matrix(void)
{
	unsigned int k;
	int p;

	for (p = 0; p < NPARENT; p++) {
		for (k = 0; k < sizeof(g_cases) / sizeof(g_cases[0]); k++) {
			const struct expect *e = &g_cases[k];
			struct walk w;
			u32 len = (uint32_t)strlen(e->name);

			if (e->caller == POLICY_ID_NONE) {
				g_dir_test_app = POLICY_ID_NONE;
			} else {
				u32 app = 0;

				CHECK(dir_caller_app_of(e->caller, &app) == 0,
				      "the case names an app");
				g_dir_test_app = app;
			}
			walk_one(p, e->name, &w, 1);
			CHECK(w.len == len, "the qstr length is never changed");
			if (e->hidden) {
				struct hit h = guard_hit(p, g_dir_test_app,
							 e->name, len);

				CHECK(h.ix != NULL,
				      "the parent has a published index");
				CHECK(h.ent != NULL,
				      "the parent's index reports the hidden name");
				if (h.ent == NULL)
					continue;
				CHECK(w.hash == h.ix->mask_hash[h.idx],
				      "the qstr hash is this parent's stored hash(M)");
				CHECK(w.hit == 1,
				      "a hidden name is substituted by the walk");
				CHECK(w.original == 0,
				      "the hidden path points at the stored mask bytes");
				CHECK(w.res == NULL && w.d_add_calls == 1,
				      "the filesystem leaves one negative dentry");
				CHECK(w.orig_calls == 1,
				      "the filesystem is asked about the mask, like any other name");
				CHECK(memcmp(w.name,
					     h.ix->set->arena + h.ent->mask_off,
					     len) == 0,
				      "nd->last.name is the entry's stored mask_bytes");
				CHECK(memcmp(w.name, e->name, len) != 0,
				      "the mask is not the name");
				CHECK(g_d_add_hash == w.hash &&
					      g_d_add_len == len &&
					      memcmp(g_d_add_name, w.name,
						     len) == 0,
				      "the negative dentry is keyed by hash(M) and named M");
			} else {
				const u32 hash = parent_hash(
					p, (const u8 *)e->name, len);

				CHECK(w.hit == 0,
				      "a name that is not hidden is not substituted");
				CHECK(w.original == 1,
				      "the ordinary path returns the caller's pointer");
				CHECK(w.hash == hash,
				      "the ordinary path leaves the qstr hash alone");
				CHECK(memcmp(w.name, e->name, len) == 0,
				      "the ordinary path leaves nd->last.name unchanged");
				CHECK(w.res == NULL && w.d_add_calls == 0,
				      "the cold path does not create a negative entry");
				CHECK(w.orig_calls == 1,
				      "the filesystem is asked about an ordinary name");
				CHECK(g_orig_hash == hash &&
					      g_orig_len == len &&
					      memcmp(g_orig_name, e->name,
						     len) == 0,
				      "the original lookup gets the name unchanged");
			}
		}
	}
}

/*
 * The acceptance measurement: the two paths must do the same preparation. The
 * preparation hashes nothing at all now -- the VFS already put hash(N) in
 * nd->last, and the comparison is the number the index stored -- so a hidden
 * name and a visible name both cost zero hash traversals, which is the point
 * of the index.
 */
static void check_unconditional(void)
{
	struct walk w;
	u32 hc_hidden, hi_hidden, hc_visible, hi_visible;

	g_dir_test_app = 123;

	g_dir_test_hash_calls = 0;
	g_dir_test_hash_iters = 0;
	walk_prepare("com.hidden.one", &w);
	CHECK(w.hit == 1, "the unconditional measurement hits");
	hc_hidden = g_dir_test_hash_calls;
	hi_hidden = g_dir_test_hash_iters;

	g_dir_test_hash_calls = 0;
	g_dir_test_hash_iters = 0;
	walk_prepare("com.visible.xx", &w);
	CHECK(w.hit == 0, "the unconditional measurement misses");
	hc_visible = g_dir_test_hash_calls;
	hi_visible = g_dir_test_hash_iters;

	CHECK(hc_hidden == 0u && hc_visible == 0u,
	      "the walk hashes no name on either path");
	CHECK(hi_hidden == 0u && hi_visible == 0u,
	      "neither walk hashes the name's bytes");
	CHECK(hc_hidden == hc_visible && hi_hidden == hi_visible,
	      "the hidden and ordinary preparations are identical");
	printf("unconditional,hash_calls,hash_iters\n");
	printf("unconditional,hidden,%u,%u\n", hc_hidden, hi_hidden);
	printf("unconditional,visible,%u,%u\n", hc_visible, hi_visible);
}

/*
 * The stored mask has the name's length at every length, is not the name, and
 * the hash is the one the parent's index stored for it.
 */
static void check_mask_lengths(void)
{
	static const char alphabet[] = "com.example.pkg_v1";
	u32 len;

	for (len = 1; len <= 64; len++) {
		char name[TOSYA_NAME_MAX + 1];
		struct walk w;
		struct hit h;
		u32 i;

		for (i = 0; i < len; i++)
			name[i] = alphabet[i % (sizeof(alphabet) - 1u)];
		name[len] = '\0';
		g_dir_test_app = 123;
		dir_stage_reset();
		add_name(10123u, name);
		CHECK(dir_names_apply() == 0, "a one-name set is applied");
		walk_one(0, name, &w, 1);
		CHECK(w.hit == 1 && w.d_add_calls == 1 && w.orig_calls == 1,
		      "every length is hidden through the walk, and answered by the filesystem");
		CHECK(w.len == len, "the mask has the name's length");
		h = guard_hit(0, 123, name, len);
		CHECK(h.ent != NULL && h.ent->len == len,
		      "the entry stores a mask of the name's length");
		if (h.ent == NULL)
			continue;
		CHECK(memcmp(w.name, h.ix->set->arena + h.ent->mask_off, len) ==
			      0,
		      "the walk uses the entry's stored mask_bytes");
		CHECK(memcmp(w.name, name, len) != 0,
		      "the mask is not the name");
		CHECK(w.hash == h.ix->mask_hash[h.idx],
		      "the hash is this parent's stored hash(M)");
	}
}

/*
 * The hash the walk puts in nd->last.hash is the one this parent's index stored
 * for the name's mask, and that value is full_name_hash(parent, M): the second
 * parent holds the same mask bytes under a different salt, so its index carries
 * a different number, and neither walk may use the other's.
 */
static void check_hash_from_parent_index(void)
{
	const char *name = "com.hidden.one";
	struct walk w0, w1;
	struct hit h0, h1;

	g_dir_test_app = 123;
	dir_stage_reset();
	add_name(10123u, name);
	CHECK(dir_names_apply() == 0, "the hash-source set is applied");
	h0 = guard_hit(0, 123, name, 14);
	h1 = guard_hit(1, 123, name, 14);
	CHECK(h0.ent != NULL && h1.ent != NULL,
	      "both parents index the hash-source name");
	if (h0.ent == NULL || h1.ent == NULL)
		return;
	walk_prepare(name, &w0);
	walk_one(1, name, &w1, 0);
	CHECK(w0.hit == 1 && w1.hit == 1,
	      "the name is hidden through either parent");
	CHECK(w0.hash == h0.ix->mask_hash[h0.idx],
	      "nd->last.hash is the first parent's stored hash(M)");
	CHECK(w1.hash == h1.ix->mask_hash[h1.idx],
	      "nd->last.hash is the second parent's stored hash(M)");
	CHECK(h0.ix->mask_hash[h0.idx] != h1.ix->mask_hash[h1.idx],
	      "the two salts give the same mask different hashes");
	CHECK(w0.hash == parent_hash(0, w0.name, w0.len),
	      "the stored value is full_name_hash(parent, M)");
	CHECK(w0.hash != dir_mask_hash(w0.name, w0.len),
	      "the walk uses the index, not a hash of the mask bytes");
	printf("table_hash,parent0=0x%x,parent1=0x%x,recomputed=0x%x\n",
	       w0.hash, w1.hash, dir_mask_hash(w0.name, w0.len));
}

/*
 * The index a parent publishes answers a hit and a miss with the same work: no
 * name is hashed, the first and last eight bytes are read a fixed number of
 * times, and dir_index_hidden() reads exactly the one slot its key selects
 * (build/dir_work_runs/<scenario>-cold/block.gcov counts those reads per line).
 * An empty set still publishes an index, and a stored mask is found by hash(M)
 * under its own parent and nowhere else.
 */
static void check_index_cost(void)
{
	const char *hit_name = "com.hidden.one";
	const char *miss_name = "com.visible.xx";
	const struct dir_index *ix0, *ix1;
	struct hit h;

	dir_stage_reset();
	CHECK(dir_names_apply() == 0, "the empty set is applied");
	ix0 = guard_index(0);
	CHECK(ix0 != NULL, "an empty set still publishes an index");
	h = guard_hit(0, 123, hit_name, 14);
	CHECK(h.idx == DIR_HIT_NONE, "the empty index answers miss");

	dir_stage_reset();
	add_name(10123u, hit_name);
	CHECK(dir_names_apply() == 0, "the index-cost set is applied");
	ix0 = guard_index(0);
	ix1 = guard_index(1);
	CHECK(ix0 != NULL && ix1 != NULL, "both parents publish an index");
	h = guard_hit(0, 123, hit_name, 14);
	CHECK(h.idx == 0, "the hidden name is found");
	const u8 *mask = ix0->set->arena + ix0->set->ent[0].mask_off;
	const u32 mask_len = ix0->set->ent[0].len;

	CHECK(h.hash == ix0->name_hash[0],
	      "the query hash is the first parent's stored hash(N)");
	CHECK(dir_index_mask(ix0, ix0->mask_hash[0], mask_len,
			     dir_head8(mask, mask_len),
			     dir_tail8(mask, mask_len)) == 0,
	      "the cold path finds the stored mask by hash(M)");
	CHECK(dir_index_mask(ix1, ix0->mask_hash[0], mask_len,
			     dir_head8(mask, mask_len),
			     dir_tail8(mask, mask_len)) == DIR_HIT_NONE,
	      "another parent's mask hash finds nothing here");
	CHECK(dir_index_mask(ix0, ix0->mask_hash[0], mask_len,
			     dir_head8(mask, mask_len) ^ 1u,
			     dir_tail8(mask, mask_len)) == DIR_HIT_NONE,
	      "a wrong mask head8 does not find the mask either");
	h = guard_hit(0, 123, miss_name, 14);
	CHECK(h.idx == DIR_HIT_NONE, "the ordinary name is not found");
	h = guard_hit(0, 124, hit_name, 14);
	CHECK(h.idx == DIR_HIT_NONE,
	      "a caller the name is not hidden from finds nothing");
}

/* A new token gives every name new stored mask bytes. */
static void check_token(void)
{
	static const u32 other[4] = { 0xdeadbeefu, 0x0badf00du, 0x12345678u,
				      0x9abcdef0u };
	unsigned char first[TOSYA_NAME_MAX + 1];
	struct walk w;
	u32 first_len;

	dir_stage_reset();
	add_name(10123u, "com.hidden.one");
	CHECK(dir_names_apply() == 0, "the token set is applied");
	g_dir_test_app = 123;
	walk_one(0, "com.hidden.one", &w, 1);
	CHECK(w.hit == 1, "the first token hides the name");
	first_len = w.len;
	memcpy(first, w.name, first_len + 1);

	memcpy(g_test_token, other, sizeof(g_test_token));
	dir_stage_reset();
	add_name(10123u, "com.hidden.one");
	CHECK(dir_names_apply() == 0, "the set is applied under a new token");
	walk_one(0, "com.hidden.one", &w, 1);
	CHECK(w.hit == 1, "the new token still hides the name");
	CHECK(!(w.len == first_len && memcmp(w.name, first, first_len) == 0),
	      "a new token gives the name a new mask");
	memcpy(g_test_token, g_default_token, sizeof(g_test_token));
}

int main(void)
{
	u32 app = 0;

	setup_parents();

	CHECK(register_all() == 0, "the parents are registered");
	CHECK(dir_guard_count() == NPARENT, "all parents are protected");
	CHECK(g_dir_pinned, "the module is pinned while a table is installed");
	check_copies();

	// A second registration of the same inode must not add a second record.
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	CHECK(dir_guard_add_inode(&g_parent[0], &g_pdent[0]) == 0,
	      "registering a parent twice is idempotent");
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	CHECK(dir_guard_count() == NPARENT, "the count is unchanged");

	check_mapping();

	dir_stage_reset();
	add_name(10123u, "com.hidden.one");
	add_name(10123u, "com.hidden.two");
	add_name(10124u, "com.hidden.two");
	add_name(0u, "com.hidden.all");
	add_name(10123u, "com.hidden.one"); // the same pair again: one name
	CHECK(dir_caller_app_of(10124u, &app) == 0 && app == 124u,
	      "the second caller maps as expected");
	CHECK(dir_names_apply() == 0, "the name set is applied");
	CHECK(dir_name_count() == 3, "duplicates collapse to three names");

	check_matrix();
	check_unconditional();
	check_mask_lengths();
	check_index_cost();
	check_hash_from_parent_index();
	check_token();

	// A new set replaces the old one.
	dir_stage_reset();
	add_name(10125u, "com.hidden.one");
	CHECK(dir_names_apply() == 0, "the replacement set is applied");
	CHECK(dir_name_count() == 1, "the replacement set has one name");
	g_dir_test_app = 123;
	{
		struct walk w;

		walk_one(0, "com.hidden.one", &w, 1);
		CHECK(w.hit == 0 && w.orig_calls == 1,
		      "a name the new set does not carry is visible");
	}
	g_dir_test_app = 125;
	{
		struct walk w;

		walk_one(0, "com.hidden.one", &w, 1);
		CHECK(w.hit == 1 && w.d_add_calls == 1 && w.orig_calls == 1,
		      "the new caller's hidden name is gone");
	}

	// Clearing the set makes every name visible again.
	dir_stage_reset();
	CHECK(dir_names_apply() == 0, "an empty set is applied");
	CHECK(dir_name_count() == 0, "the set is empty");
	g_dir_test_app = 123;
	{
		struct walk w;

		walk_one(0, "com.hidden.one", &w, 1);
		CHECK(w.hit == 0 && w.orig_calls == 1,
		      "an empty set hides nothing");
	}

	dir_guard_remove_all();
	CHECK(dir_guard_count() == 0, "every parent is released");
	CHECK(!g_dir_pinned, "the module reference is given back");
	{
		int i;

		for (i = 0; i < NPARENT; i++)
			CHECK(g_parent[i].i_op == &g_orig[i],
			      "the original table is back");
	}
	CHECK(g_parent[NPARENT].i_op == &g_orig[NPARENT],
	      "the unregistered inode was never touched");

	(void)g_warned;
	printf("%s\n", g_fail != 0 ? "FAIL" : "PASS");
	return g_fail != 0;
}
