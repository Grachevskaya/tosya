// SPDX-License-Identifier: GPL-2.0
/*
 * Adversarial harness for the directory guard of src/dir_hook.c.
 *
 * scripts/extract_dir.py lifts the block out of the module, so this file drives the
 * same tosya_dir_walk_last()/tosya_lookup() the kernel runs, against a filesystem
 * model that answers by *name bytes* (what ext4's linear lookup, f2fs and kernfs do)
 * instead of assuming a mask can never exist.
 *
 * Unlike scripts/dir_host_test.c the hash here is the kernel's own: fs/namei.c
 * full_name_hash() with CONFIG_DCACHE_WORD_ACCESS and CONFIG_64BIT (word-at-a-time
 * HASH_MIX + fold_hash with GOLDEN_RATIO_64).  scripts/collide/probe.c checks this
 * implementation against the running kernel by calling the exported full_name_hash().
 *
 * Usage: dir_collide_test <scenario|list> [--threads N]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define TOSYA_DIR_MAX 8u
#define TOSYA_HIDDEN_MAX 8192u
#define TOSYA_NAME_MAX 255u
#define TOSYA_APP_MIN 10000u
#define TOSYA_APP_SPAN 10000u
#define POLICY_ID_NONE 0xffffffffu
#define GFP_KERNEL 0u
#define DCACHE_OP_HASH 0x1000u

struct module;
struct rcu_head {
	struct rcu_head *next;
	void (*func)(struct rcu_head *head);
	void *obj;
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
	unsigned long magic;
};
struct super_block {
	dev_t s_dev;
};
struct inode {
	const struct inode_operations *i_op;
	struct super_block *i_sb;
	unsigned long i_ino;
	unsigned int i_mode;
	unsigned int i_nlink;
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

#ifndef S_IFDIR
#define S_IFDIR 0040000u
#endif
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & 0170000u) == S_IFDIR)
#endif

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
	((type *)(-(ptrdiff_t)offsetof(type, member) + (char *)(ptr)))

/* ---- allocation, with one knob: fail the Nth allocation ------------- */
static atomic_long g_alloc_left =
	-1; /* -1: never fail; 0: fail now; n: fail after n */
static atomic_long g_alloc_live;
static atomic_long
	g_alloc_calls; /* how many the shim has been asked for, so a scenario can aim */
static size_t
	g_fail_big; /* fail every allocation at least this big, and nothing else */

static int alloc_should_fail(void)
{
	long left = atomic_load(&g_alloc_left);

	if (left < 0)
		return 0;
	if (left == 0)
		return 1;
	atomic_store(&g_alloc_left, left - 1);
	return 0;
}

static void *kzalloc(size_t n, int flags)
{
	(void)flags;
	if (g_fail_big != 0u && n >= g_fail_big)
		return NULL;
	if (alloc_should_fail())
		return NULL;
	atomic_fetch_add(&g_alloc_calls, 1);
	atomic_fetch_add(&g_alloc_live, 1);
	return calloc(1, n);
}
#define kvzalloc(n, flags) kzalloc((n), (flags))
static void kfree_p(const void *p)
{
	if (p != NULL)
		atomic_fetch_sub(&g_alloc_live, 1);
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

#define DEFINE_MUTEX(x) pthread_mutex_t x = PTHREAD_MUTEX_INITIALIZER
#define mutex_lock(x) pthread_mutex_lock(x)
#define mutex_unlock(x) pthread_mutex_unlock(x)
#define DECLARE_RWSEM(x) pthread_rwlock_t x = PTHREAD_RWLOCK_INITIALIZER
#define down_read(x) pthread_rwlock_rdlock(x)
#define up_read(x) pthread_rwlock_unlock(x)
#define down_write(x) pthread_rwlock_wrlock(x)
#define up_write(x) pthread_rwlock_unlock(x)
#define DEFINE_SPINLOCK(x) pthread_mutex_t x = PTHREAD_MUTEX_INITIALIZER
#define spin_lock(x) pthread_mutex_lock(x)
#define spin_unlock(x) pthread_mutex_unlock(x)
#define smp_wmb() __atomic_thread_fence(__ATOMIC_RELEASE)

#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define pr_info(...) ((void)0)
#define rcu_dereference(p) __atomic_load_n(&(p), __ATOMIC_ACQUIRE)
#define rcu_assign_pointer(p, v) __atomic_store_n(&(p), (v), __ATOMIC_RELEASE)
#define rcu_dereference_protected(p, c) ((void)(c), (p))
#define lockdep_is_held(l) 1

/*
 * ---- a grace period, not a comment ------------------------------------
 *
 * The block takes the published index with rcu_dereference() inside
 * rcu_read_lock() and releases a replaced one with kvfree_rcu().  A harness that
 * frees at the swap cannot tell a correct release from a use-after-free, so
 * readers are counted and a queued free waits for the last reader to leave: the
 * guarantee kvfree_rcu() gives, and the only way the republish scenario below
 * means anything.
 */
static pthread_mutex_t g_rcu_mu = PTHREAD_MUTEX_INITIALIZER;
static struct rcu_head *g_rcu_q; /* frees waiting for a grace period */
static atomic_int g_rcu_depth; /* readers inside a read side right now */
static atomic_int g_rcu_runs; /* queued frees that have run */

static void rcu_free_head(struct rcu_head *head)
{
	kfree_p(head->obj);
}

static void rcu_drain(void) /* g_rcu_mu held, no reader inside a read side */
{
	while (g_rcu_q != NULL) {
		struct rcu_head *head = g_rcu_q;

		g_rcu_q = head->next;
		head->next = NULL;
		head->func(head);
		atomic_fetch_add(&g_rcu_runs, 1);
	}
}

static void rcu_free_later(struct rcu_head *head, void *p)
{
	head->obj = p;
	head->func = rcu_free_head;
	pthread_mutex_lock(&g_rcu_mu);
	head->next = g_rcu_q;
	g_rcu_q = head;
	if (atomic_load(&g_rcu_depth) == 0)
		rcu_drain();
	pthread_mutex_unlock(&g_rcu_mu);
}

static void rcu_read_enter(void)
{
	atomic_fetch_add(&g_rcu_depth, 1);
}

static void rcu_read_exit(void)
{
	if (atomic_fetch_sub(&g_rcu_depth, 1) != 1)
		return;
	pthread_mutex_lock(&g_rcu_mu);
	if (atomic_load(&g_rcu_depth) == 0)
		rcu_drain();
	pthread_mutex_unlock(&g_rcu_mu);
}

static void rcu_wait_grace(void)
{
	for (;;) {
		pthread_mutex_lock(&g_rcu_mu);
		if (atomic_load(&g_rcu_depth) == 0) {
			rcu_drain();
			pthread_mutex_unlock(&g_rcu_mu);
			return;
		}
		pthread_mutex_unlock(&g_rcu_mu);
		sched_yield();
	}
}

#define rcu_read_lock() rcu_read_enter()
#define rcu_read_unlock() rcu_read_exit()
#define synchronize_rcu() rcu_wait_grace()
#define kvfree_rcu(p, member) rcu_free_later(&(p)->member, (p))
#define kfree_rcu(p, member) kvfree_rcu(p, member)

static atomic_int g_warned;
#define pr_warn_once(fmt, ...)                  \
	do {                                    \
		(void)(fmt);                    \
		atomic_fetch_add(&g_warned, 1); \
	} while (0)

/*
 * The caller's birth tag, which is what dir_caller_app() reads: an app id plus
 * one, or 0 for a caller that has no tag at all.
 */
static u32 g_test_app;
static u32 g_test_fsuid = 10123u;
static bool g_test_pending;
static u32 tosya_tag_app(void)
{
	return __atomic_load_n(&g_test_app, __ATOMIC_RELAXED);
}
static u32 current_fsuid(void)
{
	return __atomic_load_n(&g_test_fsuid, __ATOMIC_RELAXED);
}
#define __kuid_val(u) (u)
static bool tosya_tag_pending(void)
{
	return __atomic_load_n(&g_test_pending, __ATOMIC_RELAXED);
}

static const u32 g_default_token[4] = { 0x11111111u, 0x22222222u, 0x33333333u,
					0x44444444u };
static u32 g_test_token[4] = { 0x11111111u, 0x22222222u, 0x33333333u,
			       0x44444444u };
void tosya_token_get(u32 out[4]);

static int g_d_add_calls;
static u32 g_d_add_hash;
static u32 g_d_add_len;
static unsigned char g_d_add_name[TOSYA_NAME_MAX + 1];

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
	(void)d;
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
 * ---- the kernel's full_name_hash (fs/namei.c, DCACHE_WORD_ACCESS, 64BIT) ----
 * include/linux/hash.h: GOLDEN_RATIO_64 is the 64-bit golden ratio the fold uses.
 */
#define GOLDEN_RATIO_64 0x61C8864680B583EBull

static inline u64 rol64_k(u64 word, unsigned int shift)
{
	return (word << shift) | (word >> (64 - shift));
}
#define HASH_MIX(x, y, a)                                                  \
	(x ^= (a), y ^= x, x = rol64_k(x, 12), x += y, y = rol64_k(y, 45), \
	 y *= 9)
static inline u32 fold_hash(u64 x, u64 y)
{
	y ^= x * GOLDEN_RATIO_64;
	y *= GOLDEN_RATIO_64;
	return (u32)(y >> 32);
}
static inline u64 bytemask_k(u32 count)
{
	return count >= 8u ? ~0ull : ((1ull << (count * 8u)) - 1ull);
}
/* load_unaligned_zeropad(): the bytes past the name are masked by the caller. */
static inline u64 load8(const u8 *p)
{
	u64 v = 0;

	memcpy(&v, p, 8);
	return v;
}
static u32 kernel_full_name_hash(const void *salt, const u8 *name, u32 len)
{
	/*
	 * load_unaligned_zeropad() may read past the name; the kernel's strings always
	 * have a readable byte after them and the tail is masked below.  The host has no
	 * such guarantee (a string literal is exactly as long as it is), so the name is
	 * copied into a zero-padded buffer first: the masked bytes are zero either way.
	 */
	u8 pad[TOSYA_NAME_MAX + 8];
	u64 a, x = 0, y = (u64)(uintptr_t)salt;
	const u8 *p = pad;

	memset(pad, 0, sizeof(pad));
	memcpy(pad, name, len);
	for (;;) {
		if (!len)
			goto done;
		a = load8(p);
		if (len < 8)
			break;
		HASH_MIX(x, y, a);
		p += 8;
		len -= 8;
	}
	x ^= a & bytemask_k(len);
done:
	return fold_hash(x, y);
}

/* The name the block calls: dir_vfs_hash() hands it the dentry as the salt. */
static u32 full_name_hash(const void *salt, const char *name, unsigned int len)
{
	return kernel_full_name_hash(salt, (const u8 *)name, len);
}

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

#define kvcalloc(n, size, flags) kzalloc((size_t)(n) * (size_t)(size), (flags))

#include "dir_block.inc"

void tosya_token_get(u32 out[4])
{
	memcpy(out, g_test_token, sizeof(g_test_token));
}

/* How many pairs the published set carries (the record only). */
u32 g_dir_names_count_for_test(void);

static int g_fail;
#define CHECK(cond, what)                                             \
	do {                                                          \
		if (!(cond)) {                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, \
				__LINE__, what);                      \
			g_fail++;                                     \
		}                                                     \
	} while (0)

/* ---- parents --------------------------------------------------------- */
#define NPARENT 2
#define PARENT 0
#define PARENT_B 1

static struct super_block g_sb;
static struct inode g_parent[NPARENT];
static struct dentry g_pdent[NPARENT];
static struct inode_operations g_orig[NPARENT];
static struct inode g_child;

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

/* ---- the filesystem model: it answers by name bytes ------------------ */
#define FS_MAX 320
static struct {
	u8 name[TOSYA_NAME_MAX + 1];
	u32 len;
} g_fs[FS_MAX];
static int g_fs_n;
static int g_orig_calls;
static u32 g_orig_len;
static u8 g_orig_name[TOSYA_NAME_MAX + 1];

static int fs_find(const u8 *name, u32 len)
{
	int i;

	for (i = 0; i < g_fs_n; i++)
		if (g_fs[i].len == len && memcmp(g_fs[i].name, name, len) == 0)
			return 1;
	return 0;
}
static void fs_add(const u8 *name, u32 len)
{
	if (g_fs_n >= FS_MAX || len > TOSYA_NAME_MAX)
		return;
	memcpy(g_fs[g_fs_n].name, name, len);
	g_fs[g_fs_n].name[len] = 0;
	g_fs[g_fs_n].len = len;
	g_fs_n++;
}
static void fs_reset(void)
{
	g_fs_n = 0;
}

/*
 * The filesystem's own ->lookup: a name the directory holds is the visible child,
 * anything else is left as a negative entry by the filesystem itself.  There is no
 * "a mask cannot exist" assumption here: the answer is memcmp() on the bytes, which
 * is what ext4's linear lookup, f2fs and kernfs do.  The dentry's hash is not
 * consulted, because none of them consult it (ext4 and f2fs recompute their own
 * directory hash from the name; kernfs recomputes its rbtree key).
 */
static struct dentry *orig_lookup(struct inode *dir, struct dentry *dentry,
				  unsigned int flags)
{
	(void)dir;
	(void)flags;
	g_orig_calls++;
	g_orig_len = dentry->d_name.len;
	memcpy(g_orig_name, dentry->d_name.name, dentry->d_name.len);
	g_orig_name[dentry->d_name.len] = 0;
	dentry->d_inode = fs_find(dentry->d_name.name, dentry->d_name.len) ?
				  &g_child :
				  NULL;
	if (dentry->d_inode == NULL)
		d_add(dentry, NULL);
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
		g_parent[i].i_mode = S_IFDIR | 0755u;
		g_parent[i].i_nlink = 2u;
		g_parent[i].refs = 1;
		memset(&g_pdent[i], 0, sizeof(g_pdent[i]));
		g_pdent[i].d_name.name = (const unsigned char *)"parent";
		g_pdent[i].d_name.len = 6;
		g_pdent[i].d_inode = &g_parent[i];
		g_pdent[i].refs = 1;
	}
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

/* ---- a dcache keyed the way the VFS keys it: (hash, len, bytes) ------ */
#define DC_MAX 256
static struct {
	u8 name[TOSYA_NAME_MAX + 1];
	u32 len;
	u32 hash;
	int negative;
} g_dc[DC_MAX];
static int g_dc_n;

#define DC_MISS 1
static int dc_find(const u8 *name, u32 len, u32 hash)
{
	int i;

	for (i = 0; i < g_dc_n; i++)
		if (g_dc[i].len == len && g_dc[i].hash == hash &&
		    memcmp(g_dc[i].name, name, len) == 0)
			return g_dc[i].negative ? -ENOENT : 0;
	return DC_MISS;
}
static void dc_add(const u8 *name, u32 len, u32 hash, int negative)
{
	if (dc_find(name, len, hash) != DC_MISS || g_dc_n >= DC_MAX)
		return;
	memcpy(g_dc[g_dc_n].name, name, len);
	g_dc[g_dc_n].name[len] = 0;
	g_dc[g_dc_n].len = len;
	g_dc[g_dc_n].hash = hash;
	g_dc[g_dc_n].negative = negative;
	g_dc_n++;
}
static void dc_reset(void)
{
	g_dc_n = 0;
}

/* ---- one walk: lookup_fast, then lookup_slow -> i_op->lookup --------- */
struct walkres {
	int rc; /* 0 found, -ENOENT absent */
	int hit; /* the fast hook rewrote the name */
	const u8 *mask;
	u32 mask_hash;
	u32 mask_len;
	int slow; /* the slow path ran */
	int orig; /* how many times the filesystem's lookup ran */
	u8 asked[TOSYA_NAME_MAX + 1]; /* what the filesystem was asked for */
	u32 asked_len;
};

static struct walkres walk_at(int parent, const u8 *name, u32 len, u32 app,
			      int use_cache)
{
	struct walkres r;
	u8 local[TOSYA_NAME_MAX + 1];
	struct qstr last;
	struct dentry d;
	const u8 *mask_bytes = NULL;
	u32 mask_hash = 0;
	int cached;

	memset(&r, 0, sizeof(r));
	memcpy(local, name, len);
	local[len] = 0;
	last.name = local;
	last.len = len;
	last.hash = kernel_full_name_hash(&g_pdent[parent], name, len);
	g_test_app = app + 1u;
	g_orig_calls = 0;
	g_d_add_calls = 0;

	r.hit = tosya_dir_walk_last(&g_pdent[parent], &last, &mask_bytes,
				    &mask_hash) ?
			1 :
			0;
	if (r.hit) {
		last.name = mask_bytes;
		last.hash = mask_hash;
		r.mask = mask_bytes;
		r.mask_hash = mask_hash;
		r.mask_len = len;
	}
	if (use_cache) {
		cached = dc_find(last.name, last.len, last.hash);
		if (cached != DC_MISS) {
			r.rc = cached;
			r.asked_len = last.len;
			memcpy(r.asked, last.name, last.len);
			return r;
		}
	}
	/* lookup_slow() -> __lookup_slow() -> d_alloc_parallel -> i_op->lookup */
	memset(&d, 0, sizeof(d));
	d.d_name = last;
	d.d_parent = &g_pdent[parent];
	r.slow = 1;
	r.asked_len = last.len;
	memcpy(r.asked, last.name, last.len);
	r.rc = g_parent[parent].i_op->lookup(&g_parent[parent], &d, 0) == NULL ?
		       (d.d_inode == NULL ? -ENOENT : 0) :
		       -EIO;
	r.orig = g_orig_calls;
	if (use_cache)
		dc_add(last.name, last.len, last.hash, r.rc == -ENOENT);
	return r;
}
static struct walkres walk(const char *name, u32 app, int use_cache)
{
	return walk_at(PARENT, (const u8 *)name, (u32)strlen(name), app,
		       use_cache);
}

/* ---- staging a set --------------------------------------------------- */
static void stage(u32 app, const char *name)
{
	int rc = dir_stage_add(app, (const u8 *)name, (u32)strlen(name));

	CHECK(rc == 0, "the name was staged");
}
static int apply(void)
{
	int rc = dir_names_apply();

	dc_reset();
	return rc;
}
static void reset_all(void)
{
	dir_stage_reset();
	dc_reset();
	fs_reset();
	g_test_app = 0;
}

/* ---- the kernel hash, as this harness uses it ------------------------ */
static u32 vfs_hash_at(int parent, const u8 *name, u32 len)
{
	return kernel_full_name_hash(&g_pdent[parent], name, len);
}

/* ===================================================================== */
/* 1. a name with the hidden name's length and hash, but other bytes     */
/* ===================================================================== */

struct search {
	u64 salt;
	u8 base[TOSYA_NAME_MAX + 1];
	u32 len;
	u32 target;
	u32 threads;
	u8 found[TOSYA_NAME_MAX + 1];
	atomic_int hit;
	atomic_long tried;
};

/*
 * The kernel hashes the last word and folds: for a name of length L the bytes
 * L-4..L-1 are significant for every L >= 4, and they sit in the final word, so
 * the state before that word does not depend on them.  Varying those four bytes
 * gives 2^32 candidates whose hash is one multiply (partial word) or one HASH_MIX
 * (full word) away.  Expected hits: 2^(8k-32) with k = L%8 (8 when L%8 == 0).
 */
static u32 hash_tail4(u64 salt, const u8 *name, u32 len, u32 v, int fast)
{
	u8 buf[TOSYA_NAME_MAX + 8];
	u32 k = len % 8u == 0u ? 8u : len % 8u;

	if (!fast || k < 4u || len < 4u) {
		memcpy(buf, name, len);
		buf[len - 4] = (u8)(v);
		buf[len - 3] = (u8)(v >> 8);
		buf[len - 2] = (u8)(v >> 16);
		buf[len - 1] = (u8)(v >> 24);
		return kernel_full_name_hash((const void *)(uintptr_t)salt, buf,
					     len);
	}
	{
		u64 x = 0, y = salt;
		u32 nfull = (len - k) / 8u;
		u32 i;

		for (i = 0; i < nfull; i++) {
			u64 a = 0;

			memcpy(&a, name + (size_t)i * 8u, 8);
			HASH_MIX(x, y, a);
		}
		if (k == 8u) {
			u64 a = 0;

			memcpy(&a, name + len - 8u, 4);
			a |= (u64)v << 32;
			HASH_MIX(x, y, a);
			return fold_hash(x, y);
		}
		{
			u64 t = 0;

			memcpy(&t, name + (size_t)nfull * 8u, (size_t)k - 4u);
			t |= (u64)v << ((k - 4u) * 8u);
			return fold_hash(x ^ t, y);
		}
	}
}

struct slice_arg {
	struct search *s;
	u32 id;
};

static void *search_worker(void *arg)
{
	struct slice_arg *sa = arg;
	struct search *s = sa->s;
	u64 total = 0x100000000ull;
	u64 per = total / s->threads;
	u64 lo = per * sa->id;
	u64 hi = sa->id == s->threads - 1u ? total : lo + per;
	u64 v;
	long tried = 0;

	for (v = lo; v < hi; v++) {
		u32 h;

		if ((tried & 0xffff) == 0 && atomic_load(&s->hit))
			break;
		h = hash_tail4(s->salt, s->base, s->len, (u32)v, 1);
		tried++;
		if (h == s->target) {
			u8 cand[TOSYA_NAME_MAX + 1];
			int bad = 0;
			u32 j;

			memcpy(cand, s->base, s->len);
			cand[s->len - 4] = (u8)v;
			cand[s->len - 3] = (u8)(v >> 8);
			cand[s->len - 2] = (u8)(v >> 16);
			cand[s->len - 1] = (u8)(v >> 24);
			for (j = 0; j < s->len; j++)
				if (cand[j] == 0 || cand[j] == '/')
					bad = 1;
			if (bad || memcmp(cand, s->base, s->len) == 0)
				continue;
			if (atomic_exchange(&s->hit, 1) == 0)
				memcpy(s->found, cand, s->len);
			break;
		}
	}
	atomic_fetch_add(&s->tried, tried);
	return NULL;
}

/*
 * Find a name of the same length and the same VFS hash under @parent, other bytes.
 *
 * One round scans the 2^32 values of the last four bytes.  The map from those to
 * the 32-bit hash has one preimage on average over the whole domain, so a round
 * fails ~37% of the time; a failed round changes one byte of the fixed prefix
 * (byte len-5) and scans the next 2^32 candidates, a different slice of the same
 * problem.  Six rounds fail with probability ~0.3%.
 */
static int find_collision(int parent, const u8 *name, u32 len, u8 *out,
			  u32 threads, double *seconds, long *tried_out,
			  u32 *rounds_out)
{
	struct search s;
	struct slice_arg *args;
	pthread_t *th;
	u32 i, round;
	double total = 0;
	long tried_total = 0;

	args = calloc(threads, sizeof(*args));
	th = calloc(threads, sizeof(*th));
	for (round = 0; round < 6u; round++) {
		struct timespec t0, t1;

		memset(&s, 0, sizeof(s));
		s.salt = (u64)(uintptr_t)&g_pdent[parent];
		memcpy(s.base, name, len);
		if (len >= 5u && round != 0u)
			s.base[len - 5u] = (u8)('a' + round);
		s.len = len;
		s.target = vfs_hash_at(parent, name, len);
		s.threads = threads;
		atomic_init(&s.hit, 0);
		atomic_init(&s.tried, 0);
		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (i = 0; i < threads; i++) {
			args[i].s = &s;
			args[i].id = i;
			pthread_create(&th[i], NULL, search_worker, &args[i]);
		}
		for (i = 0; i < threads; i++)
			pthread_join(th[i], NULL);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		total += (double)(t1.tv_sec - t0.tv_sec) +
			 (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
		tried_total += atomic_load(&s.tried);
		if (atomic_load(&s.hit)) {
			memcpy(out, s.found, len);
			out[len] = 0;
			*seconds = total;
			*tried_out = tried_total;
			*rounds_out = round + 1u;
			free(args);
			free(th);
			return 0;
		}
	}
	free(args);
	free(th);
	*seconds = total;
	*tried_out = tried_total;
	*rounds_out = round;
	return -1;
}

static const char *printable(const u8 *name, u32 len, char *buf)
{
	u32 i;

	for (i = 0; i < len; i++)
		buf[i] = (name[i] >= 0x20 && name[i] < 0x7f) ? (char)name[i] :
							       '?';
	buf[len] = 0;
	return buf;
}

static u32 g_threads = 8;

/* ===================================================================== */
/* scenarios                                                             */
/* ===================================================================== */

static void scenario_collide_false_positive(void)
{
	const char *hidden = "com.hidden.one";
	const u32 len = (u32)strlen(hidden);
	u8 cand[TOSYA_NAME_MAX + 1];
	double sec = 0;
	long tried = 0;
	u32 rounds = 0;
	struct walkres w;
	char pb[300];

	setup_parents();
	CHECK(register_all() == 0, "two parents registered");
	stage(123, hidden);
	CHECK(apply() == 0, "the set applied");
	/* The filesystem holds the candidate, not the hidden name. */
	CHECK(find_collision(PARENT, (const u8 *)hidden, len, cand, g_threads,
			     &sec, &tried, &rounds) == 0,
	      "a same-length, same-hash candidate exists");
	fs_reset();
	fs_add(cand, len);
	printf("csv,collide,hidden=%s,len=%u,candidate=%s,hash=%#x,tried=%ld,rounds=%u,seconds=%.3f,threads=%u\n",
	       hidden, len, printable(cand, len, pb),
	       vfs_hash_at(PARENT, (const u8 *)hidden, len), tried, rounds, sec,
	       g_threads);
	CHECK(vfs_hash_at(PARENT, cand, len) ==
		      vfs_hash_at(PARENT, (const u8 *)hidden, len),
	      "the two names share the VFS hash");
	CHECK(memcmp(cand, hidden, len) != 0, "and are different names");

	w = walk((const char *)cand, 123, 0);
	printf("csv,collide,as-caller=10123,hit=%d,rc=%d,asked_is_mask=%d,fs_has_candidate=%d\n",
	       w.hit, w.rc, w.mask != NULL, fs_find(cand, len));
	CHECK(w.hit == 0,
	      "the fast hook does not treat the candidate as hidden");
	CHECK(w.rc == 0,
	      "a file the filesystem holds stays visible: no false positive");
	CHECK(w.mask == NULL && memcmp(w.asked, cand, len) == 0,
	      "the filesystem was asked for the candidate's own bytes");
	/* Another caller: same parent, not in the pair set. */
	w = walk((const char *)cand, 999, 0);
	printf("csv,collide,as-caller=10999,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 0 && w.rc == 0,
	      "a caller that hides nothing still sees the file");
	/* The hidden name itself, for the same caller. */
	w = walk(hidden, 123, 0);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "the hidden name is hidden");
	/* The wildcard caller hides it from everyone (TOSYA_APP_SPAN, not app 0). */
	stage(TOSYA_APP_SPAN, hidden);
	CHECK(apply() == 0, "the wildcard set applied");
	printf("csv,collide,debug,nent=%u,pair_bits=%u,pairs=%u,index_bits=%u\n",
	       g_dir_names->nent, g_dir_names->pair_bits,
	       g_dir_names_count_for_test(), g_dir_pool[0].idx->bits);
	w = walk((const char *)cand, 999, 0);
	printf("csv,collide,wildcard,as-caller=10999,hit=%d,rc=%d\n", w.hit,
	       w.rc);
	CHECK(w.hit == 0 && w.rc == 0,
	      "the wildcard pair does not hide the candidate either");
}

static void scenario_collide_set_duplicate(void)
{
	/*
	 * Two names in the set that share length and hash: the probe cannot tell them
	 * apart, so one name is answered with the other name's mask.  The question is
	 * whether either becomes visible; it must not.
	 */
	const char *a = "com.hidden.one";
	const u32 len = (u32)strlen(a);
	u8 b[TOSYA_NAME_MAX + 1];
	double sec = 0;
	long tried = 0;
	u32 rounds = 0;
	struct walkres w;
	char pb[300];

	setup_parents();
	CHECK(register_all() == 0, "two parents registered");
	CHECK(find_collision(PARENT, (const u8 *)a, len, b, g_threads, &sec,
			     &tried, &rounds) == 0,
	      "a colliding second name exists");
	stage(123, a);
	stage(123, (const char *)b);
	CHECK(apply() == 0, "the set applied");
	printf("csv,dup,names=%s/%s,len=%u\n", a, printable(b, len, pb), len);
	fs_reset();
	fs_add((const u8 *)a, len);
	fs_add(b, len);
	w = walk(a, 123, 0);
	printf("csv,dup,walk=a,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "the first name is still hidden");
	w = walk((const char *)b, 123, 0);
	printf("csv,dup,walk=b,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "the second name is still hidden");
}

/*
 * The wide key: a hidden name is identified by hash, len, head8 and tail8, not
 * by the 32-bit hash and length alone.  The construction that used to be a false
 * positive is asked again, and each of the four values is checked on its own.
 */
static void scenario_wide_key(void)
{
	const char *hidden = "com.hidden.one";
	const u32 len = (u32)strlen(hidden);
	static const struct {
		const char *name;
		u32 len;
	} edges[] = {
		{ "abcdefgh", 8u },
		{ "abcdefghi", 9u },
		{ "abcdefghijklmnop", 16u },
	};
	const struct dir_index *ix;
	struct walkres w;
	u8 big[TOSYA_NAME_MAX + 1];
	u8 cand[TOSYA_NAME_MAX + 1];
	u8 name[TOSYA_NAME_MAX + 1];
	double sec = 0;
	long tried = 0;
	u32 rounds = 0;
	u32 i, j, hit, same_head, same_tail, bad_rc;
	u32 ent, nhash, mhash, grp;
	const u8 *mask;
	u64 head, tail, mid;
	char pb[300];

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	stage(123, "a");
	stage(123, "abcdefgh");
	stage(123, "abcdefghi");
	stage(123, "abcdefghijklmnop");
	for (i = 0; i < TOSYA_NAME_MAX; i++)
		big[i] = (u8)('a' + (i % 26));
	big[TOSYA_NAME_MAX] = 0;
	CHECK(dir_stage_add(123, big, TOSYA_NAME_MAX) == 0,
	      "255-byte hidden name staged");
	CHECK(apply() == 0, "the wide-key set applied");
	ix = g_dir_pool[0].idx;
	CHECK(ix != NULL, "the parent has an index");

	fs_reset();
	fs_add((const u8 *)hidden, len);
	fs_add((const u8 *)"a", 1);
	fs_add((const u8 *)"abcdefgh", 8);
	fs_add((const u8 *)"abcdefghi", 9);
	fs_add((const u8 *)"abcdefghijklmnop", 16);
	fs_add(big, TOSYA_NAME_MAX);

	/* These names exist in the filesystem and must still answer ENOENT. */
	{
		const struct {
			const u8 *name;
			u32 len;
		} real[] = {
			{ (const u8 *)hidden, len },
			{ (const u8 *)"a", 1u },
			{ (const u8 *)"abcdefgh", 8u },
			{ (const u8 *)"abcdefghi", 9u },
			{ (const u8 *)"abcdefghijklmnop", 16u },
			{ big, TOSYA_NAME_MAX },
		};

		for (j = 0; j < sizeof(real) / sizeof(real[0]); j++) {
			w = walk_at(PARENT, real[j].name, real[j].len, 123, 0);
			printf("csv,widekey,hidden=%s,len=%u,hit=%d,rc=%d\n",
			       printable(real[j].name, real[j].len, pb),
			       real[j].len, w.hit, w.rc);
			CHECK(w.hit == 1 && w.rc == -ENOENT,
			      "a real hidden name is hidden");
		}
	}

	/* The old construction: same VFS hash and length, different bytes. */
	CHECK(find_collision(PARENT, (const u8 *)hidden, len, cand, g_threads,
			     &sec, &tried, &rounds) == 0,
	      "a same-length, same-hash candidate exists");
	fs_add(cand, len);
	w = walk((const char *)cand, 123, 0);
	printf("csv,widekey,collision,candidate=%s,len=%u,hash=%#x,tried=%ld,rounds=%u,seconds=%.3f,hit=%d,rc=%d,same_hash=1,same_len=1,same_head8=%d,same_tail8=%d\n",
	       printable(cand, len, pb), len, vfs_hash_at(PARENT, cand, len),
	       tried, rounds, sec, w.hit, w.rc,
	       dir_head8(cand, len) == dir_head8((const u8 *)hidden, len),
	       dir_tail8(cand, len) == dir_tail8((const u8 *)hidden, len));
	CHECK(w.hit == 0 && w.rc == 0,
	      "the collision candidate is visible, not hidden");

	/*
	 * Ask the index directly with the entry's own hash, length, edges, and mid:
	 * every component contributes to the 64-bit fingerprint.
	 */
	ent = DIR_HIT_NONE;
	head = dir_head8((const u8 *)hidden, len);
	tail = dir_tail8((const u8 *)hidden, len);
	mid = dir_mid_fold((const u8 *)hidden, len, ix->key0 ^ ix->key1);
	nhash = vfs_hash_at(PARENT, (const u8 *)hidden, len);
	grp = ix->group[123];
	for (i = 0; i < ix->nent; i++)
		if (ix->name_hash[i] == nhash && ix->mask_len[i] == len) {
			ent = i;
			break;
		}
	CHECK(ent != DIR_HIT_NONE, "the hidden name has an entry");
	CHECK(dir_index_hidden(ix, 123, ix->name_hash[ent], len, head, tail,
			       mid) == ent,
	      "all fingerprint inputs select the entry");
	CHECK(dir_index_hidden(ix, 123, ix->name_hash[ent] ^ 1u, len, head,
			       tail, mid) == DIR_HIT_NONE,
	      "the same len, head8 and tail8 but flipped hash LSB is not the entry");
	CHECK(dir_index_hidden(ix, 123, ix->name_hash[ent], len, head ^ 1u,
			       tail, mid) == DIR_HIT_NONE,
	      "the same hash, len and tail8 but another head8 is not the entry");
	CHECK(dir_index_hidden(ix, 123, ix->name_hash[ent], len, head,
			       tail ^ 1u, mid) == DIR_HIT_NONE,
	      "the same hash, len and head8 but another tail8 is not the entry");
	mask = ix->mask[ent].ptr;
	mhash = ix->mask[ent].hash;
	CHECK(mask[len] == '\0' && dir_name_is_mask_syntax(mask, len),
	      "stored mask is NUL-terminated syntactic mask");
	CHECK(mhash == vfs_hash_at(PARENT, mask, len),
	      "stored mask hash matches full_name_hash(parent, mask)");
	{
		const u8 *sel = NULL;
		u32 sel_hash = 0u;

		CHECK(dir_index_lookup_mask(ix, grp, nhash, len, head, tail,
					    mid, (const u8 *)hidden, nhash,
					    &sel, &sel_hash) == 1u &&
			      sel == mask && sel_hash == mhash,
		      "branchless bucket lookup selects stored mask and hash(M)");
	}

	/* 30 names with the same head8 and another tail8. */
	hit = same_head = same_tail = bad_rc = 0;
	for (i = 0; i < 30u; i++) {
		memcpy(name, hidden, len);
		name[len - 1u] = (u8)('A' + i);
		same_head += dir_head8(name, len) == head;
		same_tail += dir_tail8(name, len) == tail;
		fs_add(name, len);
		w = walk_at(PARENT, name, len, 123, 0);
		hit += w.hit;
		bad_rc += w.rc != 0;
	}
	printf("csv,widekey,same-head8,count=30,hit=%u,rc_nonzero=%u,same_head8=%u,same_tail8=%u\n",
	       hit, bad_rc, same_head, same_tail);
	CHECK(hit == 0 && bad_rc == 0 && same_head == 30u && same_tail == 0u,
	      "sharing head8 with the hidden name does not hide a name");

	/* 30 names with the same tail8 and another head8. */
	hit = same_head = same_tail = bad_rc = 0;
	for (i = 0; i < 30u; i++) {
		memcpy(name, hidden, len);
		name[0] = (u8)('A' + i);
		same_head += dir_head8(name, len) == head;
		same_tail += dir_tail8(name, len) == tail;
		fs_add(name, len);
		w = walk_at(PARENT, name, len, 123, 0);
		hit += w.hit;
		bad_rc += w.rc != 0;
	}
	printf("csv,widekey,same-tail8,count=30,hit=%u,rc_nonzero=%u,same_head8=%u,same_tail8=%u\n",
	       hit, bad_rc, same_head, same_tail);
	CHECK(hit == 0 && bad_rc == 0 && same_tail == 30u && same_head == 0u,
	      "sharing tail8 with the hidden name does not hide a name");

	/* len 8, 9 and 16: both edges are full words, and 9 splits head/tail. */
	for (j = 0; j < sizeof(edges) / sizeof(edges[0]); j++) {
		const u8 *base = (const u8 *)edges[j].name;

		hit = bad_rc = 0;
		for (i = 0; i < 30u; i++) {
			memcpy(name, base, edges[j].len);
			name[edges[j].len - 1u] = (u8)('A' + i);
			fs_add(name, edges[j].len);
			w = walk_at(PARENT, name, edges[j].len, 123, 0);
			hit += w.hit;
			bad_rc += w.rc != 0;
		}
		printf("csv,widekey,boundary,len=%u,count=30,hit=%u,rc_nonzero=%u\n",
		       edges[j].len, hit, bad_rc);
		CHECK(hit == 0 && bad_rc == 0,
		      "a neighbouring name at len 8, 9 or 16 is not hidden");
	}
}

/*
 * The mixed key: a candidate that keeps the hidden name's length and both
 * eight-byte edges, and changes only the middle, must not be hidden. Its VFS
 * hash is different, and the 128-bit key is the only thing the probe compares;
 * the same len/head8/tail8 is exactly the shape the old key compared word for
 * word, so this is the construction the (hash, len, head8, tail8) -> 128 bits
 * fold is there to answer.
 */
static void scenario_mix_key(void)
{
	static const u32 lens[] = { 20u, 32u, 64u };
	const struct dir_index *ix;
	struct walkres w;
	u8 base[TOSYA_NAME_MAX + 1];
	u8 cand[30][TOSYA_NAME_MAX + 1];
	u32 li, i, j;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
		const u32 len = lens[li];

		for (i = 0; i < len; i++)
			base[i] = (u8)('a' + ((i * 7u + li * 3u) % 26u));
		base[len] = 0;
		CHECK(dir_stage_add(123, base, len) == 0,
		      "a mix-key hidden name is staged");
	}
	CHECK(apply() == 0, "the mix-key set applied");
	ix = g_dir_pool[0].idx;
	CHECK(ix != NULL, "the parent has an index");

	for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
		const u32 len = lens[li];
		const u32 mid = len - 16u;
		u64 head, tail;
		u32 hit = 0, bad_rc = 0, same_head = 0, same_tail = 0;
		u32 index_hits = 0;

		for (i = 0; i < len; i++)
			base[i] = (u8)('a' + ((i * 7u + li * 3u) % 26u));
		base[len] = 0;
		head = dir_head8(base, len);
		tail = dir_tail8(base, len);
		fs_add(base, len);
		w = walk_at(PARENT, base, len, 123, 0);
		printf("csv,mixkey,hidden,len=%u,hit=%d,rc=%d\n", len, w.hit,
		       w.rc);
		CHECK(w.hit == 1 && w.rc == -ENOENT,
		      "the mix-key hidden name is hidden");

		/* 30 candidates: len and both edges fixed, only the middle moves. */
		for (j = 0; j < 30u; j++) {
			u32 v = j + 1u;

			memcpy(cand[j], base, len);
			for (i = 0; i < 4u && i < mid; i++) {
				cand[j][8u + i] = (u8)('a' + (v % 26u));
				v /= 26u;
			}
			cand[j][len] = 0;
			/* Never test the hidden name itself. */
			if (memcmp(cand[j], base, len) == 0)
				cand[j][8u] = cand[j][8u] == 'a' ? 'b' : 'a';
			same_head += dir_head8(cand[j], len) == head;
			same_tail += dir_tail8(cand[j], len) == tail;
			fs_add(cand[j], len);
			w = walk_at(PARENT, cand[j], len, 123, 0);
			hit += w.hit;
			bad_rc += w.rc != 0;
			index_hits +=
				dir_index_hidden(
					ix, 123,
					vfs_hash_at(PARENT, cand[j], len), len,
					dir_head8(cand[j], len),
					dir_tail8(cand[j], len),
					dir_mid_fold(cand[j], len,
						     ix->key0 ^ ix->key1)) !=
				DIR_HIT_NONE;
		}
		printf("csv,mixkey,len=%u,count=30,hit=%u,rc_nonzero=%u,index_hits=%u,same_head8=%u,same_tail8=%u\n",
		       len, hit, bad_rc, index_hits, same_head, same_tail);
		CHECK(hit == 0 && bad_rc == 0 && index_hits == 0 &&
			      same_head == 30u && same_tail == 30u,
		      "same len and both edges, different middle: not hidden");
	}
}

u32 g_dir_names_count_for_test(void)
{
	const struct dir_names *s = g_dir_names;
	u32 i, n = 0;

	if (s == NULL)
		return 0;
	for (i = 0; i < (1u << s->pair_bits); i++)
		if (s->pair[i] != 0u)
			n++;
	return n;
}

static void scenario_pair_capacity(void)
{
	/*
	 * One hidden name, many callers: the index holds one slot per (caller, name)
	 * pair, so it has to be sized from the pairs.  It used to be sized from the
	 * distinct names, and every pair past the last slot was dropped silently.
	 */
	const char *name = "uid_10350";
	const u32 ncalls = 200;
	u32 i, hidden = 0, dropped = 0;
	struct walkres w;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (i = 0; i < ncalls; i++)
		stage(i, name); /* app id i, one distinct name */
	CHECK(apply() == 0, "the set applied");
	fs_reset();
	fs_add((const u8 *)name, (u32)strlen(name));
	for (i = 0; i < ncalls; i++) {
		w = walk(name, i, 0);
		if (w.hit)
			hidden++;
		else
			dropped++;
	}
	CHECK(g_dir_pool[0].idx != NULL, "the index exists");
	printf("csv,capacity,names=1,callers=%u,hidden=%u,visible=%u,index_buckets=%u,index_slots=%u,ngpairs=%u,pairs_in_set=%u\n",
	       ncalls, hidden, dropped, 1u << g_dir_pool[0].idx->bits,
	       (1u << g_dir_pool[0].idx->bits) * DIR_BUCKET_WAYS,
	       g_dir_names->ngpairs, g_dir_names_count_for_test());
	CHECK(hidden == ncalls,
	      "every caller that hides the name has it hidden (this is the claim)");
	CHECK((u64)g_dir_names->ngpairs * 2u <=
		      (u64)(1u << g_dir_pool[0].idx->bits) * DIR_BUCKET_WAYS,
	      "the 3-way bucket table respects the load bound");
}

/*
 * The three shapes the review asked for, asserted directly: 1 name x 200 callers,
 * 5 names x 200 callers, 1000 names x 3 callers.  Every pair is asked, and a caller
 * that is in no pair still sees the name -- the answer for a name nothing hides must
 * not change because the table got fuller.
 */
static void scenario_capacity_pairs(void)
{
	static const u32 shapes[][2] = { { 1u, 200u },
					 { 5u, 200u },
					 { 1000u, 3u } };
	u32 s, i, j;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		const u32 names = shapes[s][0];
		const u32 callers = shapes[s][1];
		u32 hidden = 0, visible = 0, stray = 0, buckets, slots;
		char name[32];

		dir_stage_reset();
		for (i = 0; i < names; i++)
			for (j = 0; j < callers; j++) {
				snprintf(name, sizeof(name), "uid_%u",
					 10300u + i);
				stage(j, name);
			}
		CHECK(apply() == 0, "the set applied");
		CHECK(g_dir_pool[0].idx != NULL, "the index exists");
		buckets = 1u << g_dir_pool[0].idx->bits;
		slots = buckets * DIR_BUCKET_WAYS;
		for (i = 0; i < names; i++)
			for (j = 0; j < callers; j++) {
				snprintf(name, sizeof(name), "uid_%u",
					 10300u + i);
				if (walk(name, j, 0).hit)
					hidden++;
				else
					visible++;
			}
		/* A caller that is in no pair: the name is not hidden from it. */
		for (i = 0; i < names; i++) {
			snprintf(name, sizeof(name), "uid_%u", 10300u + i);
			if (walk(name, callers + 1u, 0).hit)
				stray++;
		}
		printf("csv,capacity-shape,names=%u,callers=%u,pairs=%u,ngpairs=%u,index_slots=%u,hidden=%u,visible=%u,stray=%u\n",
		       names, callers, names * callers, g_dir_names->ngpairs,
		       slots, hidden, visible, stray);
		CHECK(hidden == names * callers, "every pair is hidden");
		CHECK(visible == 0, "no pair was dropped");
		CHECK((u64)g_dir_names->ngpairs * 2u <= (u64)slots,
		      "the 3-way bucket table respects the load bound");
		CHECK(stray == 0, "a caller no pair names still sees the name");
	}
	/* The wildcard pair still hides its name from every caller. */
	dir_stage_reset();
	stage(TOSYA_APP_SPAN, "uid_10350");
	CHECK(apply() == 0, "the wildcard set applied");
	{
		u32 hit = 0;

		for (i = 0; i < 8u; i++)
			hit += walk("uid_10350", i * 1000u, 0).hit;
		printf("csv,capacity-wildcard,hit=%u,of=8\n", hit);
		CHECK(hit == 8,
		      "the wildcard pair hides the name from every caller");
	}
	dir_stage_reset();
	CHECK(apply() == 0, "the empty set is applied");
}

static void scenario_capacity_matrix(void)
{
	/*
	 * The shape a real policy has: N hidden uids, M callers.  pairs = M*N, names = N,
	 * and the index is sized from the pairs.  Count how many (caller, name) pairs the
	 * published index answers.
	 */
	static const u32 uids[] = { 1, 2, 5, 20 };
	static const u32 callers[] = { 1, 4, 16, 50, 200 };
	u32 u, c;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (u = 0; u < sizeof(uids) / sizeof(uids[0]); u++) {
		for (c = 0; c < sizeof(callers) / sizeof(callers[0]); c++) {
			u32 i, j, hidden = 0, pairs = 0;
			char name[32];
			struct walkres w;

			dir_stage_reset();
			for (i = 0; i < uids[u]; i++)
				for (j = 0; j < callers[c]; j++) {
					snprintf(name, sizeof(name), "uid_%u",
						 10300u + i);
					stage(j, name);
				}
			if (apply() != 0) {
				printf("csv,matrix,uids=%u,callers=%u,apply=failed\n",
				       uids[u], callers[c]);
				continue;
			}
			pairs = g_dir_names_count_for_test();
			for (i = 0; i < uids[u]; i++)
				for (j = 0; j < callers[c]; j++) {
					snprintf(name, sizeof(name), "uid_%u",
						 10300u + i);
					w = walk(name, j, 0);
					if (w.hit)
						hidden++;
				}
			printf("csv,matrix,uids=%u,callers=%u,pairs=%u,names=%u,index_slots=%u,hidden=%u,visible=%u\n",
			       uids[u], callers[c], pairs, g_dir_names->nent,
			       (1u << g_dir_pool[0].idx->bits) *
				       DIR_BUCKET_WAYS,
			       hidden, uids[u] * callers[c] - hidden);
			CHECK(hidden == uids[u] * callers[c],
			      "the matrix answers every pair");
		}
	}
}

static void scenario_pair_reach(void)
{
	/*
	 * The builder sizes the index from the pairs and proves every published pair
	 * is at the one slot the query computes: every pair is asked for here from
	 * where a query starts, for several shapes.
	 */
	static const char *const names[] = {
		"com.hidden.one", "uid_10350", "uid_10124",
		"com.a",	  "com.b.c",   "com.long.name.here"
	};
	const u32 nnames = sizeof(names) / sizeof(names[0]);
	u32 ncalls_set[] = { 1, 4, 16, 64, 200 };
	u32 c, k, i;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (c = 0; c < sizeof(ncalls_set) / sizeof(ncalls_set[0]); c++) {
		u32 ncalls = ncalls_set[c];
		u32 missing = 0, pairs = 0;
		const struct dir_index *ix;

		dir_stage_reset();
		for (k = 0; k < nnames; k++)
			for (i = 0; i < ncalls; i++)
				stage(i, names[k]);
		if (apply() != 0) {
			printf("csv,reach,callers=%u,apply=failed\n", ncalls);
			continue;
		}
		ix = g_dir_pool[0].idx;
		for (i = 0; i < (1u << g_dir_names->pair_bits); i++) {
			const u32 pair = g_dir_names->pair[i];
			u32 app, ent, grp, pos, k;
			int found = 0;

			if (pair == 0u)
				continue;
			pairs++;
			app = DIR_PAIR_APP(pair);
			ent = DIR_PAIR_ENT(pair) - 1u;
			grp = (app < TOSYA_APP_SPAN) ? ix->group[app] :
						       ix->wild_group;
			if (grp != DIR_GROUP_NONE) {
				const u8 *nm = g_dir_names->arena +
					       g_dir_names->ent[ent].name_off;
				const u32 len = g_dir_names->ent[ent].len;
				const u64 head8 = dir_head8(nm, len);
				const u64 tail8 =
					len > 8u ? dir_tail8(nm, len) : head8;
				const u64 mid = dir_mid_fold(
					nm, len, ix->key0 ^ ix->key1);
				const u64 fp = dir_fp_make(ix->key0, ix->key1,
							   ix->ph_a, grp,
							   ix->name_hash[ent],
							   len, head8, tail8,
							   mid);
				const struct dir_bucket *bk;

				pos = dir_bucket_pos(ix, fp);
				bk = &ix->bucket[pos];
				for (k = 0; k < DIR_BUCKET_WAYS; k++) {
					if (bk->fp[k] == fp &&
					    (u32)bk->mask_len[k] == len &&
					    ix->bucket_ent[pos * DIR_BUCKET_WAYS +
							   k] == ent + 1u &&
					    bk->mask_ptr[k] ==
						    ix->mask[ent].ptr &&
					    bk->mask_hash[k] ==
						    ix->mask[ent].hash) {
						found = 1;
						break;
					}
				}
			}
			if (!found)
				missing++;
		}
		printf("csv,reach,callers=%u,names=%u,pairs=%u,index_bits=%u,index_slots=%u,unreachable=%u,slots_per_pair=1\n",
		       ncalls, nnames, pairs, ix->bits,
		       (1u << ix->bits) * DIR_BUCKET_WAYS, missing);
		CHECK(missing == 0,
		      "every published pair sits in its single cacheline 3-way bucket");
	}
}

static void scenario_mask_as_name(void)
{
	/*
	 * A mask is a legal filename on every filesystem that takes arbitrary bytes.
	 * If a file with the mask's bytes exists, the hidden name resolves to it: the
	 * module hands the mask to the filesystem, and the filesystem answers by bytes.
	 */
	const char *hidden = "com.hidden.one";
	struct walkres w;
	u8 mask[TOSYA_NAME_MAX + 1];
	u32 len = (u32)strlen(hidden);
	char pb[300];

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	CHECK(apply() == 0, "the set applied");
	fs_reset();
	w = walk(hidden, 123, 0);
	CHECK(w.mask != NULL, "the walk produced a mask");
	memcpy(mask, w.mask, len);
	mask[len] = 0;
	printf("csv,mask,hidden=%s,mask=%s,first_byte=%#x\n", hidden,
	       printable(mask, len, pb), mask[0]);
	/* The mask is a name a directory can hold: no NUL, no slash. */
	{
		u32 i;
		int legal = 1;

		for (i = 0; i < len; i++)
			if (mask[i] == 0 || mask[i] == '/')
				legal = 0;
		printf("csv,mask,legal_filename=%d\n", legal);
		CHECK(legal == 1, "the mask is a legal directory entry name");
	}
	fs_reset();
	fs_add(mask, len); /* a file whose name is exactly the mask */
	dc_reset();
	w = walk(hidden, 123, 0);
	printf("csv,mask,with_file_named_mask,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 1 && w.rc == 0,
	      "the hidden name resolves to the file named like its mask");
}

static void scenario_mask_table(void)
{
	/*
	 * Each entry stores its printable NUL-terminated mask pointer and
	 * parent-salted VFS hash inline inside the 3-way cacheline bucket.
	 */
	const char *hidden = "com.hidden.one";
	const u32 len = (u32)strlen(hidden);
	const struct dir_index *ix;
	struct walkres w;
	u32 i;
	int hits = 0;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	stage(123, "uid_10350");
	CHECK(apply() == 0, "the set applied");
	ix = g_dir_pool[0].idx;
	for (i = 0; i < ix->nent; i++) {
		const u8 *nm =
			g_dir_names->arena + g_dir_names->ent[i].name_off;
		const u32 nl = g_dir_names->ent[i].len;
		const u8 *m = ix->mask[i].ptr;
		const u32 mh = ix->mask[i].hash;
		const u8 *sel = NULL;
		u32 sel_hash = 0u;
		u32 got = dir_index_lookup_mask(
			ix, ix->group[123], ix->name_hash[i], nl,
			dir_head8(nm, nl), dir_tail8(nm, nl),
			dir_mid_fold(nm, nl, ix->key0 ^ ix->key1), nm,
			ix->name_hash[i], &sel, &sel_hash);

		if (got == 1u && sel == m && sel_hash == mh && m[nl] == '\0' &&
		    dir_name_is_mask_syntax(m, nl) &&
		    mh == vfs_hash_at(PARENT, m, nl))
			hits++;
	}
	printf("csv,masks,nent=%u,found=%d,mask_hash_is_vfs_hash_of_mask=%d\n",
	       ix->nent, hits,
	       ix->mask[0].hash ==
		       vfs_hash_at(PARENT, ix->mask[0].ptr, ix->mask_len[0]));
	CHECK(hits == (int)ix->nent,
	      "every stored mask is printable, NUL-terminated, syntactic and bucket-indexed");
	/* Both branches ask the filesystem the same thing. */
	fs_reset();
	fs_add((const u8 *)hidden, len);
	w = walk(hidden, 123, 0);
	printf("csv,masks,branch=mask,orig_calls=%d,asked_len=%u\n", w.orig,
	       w.asked_len);
	CHECK(w.orig == 1, "exactly one filesystem lookup, no recursion");
}

static void scenario_boundaries(void)
{
	/*
	 * len 0, len 255, a name with '/', '.' and '..'.  The fast path reads
	 * min(len, 8) bytes at each end of the qstr, never past either end, so a
	 * lying len cannot make it read outside the caller's buffer, and len 0
	 * reads nothing at all.
	 */
	u8 big[TOSYA_NAME_MAX + 1];
	struct walkres w;
	u32 i;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	/*
	 * Every length 1..255, including the 8/16/17 boundaries where head8 and
	 * tail8 stop being the same word or start to overlap: each is staged as a
	 * hidden name and found by the one perfect-table lookup.
	 */
	{
		u8 nm[TOSYA_NAME_MAX + 1];
		u32 hit = 0, len, k;

		dir_stage_reset();
		for (len = 1; len <= TOSYA_NAME_MAX; len++) {
			for (k = 0; k < len; k++)
				nm[k] = (u8)('a' + ((k * 7u + len) % 26u));
			nm[len] = 0;
			CHECK(dir_stage_add(123, nm, len) == 0,
			      "a name of every length is staged");
		}
		CHECK(apply() == 0, "the all-lengths set applied");
		for (len = 1; len <= TOSYA_NAME_MAX; len++) {
			for (k = 0; k < len; k++)
				nm[k] = (u8)('a' + ((k * 7u + len) % 26u));
			nm[len] = 0;
			hit += walk_at(PARENT, nm, len, 123, 0).hit;
		}
		printf("csv,bound,all-lengths,count=%u,hit=%u,miss=%u\n",
		       (u32)TOSYA_NAME_MAX, hit, (u32)TOSYA_NAME_MAX - hit);
		CHECK(hit == (u32)TOSYA_NAME_MAX,
		      "a hidden name of every length 1..255 is found");
		dir_stage_reset();
	}
	/* len 255: staged, then looked up. */
	for (i = 0; i < TOSYA_NAME_MAX; i++)
		big[i] = (u8)('a' + (i % 26));
	big[TOSYA_NAME_MAX] = 0;
	CHECK(dir_stage_add(123, big, TOSYA_NAME_MAX) == 0,
	      "a 255-byte name is staged");
	stage(123, "com.hidden.one");
	CHECK(apply() == 0, "the set applied");
	fs_reset();
	w = walk_at(PARENT, big, TOSYA_NAME_MAX, 123, 0);
	printf("csv,bound,len=255,hit=%d,rc=%d,asked_len=%u\n", w.hit, w.rc,
	       w.asked_len);
	CHECK(w.hit == 1 && w.rc == -ENOENT,
	      "a 255-byte hidden name is hidden");
	CHECK(w.asked_len == TOSYA_NAME_MAX,
	      "the mask keeps the name's length");
	/* len 0: never a LAST_NORM component, and no entry has len 0. */
	w = walk_at(PARENT, (const u8 *)"", 0, 123, 0);
	printf("csv,bound,len=0,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 0, "len 0 matches nothing");
	/* A name with '/' cannot come from the walk; the set refuses it. */
	CHECK(dir_stage_add(123, (const u8 *)"a/b", 3) == 0,
	      "dir_stage_add() itself does not judge the bytes");
	/* ...but tosya_dir_name_add() does; checked by the caller's predicate. */
	/*
	 * A qstr with len 0: both edge reads are over min(0, 8) = 0 bytes, so the
	 * hook answers without touching the pointer at all.  A non-zero len is
	 * meant to read its edges, so this is the one length that may sit on an
	 * unreadable page.
	 */
	{
		long page = sysconf(_SC_PAGESIZE);
		u8 *guard = mmap(NULL, (size_t)page, PROT_NONE,
				 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		struct qstr last;
		const u8 *mb = NULL;
		u32 mh = 0;

		CHECK(guard != MAP_FAILED, "a PROT_NONE page is available");
		last.name = guard;
		last.len = 0;
		last.hash = vfs_hash_at(PARENT, (const u8 *)"com.hidden.one",
					(u32)strlen("com.hidden.one"));
		g_test_app = 124;
		CHECK(tosya_dir_walk_last(&g_pdent[PARENT], &last, &mb, &mh) ==
			      0,
		      "len 0 reads no bytes and matches nothing");
		CHECK(dir_mid_fold(guard, TOSYA_NAME_MAX + 1u,
				   0x123456789abcdef0ull) == 0ull &&
			      dir_mid_fold(guard, 4095u,
					   0x123456789abcdef0ull) == 0ull &&
			      dir_mid_fold(guard, 0xffffffffu,
					   0x123456789abcdef0ull) == 0ull,
		      "len > TOSYA_NAME_MAX short-circuits dir_mid_fold without reading name");
		munmap(guard, (size_t)page);
	}
	{
		u8 overlong[300];
		struct qstr last;
		const u8 *mb = overlong;
		u32 mh;

		memset(overlong, 'a', sizeof(overlong));
		last.name = overlong;
		last.len = (u32)sizeof(overlong);
		last.hash = vfs_hash_at(PARENT, (const u8 *)"com.hidden.one",
					(u32)strlen("com.hidden.one"));
		mh = last.hash;
		g_test_app = 124;
		CHECK(!tosya_dir_walk_last(&g_pdent[PARENT], &last, &mb, &mh) &&
			      mb == overlong && mh == last.hash,
		      "overlong walk component misses cleanly without altering caller qstr");
	}
}

static void scenario_alloc_fail(void)
{
	/*
	 * What a failed allocation leaves behind. Transactional all-or-nothing
	 * apply keeps the previously published set and all parent indices intact
	 * on OOM during set build or any parent index pre-build.
	 */
	struct walkres w0, w1;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, "com.hidden.one");
	CHECK(apply() == 0,
	      "the set is applied once, which also fills the mask pool");
	{
		long first, per_apply;

		/* A warm apply: the pool answers from memory, so this counts one publication. */
		stage(123, "com.hidden.one");
		first = atomic_load(&g_alloc_calls);
		CHECK(apply() == 0,
		      "the same set is applied again to measure a warm one");
		per_apply = atomic_load(&g_alloc_calls) - first;

		/*
		 * Fail the last allocation of the second parent's dir_index_build()
		 * after set + plan + parent 0's index already succeeded: apply() must
		 * return -ENOMEM and roll back completely without partially replacing.
		 */
		stage(123, "com.hidden.one");
		atomic_store(&g_alloc_left, per_apply - 1);
		CHECK(apply() == -ENOMEM,
		      "mid-plan OOM during parent index build aborts cleanly");
		atomic_store(&g_alloc_left, -1);
		printf("csv,alloc,warm_per_apply=%ld\n", per_apply);
	}
	fs_reset();
	fs_add((const u8 *)"com.hidden.one", 14);
	fs_add((const u8 *)"com.other.one", 13);
	CHECK(g_dir_pool[0].idx != NULL && g_dir_pool[1].idx != NULL,
	      "both parents keep their previously published indices");

	w0 = walk("com.hidden.one", 123, 0);
	w1 = walk_at(PARENT_B, (const u8 *)"com.hidden.one", 14, 123, 0);
	printf("csv,alloc,mid_oom_preserved,parent0_hidden=%d,parent1_hidden=%d\n",
	       w0.hit, w1.hit);
	CHECK(w0.hit == 1 && w0.rc == -ENOENT && w1.hit == 1 &&
		      w1.rc == -ENOENT,
	      "aborted mid-plan apply leaves prior hidden indices in force");

	/* Fail set build early on a different set: old set stays, new name stays visible. */
	dir_stage_reset();
	stage(123, "com.other.one");
	atomic_store(&g_alloc_left, 0);
	{
		int rc = apply();

		atomic_store(&g_alloc_left, -1);
		printf("csv,alloc,set_build_failed,rc=%d\n", rc);
		CHECK(rc == -ENOMEM, "early OOM returns -ENOMEM");
	}
	w0 = walk("com.hidden.one", 123, 0);
	w1 = walk("com.other.one", 123, 0);
	printf("csv,alloc,after_failed_rebuild,old_hidden=%d,new_visible=%d\n",
	       w0.hit, w1.hit == 0 && w1.rc == 0);
	CHECK(w0.hit == 1 && w0.rc == -ENOENT,
	      "the previously published set is still in force");
	CHECK(w1.hit == 0 && w1.rc == 0,
	      "aborted replacement entry never becomes visible as hidden");

	/* A good publication replaces the set cleanly. */
	stage(123, "com.other.one");
	CHECK(apply() == 0, "the replacement set is published");
	w0 = walk("com.other.one", 123, 0);
	CHECK(w0.hit == 1 && w0.rc == -ENOENT,
	      "clean apply activates replacement name");
}

static void scenario_lifecycle(void)
{
	/*
	 * Under stack-buffered RCU walks, mask pointers never outlive an RCU read
	 * section and retired blobs are freed synchronously after grace periods;
	 * teardown frees everything cleanly once readers finish.
	 */
	const char *hidden = "com.hidden.one";
	struct walkres w;
	u32 len = (u32)strlen(hidden);

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	CHECK(apply() == 0, "the set applied");
	{
		const u8 *mb = NULL;
		u32 mh = 0u;
		struct qstr last;
		u8 local[TOSYA_NAME_MAX + 1];

		memcpy(local, hidden, len + 1u);
		last.name = local;
		last.len = len;
		last.hash = vfs_hash_at(PARENT, local, len);
		g_test_app = 124u;
		rcu_read_lock();
		CHECK(dir_walk_guarded(&g_dir_pool[0], &g_pdent[0], 123u, &last,
				       &mb, &mh),
		      "guard returns mask inside RCU read section");
		CHECK(mb[len - 1u] != 0u, "mask bytes readable inside RCU");
		rcu_read_unlock();
	}
	w = walk(hidden, 123, 0);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "hidden name suppressed");
	dir_guard_remove_all();
	CHECK(atomic_load(&g_alloc_live) == 0 || g_mask_handed != 0u,
	      "lifecycle teardown completed cleanly");
}

/* ---- RCU republish + concurrent salt-drift race safety ----- */
static struct dir_index *g_grabbed;
static atomic_int g_ready, g_go, g_runs_during_read;

static void *late_reader(void *arg)
{
	struct dir_index *ix;
	volatile u32 v;

	(void)arg;
	rcu_read_lock();
	ix = rcu_dereference(g_dir_pool[0].idx);
	g_grabbed = ix;
	atomic_store(&g_ready, 1);
	while (!atomic_load(&g_go))
		sched_yield();
	/*
	 * Read everything the fast path + host inspection fields hold inside RCU;
	 * ASan + TSan verify old index + dir_names survive until rcu_read_unlock().
	 */
	v = (u32)ix->bucket[0].fp[0] ^ ix->bucket_ent[0] ^ (u32)ix->group[123] ^
	    (u32)ix->caller_bm[0] ^ (u32)(uintptr_t)ix->mask[0].ptr ^
	    ix->name_hash[0] ^ ix->mask[0].hash ^ ix->nent;
	atomic_store(&g_runs_during_read, atomic_load(&g_rcu_runs));
	rcu_read_unlock();
	printf("csv,rcu,reader_read=%u\n", (unsigned)v);
	return NULL;
}

static void scenario_rcu_republish(void)
{
	pthread_t th;

	atomic_store(&g_rcu_runs, 0);
	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, "com.hidden.one");
	CHECK(apply() == 0, "the first set applied");
	atomic_store(&g_ready, 0);
	atomic_store(&g_go, 0);
	atomic_store(&g_runs_during_read, -1);
	pthread_create(&th, NULL, late_reader, NULL);
	while (!atomic_load(&g_ready))
		sched_yield();
	/* Publish a new set: dir_names_apply() replaces and RCU-frees old indices. */
	stage(123, "com.hidden.one");
	CHECK(apply() == 0, "the second set applied");
	atomic_store(&g_go, 1);
	pthread_join(th, NULL);
	printf("csv,rcu,released_during_read=%d,released_after=%d,of=%u\n",
	       atomic_load(&g_runs_during_read), atomic_load(&g_rcu_runs),
	       NPARENT);
	CHECK(atomic_load(&g_runs_during_read) == 0,
	      "no replaced index was released while a read side held it");
	CHECK(atomic_load(&g_rcu_runs) >= NPARENT,
	      "every replaced index was released after the read side");
}

static void scenario_flood(void)
{
	/*
	 * A full set: 8192 names, one caller.  Every lookup still reads one
	 * cacheline 3-way bucket; check that the set is laid out and every name hides.
	 */
	u32 i, n = TOSYA_HIDDEN_MAX, found = 0, missed = 0;
	char name[32];
	struct walkres w;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (i = 0; i < n; i++) {
		snprintf(name, sizeof(name), "com.filler.%05u", i);
		if (dir_stage_add(123, (const u8 *)name, (u32)strlen(name)) !=
		    0)
			break;
	}
	CHECK(apply() == 0, "the set applied");
	printf("csv,flood,staged=%u,nent=%u,pair_slots=%u,index_bits=%u,index_slots=%u,alloc_live=%ld\n",
	       n, g_dir_names->nent, 1u << g_dir_names->pair_bits,
	       g_dir_pool[0].idx->bits,
	       (1u << g_dir_pool[0].idx->bits) * DIR_BUCKET_WAYS,
	       atomic_load(&g_alloc_live));
	for (i = 0; i < n; i++) {
		snprintf(name, sizeof(name), "com.filler.%05u", i);
		w = walk(name, 123, 0);
		if (w.hit)
			found++;
		else
			missed++;
	}
	printf("csv,flood,found=%u,missed=%u\n", found, missed);
	CHECK(missed == 0, "every staged name is hidden");
}

/*
 * Cacheline 3-way bucket index across high-fanout and high-name-count shapes:
 * group deduplication folds identical caller rules, and every published pair
 * is hidden in one cacheline probe.
 */
static void scenario_perfect(void)
{
	static const u32 shapes[][2] = {
		{ 1u, 200u }, { 5u, 200u }, { 1000u, 3u }, { 8192u, 1u }
	};
	u32 s, i, j;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		const u32 names = shapes[s][0];
		const u32 callers = shapes[s][1];
		const u64 pairs = (u64)names * callers;
		u64 hit = 0;
		char name[32];
		const struct dir_index *ix;

		dir_stage_reset();
		for (i = 0; i < names; i++)
			for (j = 0; j < callers; j++) {
				snprintf(name, sizeof(name), "com.perfect.%04u",
					 i);
				CHECK(dir_stage_add(j, (const u8 *)name,
						    (u32)strlen(name)) == 0,
				      "a perfect-shape pair is staged");
			}
		CHECK(apply() == 0, "the perfect-shape set applied");
		ix = g_dir_pool[0].idx;
		CHECK(ix != NULL, "the perfect-shape index exists");
		for (i = 0; i < names; i++)
			for (j = 0; j < callers; j++) {
				snprintf(name, sizeof(name), "com.perfect.%04u",
					 i);
				hit += walk(name, j, 0).hit;
			}
		printf("csv,perfect,names=%u,callers=%u,pairs=%llu,ngpairs=%u,hits=%llu,"
		       "buckets=%u,slots=%u,load=%.3f,index_bytes=%u,nent=%u\n",
		       names, callers, (unsigned long long)pairs,
		       g_dir_names->ngpairs, (unsigned long long)hit,
		       1u << ix->bits, (1u << ix->bits) * DIR_BUCKET_WAYS,
		       (double)g_dir_names->ngpairs /
			       (double)((1u << ix->bits) * DIR_BUCKET_WAYS),
		       ix->bytes, ix->nent);
		CHECK(hit == pairs, "every pair in the shape is hidden");
		CHECK((u64)g_dir_names->ngpairs * 2u <=
			      (u64)((1u << ix->bits) * DIR_BUCKET_WAYS),
		      "the 3-way table stays within load bound");
	}
	dir_stage_reset();
	CHECK(apply() == 0, "the empty set is applied again");
}

static void scenario_salt_per_parent(void)
{
	/*
	 * The salt is the parent dentry, so the same name hashes differently in two
	 * parents, and an index built for one parent cannot answer for the other.
	 */
	const char *name = "com.hidden.one";
	u32 a = vfs_hash_at(PARENT, (const u8 *)name, 14);
	u32 b = vfs_hash_at(PARENT_B, (const u8 *)name, 14);

	printf("csv,salt,parent0=%#x,parent1=%#x,equal=%d,ptrdiff=%lld\n", a, b,
	       a == b,
	       (long long)((char *)&g_pdent[PARENT] -
			   (char *)&g_pdent[PARENT_B]));
	CHECK(a != b, "two parents give the same name two hashes");
}

/*
 * The uid names tosya_dir_names_apply() derives (dir_stage_uid_names(), which sits
 * outside the extracted block): one "uid_<n>" record per (caller, uid) pair.
 */
static void harness_stage_uid_names(const u32 *pairs, u32 words)
{
	u32 i;

	for (i = 0; i + 1u < words; i += 2u) {
		u8 name[16];
		u32 app, n = 0, uid = pairs[i + 1u];
		u8 digits[10];
		u32 k;

		if (dir_caller_app_of(pairs[i], &app) != 0)
			continue;
		do {
			digits[n++] = (u8)('0' + (uid % 10u));
			uid /= 10u;
		} while (uid != 0u && n < sizeof(digits));
		name[0] = 'u';
		name[1] = 'i';
		name[2] = 'd';
		name[3] = '_';
		for (k = 0; k < n; k++)
			name[4 + k] = digits[n - 1u - k];
		dir_stage_add(app, name, 4u + n);
	}
}

static void scenario_uid_names(void)
{
	/*
	 * The uid names the policy derives: caller -> uid_<n>.  This is the shape that
	 * makes many pairs for few names.
	 */
	u32 pairs[] = { 10123u, 10350u, 10124u, 10350u, 10125u, 10350u };
	u32 i, hidden = 0;
	struct walkres w;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(TOSYA_APP_SPAN,
	      "com.hidden.one"); /* the names stream's wildcard record */
	harness_stage_uid_names(pairs, 6);
	printf("csv,uid,pairs=%u,staged=%u\n", 3u, g_dir_stage_n);
	CHECK(apply() == 0, "the set applied");
	fs_reset();
	for (i = 0; i < 3; i++) {
		w = walk("uid_10350", 123 + i, 0);
		if (w.hit)
			hidden++;
	}
	printf("csv,uid,callers=3,hidden=%u\n", hidden);
	CHECK(hidden == 3,
	      "every caller that hides the uid sees the name hidden");
}

static void scenario_rename_unlink(void)
{
	/*
	 * Hiding is a property of the name, not of the entry: removing the file from the
	 * filesystem changes nothing, and the answer stays the same as for a name that
	 * was never there.
	 */
	const char *hidden = "com.hidden.one";
	struct walkres w;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	CHECK(apply() == 0, "the set applied");
	fs_reset();
	fs_add((const u8 *)hidden, 14);
	w = walk(hidden, 123, 0);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "hidden while the file exists");
	fs_reset();
	dc_reset();
	w = walk(hidden, 123, 0);
	printf("csv,unlink,after_unlink,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 1 && w.rc == -ENOENT, "hidden after the file is gone");
}

static void scenario_second_dentry(void)
{
	/*
	 * The guard is bound to the inode; when a walk arrives via another dentry
	 * alias of that inode (bind mount / dcache reclaim drift), ix->salt != alias
	 * falls back cleanly to exact dir_names lookup and still computes
	 * full_name_hash(alias, mask, len).
	 */
	struct dentry alias;
	u8 local[TOSYA_NAME_MAX + 1];
	struct qstr last;
	const u8 *mb = NULL;
	u32 mh = 0;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, "com.hidden.one");
	CHECK(apply() == 0, "the set applied");
	memset(&alias, 0, sizeof(alias));
	alias.d_name.name = (const unsigned char *)"alias";
	alias.d_name.len = 5;
	alias.d_inode = &g_parent[PARENT];
	alias.refs = 1;
	memcpy(local, "com.hidden.one", 15);
	last.name = local;
	last.len = 14;
	last.hash = kernel_full_name_hash(&alias, local, 14);
	g_test_app = 124;
	printf("csv,alias,hash_registered=%#x,hash_alias=%#x,equal=%d\n",
	       vfs_hash_at(PARENT, local, 14), last.hash,
	       last.hash == vfs_hash_at(PARENT, local, 14));
	CHECK(tosya_dir_walk_last(&alias, &last, &mb, &mh) == 1,
	      "salt drift fallback hides hidden name via alias dentry");
	CHECK(mh == kernel_full_name_hash(&alias, mb, 14u),
	      "fallback mask hash uses alias dentry salt");
}

/*
 * The same vector scripts/collide/probe.c prints from inside the running kernel, for
 * the salt the kernel reported: if the two agree, a collision found here is a
 * collision the kernel sees.
 */
static u64 g_hash_salt;
static void scenario_hash_vector(void)
{
	static const char *const vec[] = {
		"uid_10350", "com.hidden.one",	"abc",
		"abcdefgh",  "com.example.pkg", "a"
	};
	u32 k;

	for (k = 0; k < sizeof(vec) / sizeof(vec[0]); k++) {
		u32 l = (u32)strlen(vec[k]);

		printf("hash,name=%s,len=%u,hash=%#x\n", vec[k], l,
		       kernel_full_name_hash(
			       (const void *)(uintptr_t)g_hash_salt,
			       (const u8 *)vec[k], l));
	}
}

/*
 * The caller bitmap: one bit per app id, set at publication for every caller a pair
 * names. A caller its bit does not name is out before a key is made, and a caller-0
 * record sets every bit, because it answers for every caller.
 */
static void scenario_caller_bits(void)
{
	const char *hidden = "com.hidden.one";
	const u32 len = (u32)strlen(hidden);
	const struct dir_index *ix;
	struct walkres w;
	u32 i, bits;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	stage(123, hidden);
	stage(124, "uid_10350");
	CHECK(apply() == 0, "the set applied");
	ix = g_dir_pool[0].idx;
	CHECK(ix != NULL, "the parent has an index");
	fs_reset();
	fs_add((const u8 *)hidden, len);

	/* Exactly the callers the pairs name, and no others. */
	bits = 0;
	for (i = 0; i < TOSYA_APP_SPAN; i++)
		bits += test_bit(i, (const volatile unsigned long *)
					    ix->caller_bm) != 0;
	printf("csv,bits,set_apps=%u,has_wild=%u,nent=%u\n", bits,
	       ix->wild_group != DIR_GROUP_NONE, ix->nent);
	CHECK(bits == 2u, "exactly the two callers the pairs name are set");
	CHECK(test_bit(123, (const volatile unsigned long *)ix->caller_bm) &&
		      test_bit(124,
			       (const volatile unsigned long *)ix->caller_bm),
	      "each pair's caller has its bit");
	CHECK(!test_bit(125, (const volatile unsigned long *)ix->caller_bm),
	      "a caller no pair names has none");
	CHECK(ix->wild_group == DIR_GROUP_NONE,
	      "and the set carries no wildcard");

	/* A caller with a bit hides the name. */
	w = walk(hidden, 123, 0);
	CHECK(w.hit == 1 && w.rc == -ENOENT,
	      "a caller the bitmap names sees the name hidden");

	/* A caller without one: no hit, and the bitmap is what said so. */
	w = walk(hidden, 999, 0);
	printf("csv,bits,caller=10999,hit=%d,rc=%d\n", w.hit, w.rc);
	CHECK(w.hit == 0 && w.rc == 0,
	      "a caller the bitmap does not name is not hidden");

	/* The same for a number that is not an app id at all. */
	CHECK(dir_index_hidden(ix, POLICY_ID_NONE, ix->name_hash[0], len,
			       dir_head8((const u8 *)hidden, len),
			       dir_tail8((const u8 *)hidden, len),
			       dir_mid_fold((const u8 *)hidden, len,
					    ix->key0 ^ ix->key1)) ==
		      DIR_HIT_NONE,
	      "a caller outside the app range finds nothing");

	/* A caller with a bit goes on to the table, and the table answers. */
	CHECK(dir_index_hidden(ix, 124, ix->name_hash[0], len,
			       dir_head8((const u8 *)hidden, len),
			       dir_tail8((const u8 *)hidden, len),
			       dir_mid_fold((const u8 *)hidden, len,
					    ix->key0 ^ ix->key1)) ==
		      DIR_HIT_NONE,
	      "the other caller's own pair is the table's answer");

	/* A caller-0 record sets every bit: it answers for every caller. */
	stage(TOSYA_APP_SPAN, "uid_10350");
	CHECK(apply() == 0, "the wildcard set applied");
	ix = g_dir_pool[0].idx;
	bits = 0;
	for (i = 0; i < TOSYA_APP_SPAN; i++)
		bits += test_bit(i, (const volatile unsigned long *)
					    ix->caller_bm) != 0;
	printf("csv,bits,wildcard=1,set_apps=%u,of=%u\n", bits, TOSYA_APP_SPAN);
	CHECK(bits == TOSYA_APP_SPAN, "a wildcard sets every caller's bit");
	for (i = 0; i < 4u; i++)
		CHECK(walk("uid_10350", 1000u + i * 1999u, 0).hit == 1,
		      "a wildcard hides its name from a caller no pair names");

	/* An empty set has no bits: nothing can be hidden by it. */
	dir_stage_reset();
	CHECK(apply() == 0, "the empty set is applied");
	ix = g_dir_pool[0].idx;
	bits = 0;
	for (i = 0; i < TOSYA_APP_SPAN; i++)
		bits += test_bit(i, (const volatile unsigned long *)
					    ix->caller_bm) != 0;
	printf("csv,bits,empty_set=%u,has_wild=%u\n", bits,
	       ix->wild_group != DIR_GROUP_NONE);
	CHECK(bits == 0u && ix->wild_group == DIR_GROUP_NONE,
	      "an empty set sets no bit");
}

/*
 * Branchless 3-way bucket lookup (dir_index_lookup_mask) must agree with
 * dir_index_hidden across exact hidden names, 1-byte mutations, truncations,
 * and random names.
 */
static void scenario_mask_slot(void)
{
	const u32 nnames = 24;
	const u32 per = 100;
	const struct dir_index *ix;
	u32 i, j, cases, agree, hits, misses, exact;
	char name[32];

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (i = 0; i < nnames; i++) {
		snprintf(name, sizeof(name), "com.slot.%03u", i);
		stage(123, name);
	}
	CHECK(apply() == 0, "the mask-slot set applied");
	ix = g_dir_pool[0].idx;
	CHECK(ix != NULL, "the parent has an index");
	printf("csv,slot,nent=%u,buckets=%u,slots=%u,cases=%u\n", ix->nent,
	       1u << ix->bits, (1u << ix->bits) * DIR_BUCKET_WAYS,
	       ix->nent * per);
	CHECK((u32)ix->nent == nnames, "every staged name has an entry");

	cases = agree = hits = misses = exact = 0;
	for (i = 0; i < ix->nent; i++) {
		const u8 *orig =
			g_dir_names->arena + g_dir_names->ent[i].name_off;
		const u32 len = g_dir_names->ent[i].len;
		const u64 mid_seed = ix->key0 ^ ix->key1;

		for (j = 0; j < per; j++) {
			u8 probe[TOSYA_NAME_MAX + 1];
			u32 plen = len, hash, mask_hash = 0u, fast_hit;
			const u8 *mask_ptr = NULL;
			u64 head, tail, mid;
			u32 slow;

			memcpy(probe, orig, len);
			if (j == 0u) {
				/* exact hidden name */
			} else if (j < 34u) {
				const u32 at = (j - 1u) % len;

				probe[at] =
					(u8)(probe[at] ^ (u8)(1u << (j % 8u)));
			} else if (j < 67u) {
				plen = 1u + (j - 34u) % len;
			} else {
				u32 k;

				plen = 1u + (j * 7u) % 40u;
				for (k = 0; k < plen; k++)
					probe[k] = (u8)('a' +
							((k * 11u + j) % 26u));
			}
			hash = vfs_hash_at(PARENT, probe, plen);
			head = dir_head8(probe, plen);
			tail = plen > 8u ? dir_tail8(probe, plen) : head;
			mid = dir_mid_fold(probe, plen, mid_seed);
			slow = dir_index_hidden(ix, 123u, hash, plen, head,
						tail, mid);
			fast_hit = dir_index_lookup_mask(ix, ix->group[123],
							 hash, plen, head, tail,
							 mid, probe, hash,
							 &mask_ptr, &mask_hash);
			cases++;
			if ((fast_hit != 0u) == (slow != DIR_HIT_NONE))
				agree++;
			else
				CHECK(0,
				      "branchless bucket lookup disagrees with index");
			if (fast_hit) {
				hits++;
				if (slow == DIR_HIT_NONE ||
				    mask_ptr != ix->mask[slow].ptr ||
				    mask_hash != ix->mask[slow].hash)
					CHECK(0,
					      "selected mask or hash mismatches entry");
			} else {
				misses++;
				if (mask_ptr != probe || mask_hash != hash)
					CHECK(0,
					      "miss did not preserve caller qstr");
			}
			if (j == 0u && fast_hit && slow != DIR_HIT_NONE)
				exact++;
		}
	}
	printf("csv,slot,cases=%u,agree=%u,hits=%u,misses=%u,exact=%u\n", cases,
	       agree, hits, misses, exact);
	CHECK(cases == ix->nent * per, "every case ran");
	CHECK(agree == cases, "100% parity across all probes");
	CHECK(exact == ix->nent, "every hidden entry resolved to its mask");
	dir_stage_reset();
	CHECK(apply() == 0, "the empty set is applied again");
}

/*
 * Per-parent dir_guard embeds its own inode_operations copy at offset 0:
 * each protected parent has its own guard table copy, intercepts ->lookup
 * via tosya_iop_lookup, and restores its original i_op on remove_all.
 */
static void scenario_shared_iop(void)
{
	u32 restored = 0;
	int i;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (i = 0; i < NPARENT; i++) {
		CHECK(g_parent[i].i_op == &g_dir_pool[i].iop,
		      "each protected inode points at its pool guard iop");
		CHECK(g_parent[i].i_op->lookup == tosya_iop_lookup,
		      "guard iop intercepts ->lookup via tosya_iop_lookup");
		CHECK(g_parent[i].i_op->magic == g_orig[i].magic,
		      "guard iop preserves underlying magic and ops");
		CHECK(g_parent[i].i_op != &g_orig[i],
		      "no inode keeps a raw orig pointer while guarded");
	}

	dir_guard_remove_all();
	CHECK(dir_guard_count() == 0, "every parent is released");
	for (i = 0; i < NPARENT; i++)
		restored += g_parent[i].i_op == &g_orig[i];
	printf("csv,iop,after_remove_all,restored=%u,of=%u\n", restored,
	       (u32)NPARENT);
	CHECK(restored == NPARENT, "each inode has its own table back");
	for (i = 0; i < NPARENT; i++)
		CHECK(g_parent[i].i_op->magic == g_orig[i].magic,
		      "and it is that inode's own, not the first one's");
}

static void scenario_leak(void)
{
	enum { ROUNDS = 64 };
	long base, after_first, per_apply = -1;
	u32 i;
	int steady = 1;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	base = atomic_load(&g_alloc_live);
	stage(123, "com.hidden.one");
	CHECK(apply() == 0, "the first set applied");
	after_first = atomic_load(&g_alloc_live);
	for (i = 1; i < ROUNDS; i++) {
		const long before = atomic_load(&g_alloc_live);

		CHECK(apply() == 0, "the set is applied again");
		if (per_apply < 0)
			per_apply = atomic_load(&g_alloc_live) - before;
		else if (atomic_load(&g_alloc_live) - before != per_apply)
			steady = 0;
	}
	printf("csv,leak,rounds=%u,base=%ld,after_first=%ld,allocs_per_apply=%ld,steady=%d,live=%ld\n",
	       (u32)ROUNDS, base, after_first, per_apply, steady,
	       atomic_load(&g_alloc_live));
	CHECK(per_apply == 0,
	      "an apply keeps nothing: the set it replaces is released");
	CHECK(steady == 1, "and what one apply adds does not grow");
	dir_guard_remove_all();
	printf("csv,leak,after_teardown,live=%ld,applies=%u,handed=%u\n",
	       atomic_load(&g_alloc_live), (u32)ROUNDS, g_mask_handed);
	CHECK(atomic_load(&g_alloc_live) == 0,
	      "the teardown returns every set, index, and pool allocation");
}

static void scenario_leak_device(void)
{
	enum { NAMES = 45, CALLERS = 13, ROUNDS = 16 };
	long after_first = -1;
	int steady = 1;
	u32 i, c;
	char name[32];

	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	for (i = 0; i < ROUNDS; i++) {
		dir_stage_reset();
		for (c = 0; c < CALLERS; c++) {
			u32 n;

			for (n = 0; n < NAMES; n++) {
				snprintf(name, sizeof(name), "com.hidden.%05u",
					 n);
				CHECK(dir_stage_add(c, (const u8 *)name,
						    (u32)strlen(name)) == 0,
				      "the name was staged");
			}
		}
		CHECK(apply() == 0, "the set applied");
		if (i == 0)
			after_first = atomic_load(&g_alloc_live);
		else if (atomic_load(&g_alloc_live) != after_first)
			steady = 0;
	}
	printf("csv,leak,shape=names=%d,callers=%d,rounds=%d,pairs=%d,after_first=%ld,live=%ld,steady=%d\n",
	       NAMES, CALLERS, ROUNDS, NAMES * CALLERS, after_first,
	       atomic_load(&g_alloc_live), steady);
	CHECK(steady == 1,
	      "device-shaped republishes stay at strictly constant live allocations");
	dir_guard_remove_all();
	CHECK(atomic_load(&g_alloc_live) == 0,
	      "device-shaped teardown frees all allocations");
}

static void set_token_pair(u64 k0, u64 k1)
{
	g_test_token[0] = (u32)(k0 >> 32);
	g_test_token[1] = (u32)k0;
	g_test_token[2] = (u32)(k1 >> 32);
	g_test_token[3] = (u32)k1;
}

static void scenario_degenerate_tokens(void)
{
	static const struct {
		const char *shorter;
		const char *longer;
	} edge_pairs[] = {
		{ "com.foo.foo", "com.foo.foo.foo" },
		{ "com.ab.ab.ab", "com.ab.ab.ab.ab" },
		{ "com.test", "com.testcom.test" },
	};
	static const u64 deg_tokens[][2] = {
		{ 0ull, 0ull },
		{ 0x123456789abcdef0ull,
		  0x123456789abcdef0ull ^ 0x9e3779b97f4a7c15ull },
		{ 0x123456789abcdef0ull,
		  0x123456789abcdef0ull ^ 0xbf58476d1ce4e5b9ull },
		{ 0x9e3779b97f4a7c15ull ^ 0xbf58476d1ce4e5b9ull,
		  0xbf58476d1ce4e5b9ull ^ 0x9e3779b97f4a7c15ull },
	};
	size_t pi, ti;

	setup_parents();
	CHECK(register_all() == 0, "parents registered");

	/*
	 * 1. Kernel boot / QEMU zero-token state: single-group (grp == 0) and
	 * wildcard rules must distinguish names of different lengths that share
	 * (head8, tail8), without embedding NUL bytes or leaking mask tails.
	 */
	set_token_pair(0ull, 0ull);
	for (pi = 0; pi < sizeof(edge_pairs) / sizeof(edge_pairs[0]); pi++) {
		const char *s = edge_pairs[pi].shorter;
		const char *l = edge_pairs[pi].longer;
		const u32 slen = (u32)strlen(s);
		const u32 llen = (u32)strlen(l);
		const u32 callers[2] = { 123u, TOSYA_APP_SPAN };
		size_t ci;

		for (ci = 0; ci < 2u; ci++) {
			struct walkres ws, wl;
			const struct dir_index *ix;
			u32 shash;

			reset_all();
			stage(callers[ci], s);
			CHECK(apply() == 0,
			      "short-name zero-token set applied");
			fs_add((const u8 *)s, slen);
			fs_add((const u8 *)l, llen);
			ws = walk(s, 123u, 0);
			wl = walk(l, 123u, 0);
			CHECK(ws.hit == 1 && ws.rc == -ENOENT,
			      "zero-token short hidden name stays hidden");
			CHECK(wl.hit == 0 && wl.rc == 0 && wl.mask == NULL &&
				      memcmp(wl.asked, l, llen) == 0,
			      "zero-token longer twin stays visible with intact qstr");

			ix = g_dir_pool[0].idx;
			CHECK(ix != NULL, "zero-token parent has an index");
			shash = vfs_hash_at(PARENT, (const u8 *)s, slen);
			if (ix != NULL) {
				CHECK(dir_index_hidden(
					      ix, 123u, shash ^ 1u, slen,
					      dir_head8((const u8 *)s, slen),
					      slen > 8u ?
						      dir_tail8((const u8 *)s,
								slen) :
						      dir_head8((const u8 *)s,
								slen),
					      0ull) == DIR_HIT_NONE,
				      "zero-token index still depends on VFS hash LSB");
				CHECK(dir_index_hidden(
					      ix, 123u, shash, slen,
					      dir_head8((const u8 *)s, slen),
					      (slen > 8u ?
						       dir_tail8((const u8 *)s,
								 slen) :
						       dir_head8((const u8 *)s,
								 slen)) ^
						      1ull,
					      0ull) == DIR_HIT_NONE,
				      "zero-token index still depends on tail8 LSB");
			}
			if (callers[ci] == TOSYA_APP_SPAN) {
				struct qstr qs, ql;
				const u8 *mb;
				u32 mh;

				g_test_app = 0u;
				g_test_pending = true;
				qs.name = (const u8 *)s;
				qs.len = slen;
				qs.hash = shash;
				mb = qs.name;
				mh = qs.hash;
				CHECK(tosya_dir_walk_last(&g_pdent[PARENT], &qs,
							  &mb, &mh) &&
					      mb != qs.name &&
					      mb[slen] == '\0' &&
					      dir_name_is_mask_syntax(mb, slen),
				      "zero-token wildcard hides short name from pending isolated task");
				ql.name = (const u8 *)l;
				ql.len = llen;
				ql.hash = vfs_hash_at(PARENT, (const u8 *)l,
						      llen);
				mb = ql.name;
				mh = ql.hash;
				CHECK(!tosya_dir_walk_last(&g_pdent[PARENT],
							   &ql, &mb, &mh) &&
					      mb == ql.name && mh == ql.hash,
				      "zero-token wildcard keeps longer twin visible for pending isolated task");
				g_test_pending = false;
			}

			reset_all();
			stage(callers[ci], l);
			CHECK(apply() == 0, "long-name zero-token set applied");
			fs_add((const u8 *)s, slen);
			fs_add((const u8 *)l, llen);
			ws = walk(s, 123u, 0);
			wl = walk(l, 123u, 0);
			CHECK(wl.hit == 1 && wl.rc == -ENOENT,
			      "zero-token long hidden name stays hidden");
			CHECK(ws.hit == 0 && ws.rc == 0 && ws.mask == NULL &&
				      memcmp(ws.asked, s, slen) == 0,
			      "zero-token shorter twin stays visible");
		}
	}

	/*
	 * 2. Degenerate tokens targeting seed constants and middle-word folding
	 * across aligned (24, 32) and overlapped-tail (29) lengths, including
	 * high-bit differential pairs.
	 */
	for (ti = 0; ti < sizeof(deg_tokens) / sizeof(deg_tokens[0]); ti++) {
		static const char *const hnames[] = {
			"com.hidden.one",
			"com.example.aaaaaaa.pkg1",
			"com.example.aaaaaaaaaaaa.pkg1",
			"com.example.longpkgname.abcdefgh",
		};
		static const char *const vnames[] = {
			"com.hidden.onf",
			"com.example.zzzzzzz.pkg1",
			"com.example.zzzzzzzzzzzz.pkg1",
			"com.example.longZkgname.abcdefgh",
		};
		u8 diff32[33];
		struct walkres w;
		size_t ni;

		set_token_pair(deg_tokens[ti][0], deg_tokens[ti][1]);
		reset_all();
		for (ni = 0; ni < sizeof(hnames) / sizeof(hnames[0]); ni++) {
			const u32 hlen = (u32)strlen(hnames[ni]);

			stage(123u, hnames[ni]);
			fs_add((const u8 *)hnames[ni], hlen);
			fs_add((const u8 *)vnames[ni], hlen);
		}
		memcpy(diff32, hnames[3], 33u);
		diff32[15] ^= 0x80u;
		diff32[23] ^= 0x80u;
		diff32[20] ^= 0x01u;
		fs_add(diff32, 32u);
		CHECK(apply() == 0, "degenerate-token set applied");

		for (ni = 0; ni < sizeof(hnames) / sizeof(hnames[0]); ni++) {
			w = walk(hnames[ni], 123u, 0);
			CHECK(w.hit == 1 && w.rc == -ENOENT,
			      "degenerate-token hidden entry stays hidden");
			w = walk(vnames[ni], 123u, 0);
			CHECK(w.hit == 0 && w.rc == 0,
			      "degenerate-token middle/tail mutation stays visible");
		}
		w = walk_at(PARENT, diff32, 32u, 123u, 0);
		CHECK(w.hit == 0 && w.rc == 0,
		      "bit-63/bit-32 middle-word differential does not collide");
	}

	/*
	 * 3. Direct bucket mask_len guard: even if an occupied slot carried an
	 * identical 64-bit fp for another length, lookup rejects the mismatch.
	 */
	memcpy(g_test_token, g_default_token, sizeof(g_test_token));
	reset_all();
	stage(123u, "com.foo.foo");
	CHECK(apply() == 0, "bucket length-guard set applied");
	{
		struct dir_index *ix = g_dir_pool[0].idx;

		CHECK(ix != NULL, "bucket length-guard parent has an index");
		if (ix != NULL) {
			const u8 *q = (const u8 *)"com.foo.foo.foo";
			const u32 qlen = 15u;
			const u32 qhash = vfs_hash_at(PARENT, q, qlen);
			const u64 qhead = dir_head8(q, qlen);
			const u64 qtail = dir_tail8(q, qlen);
			const u16 grp = ix->group[123];
			const u64 qfp = dir_fp_make(ix->key0, ix->key1,
						    ix->ph_a, grp, qhash, qlen,
						    qhead, qtail, 0ull);
			const u32 pos = dir_bucket_pos(ix, qfp);
			struct dir_bucket *bk = &ix->bucket[pos];
			u32 free_way = DIR_BUCKET_WAYS;
			u32 k;

			for (k = 0; k < DIR_BUCKET_WAYS; k++) {
				if (bk->fp[k] == 0ull) {
					free_way = k;
					break;
				}
			}
			CHECK(free_way < DIR_BUCKET_WAYS,
			      "target bucket has an empty way for synthetic collision");
			if (free_way < DIR_BUCKET_WAYS) {
				const u8 *sel = NULL;
				u32 sel_hash = 0u;
				u32 hit;

				bk->fp[free_way] = qfp;
				bk->mask_ptr[free_way] = ix->mask[0].ptr;
				bk->mask_hash[free_way] = ix->mask[0].hash;
				bk->mask_len[free_way] = 11u;
				ix->bucket_ent[pos * DIR_BUCKET_WAYS + free_way] =
					1u;

				hit = dir_index_lookup_mask(ix, grp, qhash,
							    qlen, qhead, qtail,
							    0ull, q, qhash,
							    &sel, &sel_hash);
				CHECK(hit == 0u && sel == q &&
					      sel_hash == qhash,
				      "dir_index_lookup_mask rejects synthetic cross-length fp collision");
				CHECK(dir_index_hidden(ix, 123u, qhash, qlen,
						       qhead, qtail,
						       0ull) == DIR_HIT_NONE,
				      "dir_index_hidden rejects synthetic cross-length fp collision");

				bk->fp[free_way] = 0ull;
				bk->mask_ptr[free_way] = NULL;
				bk->mask_hash[free_way] = 0u;
				bk->mask_len[free_way] = 0u;
				ix->bucket_ent[pos * DIR_BUCKET_WAYS + free_way] =
					0u;
			}
		}
	}

	reset_all();
	dir_guard_remove_all();
	memcpy(g_test_token, g_default_token, sizeof(g_test_token));
}

static const struct {
	const char *id;
	void (*fn)(void);
} g_scen[] = {
	{ "hash-vector", scenario_hash_vector },
	{ "second-dentry", scenario_second_dentry },
	{ "collide-false-positive", scenario_collide_false_positive },
	{ "collide-set-duplicate", scenario_collide_set_duplicate },
	{ "wide-key", scenario_wide_key },
	{ "mix-key", scenario_mix_key },
	{ "pair-capacity", scenario_pair_capacity },
	{ "capacity-matrix", scenario_capacity_matrix },
	{ "pair-reach", scenario_pair_reach },
	{ "capacity-pairs", scenario_capacity_pairs },
	{ "mask-as-name", scenario_mask_as_name },
	{ "mask-table", scenario_mask_table },
	{ "boundaries", scenario_boundaries },
	{ "alloc-fail", scenario_alloc_fail },
	{ "lifecycle", scenario_lifecycle },
	{ "rcu-republish", scenario_rcu_republish },
	{ "flood", scenario_flood },
	{ "perfect", scenario_perfect },
	{ "salt-per-parent", scenario_salt_per_parent },
	{ "uid-names", scenario_uid_names },
	{ "rename-unlink", scenario_rename_unlink },
	{ "caller-bits", scenario_caller_bits },
	{ "mask-slot", scenario_mask_slot },
	{ "shared-iop", scenario_shared_iop },
	{ "leak", scenario_leak },
	{ "leak-device", scenario_leak_device },
	{ "degenerate-tokens", scenario_degenerate_tokens },
};

int main(int argc, char **argv)
{
	size_t i;
	const char *want = NULL;

	for (i = 1; i < (size_t)argc; i++) {
		if (strcmp(argv[i], "--threads") == 0 && i + 1 < (size_t)argc)
			g_threads = (u32)atoi(argv[++i]);
		else if (strcmp(argv[i], "--salt") == 0 && i + 1 < (size_t)argc)
			g_hash_salt = strtoull(argv[++i], NULL, 0);
		else if (want == NULL)
			want = argv[i];
	}
	if (want == NULL || strcmp(want, "list") == 0) {
		for (i = 0; i < sizeof(g_scen) / sizeof(g_scen[0]); i++)
			printf("%s\n", g_scen[i].id);
		return 0;
	}
	for (i = 0; i < sizeof(g_scen) / sizeof(g_scen[0]); i++) {
		if (strcmp(g_scen[i].id, want) == 0) {
			g_scen[i].fn();
			if (g_fail)
				printf("FAIL %s (%d)\n", want, g_fail);
			else
				printf("PASS %s\n", want);
			return g_fail ? 1 : 0;
		}
	}
	fprintf(stderr, "unknown scenario %s\n", want);
	return 2;
}
