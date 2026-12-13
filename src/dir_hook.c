// SPDX-License-Identifier: GPL-2.0
/*
 * dir_hook.c - kernel path registration, user directory scanning, and
 * netlink/policy integration for hidden package data directories.
 *
 * The directory guard is split across four units:
 *   dir_mask.c   name hashing, synthetic mask generation, and mask pool
 *   dir_index.c  per-parent two-level perfect hash index
 *   dir_guard.c  VFS i_op guards, tosya_lookup(), fast-walk masking, staging
 *   dir_hook.c   path registration, /data/user* scanning, and public API
 *
 * The lookup_fast() callsite BL hook asks tosya_dir_walk_last() before the
 * dcache is consulted; hidden names are masked to synthetic bytes and hashes
 * so hidden and absent names follow the same path.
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
#include "dir_internal.h"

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
