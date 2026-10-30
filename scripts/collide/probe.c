// SPDX-License-Identifier: GPL-2.0
/*
 * collide/probe.c - what the running kernel computes for a name, and a colliding
 * pair it can be made to hide.
 *
 * This is test code, not part of the module: it is loaded by the qemu init after
 * the parent directory exists and before the names stream is pushed.  It
 *
 *   1. resolves the protected parent and prints its dentry address -- the salt
 *      fs/namei.c hash_name() hands to full_name_hash();
 *   2. prints full_name_hash(dentry, name, len) for a fixed vector of names, so
 *      the host harness's implementation can be checked against the kernel's;
 *   3. finds two names of the same length with the same hash (a birthday search,
 *      ~2^16-2^20 evaluations), writes them to /collide.txt, and prints them.
 *
 * The init then pushes the first one as a hidden name, creates a real directory
 * with both names' bytes in the same parent, and asks for them as a tagged
 * caller.  The colliding second name must stay visible: the fast path compares
 * head8 and tail8 as well, and 128 fixed bits are not collided by this search.
 * The first name must answer ENOENT even though its directory exists.
 *
 * Parameters: parent (default /sys/fs/cgroup/apps), len (default 10), count
 * (default 1<<20).
 */
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/uaccess.h>
#include <linux/version.h>

static char *parent = "/sys/fs/cgroup/apps";
module_param(parent, charp, 0444);
static unsigned int len = 10;
module_param(len, uint, 0444);
static unsigned int count = 1u << 20;
module_param(count, uint, 0444);

#define OUT_PATH "/collide.txt"
#define OUT_MAX 1024

static char g_out[OUT_MAX];
static unsigned int g_out_n;

static void out(const char *fmt, ...)
{
	va_list args;
	int n;

	if (g_out_n >= OUT_MAX)
		return;
	va_start(args, fmt);
	n = vsnprintf(g_out + g_out_n, OUT_MAX - g_out_n, fmt, args);
	va_end(args);
	if (n > 0)
		g_out_n += (unsigned int)n;
}

static unsigned int pow36(unsigned int i)
{
	unsigned int v = 1;

	while (i-- > 0)
		v *= 36u;
	return v;
}

/* A candidate name: 'a' then the index in base 36, left padded with 'a'. */
static void make_name(u8 *buf, unsigned int idx)
{
	static const char digits[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	unsigned int i;

	buf[0] = 'a';
	for (i = 0; i < len - 1u; i++)
		buf[len - 1u - i] = (u8)digits[(idx / pow36(i)) % 36u];
}

struct slot {
	u32 idx_plus1;
	u32 hash;
};

static struct slot *g_tab;
static unsigned int g_tab_bits;

static int probe_init(void)
{
	struct path p;
	const struct dentry *salt;
	u8 a[64], b[64];
	u32 found_a = 0, found_b = 0;
	u32 i, j;
	int rc;

	if (len < 5 || len > 40)
		return -EINVAL;
	rc = kern_path(parent, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &p);
	if (rc != 0) {
		pr_err("collide: %s: %d\n", parent, rc);
		return rc;
	}
	salt = p.dentry;
	pr_info("collide: parent=%s dentry=%px salt=%#llx\n", parent, salt,
		(unsigned long long)(uintptr_t)salt);

	/* The vector the host harness recomputes. */
	{
		static const char *const vec[] = {
			"uid_10350", "com.hidden.one",	"abc",
			"abcdefgh",  "com.example.pkg", "a"
		};
		u32 k;

		for (k = 0; k < ARRAY_SIZE(vec); k++) {
			u32 l = (u32)strlen(vec[k]);

			pr_info("collide: hash name=%s len=%u hash=%#x\n",
				vec[k], l, full_name_hash(salt, vec[k], l));
		}
	}

	/* The birthday search: two names of this length, one hash. */
	g_tab_bits = 0;
	while ((1u << g_tab_bits) < count * 2u && g_tab_bits < 24)
		g_tab_bits++;
	g_tab = kvzalloc((size_t)(1u << g_tab_bits) * sizeof(*g_tab),
			 GFP_KERNEL);
	if (g_tab == NULL) {
		path_put(&p);
		return -ENOMEM;
	}
	for (i = 0; i < count && found_a == 0; i++) {
		u32 h, pos, probe;

		make_name(a, i);
		h = full_name_hash(salt, (const char *)a, len);
		pos = h & ((1u << g_tab_bits) - 1u);
		for (probe = 0; probe < (1u << g_tab_bits); probe++) {
			struct slot *s = &g_tab[pos];

			if (s->idx_plus1 == 0u) {
				s->idx_plus1 = i + 1u;
				s->hash = h;
				break;
			}
			if (s->hash == h) {
				make_name(b, s->idx_plus1 - 1u);
				if (memcmp(a, b, len) != 0) {
					found_a = i;
					found_b = s->idx_plus1 - 1u;
					break;
				}
			}
			pos = (pos + 1u) & ((1u << g_tab_bits) - 1u);
		}
	}
	if (found_a == 0) {
		pr_err("collide: no pair in %u names\n", count);
		kvfree(g_tab);
		path_put(&p);
		return -ENOENT;
	}
	make_name(a, found_a);
	make_name(b, found_b);
	pr_info("collide: pair hidden=%.*s candidate=%.*s len=%u hash=%#x tries=%u\n",
		(int)len, a, (int)len, b, len,
		full_name_hash(salt, (const char *)a, len), found_a + 1u);
	pr_info("collide: pair_equal=%d\n",
		full_name_hash(salt, (const char *)a, len) ==
			full_name_hash(salt, (const char *)b, len));

	out("hidden=%.*s\n", (int)len, a);
	out("candidate=%.*s\n", (int)len, b);
	out("len=%u\n", len);
	out("hash=%#x\n", full_name_hash(salt, (const char *)a, len));
	out("salt=%#llx\n", (unsigned long long)(uintptr_t)salt);
	{
		struct file *f =
			filp_open(OUT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);

		if (!IS_ERR(f)) {
			(void)kernel_write(f, g_out, g_out_n, &f->f_pos);
			filp_close(f, NULL);
		} else {
			pr_err("collide: %s: %ld\n", OUT_PATH, PTR_ERR(f));
		}
	}
	kvfree(g_tab);
	g_tab = NULL;
	path_put(&p);
	(void)j;
	return 0;
}

static void probe_exit(void)
{
}

module_init(probe_init);
module_exit(probe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("tosya review: full_name_hash vector and a colliding pair");
