/* SPDX-License-Identifier: GPL-2.0 */
// tosya: kernel-side uid existence guard (userspace-resolved policy).
#ifndef TOSYA_H
#define TOSYA_H

#include <linux/jump_label.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/uidgid.h>

// The bytes a token in memory is made of: everything a package name may hold, and nothing else.
static inline bool tosya_name_char(u8 c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '_' || c == '.';
}

/*
 * Android package name validation (FrameworkParsingPackageUtils.validateName):
 * each '.'-delimited segment starts with a letter; digits and '_' follow.
 */
static inline bool tosya_package_name_ok(const u8 *name, u32 len)
{
	bool front = true;
	u32 i;

	if (len == 0)
		return false;
	for (i = 0; i < len; i++) {
		u8 c = name[i];

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			front = false;
			continue;
		}
		if (!front && ((c >= '0' && c <= '9') || c == '_'))
			continue;
		if (c == '.') {
			front = true;
			continue;
		}
		return false;
	}
	return true;
}

#define POLICY_MAX_PAIRS 65536

/*
 * Two-table UID hiding layout: target slots mirror the kernel's uidhash lines
 * (POLICY_WAY slots per 64-byte line, probing up to POLICY_PROBE_MAX lines)
 * with interned caller bitmasks; callers are indexed densely by app id.
 */
#define POLICY_WAY 8
#define POLICY_PROBE_MAX 4
#define POLICY_CLINE_WAY 8
#define POLICY_MIN_LINES 16
#define POLICY_MAX_LINES 32768
#define POLICY_MAX_CALLERS 4096
/*
 * High bit OR'd into a hidden UID inside find_user(): bit 30 sits above
 * 2 * UIDHASH_BITS for every Linux UIDHASH_BITS (<= 15), so
 * __uidhashfn(uid | POLICY_UID_MASK_BIT) == __uidhashfn(uid) without a
 * replacement pool or runtime uidhash probing, while never matching a real UID
 * or INVALID_UID (-1).
 */
#define POLICY_UID_MASK_BIT (1u << 30)
#define POLICY_ID_NONE 0xffffffffu
#define POLICY_APP_ID_MIN 10000u
#define POLICY_APP_ID_SPAN 10000u
#define POLICY_WILD_FLAG (1u << 15)

struct uid_pair { // 8 bytes; POLICY_WAY fill one cache line
	u32 target;
	u16 flags; // POLICY_WILD_FLAG
	u16 mask_id; // index into interned caller mask pool; 0 = empty
};

int policy_apply(const u32 *pairs, u32 npairs);

/* Diagnostics jump label; patched to NOP when disabled. */
extern struct static_key_false tosya_debug_key;
#define TOSYA_DEBUG_ON() static_branch_unlikely(&tosya_debug_key)
void tosya_debug_init(bool on);

u32 policy_lookup_as(uid_t caller, uid_t target);

/*
 * Birth identity tag in free high bits of thread_info.flags:
 *   bits 40..53: app_id + 1 (0 = untagged)
 *   bit 55:      pending isolated child awaiting first APK/lib open
 * Written once at credential birth and inherited across fork.
 */
#define TOSYA_TAG_SHIFT 40
#define TOSYA_TAG_MASK 0x3fffUL
#define TOSYA_APP_MIN POLICY_APP_ID_MIN
#define TOSYA_APP_SPAN POLICY_APP_ID_SPAN
// Per-user app domains: 10000..19999 app, 20000..29999 sandbox, 30000..39999 pcc.
#define TOSYA_DOMAIN_END 40000u
#define TOSYA_ISOLATED_START 90000u
#define TOSYA_TAG_PENDING (1UL << 55)

// Max tracked APK and extracted native-library shadow records.
#define TOSYA_APK_MAX 65536

#define TOSYA_DIR_MAX 1024u
#define TOSYA_HIDDEN_MAX 8192u
#define TOSYA_NAME_MAX 255u
int tosya_dir_init(void);
void tosya_dir_exit(void);
void tosya_dir_refresh(void);
void tosya_dir_names_reset(void);
int tosya_dir_name_add(u32 op, u32 caller, const u8 *name, u32 len);
int tosya_dir_names_apply(void);
int tosya_dir_names_reapply(void);
void tosya_token_get(u32 out[4]);
struct qstr;
void tosya_dir_uid_pairs(const u32 *pairs, u32 words);
struct dentry;
/* Look up (parent, last) in the per-parent perfect table; sets mask_bytes/mask_hash on hit. */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash);
u32 tosya_dir_name_count(void);
u32 tosya_dir_guard_count(void);

struct inode;
u32 tosya_encode_dev(dev_t s_dev);

bool tosya_apk_shadow_apply(struct inode *inode);
void tosya_apk_shadow_reclaim(struct inode *inode);
void tosya_apk_shadow_sweep(void);
int tosya_apk_stream(u32 op, u32 uid, u32 dev, u64 ino, const char *path,
		     u32 bytes);
u32 tosya_apk_stream_finish(void);

void tosya_tag_name(u32 app);
void tosya_tag_close(void);
bool tosya_tag_pending(void);

struct pt_regs;

#include <linux/rcupdate.h>

/* First member of struct policy so the inlined fast path reads both from g_pol. */
struct policy_hot {
	const u16 *cid;
	u32 wild;
};

struct policy;

extern struct policy *g_pol __rcu;

/* Requires an RCU-pinned policy snapshot; cid must be read from that same snapshot. */
u32 policy_lookup_slow(uid_t target, const struct policy_hot *hot, u32 cid);
void policy_tagless_note(void);

static __always_inline u32 policy_cid_hot(const struct policy_hot *hot, u32 app)
{
	const u32 id = (app < TOSYA_APP_SPAN) ? hot->cid[app] : 0xffffu;

	return (id != 0xffffu) ? id : POLICY_ID_NONE;
}

static __always_inline u32 tosya_tag_app(void)
{
	return (u32)((task_thread_info(current)->flags >> TOSYA_TAG_SHIFT) &
		     TOSYA_TAG_MASK);
}

/* Fast-path UID hiding check; callers with rules continue in policy_lookup_slow(). */
static __always_inline u32 policy_query(uid_t target)
{
	const u32 tag_app = tosya_tag_app();
	const u32 app =
		tag_app -
		1u; // the tag carries the app id + 1; the tables are indexed by the id
	struct policy_hot *hot;
	u32 cid;

	if (unlikely(tag_app == 0)) {
		policy_tagless_note();
		return 0;
	}
	if ((u32)target % 100000u == app)
		return 0;
	rcu_read_lock();
	// struct policy_hot is the first member of the snapshot, so this is the same object.
	hot = (struct policy_hot *)rcu_dereference(g_pol);
	cid = policy_cid_hot(hot, app);
	if (likely(cid == POLICY_ID_NONE && !hot->wild)) {
		rcu_read_unlock();
		return 0;
	}
	cid = policy_lookup_slow(target, hot, cid);
	rcu_read_unlock();
	return cid;
}

void tosya_status_add_flags(unsigned int flags);
void tosya_status_set_hooks_expected(unsigned int native, unsigned int compat);
void tosya_status_add_hooks(unsigned int native, unsigned int compat);
void tosya_status_add_hooks_expected(unsigned int native, unsigned int compat);

// The first bytes of a symbol about to be copied, when the debug key is on.
void tosya_debug_dump(const char *name, unsigned long addr, unsigned long size);

static __always_inline u64 tosya_select(u64 when_true, u64 when_false,
					u32 nonzero)
{
#if defined(__aarch64__)
	u64 out;

	asm("cmp\t%w3, #0\n\tcsel\t%0, %1, %2, ne"
	    : "=r"(out)
	    : "r"(when_true), "r"(when_false), "r"(nonzero)
	    : "cc");
	return out;
#else
	/* The host test and the userspace model compile this file too. A real branch is fine
	 * there: nothing is timed, and x86 is not the target. */
	return nonzero ? when_true : when_false;
#endif
}

void tosya_apk_remove(void); // put every inode back (module exit)
void tosya_tag_adopt(u32 old_uid, u32 new_uid);
void tosya_tag_prime(void);
bool tosya_tag_isset(void);
void tosya_tag_note(u32 before_sid, u32 after_sid, u32 old_uid, u32 new_uid);

/*
 * The status the userspace half reads over netlink (include/kaux.h). hooks.c
 * fills it in as the callsite hooks install.
 */
struct kaux_status;
void tosya_status_get(struct kaux_status *out);
void tosya_status_set_hooks(unsigned int native, unsigned int compat);
void tosya_status_set_uid_tier(const char *name);
void tosya_status_set_setuid_tier(const char *name);
void tosya_status_set_apks(unsigned int inodes, unsigned int expected,
			   unsigned int failed);
void tosya_status_set_hidden(unsigned int names, unsigned int guards);
void tosya_status_set_hidden_failed(unsigned int failed);
void tosya_status_inc_policy_updates(void);
void tosya_status_inc_names_updates(void);
void tosya_status_note(int error);

int policy_init(void);
void policy_free(void);

int hooks_install(void);
void hooks_remove(void);

struct tosya_insn_patch {
	void *addr;
	u32 expected;
	u32 replacement;
};

/* Compare and publish aligned kernel instructions atomically while CPUs are
 * stopped. A nonzero return means no instruction was modified. */
int tosya_patch_insn(void *dst, u32 expected, u32 replacement);
int tosya_patch_insns(const struct tosya_insn_patch *patches, size_t count);
bool tosya_text_range(unsigned long *start, unsigned long *end);

// Read kernel text through the nofault copy, for diagnostics only.
bool tosya_read(const void *src, void *dst, size_t len);
int tosya_patch_init(void);
unsigned long tosya_sym(const char *name);

/*
 * A symbol's address and its extent: the following symbol bounds it, which is
 * what copying a whole function needs to know.
 */
bool tosya_symbol_range(const char *name, unsigned long *addr,
			unsigned long *size);

/*
 * The address just past that symbol: the end of its body in kallsyms, which is
 * what a scan for a call site inside it has to stay within. Zero when the symbol
 * or its follower is unknown.
 */
unsigned long tosya_lookup_raw(const char *name);

/*
 * aarch64 branch helpers, kept inline so the host test can check the encoder: a
 * direct branch is 26 bits of word offset, i.e. +/-128 MB, which is exactly the
 * reach that decides whether a module can call into the kernel image.
 */
#define ARM64_B 0x14000000u
#define ARM64_BL 0x94000000u

static inline bool arm64_is_bl(u32 insn)
{
	return (insn & 0xFC000000u) == ARM64_BL;
}

static inline u32 arm64_branch(u32 op, unsigned long from, unsigned long to)
{
	long off = (long)(to - from);

	if ((off & 3) || off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return op | (((u32)(off >> 2)) & 0x03FFFFFFu);
}

static inline unsigned long arm64_bl_target(unsigned long pc, u32 insn)
{
	long off = (long)(insn & 0x03FFFFFFu) << 2;

	return (unsigned long)((long)pc + ((off ^ (1L << 27)) - (1L << 27)));
}

int netlink_init(void);
void netlink_exit(void);

#endif
