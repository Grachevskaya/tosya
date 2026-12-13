/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kaux.h - generic netlink wire format shared between tosya.ko and userspace.
 *
 *   KAUX_CMD_PING     -> ACK
 *   KAUX_CMD_BEGIN    blob = struct kaux_begin (POLICY / APKS / TOKEN / NAMES)
 *   KAUX_CMD_BATCH    blob = struct kaux_batch + self-delimited records
 *   KAUX_CMD_END      optional blob = struct kaux_end (commits staged set / rebuilds index)
 *   KAUX_CMD_STATUS   -> reply: KAUX_ATTR_STATUS = struct kaux_status (164 bytes)
 *   KAUX_CMD_REFRESH  re-scan protected parent directories
 *
 * Little-endian, 4-byte aligned, no packing.
 */
#ifndef TOSYA_KAUX_H
#define TOSYA_KAUX_H

#ifdef __cplusplus
#define KAUX_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define KAUX_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define KAUX_FAMILY_NAME "tosya"
#define KAUX_FAMILY_VERSION 8u

// One attribute carries the payload in either direction.
enum {
	KAUX_ATTR_UNSPEC,
	KAUX_ATTR_BLOB, // request payload
	KAUX_ATTR_STATUS, // struct kaux_status, on a STATUS reply
	__KAUX_ATTR_MAX
};
#define KAUX_ATTR_MAX (__KAUX_ATTR_MAX - 1)

enum {
	KAUX_CMD_UNSPEC,
	KAUX_CMD_PING,
	KAUX_CMD_BEGIN,
	KAUX_CMD_BATCH,
	KAUX_CMD_END,
	KAUX_CMD_STATUS,
	KAUX_CMD_REFRESH, // resolve the protected directories again (a user was added)
	__KAUX_CMD_MAX
};
#define KAUX_CMD_MAX (__KAUX_CMD_MAX - 1)

// What a stream is carrying. Both kinds may be uploaded in the same session.
#define KAUX_KIND_POLICY 0u
#define KAUX_KIND_APKS 1u
/* The package names a caller may not see under the data directories. A stream is the whole set:
 * ADD records only, and END replaces what the kernel holds. Names travel in the clear because
 * they never leave kernel memory: nothing an app can read holds them. */
#define KAUX_KIND_NAMES 5u
/* Sixteen bytes: the name both halves use for their exchange, worked out from an installation's
 * own secret. It travels here so that the half that has no way to read the secret can still know it. */
#define KAUX_KIND_TOKEN 4u
#define KAUX_KIND_MAX KAUX_KIND_NAMES

// What a record does. Added to a set or taken out of it.
#define KAUX_OP_ADD 0u
#define KAUX_OP_DEL 1u
#define KAUX_OP_MAX KAUX_OP_DEL

struct kaux_begin {
	unsigned int kind; // KAUX_KIND_*
};

/* Optional flags on KAUX_CMD_END (absent or 0 = apply immediately). */
#define KAUX_END_F_DEFER_DIR 0x1u

struct kaux_end {
	unsigned int flags;
};

struct kaux_batch {
	unsigned int count; // records that follow, each self-delimited
};

/*
 * The two record layouts. A record is a fixed head and, for an apk, the path
 * bytes it names, zero pad to a four byte boundary; the next record starts at
 * the head plus that. The head is a multiple of four, so a record's own length
 * is too, and a batch can be walked without a length prefix.
 */
struct kaux_apk_rec {
	unsigned int op; // KAUX_OP_*
	unsigned int uid;
	unsigned int dev; // st_dev of the apk or library
	unsigned int ino_low; // st_ino, which is 64 bit but stored 32 here
	unsigned int ino_high;
	unsigned int path_bytes; // bytes that follow this head
};
#define KAUX_APK_REC_WORDS 6u

// One policy line: the caller, its target, and the verdict's own bits.
struct kaux_policy_rec {
	unsigned int op; // KAUX_OP_*
	unsigned int caller;
	unsigned int target;
	unsigned int flags;
};
#define KAUX_POLICY_REC_WORDS 4u

/* One hidden name: who may not see it (0 = every caller, otherwise an app uid), and the bytes
 * that follow this head, zero padded to a four byte boundary. */
struct kaux_name_rec {
	unsigned int op; // KAUX_OP_ADD
	unsigned int caller;
	unsigned int name_len;
};
#define KAUX_NAME_REC_WORDS 3u

/* What the module is doing, for the userspace half to show a user. Fixed size, so a
 * mismatch between the two ends is a checked error and not a misread. */
struct kaux_status {
	unsigned int magic; // KAUX_STATUS_MAGIC
	unsigned int size; // sizeof(struct kaux_status)
	unsigned int version; // KAUX_FAMILY_VERSION
	unsigned int flags; // KAUX_F_*
	unsigned int native; // legacy wire field (0 for callsite hooks)
	unsigned int native_expected;
	unsigned int compat; // legacy wire field (0 for callsite hooks)
	unsigned int compat_expected;
	unsigned int apk_inodes;
	unsigned int apk_offered;
	unsigned int apk_failed; // last apply
	unsigned int apk_failed_total; // since load
	int last_error;
	unsigned int apk_updates;
	unsigned int hidden_names;
	unsigned int hidden_guards;
	unsigned int hidden_failed;
	unsigned int va_bits; // build-time CONFIG_ARM64_VA_BITS
	unsigned int page_shift; // build-time PAGE_SHIFT
	char uid_tier[32];
	char setuid_tier[32];
	unsigned int token[4];
	unsigned int policy_updates;
	unsigned int names_updates;
};
// the protocol's marker; "kaux" as bytes, kept as it is
#define KAUX_STATUS_MAGIC 0x7875616bu

#define KAUX_F_NATIVE 0x1u
#define KAUX_F_COMPAT 0x2u
#define KAUX_F_SETUID 0x4u
// the last stream left every entry in place
#define KAUX_F_APKS 0x8u
// the directory guard is protecting at least one parent
#define KAUX_F_HIDDEN 0x10u

KAUX_STATIC_ASSERT(sizeof(struct kaux_begin) == 4,
		   "kaux_begin is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_end) == 4, "kaux_end is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_batch) == 4,
		   "kaux_batch is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_apk_rec) == 24,
		   "kaux_apk_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_policy_rec) == 16,
		   "kaux_policy_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_name_rec) == 12,
		   "kaux_name_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_status) == 164,
		   "kaux_status is the wire image");

#endif
