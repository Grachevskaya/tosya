/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_INODE_INTERNAL_H
#define TOSYA_INODE_INTERNAL_H

/* TOSYA_SHADOW_BEGIN: lifted by scripts/extract_shadow.py */
#include "kaux.h"
#include <linux/mm.h>
#include <linux/rcupdate.h>

#ifdef TOSYA_SHADOW_TEST
bool tosya_tag_pending(void);
#endif
void tosya_tag_name(u32 app);

struct tosya_shadow {
	const struct file_operations *orig_fops;
	struct file_operations fops;
	int (*orig_open)(struct inode *, struct file *);
	u32 app;
	u32 dev;
	u64 ino;
	bool parked;
	bool reclaimed;
	struct rcu_head rcu;
};

#ifndef TOSYA_SHADOW_DEV_MAX
#define TOSYA_SHADOW_DEV_MAX 4u
#endif

#define TOSYA_INDEX_MIN_BITS 12u
#define TOSYA_INDEX_MAX_BITS 21u
#define TOSYA_INDEX_ROUNDS 8u

struct tosya_index_slot {
	u32 dev;
	u64 ino;
	struct tosya_shadow *s;
};

struct tosya_index {
	u32 bits;
	u32 used;
	struct tosya_index_slot *slot;
	struct rcu_head rcu;
};

extern struct tosya_shadow *g_shadow[TOSYA_APK_MAX];
extern u32 g_shadow_n;
#ifdef __KERNEL__
extern struct mutex g_shadow_lock;
#endif

void tosya_index_rebuild_locked(void);
struct tosya_shadow *tosya_index_get(u32 dev, u64 ino);
struct tosya_shadow *tosya_index_get_staging(u32 dev, u64 ino);
bool tosya_index_has_staging(void);
bool tosya_index_put(u32 dev, u64 ino, struct tosya_shadow *s);
void tosya_index_free_locked(void);
/* TOSYA_SHADOW_END */

#endif
