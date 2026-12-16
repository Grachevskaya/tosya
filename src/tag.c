// SPDX-License-Identifier: GPL-2.0
/*
 * tag.c - per-task birth identity stored in free high bits of thread_info.flags.
 *
 * Bits 40..53 hold app_id + 1 (0 = untagged); bit 55 marks an isolated child
 * waiting for its first shadowed APK/lib open (inode_hook.c) to name the
 * thread group. Updates use cmpxchg to preserve concurrent TIF_* mutations.
 */
#ifndef TOSYA_HOST_TEST
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uidgid.h>
#include <linux/user.h>
#include <linux/version.h>
#endif

#include "tosya.h"

#define TOSYA_TAG_CLEAR \
	((TOSYA_TAG_MASK << TOSYA_TAG_SHIFT) | TOSYA_TAG_PENDING)
#define TOSYA_TAG_SET(v) (((unsigned long)(v)) << TOSYA_TAG_SHIFT)

static void tosya_ti_flags_rmw(struct task_struct *t, unsigned long clear,
			       unsigned long set)
{
	unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
	unsigned long old, new;

	do {
		old = READ_ONCE(*p);
		new = (old & ~clear) | set;
		if (new == old)
			return;
	} while (cmpxchg(p, old, new) != old);
}

static bool tosya_ti_mark_pending_one(struct task_struct *t, bool overwrite)
{
	unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!overwrite && (old & (TOSYA_TAG_MASK << TOSYA_TAG_SHIFT)))
			return false;
		next = (old & ~TOSYA_TAG_CLEAR) | TOSYA_TAG_PENDING;
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

/*
 * Mark the whole thread group: identity belongs to the process, not to the thread that
 * happened to see the uid change. Marking only that thread left native services (whose
 * preload_lib runs on another thread) pending forever -- they were never named.
 */
static bool tosya_ti_mark_pending(struct task_struct *t, bool overwrite)
{
	struct task_struct *thread;
	bool marked = tosya_ti_mark_pending_one(t, overwrite);

	rcu_read_lock();
	for_each_thread(t, thread) {
		if (thread != t && tosya_ti_mark_pending_one(thread, overwrite))
			marked = true;
	}
	rcu_read_unlock();
	return marked;
}

static u32 tosya_ti_tag(struct task_struct *t)
{
	return (u32)((READ_ONCE(task_thread_info(t)->flags) >>
		      TOSYA_TAG_SHIFT) &
		     TOSYA_TAG_MASK);
}

void tosya_tag_prime(void)
{
	struct task_struct *task, *thread;
	u32 primed = 0;

	rcu_read_lock();
	for_each_process(task) {
		for_each_thread(task, thread) {
			const struct cred *cred = get_task_cred(thread);
			u32 id;

			if (!cred)
				continue;
			id = (u32)__kuid_val(cred->fsuid) % 100000u;
			if (id >= TOSYA_APP_MIN && id < TOSYA_DOMAIN_END) {
				if (tosya_ti_tag(thread) == 0) {
					tosya_ti_flags_rmw(
						thread, TOSYA_TAG_CLEAR,
						TOSYA_TAG_SET(
							id % TOSYA_APP_SPAN +
							1u));
					primed++;
				}
			}
			put_cred(cred);
		}
	}
	rcu_read_unlock();
	pr_info("tosya: %u task(s) primed from the running system\n", primed);
}

void tosya_tag_note(u32 before_sid, u32 after_sid, u32 old_uid, u32 new_uid)
{
	(void)before_sid;
	(void)after_sid;

	if ((new_uid % 100000u) >= TOSYA_ISOLATED_START) {
		/*
		 * An isolated child. Nothing in its own state names the app it belongs to: the context is
		 * shared, the supplementary groups are the pool's and its parent is the zygote. It is
		 * marked here so the first file it opens can name it; until one does it answers as a
		 * process with no rules of its own.
		 */
		if ((old_uid % 100000u) < TOSYA_APP_MIN &&
		    tosya_ti_mark_pending(current, old_uid == 0u))
			pr_info("tosya: iso birth uid %u marked, awaiting the apk it opens\n",
				new_uid);
		return;
	}

	if ((old_uid % 100000u) < TOSYA_APP_MIN &&
	    (new_uid % 100000u) >= TOSYA_APP_MIN &&
	    (new_uid % 100000u) < TOSYA_DOMAIN_END) {
		const u32 app = (new_uid % 100000u) % TOSYA_APP_SPAN;

		if (app < TOSYA_APP_SPAN)
			pr_info("tosya: app birth uid %u -> app %u\n", new_uid,
				app);
	}
}

void tosya_tag_adopt(u32 old_uid, u32 new_uid)
{
	struct task_struct *t;
	u32 app;

	/* Non-root birth tags are immutable; root (old_uid == 0) dropping into an
	 * app UID replaces any tag inherited from a su/manager parent process. */
	if (tosya_ti_tag(current) != 0 && old_uid != 0u)
		return;
	/*
	 * Every comparison is on the app id inside the uid, never on the whole uid: a
	 * user id is the high part of it, so a secondary user's app (100000 + app) is
	 * past TOSYA_ISOLATED_START as a number -- read raw, every app of that user would
	 * look like an isolated child and never be named at all, and a system uid of
	 * that user (100000 + 1000) would be tagged as an app.
	 */
	if ((old_uid % 100000u) >= TOSYA_APP_MIN)
		return;
	if ((new_uid % 100000u) < TOSYA_APP_MIN ||
	    (new_uid % 100000u) >= TOSYA_DOMAIN_END)
		return;

	app = (new_uid % 100000u) % TOSYA_APP_SPAN;
	if (app >= TOSYA_APP_SPAN)
		return;
	tosya_ti_flags_rmw(current, TOSYA_TAG_CLEAR, TOSYA_TAG_SET(app + 1u));
	if (old_uid == 0u) {
		rcu_read_lock();
		for_each_thread(current, t) {
			if (t != current)
				tosya_ti_flags_rmw(t, TOSYA_TAG_CLEAR,
						   TOSYA_TAG_SET(app + 1u));
		}
		rcu_read_unlock();
	}
}

// ---- naming an isolated child from the apk it opens ----

/*
 * The identity belongs to the process, not to the thread that happened to open
 * the apk: every thread carries its own thread_info, and a sibling thread is
 * exactly where a later query comes from. Threads created afterwards inherit
 * the tag from whoever created them.
 */
static noinline void tosya_tag_group(u32 tag)
{
	struct task_struct *t;

	rcu_read_lock();
	for_each_thread(current, t) {
		unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
		unsigned long old, next;

		/* A concurrent close or successful naming settles this thread.
		 * Recheck after every CAS failure, and preserve unrelated TIF bits
		 * changed by the scheduler or another module in the same word.
		 * Group propagation remains per-thread, not one atomic group update.
		 */
		do {
			old = READ_ONCE(*p);
			if (!(old & TOSYA_TAG_PENDING) ||
			    (old & (TOSYA_TAG_MASK << TOSYA_TAG_SHIFT)))
				break;
			next = (old & ~TOSYA_TAG_CLEAR) | TOSYA_TAG_SET(tag);
		} while (cmpxchg(p, old, next) != old);
	}
	rcu_read_unlock();
}

noinline void tosya_tag_name(u32 app)
{
	const u32 tag = app + 1u;

	if (!tosya_tag_pending())
		return;
	tosya_tag_group(tag);
	if (tosya_ti_tag(current) != tag)
		return; // A concurrent close or another naming won this thread.
	pr_info("tosya: iso uid %u belongs to app %u, from the apk it opened\n",
		(u32)__kuid_val(current_fsuid()), app + TOSYA_APP_MIN);
}

/* Clear TOSYA_TAG_PENDING across the thread group without touching any set tag. */
noinline void tosya_tag_close(void)
{
	static unsigned int logged;
	struct task_struct *t;

	rcu_read_lock();
	for_each_thread(current, t) {
		unsigned long *p = (unsigned long *)&task_thread_info(t)->flags;
		unsigned long old;

		do {
			old = READ_ONCE(*p);
			if ((old & TOSYA_TAG_PENDING) == 0)
				break;
		} while (cmpxchg(p, old, old & ~TOSYA_TAG_PENDING) != old);
	}
	rcu_read_unlock();
	if (logged < 4 && TOSYA_DEBUG_ON()) {
		logged++;
		pr_info("tosya: iso uid %u reached its own code, no rule names it\n",
			(u32)__kuid_val(current_fsuid()));
	}
}
