// SPDX-License-Identifier: GPL-2.0
#include <linux/cred.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uidgid.h>
#include <linux/user.h>
#include <linux/version.h>

#include "tosya.h"
#include "kaux.h"

static struct kaux_status g_status = {
	.magic = KAUX_STATUS_MAGIC,
	.version = KAUX_FAMILY_VERSION,
	// what this build assumes; the userspace half checks it against the running kernel
	.va_bits = CONFIG_ARM64_VA_BITS,
	.page_shift = PAGE_SHIFT,
};
void tosya_status_get(struct kaux_status *out)
{
	const unsigned int names = tosya_dir_name_count();
	u32 guards = 0u, dormant = 0u;

	tosya_dir_guard_counts(&guards, &dormant);
	*out = g_status;
	out->hidden_names = names;
	out->hidden_guards = guards;
	if (guards != 0u || dormant != 0u)
		out->flags |= KAUX_F_HIDDEN;
	else
		out->flags &= ~KAUX_F_HIDDEN;
	/* The reader checks these before it believes anything else, so they are set
	 * here and not left to whoever filled the rest in. */
	out->magic = KAUX_STATUS_MAGIC;
	out->size = sizeof(*out);
	out->version = KAUX_FAMILY_VERSION;
}

void tosya_status_add_flags(unsigned int flags)
{
	g_status.flags |= flags;
}

void tosya_status_set_apks(unsigned int inodes, unsigned int expected,
			   unsigned int failed)
{
	g_status.apk_inodes = inodes;
	g_status.apk_offered = expected;
	g_status.apk_failed = failed;
	/*
	 * An inode that could not be put in place is worth keeping: the next apply
	 * that goes well would otherwise report no failures at all, and a hook that
	 * is missing on one file is not something a later success undoes.
	 */
	g_status.apk_failed_total += failed;
	g_status.apk_updates++;
	if (failed == 0)
		g_status.flags |= KAUX_F_APKS;
}
void tosya_status_set_hidden(unsigned int names, unsigned int guards)
{
	g_status.hidden_names = names;
	g_status.hidden_guards = guards;
	if (guards != 0)
		g_status.flags |= KAUX_F_HIDDEN;
	else
		g_status.flags &= ~KAUX_F_HIDDEN;
}

void tosya_status_set_hidden_failed(unsigned int failed)
{
	g_status.hidden_failed = failed;
}

void tosya_status_inc_policy_updates(void)
{
	g_status.policy_updates++;
}

void tosya_status_inc_names_updates(void)
{
	g_status.names_updates++;
}

void tosya_status_note(int error)
{
	g_status.last_error = error;
}
