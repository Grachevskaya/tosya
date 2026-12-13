/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_CALLSITE_H
#define TOSYA_CALLSITE_H

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

/*
 * 16-byte range-extension veneer for BL call sites whose hook handler lies
 * outside ARM64's +/-128 MiB direct branch reach:
 *
 *   +0: ldr x16, #8    (0x58000050)
 *   +4: br  x16        (0xd61f0200)
 *   +8: .quad target
 *
 * Entered via direct BL (BTYPE=0). x16 (IP0) is ABI scratch at function call
 * boundaries; LR, SP, arguments, NZCV and SCS (x18) are preserved. BR x16 sets
 * BTYPE=01, matching the compiler's BTI c / PAC*SP function entry landing pad.
 */
#define TOSYA_CALLSITE_VENEER_SIZE 16u

/* Write one 16-byte veneer into an 8-byte-aligned buffer. */
int tosya_callsite_veneer(void *out, size_t out_size, unsigned long target);

/*
 * Scan @words A64 instructions at @buf (virtual base @text_va) for direct BL
 * instructions targeting @target_va. Stores up to @max_sites matching PCs in
 * @sites and returns the total number of matches found.
 */
size_t tosya_callsite_scan(const u32 *buf, unsigned long text_va, size_t words,
			   unsigned long target_va, unsigned long *sites,
			   size_t max_sites);

#ifdef __KERNEL__
struct tosya_callsite_hook {
	const char *name;
	const char *const
		*callers; /* optional NULL-terminated caller allowlist */
	unsigned long hook;
	unsigned long orig;
	unsigned int patched;
};

/*
 * Install a batch of callsite BL hooks in one kernel .text scan and one
 * stop_machine() publication pass. Each entry's ->orig is filled with the
 * resolved raw target address before any BL is rewritten.
 *
 * Returns the number of hooks that patched at least one BL site, or a negative
 * errno on fatal setup/publication failure.
 */
int tosya_callsite_install_all(struct tosya_callsite_hook *hooks, size_t count);
#endif

#endif
