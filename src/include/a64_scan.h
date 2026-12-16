/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_A64_SCAN_H
#define TOSYA_A64_SCAN_H

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
#endif

struct tosya_nd_layout {
	u32 dentry_off;
	u32 last_off;
	u32 flags_off;
};

/*
 * Abstractly interpret lookup_fast() machine code to locate:
 *   - nd->path.dentry offset (loaded into x0 for __d_lookup / __d_lookup_rcu)
 *   - nd->last offset (passed as &nd->last in x1 for __d_lookup / __d_lookup_rcu)
 *   - nd->flags offset check (last_off + 0x28 or +0x29 when visible)
 *
 * Returns true only when all observed __d_lookup / __d_lookup_rcu call sites
 * agree on (dentry_off, last_off) and either nd->flags is confirmed or both
 * lookup paths agree.
 */
bool tosya_a64_scan_lookup_fast(const u32 *insns, size_t words,
				unsigned long base_pc, unsigned long dlookup_va,
				unsigned long dlookup_rcu_va,
				struct tosya_nd_layout *out);

#endif
