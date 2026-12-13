// SPDX-License-Identifier: GPL-2.0
/*
 * Host-side unit tests for the unified callsite BL hook engine:
 *   - 16-byte range-extension veneer encoding and alignment/input checks
 *   - ARM64 BL scanner (forward/backward BL, B ignored, other insns ignored,
 *     output buffer cap, boundary alignment)
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "callsite.h"

#define ARM64_B 0x14000000u
#define ARM64_BL 0x94000000u

static u32 encode_branch(u32 op, unsigned long from, unsigned long to)
{
	long off = (long)(to - from);

	if ((off & 3) || off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return op | (((u32)(off >> 2)) & 0x03FFFFFFu);
}

static int failures;

static void check(int cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		failures++;
	}
}

static void test_veneer(void)
{
	_Alignas(8) uint8_t buf[32];
	uint32_t w0, w1;
	uint64_t lit;
	const unsigned long target = 0xffff800081234560UL;

	memset(buf, 0xaa, sizeof(buf));
	check(tosya_callsite_veneer(NULL, sizeof(buf), target) == -EINVAL,
	      "veneer rejects NULL");
	check(tosya_callsite_veneer(buf + 4, 16, target) == -EINVAL,
	      "veneer rejects 4-byte misaligned output");
	check(tosya_callsite_veneer(buf, 12, target) == -EINVAL,
	      "veneer rejects small buffer");
	check(tosya_callsite_veneer(buf, 16, 0) == -EINVAL,
	      "veneer rejects zero target");
	check(tosya_callsite_veneer(buf, 16, target + 2) == -EINVAL,
	      "veneer rejects unaligned target");

	check(tosya_callsite_veneer(buf, sizeof(buf), target) ==
		      (int)TOSYA_CALLSITE_VENEER_SIZE,
	      "veneer succeeds");
	memcpy(&w0, buf, 4);
	memcpy(&w1, buf + 4, 4);
	memcpy(&lit, buf + 8, 8);
	check(w0 == 0x58000050u, "veneer word 0 is ldr x16, #8");
	check(w1 == 0xd61f0200u, "veneer word 1 is br x16");
	check(lit == (uint64_t)target, "veneer literal matches target");
}

static void test_scan(void)
{
	const unsigned long base = 0xffff800080010000UL;
	const unsigned long target = 0xffff800080010020UL;
	const unsigned long other = 0xffff800080020000UL;
	u32 code[16];
	unsigned long sites[8];
	size_t i, n;

	for (i = 0; i < 16; i++)
		code[i] = 0xd503201fu; // nop

	// Forward BL at index 1 (+0x04) -> target (+0x20)
	code[1] = encode_branch(ARM64_BL, base + 4, target);
	// Direct B at index 2 (+0x08) -> target (must NOT match)
	code[2] = encode_branch(ARM64_B, base + 8, target);
	// BL to a different symbol at index 3 (+0x0c) -> other (must NOT match)
	code[3] = encode_branch(ARM64_BL, base + 12, other);
	// Backward BL at index 12 (+0x30) -> target (+0x20)
	code[12] = encode_branch(ARM64_BL, base + 48, target);
	// Backward BL at index 15 (+0x3c) -> target (+0x20)
	code[15] = encode_branch(ARM64_BL, base + 60, target);

	n = tosya_callsite_scan(code, base, 16, target, sites, 8);
	check(n == 3, "scan finds exact 3 BL sites");
	check(sites[0] == base + 4, "site 0 is forward BL");
	check(sites[1] == base + 48, "site 1 is first backward BL");
	check(sites[2] == base + 60, "site 2 is second backward BL");

	// Cap smaller than total matches still returns total count
	memset(sites, 0, sizeof(sites));
	n = tosya_callsite_scan(code, base, 16, target, sites, 2);
	check(n == 3, "scan returns full count when capped");
	check(sites[0] == base + 4 && sites[1] == base + 48 && sites[2] == 0,
	      "scan respects max_sites cap");

	// Invalid arguments
	check(tosya_callsite_scan(NULL, base, 16, target, sites, 8) == 0,
	      "scan rejects NULL buf");
	check(tosya_callsite_scan(code, base + 2, 16, target, sites, 8) == 0,
	      "scan rejects unaligned text_va");
	check(tosya_callsite_scan(code, base, 16, target + 2, sites, 8) == 0,
	      "scan rejects unaligned target_va");
}

int main(void)
{
	test_veneer();
	test_scan();
	if (failures) {
		fprintf(stderr, "callsite_test: %d failure(s)\n", failures);
		return 1;
	}
	printf("callsite_test: ok\n");
	return 0;
}
