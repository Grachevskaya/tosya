// SPDX-License-Identifier: GPL-2.0
/*
 * callsite.c - unified ARM64 callsite BL hook engine.
 *
 * Instead of relocating function prologues or patching syscall/LSM tables,
 * every kernel hook rewrites direct BL instructions in core kernel text
 * ([_stext, _etext)) that target the hooked symbol. The original function body
 * remains untouched, so the hook handler calls the native implementation
 * directly. When a hook handler sits outside +/-128 MiB of a call site, a
 * single shared RO/X near-island page holds 16-byte LDR/BR x16 veneers.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "tosya.h"
#include "callsite.h"
#include "inline_alloc.h"
#else
#include <errno.h>
#include <string.h>

#include "callsite.h"

#define ARM64_BL 0x94000000u

static inline bool arm64_is_bl(u32 insn)
{
	return (insn & 0xFC000000u) == ARM64_BL;
}

static inline unsigned long arm64_bl_target(unsigned long pc, u32 insn)
{
	long off = (long)(insn & 0x03FFFFFFu) << 2;

	return (unsigned long)((long)pc + ((off ^ (1L << 27)) - (1L << 27)));
}
#endif

#define A64_LDR_X16_LIT8 0x58000050u
#define A64_BR_X16 0xd61f0200u

int tosya_callsite_veneer(void *out, size_t out_size, unsigned long target)
{
	u32 code[2];
	u64 addr = (u64)target;

	if (!out || (((unsigned long)out) & 7UL) ||
	    out_size < TOSYA_CALLSITE_VENEER_SIZE || !target || (target & 3UL))
		return -EINVAL;

	code[0] = A64_LDR_X16_LIT8;
	code[1] = A64_BR_X16;
	memcpy(out, code, sizeof(code));
	memcpy((u8 *)out + sizeof(code), &addr, sizeof(addr));
	return (int)TOSYA_CALLSITE_VENEER_SIZE;
}

size_t tosya_callsite_scan(const u32 *buf, unsigned long text_va, size_t words,
			   unsigned long target_va, unsigned long *sites,
			   size_t max_sites)
{
	size_t i, found = 0;

	if (!buf || !words || (text_va & 3UL) || !target_va ||
	    (target_va & 3UL))
		return 0;

	for (i = 0; i < words; i++) {
		const u32 insn = buf[i];
		const unsigned long pc = text_va + i * sizeof(u32);

		if (!arm64_is_bl(insn))
			continue;
		if (arm64_bl_target(pc, insn) != target_va)
			continue;
		if (sites && found < max_sites)
			sites[found] = pc;
		found++;
	}
	return found;
}

#ifdef __KERNEL__

#define TOSYA_CALLSITE_MAX_SITES 4096u
#define TOSYA_CALLSITE_MAX_HOOKS 16u

struct callsite_hit {
	unsigned long site;
	u32 orig_insn;
	u32 hook_idx;
};

static struct tosya_inline_region g_island;
static bool g_callsite_active;

bool tosya_callsite_active(void)
{
	return g_callsite_active;
}

int tosya_callsite_install_all(struct tosya_callsite_hook *hooks, size_t count)
{
	unsigned long text_start = 0, text_end = 0;
	unsigned long veneer_va[TOSYA_CALLSITE_MAX_HOOKS] = { 0 };
	bool need_veneer[TOSYA_CALLSITE_MAX_HOOKS] = { false };
	bool any_veneer = false;
	struct callsite_hit *hits = NULL;
	struct tosya_insn_patch *patches = NULL;
	u32 *chunk = NULL;
	size_t nhits = 0, cap = 0, i, k;
	size_t active_hooks = 0;
	unsigned long pc;
	int rc = 0;

	if (!hooks || !count || count > TOSYA_CALLSITE_MAX_HOOKS)
		return -EINVAL;
	if (!tosya_text_range(&text_start, &text_end))
		return -ENOENT;

	for (k = 0; k < count; k++) {
		hooks[k].orig = 0;
		hooks[k].patched = 0;
		if (!hooks[k].name || !hooks[k].hook)
			continue;
		hooks[k].orig = tosya_lookup_raw(hooks[k].name);
		if (!hooks[k].orig) {
			pr_warn("tosya: callsite %s: symbol not found\n",
				hooks[k].name);
			continue;
		}
		active_hooks++;
	}
	if (active_hooks == 0)
		return 0;

	chunk = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!chunk)
		return -ENOMEM;

	for (pc = text_start; pc < text_end; pc += PAGE_SIZE) {
		const size_t bytes = min_t(size_t, PAGE_SIZE, text_end - pc);
		const size_t words = bytes / sizeof(u32);

		if (!tosya_read((const void *)pc, chunk, bytes))
			continue;
		for (i = 0; i < words; i++) {
			const u32 insn = chunk[i];
			const unsigned long site = pc + i * sizeof(u32);
			unsigned long dst;

			if (!arm64_is_bl(insn))
				continue;
			dst = arm64_bl_target(site, insn);
			for (k = 0; k < count; k++) {
				if (!hooks[k].orig || dst != hooks[k].orig)
					continue;
				if (nhits >= TOSYA_CALLSITE_MAX_SITES) {
					rc = -E2BIG;
					goto out;
				}
				if (nhits == cap) {
					const size_t next = cap ? cap * 2 : 128;
					struct callsite_hit *grown = krealloc(
						hits, next * sizeof(*hits),
						GFP_KERNEL);

					if (!grown) {
						rc = -ENOMEM;
						goto out;
					}
					hits = grown;
					cap = next;
				}
				hits[nhits].site = site;
				hits[nhits].orig_insn = insn;
				hits[nhits].hook_idx = (u32)k;
				nhits++;
				if (arm64_branch(ARM64_BL, site,
						 hooks[k].hook) == 0) {
					need_veneer[k] = true;
					any_veneer = true;
				}
				break;
			}
		}
	}

	kfree(chunk);
	chunk = NULL;

	if (nhits == 0) {
		rc = 0;
		goto out;
	}

	if (any_veneer) {
		const unsigned long mid =
			(text_start + ((text_end - text_start) >> 1)) & ~3UL;
		size_t slot = 0;

		rc = tosya_inline_alloc(&g_island, mid);
		if (rc) {
			pr_err("tosya: callsite near island alloc failed (%d)\n",
			       rc);
			goto out;
		}
		for (k = 0; k < count; k++) {
			u8 *dst;

			if (!need_veneer[k])
				continue;
			if ((slot + 1) * TOSYA_CALLSITE_VENEER_SIZE >
			    g_island.size) {
				rc = -ENOSPC;
				goto err_island;
			}
			dst = (u8 *)g_island.addr +
			      slot * TOSYA_CALLSITE_VENEER_SIZE;
			rc = tosya_callsite_veneer(
				dst, TOSYA_CALLSITE_VENEER_SIZE, hooks[k].hook);
			if (rc < 0)
				goto err_island;
			veneer_va[k] = (unsigned long)dst;
			slot++;
		}
		rc = tosya_inline_seal(&g_island);
		if (rc) {
			pr_err("tosya: callsite near island seal failed (%d)\n",
			       rc);
			goto err_island;
		}
	}

	patches = kmalloc_array(nhits, sizeof(*patches), GFP_KERNEL);
	if (!patches) {
		rc = -ENOMEM;
		goto err_island;
	}

	for (i = 0; i < nhits; i++) {
		const u32 k_idx = hits[i].hook_idx;
		const unsigned long site = hits[i].site;
		u32 repl = arm64_branch(ARM64_BL, site, hooks[k_idx].hook);

		if (!repl && veneer_va[k_idx])
			repl = arm64_branch(ARM64_BL, site, veneer_va[k_idx]);
		if (!repl) {
			pr_err("tosya: callsite %s at %#lx out of BL range\n",
			       hooks[k_idx].name, site);
			rc = -ERANGE;
			goto err_island;
		}
		patches[i].addr = (void *)site;
		patches[i].expected = hits[i].orig_insn;
		patches[i].replacement = repl;
	}

	/*
	 * Pin the module permanently before any kernel call site can branch
	 * into our handlers or near-island veneers.
	 */
	if (!try_module_get(THIS_MODULE)) {
		rc = -ENODEV;
		goto err_island;
	}

	rc = tosya_patch_insns(patches, nhits);
	if (rc) {
		module_put(THIS_MODULE);
		pr_err("tosya: callsite batch patch failed (%d)\n", rc);
		goto err_island;
	}

	if (g_island.addr) {
		g_island.published = true;
		pr_info("tosya: callsite near island at %px, %zu bytes RO/X\n",
			g_island.addr, g_island.size);
	}
	g_callsite_active = true;

	for (i = 0; i < nhits; i++)
		hooks[hits[i].hook_idx].patched++;

	rc = 0;
	for (k = 0; k < count; k++) {
		if (!hooks[k].orig)
			continue;
		if (hooks[k].patched > 0) {
			pr_info("tosya: callsite %s: %u BL site(s) patched (%s)\n",
				hooks[k].name, hooks[k].patched,
				need_veneer[k] ? "island" : "direct");
			rc++;
		} else {
			pr_warn("tosya: callsite %s: no BL call sites found\n",
				hooks[k].name);
		}
	}

out:
	kfree(patches);
	kfree(hits);
	kfree(chunk);
	return rc;

err_island:
	tosya_inline_free(&g_island);
	goto out;
}

#endif
