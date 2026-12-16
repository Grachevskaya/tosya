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

struct callsite_scan_state {
	struct callsite_hit *hits;
	size_t nhits;
	size_t cap;
	u32 *chunk;
	bool need_veneer[TOSYA_CALLSITE_MAX_HOOKS];
	bool any_veneer;
	unsigned long veneer_min;
	unsigned long veneer_max;
};

static int scan_range(unsigned long start, unsigned long end,
		      const struct tosya_callsite_hook *hooks, size_t count,
		      u32 hook_mask, struct callsite_scan_state *st)
{
	unsigned long pc;
	size_t i, k;

	for (pc = start; pc < end; pc += PAGE_SIZE) {
		const size_t bytes = min_t(size_t, PAGE_SIZE, end - pc);
		const size_t words = bytes / sizeof(u32);

		if (!tosya_read((const void *)pc, st->chunk, bytes))
			continue;
		for (i = 0; i < words; i++) {
			const u32 insn = st->chunk[i];
			const unsigned long site = pc + i * sizeof(u32);
			unsigned long dst;

			if (!arm64_is_bl(insn))
				continue;
			dst = arm64_bl_target(site, insn);
			for (k = 0; k < count; k++) {
				if (!(hook_mask & (1u << k)) ||
				    dst != hooks[k].orig)
					continue;
				if (st->nhits >= TOSYA_CALLSITE_MAX_SITES)
					return -E2BIG;
				if (st->nhits == st->cap) {
					const size_t next =
						st->cap ? st->cap * 2 : 128;
					struct callsite_hit *grown = krealloc(
						st->hits,
						next * sizeof(*st->hits),
						GFP_KERNEL);

					if (!grown)
						return -ENOMEM;
					st->hits = grown;
					st->cap = next;
				}
				st->hits[st->nhits].site = site;
				st->hits[st->nhits].orig_insn = insn;
				st->hits[st->nhits].hook_idx = (u32)k;
				st->nhits++;
				if (arm64_branch(ARM64_BL, site,
						 hooks[k].hook) == 0) {
					st->need_veneer[k] = true;
					st->any_veneer = true;
					if (!st->veneer_min ||
					    site < st->veneer_min)
						st->veneer_min = site;
					if (site > st->veneer_max)
						st->veneer_max = site;
				}
				break;
			}
		}
	}
	return 0;
}

int tosya_callsite_install_all(struct tosya_callsite_hook *hooks, size_t count)
{
	unsigned long text_start = 0, text_end = 0;
	unsigned long veneer_va[TOSYA_CALLSITE_MAX_HOOKS] = { 0 };
	struct callsite_scan_state st = { 0 };
	struct tosya_insn_patch *patches = NULL;
	u32 global_mask = 0;
	size_t i, k, active_hooks = 0;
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
		if (!hooks[k].callers)
			global_mask |= 1u << k;
		active_hooks++;
	}
	if (active_hooks == 0)
		return 0;

	st.chunk = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!st.chunk)
		return -ENOMEM;

	/* Scan caller-scoped hooks only inside their allowlisted caller bodies. */
	for (k = 0; k < count; k++) {
		const char *const *c;

		if (!hooks[k].orig || !hooks[k].callers)
			continue;
		for (c = hooks[k].callers; *c; c++) {
			char cold[128];
			unsigned long addr = 0, size = 0;
			int n;

			if (!tosya_symbol_range(*c, &addr, &size)) {
				pr_warn("tosya: callsite %s: caller %s not found\n",
					hooks[k].name, *c);
			} else {
				if (size > 32768UL)
					size = 32768UL;
				size &= ~3UL;
				rc = scan_range(addr, addr + size, hooks, count,
						1u << k, &st);
				if (rc)
					goto out;
			}
			if (strstr(*c, ".cold"))
				continue;
			n = snprintf(cold, sizeof(cold), "%s.cold", *c);
			if (n > 0 && (size_t)n < sizeof(cold) &&
			    tosya_symbol_range(cold, &addr, &size)) {
				if (size > 32768UL)
					size = 32768UL;
				size &= ~3UL;
				rc = scan_range(addr, addr + size, hooks, count,
						1u << k, &st);
				if (rc)
					goto out;
			}
		}
	}

	if (global_mask) {
		rc = scan_range(text_start, text_end, hooks, count, global_mask,
				&st);
		if (rc)
			goto out;
	}

	kfree(st.chunk);
	st.chunk = NULL;

	if (st.nhits == 0) {
		rc = 0;
		goto out;
	}

	if (st.any_veneer) {
		size_t slot = 0;

		rc = tosya_inline_alloc(&g_island, st.veneer_min,
					st.veneer_max);
		if (rc) {
			pr_err("tosya: callsite near island alloc failed (%d)\n",
			       rc);
			goto out;
		}
		for (k = 0; k < count; k++) {
			u8 *dst;

			if (!st.need_veneer[k])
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

	patches = kmalloc_array(st.nhits, sizeof(*patches), GFP_KERNEL);
	if (!patches) {
		rc = -ENOMEM;
		goto err_island;
	}

	for (i = 0; i < st.nhits; i++) {
		const u32 k_idx = st.hits[i].hook_idx;
		const unsigned long site = st.hits[i].site;
		u32 repl = arm64_branch(ARM64_BL, site, hooks[k_idx].hook);

		if (!repl && veneer_va[k_idx])
			repl = arm64_branch(ARM64_BL, site, veneer_va[k_idx]);
		if (!repl) {
			pr_err("tosya: callsite %s at %#lx out of BL range (hook=%#lx island=%#lx)\n",
			       hooks[k_idx].name, site, hooks[k_idx].hook,
			       veneer_va[k_idx]);
			rc = -ERANGE;
			goto err_island;
		}
		patches[i].addr = (void *)site;
		patches[i].expected = st.hits[i].orig_insn;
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

	rc = tosya_patch_insns(patches, st.nhits);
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

	for (i = 0; i < st.nhits; i++)
		hooks[st.hits[i].hook_idx].patched++;

	rc = 0;
	for (k = 0; k < count; k++) {
		if (!hooks[k].orig)
			continue;
		if (hooks[k].patched > 0) {
			pr_info("tosya: callsite %s: %u BL site(s) patched (%s)\n",
				hooks[k].name, hooks[k].patched,
				st.need_veneer[k] ? "island" : "direct");
			rc++;
		} else {
			pr_warn("tosya: callsite %s: no BL call sites found\n",
				hooks[k].name);
		}
	}

out:
	kfree(patches);
	kfree(st.hits);
	kfree(st.chunk);
	return rc;

err_island:
	tosya_inline_free(&g_island);
	goto out;
}

#endif
