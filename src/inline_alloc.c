// SPDX-License-Identifier: GPL-2.0
/*
 * Allocate a branch island near the running kernel, without borrowing kernel
 * text or relying on its link address. The native vmap allocator owns the VA
 * reservation, page allocation and page tables. The private mapping starts
 * RW/NX and becomes RO/X before an entry branch can be published.
 */
#include <asm/pgtable.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "inline_alloc.h"

#define TOSYA_BRANCH_REACH (128UL * 1024 * 1024)

typedef void *(*tosya_vmalloc_range_t)(unsigned long, unsigned long,
				       unsigned long, unsigned long, gfp_t,
				       pgprot_t, unsigned long, int,
				       const void *);
typedef int (*tosya_change_mem_t)(unsigned long, int);
typedef void (*tosya_flush_icache_t)(unsigned long, unsigned long);
typedef int (*tosya_vmap_addr_t)(const void *);

/* Look up the running implementation. In particular, checking VAs through the
 * native predicate avoids importing the build kernel's VA_BITS assumptions. */
static tosya_vmalloc_range_t g_alloc;
static tosya_change_mem_t g_ro, g_x;
static tosya_flush_icache_t g_flush;
static tosya_vmap_addr_t g_is_vmap;

static int resolve_allocators(void)
{
	if (g_alloc)
		return 0;
	g_ro = (void *)tosya_sym("set_memory_ro");
	g_x = (void *)tosya_sym("set_memory_x");
	g_flush = (void *)tosya_sym("caches_clean_inval_pou");
	if (!g_flush)
		g_flush = (void *)tosya_sym("__flush_icache_range");
	g_is_vmap = (void *)tosya_sym("is_vmalloc_or_module_addr");
	if (!g_ro || !g_x || !g_flush || !g_is_vmap)
		return -EOPNOTSUPP;

	/* With software KASAN and no KASAN_VMALLOC, a module shadow allocation
	 * needs additional alignment and a separate lifetime. That is not a
	 * supported near-allocation configuration yet. HW_TAGS/KASAN_VMALLOC
	 * handle it within the native vmalloc path, as for module_alloc(). The
	 * out-of-line shadow helpers exist only in the unsupported case. */
	if (tosya_sym("kasan_alloc_module_shadow") ||
	    tosya_sym("kasan_module_alloc"))
		return -EOPNOTSUPP;

	g_alloc = (void *)tosya_sym("__vmalloc_node_range");
	if (!g_alloc)
		g_alloc = (void *)tosya_sym("__vmalloc_node_range_noprof");
	return g_alloc ? 0 : -EOPNOTSUPP;
}

static noinline bool __nocfi is_vmap_va(unsigned long va)
{
	return g_is_vmap((void *)va);
}

static bool valid_vmap_range(unsigned long start, unsigned long end)
{
	return start < end && is_vmap_va(start) && is_vmap_va(end - 1);
}

static bool clamp_vmap_range(unsigned long *start_p, unsigned long *end_p)
{
	unsigned long start = ALIGN(*start_p, PAGE_SIZE);
	unsigned long end = *end_p & PAGE_MASK;
	bool lo_ok, hi_ok;

	if (start >= end || end - start < 2 * PAGE_SIZE)
		return false;
	lo_ok = is_vmap_va(start);
	hi_ok = is_vmap_va(end - 1);
	if (!lo_ok && !hi_ok)
		return false;
	if (!lo_ok) {
		unsigned long lo = start, hi = end - PAGE_SIZE;

		while (lo + PAGE_SIZE < hi) {
			unsigned long mid = (lo + ((hi - lo) >> 1)) & PAGE_MASK;

			if (is_vmap_va(mid))
				hi = mid;
			else
				lo = mid;
		}
		start = hi;
	} else if (!hi_ok) {
		unsigned long lo = start, hi = end;

		while (lo + PAGE_SIZE < hi) {
			unsigned long mid = (lo + ((hi - lo) >> 1)) & PAGE_MASK;

			if (is_vmap_va(mid - 1))
				lo = mid;
			else
				hi = mid;
		}
		end = lo;
	}
	if (start >= end || end - start < 2 * PAGE_SIZE ||
	    !valid_vmap_range(start, end))
		return false;
	*start_p = start;
	*end_p = end;
	return true;
}

static noinline void *__nocfi allocate_range(unsigned long start,
					     unsigned long end)
{
	/* Keep the allocator's trailing guard page. No huge mappings: native
	 * set_memory_* only accepts VM_ALLOC mappings made of individual PTEs.
	 * The reset flag lets vfree restore any read-only direct-map aliases. */
	return g_alloc(PAGE_SIZE, PAGE_SIZE, start, end,
		       GFP_KERNEL | __GFP_NOWARN, PAGE_KERNEL,
		       VM_FLUSH_RESET_PERMS, NUMA_NO_NODE,
		       __builtin_return_address(0));
}

static void *try_range(unsigned long start, unsigned long end)
{
	void *allocation;
	unsigned long addr;

	if (!clamp_vmap_range(&start, &end))
		return NULL;
	allocation = allocate_range(start, end);
	if (!allocation)
		return NULL;
	/* This follows arm64 module_alloc/execmem: the top byte is set to 0xff, which is
	 * the kernel tag for a kernel-half ARM64 VA, and the running kernel may enable
	 * HW_TAGS when the DDK does not. */
	addr = (unsigned long)allocation | (0xffUL << 56);
	if (!IS_ALIGNED(addr, PAGE_SIZE) || addr < start ||
	    addr > end - 2 * PAGE_SIZE) {
		vfree(allocation);
		return NULL;
	}
	return (void *)addr;
}

int tosya_inline_alloc(struct tosya_inline_region *region,
		       unsigned long min_site, unsigned long max_site)
{
	unsigned long image_start, image_end, start, end;
	void *allocation;
	int rc;

	if (!region || region->addr || !min_site || min_site > max_site ||
	    (min_site & 3) || (max_site & 3))
		return -EINVAL;
	rc = resolve_allocators();
	if (rc)
		return rc;
	image_start = tosya_lookup_raw("_text");
	image_end = tosya_lookup_raw("_end");
	if (!image_start || image_end <= image_start ||
	    min_site < image_start || max_site >= image_end ||
	    image_end > ULONG_MAX - 2 * PAGE_SIZE)
		return -ENOEXEC;
	if (max_site < TOSYA_BRANCH_REACH ||
	    min_site > ULONG_MAX - TOSYA_BRANCH_REACH)
		return -ERANGE;

	/*
	 * Constrain the island page to the intersection of the +/-128 MiB BL
	 * windows for all call sites in [min_site, max_site], with a full page
	 * of slack on each side so any veneer offset in the page fits signed
	 * imm26 from both endpoints.
	 */
	start = ALIGN(max_site - TOSYA_BRANCH_REACH + PAGE_SIZE, PAGE_SIZE);
	end = (min_site + TOSYA_BRANCH_REACH - PAGE_SIZE) & PAGE_MASK;
	if (start >= end || end - start < 2 * PAGE_SIZE)
		return -ERANGE;
	image_start &= PAGE_MASK;
	image_end = PAGE_ALIGN(image_end) + PAGE_SIZE;

	/* The kernel registers its mapped segments in the vmap tree. Excluding
	 * the entire image explicitly also protects unmapped padding and freed
	 * init sections from becoming an island by accident. */
	allocation = try_range(start, min(end, image_start));
	if (!allocation)
		allocation = try_range(max(start, image_end), end);
	if (!allocation)
		return -ENOMEM;
	region->addr = allocation;
	region->size = PAGE_SIZE;
	region->sealed = false;
	region->published = false;
	return 0;
}

static noinline int __nocfi seal_range(unsigned long addr, size_t size)
{
	int rc;

	/* The caller has finished all writes; no execution is possible yet.
	 * Publication performs a stop_machine ISB on every online CPU after
	 * cache maintenance, so no CPU may execute stale island instructions. */
	g_flush(addr, addr + size);
	rc = g_ro(addr, size / PAGE_SIZE);
	if (rc)
		return rc;
	return g_x(addr, size / PAGE_SIZE);
}

int tosya_inline_seal(struct tosya_inline_region *region)
{
	int rc;

	if (!region || !region->addr || region->size != PAGE_SIZE ||
	    region->sealed || region->published)
		return -EINVAL;
	rc = seal_range((unsigned long)region->addr, region->size);
	if (!rc)
		region->sealed = true;
	return rc;
}

void tosya_inline_free(struct tosya_inline_region *region)
{
	if (!region || !region->addr)
		return;
	if (WARN_ON_ONCE(region->published))
		return;
	vfree(region->addr);
	memset(region, 0, sizeof(*region));
}
