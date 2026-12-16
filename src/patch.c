// SPDX-License-Identifier: GPL-2.0
/*
 * patch.c - symbol resolution, safe kernel text reads, and atomic A64
 * instruction patching.
 *
 * Live instructions are rewritten through the running kernel's
 * aarch64_insn_patch_text_nosync() inside stop_machine(), comparing every
 * expected instruction before modifying anything, completing cache maintenance
 * while CPUs are stopped, and issuing ISB on every online CPU before resuming.
 */
#include <linux/atomic.h>
#include <linux/cpu.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/version.h>

#include "tosya.h"

static int probe_noop(struct kprobe *p, struct pt_regs *r)
{
	return 0;
}

#define TOSYA_USE_KCFI (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))

static unsigned long lookup_exported(const char *symbol)
{
	struct kprobe kp = { .symbol_name = symbol, .pre_handler = probe_noop };
	unsigned long addr;

	if (register_kprobe(&kp))
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

static noinline unsigned long __nocfi lookup_name(const char *name)
{
	unsigned long (*fn)(const char *) =
		(void *)lookup_exported("kallsyms_lookup_name");

	return fn ? fn(name) : 0;
}

struct find_ctx {
	const char *name;
	size_t name_len;
	unsigned long addr;
	unsigned long next;
	unsigned long lto_addr;
	unsigned long lto_next;
	bool prefer_cfi;
	bool allow_lto;
	bool lto_ambiguous;
};

static bool is_llvm_lto_suffix(const char *p, const char *tail)
{
	if (strncmp(p, ".llvm.", 6) != 0)
		return false;
	p += 6;
	if (*p < '0' || *p > '9')
		return false;
	while (*p >= '0' && *p <= '9')
		p++;
	return tail ? strcmp(p, tail) == 0 : *p == '\0';
}

static bool is_llvm_lto_alias(const char *sym, const char *base,
			      size_t base_len)
{
	static const char cold[] = ".cold";
	const size_t cold_len = sizeof(cold) - 1u;

	if (!sym || !base || base_len == 0)
		return false;
	if (strncmp(sym, base, base_len) == 0 &&
	    is_llvm_lto_suffix(sym + base_len, NULL))
		return true;
	if (base_len > cold_len &&
	    strcmp(base + base_len - cold_len, cold) == 0) {
		const size_t stem_len = base_len - cold_len;

		if (strncmp(sym, base, stem_len) == 0 &&
		    is_llvm_lto_suffix(sym + stem_len, cold))
			return true;
	}
	return false;
}

static int find_symbol_cb(void *data, const char *name, unsigned long addr)
{
	struct find_ctx *ctx = data;

	if (ctx->addr && addr > ctx->addr && (!ctx->next || addr < ctx->next))
		ctx->next = addr;
	if (ctx->lto_addr && addr > ctx->lto_addr &&
	    (!ctx->lto_next || addr < ctx->lto_next))
		ctx->lto_next = addr;

	if (!ctx->addr && name && strcmp(name, ctx->name) == 0)
		ctx->addr = addr;
#if !TOSYA_USE_KCFI
	if (ctx->prefer_cfi) {
		const size_t len = ctx->name_len;
		const char *suffix = ".cfi_jt";

		if (name && len && strncmp(name, ctx->name, len) == 0 &&
		    strcmp(name + len, suffix) == 0) {
			ctx->addr = addr;
			return 1;
		}
	}
#endif
	if (ctx->allow_lto && !ctx->addr &&
	    is_llvm_lto_alias(name, ctx->name, ctx->name_len)) {
		if (!ctx->lto_addr) {
			ctx->lto_addr = addr;
			ctx->lto_next = 0;
		} else if (addr != ctx->lto_addr) {
			ctx->lto_ambiguous = true;
		}
	}
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
static int find_symbol_cb_mod(void *data, const char *name, struct module *mod,
			      unsigned long addr)
{
	if (mod)
		return 0;
	return find_symbol_cb(data, name, addr);
}
#endif

static noinline void __nocfi find_symbol(const char *name, struct find_ctx *ctx,
					 bool prefer_cfi, bool allow_lto)
{
	ctx->name = name;
	ctx->name_len = name ? strlen(name) : 0;
	ctx->addr = 0;
	ctx->next = 0;
	ctx->lto_addr = 0;
	ctx->lto_next = 0;
	ctx->prefer_cfi = prefer_cfi;
	ctx->allow_lto = allow_lto;
	ctx->lto_ambiguous = false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	{
		int (*walk)(int (*)(void *, const char *, unsigned long),
			    void *) =
			(void *)lookup_exported("kallsyms_on_each_symbol");

		if (walk)
			walk(find_symbol_cb, ctx);
	}
#else
	{
		int (*walk)(int (*)(void *, const char *, struct module *,
				    unsigned long),
			    void *) =
			(void *)lookup_exported("kallsyms_on_each_symbol");

		if (walk)
			walk(find_symbol_cb_mod, ctx);
	}
#endif
	if (!ctx->addr && ctx->lto_addr && !ctx->lto_ambiguous) {
		ctx->addr = ctx->lto_addr;
		ctx->next = ctx->lto_next;
	}
}

unsigned long tosya_sym(const char *name)
{
	unsigned long addr;

#if !TOSYA_USE_KCFI
	char cfi[KSYM_NAME_LEN + 16];

	if (!strchr(name, '.') &&
	    snprintf(cfi, sizeof(cfi), "%s.cfi_jt", name) < (int)sizeof(cfi)) {
		addr = lookup_name(cfi);
		if (addr)
			return addr;
	}
#endif

	addr = lookup_name(name);
	if (addr)
		return addr;

	{
		struct find_ctx ctx;

		find_symbol(name, &ctx, true, true);
		return ctx.addr;
	}
}

unsigned long tosya_lookup_raw(const char *name)
{
	unsigned long addr = lookup_name(name);

	if (addr)
		return addr;

	{
		struct find_ctx ctx;

		find_symbol(name, &ctx, false, true);
		return ctx.addr;
	}
}

bool tosya_symbol_range(const char *name, unsigned long *addr,
			unsigned long *size)
{
	struct find_ctx ctx;

	find_symbol(name, &ctx, false, true);
	if (!ctx.addr || ctx.next <= ctx.addr)
		return false;
	*addr = ctx.addr;
	*size = ctx.next - ctx.addr;
	return true;
}

static unsigned long g_text_start;
static unsigned long g_core_text_end;
static unsigned long g_copy_from_nofault_addr;
static unsigned long g_patch_insn_addr;
static DEFINE_MUTEX(g_patch_mutex);

typedef long (*tosya_copy_from_nofault_t)(void *dst, const void *src,
					  size_t size);
typedef int (*tosya_patch_insn_t)(void *addr, u32 insn);

static noinline int __nocfi patch_native_insn(void *addr, u32 insn)
{
	return ((tosya_patch_insn_t)g_patch_insn_addr)(addr, insn);
}

static noinline long __nocfi patch_copy_from_nofault(void *dst, const void *src,
						     size_t size)
{
	return ((tosya_copy_from_nofault_t)g_copy_from_nofault_addr)(dst, src,
								     size);
}

bool tosya_read(const void *src, void *dst, size_t len)
{
	if (!g_copy_from_nofault_addr)
		return false;
	return patch_copy_from_nofault(dst, src, len) == 0;
}

void tosya_debug_dump(const char *name, unsigned long addr, unsigned long size)
{
	u8 buf[64];
	unsigned long n = size < sizeof(buf) ? size : sizeof(buf);
	unsigned long i;

	if (!TOSYA_DEBUG_ON() || n == 0)
		return;
	if (!tosya_read((const void *)addr, buf, n))
		return;
	pr_info("tosya: %s at %#lx, %lu of %lu bytes:\n", name, addr, n, size);
	for (i = 0; i < n; i += 16)
		pr_info("tosya:  %*phN\n", (int)(n - i < 16 ? n - i : 16),
			buf + i);
}

bool tosya_text_range(unsigned long *start, unsigned long *end)
{
	if (!g_text_start || !g_core_text_end ||
	    g_core_text_end <= g_text_start)
		return false;
	*start = g_text_start;
	*end = g_core_text_end;
	return true;
}

int tosya_patch_init(void)
{
	g_text_start = tosya_lookup_raw("_stext");
	g_core_text_end = tosya_lookup_raw("_etext");
	g_copy_from_nofault_addr = tosya_sym("copy_from_kernel_nofault");
	if (!g_copy_from_nofault_addr)
		g_copy_from_nofault_addr =
			tosya_sym("__copy_from_kernel_nofault");
	g_patch_insn_addr = tosya_sym("aarch64_insn_patch_text_nosync");

	if (TOSYA_DEBUG_ON())
		pr_info("tosya: text=%#lx-%#lx patch_insn=%px nofault=%px\n",
			g_text_start, g_core_text_end,
			(void *)g_patch_insn_addr,
			(void *)g_copy_from_nofault_addr);

	if (!g_text_start || !g_core_text_end ||
	    g_core_text_end <= g_text_start || !g_patch_insn_addr ||
	    !g_copy_from_nofault_addr)
		return -ENOENT;
	return 0;
}

struct batch_patch_req {
	const struct tosya_insn_patch *patches;
	size_t count;
	atomic_t cpu_count;
	int result;
};

static int patch_insns_stopped(void *arg)
{
	struct batch_patch_req *r = arg;

	if (atomic_inc_return(&r->cpu_count) == num_online_cpus()) {
		size_t i;
		int rc = 0;

		/* Verify every expected instruction before mutating any site. */
		for (i = 0; i < r->count; i++) {
			__le32 observed;

			if (!tosya_read(r->patches[i].addr, &observed,
					sizeof(observed))) {
				rc = -EFAULT;
				break;
			}
			if (le32_to_cpu(observed) != r->patches[i].expected) {
				rc = -EBUSY;
				break;
			}
		}
		if (rc == 0) {
			for (i = 0; i < r->count; i++) {
				rc = patch_native_insn(
					r->patches[i].addr,
					r->patches[i].replacement);
				if (rc)
					break;
			}
		}
		r->result = rc;
		atomic_inc(&r->cpu_count);
	} else {
		while (atomic_read(&r->cpu_count) <= num_online_cpus())
			cpu_relax();
	}
	isb();
	return 0;
}

int tosya_patch_insns(const struct tosya_insn_patch *patches, size_t count)
{
	struct batch_patch_req req = {
		.patches = patches,
		.count = count,
		.cpu_count = ATOMIC_INIT(0),
	};
	size_t i;
	int ret;

	if (!patches || count == 0)
		return -EINVAL;
	if (!g_text_start || !g_core_text_end || !g_patch_insn_addr ||
	    !g_copy_from_nofault_addr)
		return -EOPNOTSUPP;

	for (i = 0; i < count; i++) {
		const unsigned long addr = (unsigned long)patches[i].addr;

		if (addr & 3UL)
			return -EINVAL;
		if (addr < g_text_start || addr >= g_core_text_end ||
		    g_core_text_end - addr < sizeof(u32))
			return -EPERM;
	}

	mutex_lock(&g_patch_mutex);
	ret = stop_machine(patch_insns_stopped, &req, cpu_online_mask);
	mutex_unlock(&g_patch_mutex);
	return ret ? ret : req.result;
}

int tosya_patch_insn(void *dst, u32 expected, u32 replacement)
{
	const struct tosya_insn_patch one = {
		.addr = dst,
		.expected = expected,
		.replacement = replacement,
	};

	return tosya_patch_insns(&one, 1);
}
