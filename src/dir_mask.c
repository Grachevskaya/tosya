// SPDX-License-Identifier: GPL-2.0
/*
 * dir_mask.c - name hashing, synthetic mask generation, and generational
 * RCU-reclaimed mask pool for hidden directory lookups.
 */
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
/*
 * The name's hash for our own tables: it selects a name bucket and, mixed with
 * the caller, a pair slot. Every match is still decided by the bytes.
 */
u64 dir_hash(const u8 *name, u32 len)
{
	u64 h = 0xcbf29ce484222325ull;

	while (len--) {
		h ^= *name++;
		h *= 0x100000001b3ull;
	}
	return h;
}

/*
 * Generate a legal, printable ASCII, NUL-terminated mask of exact length @len.
 * All masks remain syntactically disjoint from valid Android package names
 * (tosya_package_name_ok) and real cgroup uid_<digits> directory entries.
 */
void dir_mask_make(const u32 key[4], u64 name_hash, const u8 *name, u32 len,
		   u8 *out)
{
	static const char mask_alpha[64] =
		"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
	static const char mask_sym1[16] = "~!@#$%^&*()+=[]{";
	const u64 k0 = ((u64)key[0] << 32) | key[1];
	const u64 k1 = ((u64)key[2] << 32) | key[3];
	const u64 k2 = ((u64)key[0] << 32) | key[2];
	const u64 k3 = ((u64)key[1] << 32) | key[3];
	u32 start = 0u;
	u32 at;

	if (len == 0u) {
		out[0] = '\0';
		return;
	}
	if (len == 1u) {
		u64 x = dir_mix64(name_hash ^ k0 ^ k1);
		u32 idx = (u32)(x & 15u);

		if (name != NULL && (u8)mask_sym1[idx] == name[0])
			idx = (idx + 1u) & 15u;
		out[0] = (u8)mask_sym1[idx];
		out[1] = '\0';
		return;
	}

	if (len > 5u && name != NULL && name[0] == 'u' && name[1] == 'i' &&
	    name[2] == 'd' && name[3] == '_') {
		out[0] = 'u';
		out[1] = 'i';
		out[2] = 'd';
		out[3] = '_';
		out[4] = '~';
		start = 5u;
	} else {
		out[0] = '~';
		start = 1u;
	}

	for (at = start; at < len; at += 8u) {
		u64 x = dir_mix64(name_hash ^ ((u64)at << 32));
		u32 i;

		x = dir_mix64(x ^ k0);
		x = dir_mix64(x ^ k1);
		x = dir_mix64(x ^ k2);
		x = dir_mix64(x ^ k3);
		for (i = 0u; i < 8u && at + i < len; i++) {
			const u32 cidx = (u32)((x >> (6u * i)) & 63u);

			out[at + i] = (u8)mask_alpha[cidx];
		}
	}
	if (name != NULL && memcmp(out, name, len) == 0) {
		const u8 prev = out[len - 1u];

		out[len - 1u] = (prev == (u8)mask_alpha[0]) ?
					(u8)mask_alpha[1] :
					(u8)mask_alpha[0];
	}
	out[len] = '\0';
}

struct dir_mask_blob *g_mask_tab;
u32 g_mask_tab_slots; // power of two
u32 g_mask_tab_n;
u32 g_mask_bytes; // what the live pool holds, for diagnostics
u32 g_mask_handed;
u64 g_mask_gen = 1ull;

static u32 dir_mask_tab_pos(const struct dir_mask_blob *tab, u32 slots,
			    u64 key0, u64 key1, u64 hash, const u8 *name,
			    u32 len)
{
	u32 pos = (u32)(dir_mix64(key0 ^ key1 ^ hash ^ (u64)len)) &
		  (slots - 1u);

	while (tab[pos].live != 0u &&
	       (tab[pos].key0 != key0 || tab[pos].key1 != key1 ||
		tab[pos].hash != hash || tab[pos].len != len ||
		memcmp(tab[pos].bytes + len + 1u, name, len) != 0))
		pos = (pos + 1u) & (slots - 1u);
	return pos;
}

static int dir_mask_tab_grow(void)
{
	const u32 slots = g_mask_tab_slots != 0u ? g_mask_tab_slots * 2u : 64u;
	struct dir_mask_blob *tab;
	u32 i;

	if (slots > (1u << 21))
		return -ENOMEM;
	tab = kvzalloc((size_t)slots * sizeof(*tab), GFP_KERNEL);
	if (tab == NULL)
		return -ENOMEM;
	for (i = 0; i < g_mask_tab_slots; i++) {
		const struct dir_mask_blob *b = &g_mask_tab[i];

		if (b->live == 0u)
			continue;
		tab[dir_mask_tab_pos(tab, slots, b->key0, b->key1, b->hash,
				     b->bytes + b->len + 1u, b->len)] = *b;
	}
	kvfree(g_mask_tab);
	g_mask_tab = tab;
	g_mask_tab_slots = slots;
	return 0;
}

static int dir_mask_pool_get_words(const u32 key[4], u64 hash, const u8 *name,
				   u32 len, u64 gen, const u8 **out)
{
	const u64 key0 = ((u64)key[0] << 32) | key[1];
	const u64 key1 = ((u64)key[2] << 32) | key[3];
	const size_t alloc_len = (size_t)len + 1u + (size_t)len;
	struct dir_mask_blob *blob;
	u8 *bytes;
	u32 pos;

	if (name == NULL || len == 0u || len > TOSYA_NAME_MAX)
		return -EINVAL;
	if (g_mask_tab_slots != 0u) {
		pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1,
				       hash, name, len);
		if (g_mask_tab[pos].live != 0u) {
			if (g_mask_tab[pos].last_gen < gen)
				g_mask_tab[pos].last_gen = gen;
			*out = g_mask_tab[pos].bytes;
			return 0;
		}
	}
	if ((g_mask_tab_n + 1u) * 2u > g_mask_tab_slots &&
	    dir_mask_tab_grow() != 0)
		return -ENOMEM;
	bytes = kvzalloc(alloc_len, GFP_KERNEL);
	if (bytes == NULL)
		return -ENOMEM;
	dir_mask_make(key, hash, name, len, bytes);
	memcpy(bytes + len + 1u, name, len);
	pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1, hash,
			       name, len);
	blob = &g_mask_tab[pos];
	blob->key0 = key0;
	blob->key1 = key1;
	blob->hash = hash;
	blob->last_gen = gen;
	blob->len = len;
	blob->live = 1u;
	blob->bytes = bytes;
	g_mask_tab_n++;
	g_mask_bytes += (u32)alloc_len;
	*out = bytes;
	return 0;
}

int dir_mask_pool_get(const struct dir_names *set, u64 hash, const u8 *name,
		      u32 len, u64 gen, const u8 **out)
{
	return dir_mask_pool_get_words(set->key_words, hash, name, len, gen,
				       out);
}

/*
 * Partition live mask pool blobs against @live_gen: blobs with last_gen < @live_gen
 * are extracted into @out_ptrs (to be freed after RCU grace period) and the
 * live hash table is compacted cleanly.
 */
void dir_mask_pool_retire_old(u64 live_gen, u8 ***out_ptrs, u32 *out_n)
{
	struct dir_mask_blob *new_tab = NULL;
	u8 **retired;
	u32 i, keep = 0u, retire = 0u, new_slots = 0u, kept_bytes = 0u, out_i;

	*out_ptrs = NULL;
	*out_n = 0u;
	if (g_mask_tab == NULL || g_mask_tab_slots == 0u || g_mask_tab_n == 0u)
		return;

	for (i = 0u; i < g_mask_tab_slots; i++) {
		if (g_mask_tab[i].live == 0u)
			continue;
		if (g_mask_tab[i].last_gen >= live_gen)
			keep++;
		else
			retire++;
	}
	if (retire == 0u)
		return;

	retired = kvzalloc((size_t)retire * sizeof(*retired), GFP_KERNEL);
	if (retired == NULL)
		return;

	if (keep > 0u) {
		new_slots = 64u;
		while (new_slots < (1u << 21) && (keep + 1u) * 2u > new_slots)
			new_slots *= 2u;
		new_tab = kvzalloc((size_t)new_slots * sizeof(*new_tab),
				   GFP_KERNEL);
		if (new_tab == NULL) {
			kvfree(retired);
			return;
		}
	}

	out_i = 0u;
	for (i = 0u; i < g_mask_tab_slots; i++) {
		const struct dir_mask_blob *b = &g_mask_tab[i];

		if (b->live == 0u)
			continue;
		if (b->last_gen >= live_gen) {
			const u32 p = dir_mask_tab_pos(
				new_tab, new_slots, b->key0, b->key1, b->hash,
				b->bytes + b->len + 1u, b->len);

			new_tab[p] = *b;
			kept_bytes += b->len * 2u + 1u;
		} else {
			retired[out_i++] = b->bytes;
		}
	}
	kvfree(g_mask_tab);
	g_mask_tab = new_tab;
	g_mask_tab_slots = new_slots;
	g_mask_tab_n = keep;
	g_mask_bytes = kept_bytes;
	*out_ptrs = retired;
	*out_n = out_i;
}

/* The hash the VFS gives this name under this parent: the value nd->last.hash carries. */
u32 dir_vfs_hash(const struct dentry *parent, const u8 *name, u32 len)
{
	return full_name_hash(parent, (const char *)name, len);
}

// One slot index for a (caller, name) pair: 32 bits are enough for the table.
u32 dir_pair_hash(u32 app, u64 hash, u32 len)
{
	return (u32)dir_mix64(((u64)app << 32) ^ hash ^
			      ((u64)len * 0x9e3779b97f4a7c15ull));
}
/* TOSYA_DIR_END */
