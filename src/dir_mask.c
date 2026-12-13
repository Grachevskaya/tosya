// SPDX-License-Identifier: GPL-2.0
/*
 * dir_mask.c - name hashing, synthetic mask generation, and module-lifetime
 * mask pool for hidden directory lookups.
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
 * The mask bytes for one name, made at publication and then stored in the
 * entry. Four 64-bit mixing rounds per eight bytes: one round per word of the
 * 128-bit token, started from the name's own hash and block index. Every output
 * byte has its top bit set, so the mask lies outside the package-name alphabet
 * and outside any name a directory on the device can hold.
 */
void dir_mask_make(const u32 key[4], u64 name_hash, u32 len, u8 *out)
{
	const u64 k0 = ((u64)key[0] << 32) | key[1];
	const u64 k1 = ((u64)key[2] << 32) | key[3];
	const u64 k2 = ((u64)key[0] << 32) | key[2];
	const u64 k3 = ((u64)key[1] << 32) | key[3];
	u32 at;

	for (at = 0; at < len; at += 8u) {
		u64 x = dir_mix64(name_hash ^ ((u64)at << 32));
		u32 i;

		x = dir_mix64(x ^ k0);
		x = dir_mix64(x ^ k1);
		x = dir_mix64(x ^ k2);
		x = dir_mix64(x ^ k3);
		for (i = 0; i < 8u && at + i < len; i++)
			out[at + i] = (u8)(0x80u | ((x >> (8u * i)) & 0x7fu));
	}
}

/*
 * hash(M): our own FNV over the stored mask bytes, mixed with the length. It is
 * the word the walk puts in nd->last.hash and the word the negative dentry is
 * cached under; it does not have to equal the VFS's full_name_hash(parent, M),
 * only to be the same value on both sides.
 */
u32 dir_mask_hash(const u8 *mask, u32 len)
{
	return (u32)dir_hash(mask, len) ^ (len * 0x9e3779b9u);
}

struct dir_mask_blob *g_mask_tab;
u32 g_mask_tab_slots; // power of two
u32 g_mask_tab_n;
u32 g_mask_bytes; // what the pool holds, so a report can say
u32 g_mask_handed; // non-zero once any walk was given a mask pointer

static u32 dir_mask_tab_pos(const struct dir_mask_blob *tab, u32 slots,
			    u64 key0, u64 key1, u32 hash, u32 len)
{
	u32 pos = (u32)(dir_mix64(key0 ^ key1 ^ ((u64)hash << 32) ^ (u64)len)) &
		  (slots - 1u);

	while (tab[pos].live != 0u &&
	       (tab[pos].key0 != key0 || tab[pos].key1 != key1 ||
		tab[pos].hash != hash || tab[pos].len != len))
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
		if (g_mask_tab[i].live == 0u)
			continue;
		tab[dir_mask_tab_pos(tab, slots, g_mask_tab[i].key0,
				     g_mask_tab[i].key1, g_mask_tab[i].hash,
				     g_mask_tab[i].len)] = g_mask_tab[i];
	}
	kvfree(g_mask_tab);
	g_mask_tab = tab;
	g_mask_tab_slots = slots;
	return 0;
}

// The stored mask for this name, made once per (token, name) and kept for the module's life.
/* The same pool, asked with the token a set carries: a new token makes a new mask. */
int dir_mask_pool_get(const struct dir_names *set, u32 hash, u32 len,
			     const u8 **out)
{
	return dir_mask_pool_get_words(set->key_words, hash, len, out);
}

int dir_mask_pool_get_words(const u32 key[4], u32 hash, u32 len,
				   const u8 **out)
{
	const u64 key0 = ((u64)key[0] << 32) | key[1];
	const u64 key1 = ((u64)key[2] << 32) | key[3];
	struct dir_mask_blob *blob;
	u8 *bytes;
	u32 pos;

	if (g_mask_tab_slots != 0u) {
		pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1,
				       hash, len);
		if (g_mask_tab[pos].live != 0u) {
			*out = g_mask_tab[pos].bytes;
			return 0;
		}
	}
	if ((g_mask_tab_n + 1u) * 2u > g_mask_tab_slots &&
	    dir_mask_tab_grow() != 0)
		return -ENOMEM;
	bytes = kvzalloc(len, GFP_KERNEL);
	if (bytes == NULL)
		return -ENOMEM;
	dir_mask_make(key, hash, len, bytes);
	pos = dir_mask_tab_pos(g_mask_tab, g_mask_tab_slots, key0, key1, hash,
			       len);
	blob = &g_mask_tab[pos];
	blob->key0 = key0;
	blob->key1 = key1;
	blob->hash = hash;
	blob->len = len;
	blob->live = 1u;
	blob->bytes = bytes;
	g_mask_tab_n++;
	g_mask_bytes += len;
	*out = bytes;
	return 0;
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
