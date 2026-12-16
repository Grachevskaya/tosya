// SPDX-License-Identifier: GPL-2.0
/*
 * a64_scan.c - abstract interpreter for recovering struct nameidata offsets
 * from lookup_fast() without depending on private fs/namei.c layout headers.
 */
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#include "a64_scan.h"

#define A64_REG_COUNT 31u

#define A64_KIND_NONE 0u
#define A64_KIND_ND_PTR 1u
#define A64_KIND_ND_LOAD 2u

#define A64_MAX_SNAPS 20u
#define A64_SNAP_UNUSED 0xffffu
#define A64_MAX_FLAGS 64u
#define A64_OFF_MIN (-8192)
#define A64_OFF_MAX 8191

struct a64_state {
	u16 reg[A64_REG_COUNT];
};

struct a64_snap {
	u16 idx;
	struct a64_state st;
};

static inline u16 a64_pack(u8 kind, s32 off)
{
	if (kind == A64_KIND_NONE || off < A64_OFF_MIN || off > A64_OFF_MAX)
		return 0u;
	return (u16)(((u32)(off - A64_OFF_MIN) << 2) | (u32)(kind & 3u));
}

static inline u8 a64_kind(u16 val)
{
	return (u8)(val & 3u);
}

static inline s32 a64_off(u16 val)
{
	return (s32)(val >> 2) + A64_OFF_MIN;
}

static inline void state_set(struct a64_state *st, u32 r, u8 kind, s32 off)
{
	if (r < A64_REG_COUNT)
		st->reg[r] = a64_pack(kind, off);
}

static inline void state_clear_caller_saved(struct a64_state *st)
{
	u32 r;

	for (r = 0; r <= 18u; r++)
		st->reg[r] = 0u;
	st->reg[30] = 0u;
}

static void state_join(struct a64_state *dst, const struct a64_state *src)
{
	u32 r;

	for (r = 0; r < A64_REG_COUNT; r++) {
		if (dst->reg[r] != src->reg[r])
			dst->reg[r] = 0u;
	}
}

#ifndef noinline
#define noinline __attribute__((noinline))
#endif

static noinline bool snap_push(struct a64_snap *snaps, size_t target_idx,
			       const struct a64_state *st)
{
	u32 i;
	s32 empty = -1;

	if (target_idx >= A64_SNAP_UNUSED)
		return false;
	for (i = 0; i < A64_MAX_SNAPS; i++) {
		if (snaps[i].idx == A64_SNAP_UNUSED) {
			if (empty < 0)
				empty = (s32)i;
			continue;
		}
		if (snaps[i].idx == (u16)target_idx) {
			state_join(&snaps[i].st, st);
			return true;
		}
	}
	if (empty < 0)
		return false;
	snaps[empty].idx = (u16)target_idx;
	snaps[empty].st = *st;
	return true;
}

static noinline bool snap_take(struct a64_snap *snaps, size_t idx,
			       struct a64_state *st, bool live)
{
	u32 i;

	if (idx >= A64_SNAP_UNUSED)
		return live;
	for (i = 0; i < A64_MAX_SNAPS; i++) {
		if (snaps[i].idx == (u16)idx) {
			if (!live)
				*st = snaps[i].st;
			else
				state_join(st, &snaps[i].st);
			snaps[i].idx = A64_SNAP_UNUSED;
			return true;
		}
	}
	return live;
}

static inline s32 sxt32(u32 val, unsigned int bits)
{
	const u32 m = 1u << (bits - 1u);
	const u32 v = val & ((1u << bits) - 1u);

	return (s32)((v ^ m) - m);
}

static inline unsigned long a64_branch_imm26(unsigned long pc, u32 insn)
{
	const s32 imm26 = sxt32(insn & 0x03ffffffu, 26u);

	return pc + ((unsigned long)(long)imm26 << 2);
}

static inline unsigned long a64_branch_imm19(unsigned long pc, u32 insn)
{
	const s32 imm19 = sxt32((insn >> 5) & 0x7ffffu, 19u);

	return pc + ((unsigned long)(long)imm19 << 2);
}

static inline unsigned long a64_branch_imm14(unsigned long pc, u32 insn)
{
	const s32 imm14 = sxt32((insn >> 5) & 0x3fffu, 14u);

	return pc + ((unsigned long)(long)imm14 << 2);
}

static void record_flag_load(u16 *flags, u32 *nflags, s32 off)
{
	u16 uoff;
	u32 i;

	if (off < 0 || off > 1024)
		return;
	uoff = (u16)off;
	for (i = 0; i < *nflags; i++) {
		if (flags[i] == uoff)
			return;
	}
	if (*nflags < A64_MAX_FLAGS)
		flags[(*nflags)++] = uoff;
}

bool tosya_a64_scan_lookup_fast(const u32 *insns, size_t words,
				unsigned long base_pc, unsigned long dlookup_va,
				unsigned long dlookup_rcu_va,
				struct tosya_nd_layout *out)
{
	struct a64_snap snaps[A64_MAX_SNAPS];
	u16 flag_loads[A64_MAX_FLAGS];
	u32 nflags = 0u;
	struct a64_state st;
	size_t i;
	bool live = true;
	bool have_call = false;
	bool seen_dlookup = false;
	bool seen_dlookup_rcu = false;
	u32 found_dentry = 0u;
	u32 found_last = 0u;
	u32 found_flags = 0u;
	unsigned long end_pc;

	if (!insns || words == 0u || (base_pc & 3UL) != 0UL || !out)
		return false;
	if (!dlookup_va && !dlookup_rcu_va)
		return false;
	if (words > (~(unsigned long)0 - base_pc) / 4u)
		return false;
	end_pc = base_pc + words * 4UL;

	memset(snaps, 0xff, sizeof(snaps));
	memset(&st, 0, sizeof(st));
	state_set(&st, 0u, A64_KIND_ND_PTR, 0);

	for (i = 0; i < words; i++) {
		const unsigned long pc = base_pc + i * 4UL;
		const u32 insn = insns[i];
		const u32 rd = insn & 31u;
		const u32 rn = (insn >> 5) & 31u;

		live = snap_take(snaps, i, &st, live);
		if (!live)
			continue;

		/* Branch / Exception / System group: (insn & 0x1c000000) == 0x14000000 */
		if ((insn & 0x1c000000u) == 0x14000000u) {
			/* B or BL (imm26) */
			if ((insn & 0x7c000000u) == 0x14000000u) {
				const bool is_bl = (insn & 0x80000000u) != 0u;
				const unsigned long target =
					a64_branch_imm26(pc, insn);

				if (target != 0UL &&
				    (target == dlookup_va ||
				     target == dlookup_rcu_va)) {
					s32 d_off, l_off;

					if (a64_kind(st.reg[0]) !=
						    A64_KIND_ND_LOAD ||
					    a64_kind(st.reg[1]) !=
						    A64_KIND_ND_PTR)
						return false;
					d_off = a64_off(st.reg[0]);
					l_off = a64_off(st.reg[1]);
					if (d_off < 0 || d_off > 512 ||
					    (d_off & 7) != 0 || l_off < 8 ||
					    l_off > 512 || (l_off & 7) != 0 ||
					    d_off == l_off)
						return false;
					if (have_call &&
					    (found_dentry != (u32)d_off ||
					     found_last != (u32)l_off))
						return false;
					found_dentry = (u32)d_off;
					found_last = (u32)l_off;
					have_call = true;
					if (target == dlookup_va)
						seen_dlookup = true;
					else
						seen_dlookup_rcu = true;
				}
				if (is_bl) {
					state_clear_caller_saved(&st);
				} else {
					if (target > pc && target < end_pc &&
					    !snap_push(snaps,
						       (target - base_pc) / 4UL,
						       &st))
						return false;
					live = false;
				}
				continue;
			}

			/* B.cond / BC.cond (imm19) */
			if ((insn & 0xfe000000u) == 0x54000000u) {
				const unsigned long target =
					a64_branch_imm19(pc, insn);

				if (target > pc && target < end_pc &&
				    !snap_push(snaps, (target - base_pc) / 4UL,
					       &st))
					return false;
				continue;
			}

			/* CBZ / CBNZ (imm19) */
			if ((insn & 0x7e000000u) == 0x34000000u) {
				const unsigned long target =
					a64_branch_imm19(pc, insn);

				if (target > pc && target < end_pc &&
				    !snap_push(snaps, (target - base_pc) / 4UL,
					       &st))
					return false;
				continue;
			}

			/* TBZ / TBNZ (imm14) */
			if ((insn & 0x7e000000u) == 0x36000000u) {
				const unsigned long target =
					a64_branch_imm14(pc, insn);

				if (target > pc && target < end_pc &&
				    !snap_push(snaps, (target - base_pc) / 4UL,
					       &st))
					return false;
				continue;
			}

			/* BLR / BLRAA* / BLRAB* */
			if ((insn & 0xfffffc1fu) == 0xd63f0000u ||
			    (insn & 0xfefff800u) == 0xd63f0800u) {
				state_clear_caller_saved(&st);
				continue;
			}

			/* BR / RET / BRAA* / RETAA* */
			if ((insn & 0xfffffc1fu) == 0xd61f0000u ||
			    (insn & 0xfffffc1fu) == 0xd65f0000u ||
			    (insn & 0xfefff800u) == 0xd61f0800u ||
			    (insn & 0xfffffbffu) == 0xd65f0bffu) {
				live = false;
				continue;
			}

			/* MRS / SYSL write Rt; hints, barriers, MSR do not. */
			if ((insn & 0xffa00000u) == 0xd5200000u)
				state_set(&st, rd, A64_KIND_NONE, 0);
			continue;
		}

		/* MOV Xd, Xm (ORR Xd, XZR, Xm) */
		if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) {
			const u32 rm = (insn >> 16) & 31u;

			if (rd < A64_REG_COUNT)
				st.reg[rd] = (rm < A64_REG_COUNT) ? st.reg[rm] :
								    0u;
			continue;
		}

		/* 64-bit ADD / ADDS / SUB / SUBS (immediate) */
		if ((insn & 0x9f800000u) == 0x91000000u) {
			const bool is_sub = (insn & (1u << 30)) != 0u;
			const u32 sh = (insn >> 22) & 1u;
			const s32 imm = (s32)(((insn >> 10) & 0xfffu)
					      << (sh ? 12u : 0u));

			if (rd >= A64_REG_COUNT)
				continue;
			if (rn < A64_REG_COUNT &&
			    a64_kind(st.reg[rn]) == A64_KIND_ND_PTR) {
				const s32 cur = a64_off(st.reg[rn]);
				const s32 next = is_sub ? (cur - imm) :
							  (cur + imm);

				state_set(&st, rd, A64_KIND_ND_PTR, next);
			} else if (!is_sub && imm == 0 && rn < A64_REG_COUNT &&
				   a64_kind(st.reg[rn]) == A64_KIND_ND_LOAD) {
				st.reg[rd] = st.reg[rn];
			} else {
				state_set(&st, rd, A64_KIND_NONE, 0);
			}
			continue;
		}

		/* Load/Store master group: (insn & 0x0a000000) == 0x08000000 */
		if ((insn & 0x0a000000u) == 0x08000000u) {
			/* Unsigned-offset single Load/Store */
			if ((insn & 0x3b000000u) == 0x39000000u) {
				const u32 size = (insn >> 30) & 3u;
				const u32 vr = (insn >> 26) & 1u;
				const u32 opc = (insn >> 22) & 3u;
				const u32 byte_off = ((insn >> 10) & 0xfffu)
						     << size;

				if (vr != 0u || opc == 0u ||
				    (size == 3u && opc == 2u))
					continue;
				if (rd >= A64_REG_COUNT)
					continue;
				if (rn < A64_REG_COUNT &&
				    a64_kind(st.reg[rn]) == A64_KIND_ND_PTR) {
					const s32 total = a64_off(st.reg[rn]) +
							  (s32)byte_off;

					if (size == 3u && opc == 1u) {
						state_set(&st, rd,
							  A64_KIND_ND_LOAD,
							  total);
					} else {
						if (size <= 2u)
							record_flag_load(
								flag_loads,
								&nflags, total);
						state_set(&st, rd,
							  A64_KIND_NONE, 0);
					}
				} else {
					state_set(&st, rd, A64_KIND_NONE, 0);
				}
				continue;
			}

			/* Load/Store Register Pair */
			if ((insn & 0x3a000000u) == 0x28000000u) {
				const u32 opc = (insn >> 30) & 3u;
				const u32 vr = (insn >> 26) & 1u;
				const u32 idx_mode = (insn >> 23) & 3u;
				const bool is_load = (insn & (1u << 22)) != 0u;
				const u32 rt2 = (insn >> 10) & 31u;
				const s32 imm7 =
					sxt32((insn >> 15) & 0x7fu, 7u);
				const s32 scale =
					(vr == 0u) ?
						((opc == 2u) ?
							 8 :
							 ((opc <= 1u) ? 4 :
									0)) :
						((opc <= 2u) ?
							 (s32)(4u << opc) :
							 0);
				const s32 byte_off = imm7 * scale;
				const s32 eff = (idx_mode == 1u) ? 0 : byte_off;
				const u16 base =
					(rn < A64_REG_COUNT) ? st.reg[rn] : 0u;

				if (vr == 0u && is_load) {
					if (opc == 2u &&
					    a64_kind(base) == A64_KIND_ND_PTR) {
						const s32 base_off =
							a64_off(base);

						state_set(&st, rd,
							  A64_KIND_ND_LOAD,
							  base_off + eff);
						if (rt2 != rd)
							state_set(
								&st, rt2,
								A64_KIND_ND_LOAD,
								base_off + eff +
									8);
					} else {
						if (opc == 0u &&
						    a64_kind(base) ==
							    A64_KIND_ND_PTR) {
							const s32 base_off =
								a64_off(base);

							record_flag_load(
								flag_loads,
								&nflags,
								base_off + eff);
							record_flag_load(
								flag_loads,
								&nflags,
								base_off + eff +
									4);
						}
						state_set(&st, rd,
							  A64_KIND_NONE, 0);
						state_set(&st, rt2,
							  A64_KIND_NONE, 0);
					}
				}
				if (idx_mode == 1u || idx_mode == 3u) {
					if (scale != 0 &&
					    a64_kind(base) == A64_KIND_ND_PTR)
						state_set(&st, rn,
							  A64_KIND_ND_PTR,
							  a64_off(base) +
								  byte_off);
					else
						state_set(&st, rn,
							  A64_KIND_NONE, 0);
				}
				continue;
			}

			/* Unscaled / Post / Unprivileged / Pre single Load/Store */
			if ((insn & 0x3b200000u) == 0x38000000u) {
				const u32 size = (insn >> 30) & 3u;
				const u32 vr = (insn >> 26) & 1u;
				const u32 opc = (insn >> 22) & 3u;
				const u32 mode = (insn >> 10) & 3u;
				const s32 simm9 =
					sxt32((insn >> 12) & 0x1ffu, 9u);
				const s32 eff = (mode == 1u) ? 0 : simm9;
				const u16 base =
					(rn < A64_REG_COUNT) ? st.reg[rn] : 0u;
				const bool is_load = vr == 0u && opc != 0u &&
						     !(size == 3u && opc == 2u);

				if (is_load) {
					if (size == 3u && opc == 1u &&
					    a64_kind(base) == A64_KIND_ND_PTR) {
						state_set(&st, rd,
							  A64_KIND_ND_LOAD,
							  a64_off(base) + eff);
					} else {
						if (size <= 2u &&
						    a64_kind(base) ==
							    A64_KIND_ND_PTR)
							record_flag_load(
								flag_loads,
								&nflags,
								a64_off(base) +
									eff);
						state_set(&st, rd,
							  A64_KIND_NONE, 0);
					}
				}
				if (mode == 1u || mode == 3u) {
					if (a64_kind(base) == A64_KIND_ND_PTR)
						state_set(&st, rn,
							  A64_KIND_ND_PTR,
							  a64_off(base) +
								  simm9);
					else
						state_set(&st, rn,
							  A64_KIND_NONE, 0);
				}
				continue;
			}

			/* Register-offset / Atomic / Exclusive / Literal LS */
			if ((insn & 0x3b200000u) == 0x38200000u) {
				const u32 size = (insn >> 30) & 3u;
				const u32 vr = (insn >> 26) & 1u;
				const u32 opc = (insn >> 22) & 3u;
				const bool reg_off = (insn & 0x00000c00u) ==
						     0x00000800u;

				if (vr != 0u)
					continue;
				if (reg_off &&
				    (opc == 0u || (size == 3u && opc == 2u)))
					continue;
				state_set(&st, rd, A64_KIND_NONE, 0);
				continue;
			}

			/* ARMv8.4 unscaled ordered LDAPUR* / STLUR* */
			if ((insn & 0x3f200c00u) == 0x19000000u) {
				const u32 size = (insn >> 30) & 3u;
				const u32 opc = (insn >> 22) & 3u;
				const s32 simm9 =
					sxt32((insn >> 12) & 0x1ffu, 9u);
				const u16 base =
					(rn < A64_REG_COUNT) ? st.reg[rn] : 0u;

				if (opc != 0u && !(size == 3u && opc == 2u)) {
					if (size <= 2u &&
					    a64_kind(base) == A64_KIND_ND_PTR)
						record_flag_load(
							flag_loads, &nflags,
							a64_off(base) + simm9);
					state_set(&st, rd, A64_KIND_NONE, 0);
				}
				continue;
			}

			/* Advanced SIMD structure post-indexed Load/Store updates Rn */
			if ((insn & 0xbe800000u) == 0x0c800000u) {
				state_set(&st, rn, A64_KIND_NONE, 0);
				continue;
			}

			/* Literal loads */
			if ((insn & 0x3b000000u) == 0x18000000u) {
				const u32 vr = (insn >> 26) & 1u;
				const u32 opc = (insn >> 30) & 3u;

				if (vr == 0u && opc != 3u)
					state_set(&st, rd, A64_KIND_NONE, 0);
				continue;
			}

			/* Load/Store exclusive, ordered (LDAR/STLR), and CAS/CASP. */
			if ((insn & 0x3f000000u) == 0x08000000u) {
				const u32 size = (insn >> 30) & 3u;
				const u32 o2 = (insn >> 23) & 1u;
				const bool is_load = ((insn >> 22) & 1u) != 0u;
				const u32 o1 = (insn >> 21) & 1u;
				const u32 rs = (insn >> 16) & 31u;
				const u32 rt2 = (insn >> 10) & 31u;

				if (o1 != 0u) {
					if (o2 == 0u && (size & 2u) == 0u) {
						/* CASP* overwrites Rs and Rs + 1. */
						state_set(&st, rs,
							  A64_KIND_NONE, 0);
						state_set(&st, rs + 1u,
							  A64_KIND_NONE, 0);
					} else if (o2 != 0u) {
						/* CAS* overwrites Rs. */
						state_set(&st, rs,
							  A64_KIND_NONE, 0);
					} else if (is_load) {
						/* LDXP / LDAXP write Rt and Rt2. */
						state_set(&st, rd,
							  A64_KIND_NONE, 0);
						state_set(&st, rt2,
							  A64_KIND_NONE, 0);
					} else {
						/* STXP / STLXP write status Rs. */
						state_set(&st, rs,
							  A64_KIND_NONE, 0);
					}
				} else if (o2 == 0u) {
					if (is_load)
						/* LDXR / LDAXR write Rt. */
						state_set(&st, rd,
							  A64_KIND_NONE, 0);
					else
						/* STXR / STLXR write status Rs. */
						state_set(&st, rs,
							  A64_KIND_NONE, 0);
				} else if (is_load) {
					/* LDAR / LDLAR write Rt; STLR writes no GPR. */
					state_set(&st, rd, A64_KIND_NONE, 0);
				}
				continue;
			}
			continue;
		}

		/* Scalar FP / Advanced SIMD: only specific insns write GPR */
		if ((insn & 0x0e000000u) == 0x0e000000u) {
			if (((insn & 0x5f200000u) == 0x1e200000u ||
			     (insn & 0xbfe0ec00u) == 0x0e002c00u) &&
			    rd < A64_REG_COUNT)
				state_set(&st, rd, A64_KIND_NONE, 0);
			continue;
		}

		/* CCMP / CCMN write NZCV; bits 4..0 hold imm nzcv, not Rt. */
		if ((insn & 0x3fe00410u) == 0x3a400000u)
			continue;

		/* Other GPR-writing DP instructions */
		state_set(&st, rd, A64_KIND_NONE, 0);
	}

	if (!have_call)
		return false;

	for (i = 0; i < nflags; i++) {
		if (flag_loads[i] == found_last + 0x28u ||
		    flag_loads[i] == found_last + 0x29u) {
			found_flags = flag_loads[i];
			break;
		}
	}

	if (found_flags == 0u && !(seen_dlookup && seen_dlookup_rcu))
		return false;

	out->dentry_off = found_dentry;
	out->last_off = found_last;
	out->flags_off = found_flags;
	return true;
}
