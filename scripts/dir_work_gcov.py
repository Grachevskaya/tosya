#!/usr/bin/env python3
"""Read the per-line counts gcov left for the lifted directory-guard block.

scripts/dir_work_test.c is built with --coverage and its counters are reset after the
name set is installed, so a .gcov file describes the lookups and nothing else. What
this prints is the handful of lines that answer "how much work": the hash loop,
dir_index_hidden()'s one direct lookup (and the one extra wildcard lookup a
caller-0 set asks for), its slot read and compare, the guard scan, the walk
preparation, the per-parent index build and the cold-path mask lookup, each as the
number of times that line ran.

Usage: dir_work_gcov.py BLOCK.gcov [--subtract EARLIER.gcov]
With --subtract, the difference is printed, which is how the second walk of a name is
separated from the first without a second process having to exist.
"""
import argparse
import re
import sys

# (name, a piece of the source line, which occurrence) -- occurrences are in file
# order, which is the order the block defines them in.
WANTED = (
    ("lookup_calls", "static struct dentry *tosya_lookup(struct inode *dir", 1),
    ("hash_calls", "u64 h = 0xcbf29ce484222325ull;", 1),
    ("hash_iters", "while (len--)", 1),
    ("hidden_calls", "static inline u32 dir_index_hidden(", 1),
    ("wild_branch", "if (ix->has_wild != 0u &&", 1),
    ("slot_reads", "const struct dir_slot *slot = &ix->slot[pos];", 1),
    ("key_compares", "const u32 same = (u32)(diff == 0u);", 1),
    ("hit_selects", "return (slot->ent - 1u) | (0u - (same ^ 1u));", 1),
    ("guard_visits", "if (READ_ONCE(g_dir_guard_ht[pos].inode) == dir)", 1),
    ("walk_last_calls",
     "bool tosya_dir_walk_last(struct dentry *parent,", 1),
    ("mask_find_calls", "u32 dir_index_mask(const struct dir_index *ix,",
     1),
    ("index_build_calls", "struct dir_index *dir_index_build(", 1),
    ("index_publish_calls", "ix->name_hash[i] = dir_vfs_hash(parent, name, e->len);", 1),
    # Appended, so the columns above keep their positions: the pointer compare that
    # replaces the guard scan, the caller bit that replaces the key, and the cold
    # path's direct map -- its one load, the answers it gives, the ones it leaves to
    # the perfect table.
    ("iop_check", "if (dir == NULL || !dir_iop_is_ours(READ_ONCE(dir->i_op)))", 1),
    ("caller_gate", "if (!dir_index_caller(ix, own_app))", 1),
    ("mask_pos_loads",
     "const u32 v = ix->mask_slot[hash & ix->mask_pos_mask];", 1),
    ("mask_direct", "if (e != DIR_MASK_SLOT_MISS)", 1),
    ("mask_table",
     "return dir_index_mask_perfect(ix, hash, len, head8, tail8);", 1),
)


# "8*" is a count whose branches were not all taken, "1.5k" a large one.
LINE = re.compile(
    r"^\s*(?P<count>#####|-|\d+(?:\.\d+)?[kM]?)\*?\s*:\s*(?P<line>\d+):(?P<src>.*)$",
    re.S)


def parse_count(raw):
    if raw == "#####":
        return 0
    if raw == "-":
        return None
    if raw[-1] in "kM":
        return int(float(raw[:-1]) * (1000 if raw[-1] == "k" else 1000000))
    return int(raw)


def parse(path):
    """lineno -> count (None for a line the compiler says cannot run)."""
    counts = {}
    text = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.match(line)
            if not m:
                continue
            counts[int(m.group("line"))] = parse_count(m.group("count"))
            text[int(m.group("line"))] = m.group("src")
    return counts, text


def pick(counts, text, needle, occurrence):
    hits = [ln for ln in sorted(text) if needle in text[ln]]
    if len(hits) < occurrence:
        raise SystemExit(
            f"dir_work_gcov: {needle!r} appears {len(hits)} time(s), "
            f"needed {occurrence}")
    ln = hits[occurrence - 1]
    got = counts.get(ln)
    return 0 if got is None else got


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("gcov")
    ap.add_argument("--subtract")
    args = ap.parse_args()

    counts, text = parse(args.gcov)
    values = {name: pick(counts, text, needle, occ)
              for name, needle, occ in WANTED}
    if args.subtract:
        base_counts, base_text = parse(args.subtract)
        base = {name: pick(base_counts, base_text, needle, occ)
                for name, needle, occ in WANTED}
        values = {k: values[k] - base[k] for k in values}
    print(",".join(str(values[name]) for name, _, _ in WANTED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
