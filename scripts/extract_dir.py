#!/usr/bin/env python3
"""Lift the directory-guard block out of src/dir_hook.c for the host test.

The block needs inodes and a dcache, so it is compiled for the kernel only; the
host test needs the same source. It is extracted rather than copied so a change
in one place cannot leave a stale copy in the other, and this refuses to produce
anything when the markers or the pieces they are supposed to contain are gone.

What the block does now is a question about a per-parent perfect table: the
parent's struct dir_index is built at publication with full_name_hash(parent, ...),
and a query hands the VFS's own nd->last.hash to dir_index_hidden()/dir_index_mask().
The names below are that implementation's, and the probing helpers the index
replaced are checked for absence, so a half-reverted block cannot be lifted and
tested as if it were new.
"""
import pathlib
import sys

BEGIN = "/* TOSYA_DIR_BEGIN"
END = "/* TOSYA_DIR_END */"
NEEDED = ("tosya_lookup", "dir_guard_add_inode", "dir_guard_remove_all",
          "dir_names_apply", "dir_stage_add", "dir_mask_make",
          "dir_vfs_hash(", "dir_index_build(", "dir_index_hidden(",
          "dir_index_mask(", "dir_index_lookup(", "dir_index_pos(",
          "dir_index_bucket(", "dir_guards_index(", "tosya_dir_walk_last(",
          "dir_edge8(", "full_name_hash(", "g->orig->lookup(", "g_dir_iop",
          "dir_index_caller(", "dir_index_mask_slot(", "dir_mask_slot_fill(")
# Gone with the probe run and the set-wide scan: a query is one table lookup.
# One copy per inode, and a scan of the guards before the pointer compare, are the
# design this replaced: the block must not still carry either.
# The host tests carry no counter seam of their own either: what a walk did is
# either the answer it returned or a per-line count of this source (gcov), never a
# number the block itself bumps for a test.
GONE = ("dir_hidden_probe(const struct dir_names", "dir_mask_find(",
        "dir_bytes_eq(", "g_dir_empty_names", "struct dir_pair",
        "DIR_PAIR_PROBES", "ix->pair[pos]", "g->iop = *orig",
        "dir->i_op == &g->iop", "&g->iop", "TOSYA_DIR_TEST", "g_dir_test_")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    src = (root / "src" / "dir_hook.c").read_text()
    if BEGIN not in src or END not in src:
        print("extract_dir: the markers are gone from src/dir_hook.c",
              file=sys.stderr)
        return 1
    body = src.split(BEGIN, 1)[1].split("\n", 1)[1].split(END, 1)[0]
    for need in NEEDED:
        if need not in body:
            print(f"extract_dir: the block has no {need!r}", file=sys.stderr)
            return 1
    for gone in GONE:
        if gone in body:
            print(f"extract_dir: the block still has {gone!r}",
                  file=sys.stderr)
            return 1
    out = root / "build" / "dir_block.inc"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body)
    print(f"extract_dir: {len(body.splitlines())} lines -> "
          f"{out.relative_to(root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
