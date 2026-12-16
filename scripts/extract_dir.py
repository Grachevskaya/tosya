#!/usr/bin/env python3
"""Lift the directory-guard blocks out of src/dir_*.{h,c} for the host tests.

The blocks need inodes and a dcache, so they are compiled for the kernel only;
the host tests extract them directly from the shipped sources so a change in
one place cannot leave a stale copy in the other.
"""
import pathlib
import sys

BEGIN = "/* TOSYA_DIR_BEGIN"
END = "/* TOSYA_DIR_END */"
PARTS = ("src/dir_internal.h", "src/dir_mask.c", "src/dir_index.c",
         "src/dir_guard.c")
NEEDED = ("dir_guard_add_inode", "dir_guard_remove_all", "dir_names_apply",
          "dir_stage_add", "dir_mask_make", "dir_vfs_hash(",
          "dir_index_build(", "dir_index_hidden(", "dir_index_lookup(",
          "dir_bucket_pos(", "dir_fp_make(",
          "tosya_dir_walk_last(", "dir_edge8(",
          "full_name_hash(", "g_dir_pool", "dir_index_caller(",
          "dir_name_is_mask_syntax(", "dir_mid_fold(",
          "tosya_dir_evict_inode(", "tosya_dir_rebind_inode(",
          "dir_rebuild_pending(", "DIR_GUARD_RETIRING",
          "tosya_dir_rename_forbidden(", "dir_guard_counts(")
GONE = ("dir_hidden_probe(const struct dir_names", "dir_mask_find(",
        "dir_bytes_eq(", "g_dir_empty_names", "struct dir_pair",
        "DIR_PAIR_PROBES", "ix->pair[pos]", "TOSYA_DIR_TEST", "g_dir_test_",
        "dir_mask_hash(")


def extract_block(path: pathlib.Path) -> str:
    src = path.read_text()
    if BEGIN not in src or END not in src:
        raise ValueError(f"missing markers in {path.name}")
    return src.split(BEGIN, 1)[1].split("\n", 1)[1].split(END, 1)[0]


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    chunks = []
    for rel in PARTS:
        try:
            chunks.append(extract_block(root / rel))
        except ValueError as err:
            print(f"extract_dir: {err}", file=sys.stderr)
            return 1
    body = "\n".join(chunks)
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
