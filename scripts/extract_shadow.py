#!/usr/bin/env python3
"""Lift the inode shadow + cuckoo index blocks for the host test.

The blocks are compiled for the kernel only (they need inodes), so the host
test extracts them directly from the shipped sources so a change in one place
cannot leave a stale copy in the other.
"""
import pathlib
import sys

BEGIN = "/* TOSYA_SHADOW_BEGIN"
END = "/* TOSYA_SHADOW_END */"
PARTS = ("src/inode_internal.h", "src/inode_index.c", "src/inode_hook.c")
NEEDED = ("tosya_shadow_open", "shadow_arm(", "shadow_find(", "shadow_drop_id",
          ".owner", "i_count", "tosya_apk_remove")


def extract_block(path: pathlib.Path) -> str:
    src = path.read_text()
    if BEGIN not in src or END not in src:
        raise ValueError(f"missing shadow markers in {path.name}")
    return src.split(BEGIN, 1)[1].split("\n", 1)[1].split(END, 1)[0]


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    chunks = []
    for rel in PARTS:
        try:
            chunks.append(extract_block(root / rel))
        except ValueError as err:
            print(f"extract_shadow: {err}", file=sys.stderr)
            return 1
    body = "\n".join(chunks)
    for need in NEEDED:
        if need not in body:
            print(f"extract_shadow: the block has no {need!r}", file=sys.stderr)
            return 1
    out = root / "build" / "shadow_block.inc"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body)
    print(f"extract_shadow: {len(body.splitlines())} lines -> "
          f"{out.relative_to(root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
