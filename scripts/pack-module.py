#!/usr/bin/env python3
"""Assemble a flashable KernelSU / APatch / Magisk module zip for tosya."""
import argparse
import pathlib
import stat
import time
import zipfile


def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=time.localtime()[:6])
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # UNIX
    zi.external_attr = (stat.S_IFREG | mode) << 16
    zf.writestr(zi, data)


def read_lf(path: pathlib.Path) -> bytes:
    raw = path.read_bytes()
    if b"\r" in raw:
        raw = raw.replace(b"\r\n", b"\n")
    return raw


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ko-dir", type=pathlib.Path, default=root / "build/ko")
    ap.add_argument(
        "--sync-bin", type=pathlib.Path, default=root / "build/dist/tosya-sync"
    )
    ap.add_argument(
        "--uidbench", type=pathlib.Path, default=root / "build/dist/uidbench"
    )
    ap.add_argument("--module-dir", type=pathlib.Path, default=root / "module")
    ap.add_argument(
        "--out", type=pathlib.Path, default=root / "build/dist/tosya-arm64.zip"
    )
    args = ap.parse_args()

    kos = sorted(args.ko_dir.glob("*_arm64_tosya.ko"))
    if len(kos) != 8:
        raise SystemExit(f"expected 8 KMI .ko files in {args.ko_dir}, found {len(kos)}")

    if not args.sync_bin.is_file():
        raise SystemExit(f"missing tosya-sync binary: {args.sync_bin}")
    sync_bytes = args.sync_bin.read_bytes()
    if not sync_bytes.startswith(b"\x7fELF"):
        raise SystemExit(f"not an ELF binary: {args.sync_bin}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    scripts = [
        "customize.sh",
        "load.sh",
        "post-fs-data.sh",
        "boot-completed.sh",
        "service.sh",
        "action.sh",
    ]
    with zipfile.ZipFile(args.out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_bytes(zf, "module.prop", read_lf(args.module_dir / "module.prop"), 0o644)
        for name in scripts:
            add_bytes(zf, name, read_lf(args.module_dir / name), 0o755)
        add_bytes(zf, "bin/tosya-sync", sync_bytes, 0o755)
        if args.uidbench.is_file():
            ub = args.uidbench.read_bytes()
            if ub.startswith(b"\x7fELF"):
                add_bytes(zf, "bin/uidbench", ub, 0o755)
        for ko in kos:
            add_bytes(zf, f"ko/{ko.name}", ko.read_bytes(), 0o644)

    print(
        f"Packaged {args.out} ({args.out.stat().st_size} bytes, {len(kos)} KMIs)"
    )


if __name__ == "__main__":
    main()
