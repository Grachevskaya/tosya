#!/usr/bin/env python3
"""Read the side-channel runs and print the tables of the report.

Input: the logs of scripts/run-sc-qemu.sh (one boot each), which hold the CSV lines of
scripts/qemu/sidechannel.inc:

    sc,<phase>,<group>,<param>,<round>,<ticks>,<batch>
    sccache,raw,<group>,<nodes>,<d_n1>,<d_n2>,<neg>,<d_neg1>,<d_neg2>

ns per lookup = ticks * 1e9 / (hz * batch), where hz is CNTFRQ_EL0 from scfreq.

Three statistics, because each answers a different question:

  median      over the rounds of one boot, then the median of the boots: the number to quote
  spread      max - min of the three boot medians: how much the same measurement moves between
              boots, which is the noise floor of this harness
  paired      for two groups measured in the same round, median(t_a - t_b) over the rounds, per
              boot, then the median of the boots. The two batches of a round are adjacent in time,
              so whatever the host was doing cancels; this is the statistic a small difference is
              read from, and its spread is the noise of that difference

Usage: scripts/sc-report.py [LOG ...]        default: .scratch/sc-runs/*.log
"""
import glob
import re
import statistics as st
import sys

LENS = (4, 16, 32, 64, 127, 200)


def load(path):
    samples = {}
    meta = {"freq": None, "floor": None, "cache": {}, "sem": {}}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("scfreq,"):
                meta["freq"] = float(line.split(",")[1])
            elif line.startswith("scfloor,"):
                p = line.split(",")
                meta["floor"] = (float(p[1]), float(p[2]))
            elif line.startswith("sc,"):
                p = line.split(",")
                if len(p) != 7:
                    continue
                key = (p[1], p[2], int(p[3]))
                samples.setdefault(key, []).append(
                    (int(p[4]), float(p[5]) / int(p[6])))
            elif line.startswith("sccache,raw,"):
                p = line.split(",")
                meta["cache"][p[2]] = [int(x) for x in p[3:9]]
            elif line.startswith("scsem,"):
                p = line.split(",")
                meta["sem"].setdefault((p[1], p[2]), (int(p[4]), int(p[5])))
    return samples, meta


def ns(meta, key, samples):
    """ns per lookup of every sample of one (phase, group, param)."""
    hz = meta["freq"] or 1e9
    return [(rnd, per_lookup * 1e9 / hz) for rnd, per_lookup in samples[key]]


class Run:
    def __init__(self, path):
        self.path = path
        self.samples, self.meta = load(path)

    def med(self, key):
        v = [x for _, x in ns(self.meta, key, self.samples)]
        return st.median(v) if v else None

    def rounds(self, key):
        return dict(ns(self.meta, key, self.samples))


def three(runs, key):
    v = [r.med(key) for r in runs]
    v = [x for x in v if x is not None]
    if not v:
        return None
    return st.median(v), max(v) - min(v), len(v)


def paired(runs, ka, kb):
    """median of the per-round difference of two groups, per boot, then across boots."""
    out = []
    for r in runs:
        a, b = r.rounds(ka), r.rounds(kb)
        if not a or not b:
            continue
        d = [a[k] - b[k] for k in sorted(set(a) & set(b))]
        if d:
            out.append(st.median(d))
    if not out:
        return None
    return st.median(out), (max(out) - min(out)) if len(out) > 1 else 0.0, len(out)


def fit(points):
    """T = I + S*len by least squares over (len, ns)."""
    n = len(points)
    if n < 2:
        return None
    sx = sum(p[0] for p in points)
    sy = sum(p[1] for p in points)
    sxx = sum(p[0] * p[0] for p in points)
    sxy = sum(p[0] * p[1] for p in points)
    den = n * sxx - sx * sx
    if den == 0:
        return None
    s = (n * sxy - sx * sy) / den
    i = (sy - s * sx) / n
    mean = sy / n
    ss_tot = sum((p[1] - mean) ** 2 for p in points)
    ss_res = sum((p[1] - (i + s * p[0])) ** 2 for p in points)
    r2 = 1 - ss_res / ss_tot if ss_tot else 0.0
    return i, s, r2


def fmt(v, unit="ns"):
    if v is None:
        return "-"
    if unit == "us":
        return f"{v / 1000:.3f}"
    return f"{v:.0f}"


def cell(t, unit="us"):
    """median with the boot-to-boot spread beside it."""
    if t is None:
        return "-"
    m, spread, n = t
    return f"{fmt(m, unit)} ± {fmt(spread, unit)}"


def dcell(t):
    if t is None:
        return "-"
    m, spread, n = t
    sign = "+" if m >= 0 else "-"
    return f"{sign}{abs(m):.0f} ± {spread:.0f}"


def main() -> int:
    paths = sys.argv[1:] or sorted(glob.glob(".scratch/sc-runs/*.log"))
    if not paths:
        print("sc-report: no logs", file=sys.stderr)
        return 1
    runs = [Run(p) for p in paths]
    print(f"<!-- {len(runs)} runs: "
          + ", ".join(p.split("/")[-1] for p in paths) + " -->")
    print()
    for r in runs:
        f = r.meta["floor"]
        print(f"<!-- {r.path}: {len(r.samples)} keys, freq {r.meta['freq']:.0f} Hz, "
              f"tsc floor mean {f[0]:.0f} ns min {f[1]:.0f} ns -->")
    print()

    def table(title, head, rows, note=None):
        print(f"#### {title}")
        print()
        if note:
            print(note)
            print()
        print("| " + " | ".join(head) + " |")
        print("|" + "|".join("---" for _ in head) + "|")
        for row in rows:
            print("| " + " | ".join(str(c) for c in row) + " |")
        print()

    # ---- A1: the length axis -------------------------------------------------
    rows = []
    for ln in LENS:
        rows.append([ln] + [cell(three(runs, ("A1", g, ln))) for g in
                            ("hidden", "absent", "visible")] +
                    [dcell(paired(runs, ("A1", "hidden", ln), ("A1", "absent", ln)))])
    table("A1 一个受保护父目录下的同等代价：len x 三组（us/lookup，中位 ± 三次启动极差）",
          ["len", "hidden", "absent", "visible", "Δ(hidden-absent)"], rows,
          "hidden 与 absent 的返回值都是 ENOENT，两者之差才是泄漏；visible 走成功路径，"
          "与 absent 不同是设计如此（多一次 getattr）。")
    print("拟合 T = I + S·len：每次启动单独拟合六点，再取三次的中位（I 单位 ns，S 单位 ns/byte）：")
    print()
    print("| group | I (ns) | S (ns/byte) | S 的三次极差 | R² (中位次) |")
    print("|---|---|---|---|---|")
    slopes = {}
    for g in ("hidden", "absent", "visible"):
        fits = []
        for r in runs:
            pts = [(ln, r.med(("A1", g, ln))) for ln in LENS
                   if r.med(("A1", g, ln)) is not None]
            f = fit(pts)
            if f:
                fits.append(f)
        if not fits:
            continue
        slopes[g] = [f[1] for f in fits]
        s_med = st.median(slopes[g])
        r2 = st.median([f[2] for f in fits])
        print(f"| {g} | {st.median([f[0] for f in fits]):.0f} | {s_med:.2f} | "
              f"{max(slopes[g]) - min(slopes[g]):.2f} | {r2:.3f} |")
    if "hidden" in slopes and "absent" in slopes:
        d = [a - b for a, b in zip(slopes["hidden"], slopes["absent"])]
        print()
        print(f"S(hidden) - S(absent) 逐次启动：{', '.join(f'{x:+.2f}' for x in d)} "
              f"ns/byte")
    print()

    # ---- A2: collision and long names ---------------------------------------
    rows = []
    for g in ("hidden", "absent", "near", "long255"):
        rows.append([g, cell(three(runs, ("A2", g, 16 if g != "long255" else 255)))])
    near = paired(runs, ("A2", "near", 16), ("A2", "absent", 16))
    hid = paired(runs, ("A2", "hidden", 16), ("A2", "absent", 16))
    table("A2 碰撞轴：与隐藏名同 len 只差最后一字节 / 比集合内最长名字还长 39 字节",
          ["group", "us/lookup"], rows,
          f"near-absent = {dcell(near)} ns，hidden-absent = {dcell(hid)} ns。")

    # ---- A4: the prefix axis ------------------------------------------------
    rows = []
    ref = three(runs, ("A4", "ref", 0))
    for i in range(1, 16):
        t = three(runs, ("A4", "prefix", i))
        d = paired(runs, ("A4", "prefix", i), ("A4", "ref", 0))
        rows.append([i, cell(t), dcell(d)])
    table("A4 前缀轴：与隐藏的 16 字节名字共享前 N 字节（N=1..15）",
          ["N", "us/lookup", "Δ vs ref"], rows,
          f"ref 是不共享前缀的 16 字节不存在名：{cell(ref)}。"
          "若快路径里有 memcmp 提前退出，这里会随 N 出现台阶。")

    # ---- B: the occupancy axis ----------------------------------------------
    rows = []
    for occ, tag in ((1, "B1"), (10, "B10"), (50, "B50"), (1001, "B1b")):
        rows.append([occ if tag != "B1b" else "1 (again)",
                     cell(three(runs, ("B", "hidden", occ))),
                     cell(three(runs, ("B", "absent", occ))),
                     dcell(paired(runs, ("B", "hidden", occ), ("B", "absent", occ))),
                     cell(three(runs, ("B", "long255", occ)))])
    table("B 占用轴：集合里 1 / 10 / 50 个名字时同一个查询的代价",
          ["set size", "hidden", "absent", "Δ(hidden-absent)", "absent len 255"], rows,
          "最后一行是在同一集合规模下把名字换成 255 字节（集合里最长的是 16 字节）。")

    # ---- C: the negative cache ----------------------------------------------
    rows = []
    for g in ("hidden", "absent", "visible"):
        c1 = three(runs, ("C1", g, 0))
        c2 = three(runs, ("C2", g, 0))
        c100 = three(runs, ("C100", g, 0))
        rows.append([g, cell(c1), cell(c2), cell(c100)])
    table("C 负缓存轴：同一个名字第 1 / 2 / 100 次查询（ext4 父目录）",
          ["group", "pass 1", "pass 2", "pass 100"], rows,
          "第 1 次是 dcache 里没有这个 dentry 的那一次；第 2 次起是稳态。")

    # ---- D: the caller axis -------------------------------------------------
    rows = []
    for tag in ("c10123", "c10124", "c1000"):
        rows.append([tag] + [
            cell(three(runs, ("D", f"{tag}_{g}", int(tag[1:]))))
            for g in ("hidden", "wild", "visible", "absent")])
    table("D 调用者轴：同一组名字由三种身份查询（10123 隐藏 / 10124 打 tag 但不隐藏 / 1000 无 tag）",
          ["caller", "hidden", "wildcard", "visible", "absent"], rows,
          "返回值语义：10123 对 hidden/wild 是 ENOENT；10124 对 hidden 可见、对 wildcard 仍 ENOENT；"
          "1000 对两者都可见（tag==0 直接放行）。语义差异是设计，下面比较的是**语义相同的**两组。")
    print("同一语义、不同身份：")
    print()
    print("| 对比 | Δ (ns, median [spread]) |")
    print("|---|---|")
    for a, b, why in (
            (("D", "c10124_visible", 10124), ("D", "c1000_visible", 1000),
             "都看得见 visible 名：打 tag 但不隐藏 vs 无 tag"),
            (("D", "c10124_hidden", 10124), ("D", "c1000_hidden", 1000),
             "都看得见 hidden 名：打 tag 但不隐藏 vs 无 tag"),
            (("D", "c10123_hidden", 10123), ("D", "c10123_absent", 10123),
             "10123 自己：hidden 与 absent 都是 ENOENT"),
            (("D", "c10124_wild", 10124), ("D", "c10123_wild", 10123),
             "wildcard 名对两个有 tag 的调用者都是 ENOENT"),
    ):
        print(f"| {why} | {dcell(paired(runs, a, b))} |")
    print()

    # ---- E: concurrency -----------------------------------------------------
    rows = []
    for ph, g in (("hidden", "hidden"), ("absent", "absent"),
                  ("cg_hidden", "cg_hidden"), ("cg_absent", "cg_absent")):
        cells = []
        for nt in (1, 2, 4, 8):
            t = three(runs, ("E", g, nt))
            cells.append(fmt(t[0], "us") if t else "-")
        rows.append([ph] + cells)
    table("E 并发轴：1/2/4/8 个线程同时查询同一个名字（us per lookup，聚合吞吐的倒数）",
          ["target", "1", "2", "4", "8"], rows,
          "数字越小越快；一个线性扩展的 lookup 应当按线程数下降，"
          "被同一把锁串起来的会停在原地或上升。")

    # ---- G: kernfs against ext4 --------------------------------------------
    rows = []
    for g in ("cg_hidden", "cg_visible", "cg_absent", "cg_fresh",
              "sys_hidden", "sys_absent",
              "ex_hidden", "ex_absent", "ex_fresh"):
        key = ("G", g, 0)
        rows.append([g, cell(three(runs, key))])
    gpair = paired(runs, ("G", "cg_hidden", 0), ("G", "cg_absent", 0))
    table("G 两个文件系统上的同形对比（单次查询，us/lookup）",
          ["group", "us/lookup"], rows,
          "cg_* 是 /sys/fs/cgroup/apps（kernfs），sys_* 是 /sys/fs/cgroup/system（kernfs），"
          "ex_* 是 /data/user/0（ext4）。*_fresh 是**从没查过**的普通不存在名，"
          "它的代价就是一次完全 miss 的 dcache 查找。"
          f"同轮配对 cg_hidden - cg_absent = {dcell(gpair)} ns（判据 |Δ| ≤ 500 ns）。")

    # ---- K: the yardstick ---------------------------------------------------
    rows = []
    for tag, uid in (("K1", 10123), ("K1000", 1000)):
        rows.append([uid, cell(three(runs, (tag, "protected", 0))),
                     cell(three(runs, (tag, "plain", 0))),
                     dcell(paired(runs, (tag, "protected", 0), (tag, "plain", 0)))])
    table("K 尺子：同一个不存在名在受保护父目录与未注册父目录下的差（绝对路径，四段）",
          ["caller", "protected", "plain", "Δ"], rows,
          "Δ 就是 guard 扫描加定点探针这一段的代价；打 tag 的调用者付它，无 tag 的完全不进探针。"
          "本报告里其余所有差值都和这一行比。")

    # ---- sccache ------------------------------------------------------------
    print("#### 负 dentry 计数（/proc/sys/fs/dentry-state，64 个名字各查一遍后）")
    print()
    print("| group | 起始 negative 总数 | 第一遍 Δ dcache | 第一遍 Δ negative "
          "| 第二遍 Δ dcache | 第二遍 Δ negative |")
    print("|---|---|---|---|---|---|")
    for g in ("ext4_hidden", "ext4_absent", "cg_hidden", "cg_absent"):
        cols = []
        for i in (3, 1, 4, 2, 5):
            v = []
            for r in runs:
                c = r.meta["cache"].get(g)
                if c:
                    v.append(c[i])
            cols.append("/".join(str(x) for x in v) if v else "-")
        print(f"| {g} | " + " | ".join(cols) + " |")
    print()

    # ---- semantics ---------------------------------------------------------
    print("#### 语义核对（一次查询的返回值；0 = 看得见）")
    print()
    print("| phase | group | rc | errno |")
    print("|---|---|---|---|")
    seen = set()
    for r in runs:
        for k, v in r.meta["sem"].items():
            if k in seen:
                continue
            seen.add(k)
            print(f"| {k[0]} | {k[1]} | {v[0]} | {v[1]} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
