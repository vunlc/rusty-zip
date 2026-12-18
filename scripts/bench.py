#!/usr/bin/env python3
"""Benchmark rzz (RustyZip CLI) against 7zz and macOS ditto (Archive Utility's engine).

Usage: scripts/bench.py [--work DIR] [--runs N] [--big-mib N] [--small N]

Cases (zip, default level, each tool's default threading):
  * many small files: compress + extract
  * one large file:   compress + extract
plus 7z (LZMA2 -mx5) on the same data for rzz vs 7zz.

Prints a Markdown table of best-of-N wall times. Data is generated deterministically
(mixed text / binary / incompressible) so compression ratios are realistic.
"""
import argparse
import os
import random
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RZZ = os.path.join(ROOT, "target", "release", "rzz")
SEVENZZ = os.environ.get("RUSTYZIP_REF_7ZZ", os.path.join(ROOT, "reference", "7zz"))

WORDS = ("the quick brown fox jumps over lazy dog archive zip rust compress data file "
         "folder value index table record stream block header offset size").split()


def text_bytes(rng, n):
    out = []
    total = 0
    while total < n:
        line = " ".join(rng.choice(WORDS) for _ in range(rng.randint(4, 14))) + "\n"
        out.append(line)
        total += len(line)
    return "".join(out).encode()[:n]


def binary_bytes(rng, n):
    # structured binary: repeating records with small random fields
    rec = bytearray()
    while len(rec) < n:
        rec += (len(rec) // 64).to_bytes(4, "little") + bytes(rng.randrange(8) for _ in range(12))
    return bytes(rec[:n])


def make_small_tree(path, count, rng):
    os.makedirs(path)
    for i in range(count):
        d = os.path.join(path, f"d{i % 50:02d}", f"s{(i // 50) % 20:02d}")
        os.makedirs(d, exist_ok=True)
        size = int(rng.lognormvariate(8.0, 1.2))  # median ~3 KB
        size = max(16, min(size, 256 * 1024))
        kind = i % 4
        if kind == 0:
            data = os.urandom(size)
        elif kind == 1:
            data = binary_bytes(rng, size)
        else:
            data = text_bytes(rng, size)
        with open(os.path.join(d, f"f{i:05d}.{['bin', 'dat', 'txt', 'log'][kind]}"), "wb") as f:
            f.write(data)


def make_big_file(path, mib, rng):
    os.makedirs(path)
    chunk = 1 << 20
    text_pool = text_bytes(rng, 8 * chunk)
    bin_pool = binary_bytes(rng, 4 * chunk)
    with open(os.path.join(path, "big.bin"), "wb") as f:
        for i in range(mib):
            k = i % 8
            if k < 4:
                off = rng.randrange(0, len(text_pool) - chunk)
                f.write(text_pool[off:off + chunk])
            elif k < 6:
                off = rng.randrange(0, len(bin_pool) - chunk)
                f.write(bin_pool[off:off + chunk])
            else:
                f.write(os.urandom(chunk))


def timed(cmd, cwd=None):
    t = time.perf_counter()
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return time.perf_counter() - t


def best(runs, prepare, cmd, cwd=None):
    times = []
    for _ in range(runs):
        prepare()
        times.append(timed(cmd, cwd))
    return min(times)


def rm(p):
    if os.path.isdir(p):
        shutil.rmtree(p)
    elif os.path.exists(p):
        os.remove(p)


def tree_equal(a, b):
    return subprocess.run(["diff", "-rq", a, b], stdout=subprocess.DEVNULL).returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.path.join(ROOT, "target", "bench-work"))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--big-mib", type=int, default=1024)
    ap.add_argument("--small", type=int, default=20000)
    a = ap.parse_args()

    for exe in (RZZ, SEVENZZ):
        if not os.path.exists(exe):
            sys.exit(f"missing {exe} (build with `cargo build --release -p rzz`; scripts/build_reference.sh)")
    rng = random.Random(12345)
    rm(a.work)
    os.makedirs(a.work)
    small = os.path.join(a.work, "small")
    big = os.path.join(a.work, "big")
    print(f"generating {a.small} small files and a {a.big_mib} MiB file in {a.work} ...", file=sys.stderr)
    make_small_tree(small, a.small, rng)
    make_big_file(big, a.big_mib, rng)

    results = []  # (case, op, tool, seconds, archive size)
    for case, src in (("small", small), ("big", big)):
        name = os.path.basename(src)
        for tool in ("rzz", "7zz", "ditto"):
            arc = os.path.join(a.work, f"{case}-{tool}.zip")
            out = os.path.join(a.work, f"{case}-{tool}-out")
            if tool == "ditto":
                ccmd = ["ditto", "-c", "-k", "--keepParent", src, arc]
                xcmd = ["ditto", "-x", "-k", arc, out]
            else:
                exe = RZZ if tool == "rzz" else SEVENZZ
                ccmd = [exe, "a", "-tzip", "-y", arc, src]
                xcmd = [exe, "x", "-y", f"-o{out}", arc]
            tc = best(a.runs, lambda: rm(arc), ccmd)
            size = os.path.getsize(arc)
            tx = best(a.runs, lambda: rm(out), xcmd)
            ok = tree_equal(src, os.path.join(out, name))
            results.append((case, "zip", tool, tc, tx, size, ok))
            print(f"  {case} zip {tool}: c={tc:.2f}s x={tx:.2f}s size={size} ok={ok}", file=sys.stderr)
            rm(out)
        for tool in ("rzz", "7zz"):
            exe = RZZ if tool == "rzz" else SEVENZZ
            arc = os.path.join(a.work, f"{case}-{tool}.7z")
            out = os.path.join(a.work, f"{case}-{tool}-out7")
            tc = best(a.runs, lambda: rm(arc), [exe, "a", "-t7z", "-y", arc, src])
            size = os.path.getsize(arc)
            tx = best(a.runs, lambda: rm(out), [exe, "x", "-y", f"-o{out}", arc])
            ok = tree_equal(src, os.path.join(out, name))
            results.append((case, "7z", tool, tc, tx, size, ok))
            print(f"  {case} 7z {tool}: c={tc:.2f}s x={tx:.2f}s size={size} ok={ok}", file=sys.stderr)
            rm(out)

    labels = {"small": f"{a.small:,} small files", "big": f"{a.big_mib} MiB file"}
    print(f"\nBest of {a.runs} runs, wall time.\n")
    print("| Data | Format | Tool | Compress | Extract | Archive size | Round trip |")
    print("|---|---|---|---|---|---|---|")
    for case, fmt, tool, tc, tx, size, ok in results:
        print(f"| {labels[case]} | {fmt} | {tool} | {tc:.2f} s | {tx:.2f} s | {size / 1048576:.1f} MiB | {'identical' if ok else 'DIFFERS'} |")
    rm(a.work)


if __name__ == "__main__":
    main()
