#!/usr/bin/env python3
"""Overhead and repeatability measurement (weeks 15-16).

  sudo ./scripts/measure.py --runs 10                  # idle, sequential collectors
  sudo ./scripts/measure.py --runs 10 --load           # with CPU load on all cores
  sudo ./scripts/measure.py --runs 10 --parallel       # week-16 improvement candidate

Each scan runs as a separate process; os.wait4() gives that process's own CPU
time and peak memory. Results: results/measure-<label>.csv + printed summary.
"""
import argparse
import csv
import json
import multiprocessing as mp
import os
import statistics as st
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def burn(stop):
    x = 0
    while not stop.is_set():
        x = (x * 7 + 1) % 1000003


def one_scan(args):
    cmd = [sys.executable, "-m", "grandmashield", "scan", "--json", "--profile", args.profile]
    if args.parallel:
        cmd.append("--parallel")
    env = dict(os.environ, PYTHONPATH=ROOT)
    t0 = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    out = p.stdout.read()
    _, status, ru = os.wait4(p.pid, 0)
    wall = time.perf_counter() - t0
    rep = json.loads(out)
    coll = {k: v["duration_ms"] for k, v in rep["observations"].items()}
    return {"wall_s": wall, "cpu_s": ru.ru_utime + ru.ru_stime, "maxrss_mb": ru.ru_maxrss / 1024,
            "score": rep["score"], "findings": sorted(f["rule_id"] for f in rep["findings"]),
            "outcomes": {r["rule_id"]: r["outcome"] for r in rep["results"]}, "collectors": coll}


def summary(xs):
    return f"mean {st.mean(xs):.3f}  sd {st.pstdev(xs):.3f}  min {min(xs):.3f}  max {max(xs):.3f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--profile", default="default")
    ap.add_argument("--parallel", action="store_true")
    ap.add_argument("--load", action="store_true", help="busy-loop on every CPU core while measuring")
    ap.add_argument("--warmup", type=int, default=1, help="discarded warm-up runs (startup noise)")
    a = ap.parse_args()
    label = ("parallel" if a.parallel else "sequential") + ("-load" if a.load else "-idle")

    stop, workers = mp.Event(), []
    if a.load:
        workers = [mp.Process(target=burn, args=(stop,), daemon=True) for _ in range(os.cpu_count() or 1)]
        for w in workers:
            w.start()
    try:
        for _ in range(a.warmup):
            one_scan(a)
        runs = [one_scan(a) for _ in range(a.runs)]
    finally:
        stop.set()
        for w in workers:
            w.join(timeout=2)

    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    path = os.path.join(ROOT, "results", f"measure-{label}.csv")
    coll_names = sorted(runs[0]["collectors"])
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "wall_s", "cpu_s", "maxrss_mb", "score", "findings"] + [f"ms_{c}" for c in coll_names])
        for i, r in enumerate(runs, 1):
            w.writerow([i, f"{r['wall_s']:.4f}", f"{r['cpu_s']:.4f}", f"{r['maxrss_mb']:.1f}", r["score"],
                        " ".join(r["findings"])] + [r["collectors"].get(c, "") for c in coll_names])

    ref = runs[0]["outcomes"]
    identical = sum(1 for r in runs if r["outcomes"] == ref)
    differing = sorted({k for r in runs for k in r["outcomes"] if r["outcomes"][k] != ref.get(k)})
    print(f"Configuration: {label}, {a.runs} runs (+{a.warmup} warm-up), profile {a.profile}")
    print(f"  wall time (s): {summary([r['wall_s'] for r in runs])}")
    print(f"  CPU time  (s): {summary([r['cpu_s'] for r in runs])}")
    print(f"  peak RSS (MB): {summary([r['maxrss_mb'] for r in runs])}")
    print(f"  scores: {sorted(set(r['score'] for r in runs))}")
    print(f"  repeatability: {identical}/{len(runs)} runs reached identical rule outcomes"
          + (f"; differing rules: {differing}" if differing else ""))
    slow = sorted(((st.mean(r["collectors"][c] for r in runs), c) for c in coll_names), reverse=True)[:4]
    print("  slowest collectors (mean ms): " + ", ".join(f"{c} {m:.0f}" for m, c in slow))
    print(f"CSV written to {path}")


if __name__ == "__main__":
    main()
