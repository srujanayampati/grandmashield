#!/usr/bin/env python3

"""Overhead and repeatability measurement for GrandmaShield."""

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
    cmd = [
        sys.executable, "-m", "grandmashield", "scan",
        "--json", "--profile", args.profile
    ]

    if args.parallel:
        cmd.append("--parallel")

    env = dict(os.environ, PYTHONPATH=ROOT)
    t0 = time.perf_counter()

    p = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env
    )

    out = p.stdout.read()
    _, status, usage = os.wait4(p.pid, 0)
    wall = time.perf_counter() - t0
    exit_code = os.waitstatus_to_exitcode(status)

    if exit_code not in ( 0,1):
        raise RuntimeError(
            f"Scan failed with exit code {exit_code}"
        )

    try:
        report = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Scan returned invalid JSON") from exc

    required = {"score", "findings", "results", "observations"}
    missing = required - report.keys()

    if missing:
        raise RuntimeError(
            f"Scan JSON is missing fields: {sorted(missing)}"
        )

    findings = sorted(
        finding["rule_id"] for finding in report["findings"]
    )

    outcomes = {
        result["rule_id"]: result["outcome"]
        for result in report["results"]
    }

    collectors = {
        name: observation["duration_ms"]
        for name, observation in report["observations"].items()
    }

    return {
        "wall_s": wall,
        "cpu_s": usage.ru_utime + usage.ru_stime,
        "maxrss_mb": usage.ru_maxrss / 1024,
        "score": report["score"],
        "findings": findings,
        "outcomes": outcomes,
        "collectors": collectors
    }


def summary(values):
    return (
        f"mean {st.mean(values):.3f}  "
        f"sd {st.pstdev(values):.3f}  "
        f"min {min(values):.3f}  "
        f"max {max(values):.3f}"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Measure GrandmaShield scan overhead and repeatability."
    )

    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--profile", default="default")
    parser.add_argument("--parallel", action="store_true")

    load_group = parser.add_mutually_exclusive_group()
    load_group.add_argument(
        "--load",
        action="store_true",
        help="Run a CPU worker on every available core."
    )
    load_group.add_argument(
        "--moderate-load",
        action="store_true",
        help="Run one background CPU worker."
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=1,
        help="Number of discarded warm-up scans."
    )

    args = parser.parse_args()

    if args.runs < 1:
        parser.error("--runs must be at least 1")

    if args.warmup < 0:
        parser.error("--warmup cannot be negative")

    if args.load:
        load_label = "load"
        worker_count = os.cpu_count() or 1
    elif args.moderate_load:
        load_label = "moderate"
        worker_count = 1
    else:
        load_label = "idle"
        worker_count = 0

    scan_label = "parallel" if args.parallel else "sequential"
    label = f"{scan_label}-{load_label}"

    stop = mp.Event()
    workers = []

    try:
        for _ in range(worker_count):
            worker = mp.Process(
                target=burn,
                args=(stop,),
                daemon=True
            )
            worker.start()
            workers.append(worker)

        for _ in range(args.warmup):
            one_scan(args)

        runs = [one_scan(args) for _ in range(args.runs)]

    finally:
        stop.set()
        for worker in workers:
            worker.join(timeout=2)

    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)

    path = os.path.join(ROOT, "results", f"measure-{label}.csv")
    collector_names = sorted(runs[0]["collectors"])

    with open(path, "w", newline="") as output:
        writer = csv.writer(output)

        writer.writerow(
            ["run", "wall_s", "cpu_s", "maxrss_mb", "score", "findings"]
            + [f"ms_{name}" for name in collector_names]
        )

        for index, result in enumerate(runs, 1):
            writer.writerow([
                index,
                f"{result['wall_s']:.4f}",
                f"{result['cpu_s']:.4f}",
                f"{result['maxrss_mb']:.1f}",
                result["score"],
                " ".join(result["findings"])
            ] + [
                result["collectors"].get(name, "")
                for name in collector_names
            ])

    reference_outcomes = runs[0]["outcomes"]
    reference_findings = runs[0]["findings"]

    identical_outcomes = sum(
        result["outcomes"] == reference_outcomes
        for result in runs
    )

    identical_findings = sum(
        result["findings"] == reference_findings
        for result in runs
    )

    identical_both = sum(
        result["outcomes"] == reference_outcomes
        and result["findings"] == reference_findings
        for result in runs
    )

    differing_rules = sorted({
        rule
        for result in runs
        for rule in set(result["outcomes"]) | set(reference_outcomes)
        if result["outcomes"].get(rule) != reference_outcomes.get(rule)
    })

    print(
        f"Configuration: {label}, {args.runs} runs "
        f"(+{args.warmup} warm-up), profile {args.profile}"
    )
    print(f"CPU load workers: {worker_count}")
    print(f"Wall time (s): {summary([r['wall_s'] for r in runs])}")
    print(f"CPU time (s): {summary([r['cpu_s'] for r in runs])}")
    print(f"Peak RSS (MB): {summary([r['maxrss_mb'] for r in runs])}")
    print(f"Scores: {sorted(set(r['score'] for r in runs))}")
    print(
        f"Identical rule outcomes: {identical_outcomes}/{len(runs)}"
    )
    print(
        f"Identical findings: {identical_findings}/{len(runs)}"
    )
    print(
        f"Both identical: {identical_both}/{len(runs)}"
    )

    if differing_rules:
        print(f"Differing rules: {differing_rules}")

    slowest = sorted(
        (
            (st.mean(r["collectors"][name] for r in runs), name)
            for name in collector_names
        ),
        reverse=True
    )[:4]

    print(
        "Slowest collectors (mean ms): "
        + ", ".join(f"{name} {mean:.0f}" for mean, name in slowest)
    )
    print(f"CSV written to {path}")


if __name__ == "__main__":
    main()
