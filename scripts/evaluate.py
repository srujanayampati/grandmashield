#!/usr/bin/env python3
"""Final-evaluation helper (week 17).

1. In the clean VM:   sudo ./scripts/evaluate.py --state S0-baseline
   (saves results/reports/S0-baseline-before.json, used as the baseline)
2. For each state:    restore snapshot -> sudo ./scripts/lab_state.sh S3-perms
                      sudo ./scripts/evaluate.py --state S3-perms --remediate
Each run appends one row to results/evaluation.csv.

Detection metrics per state:
  TP = expected findings that were reported
  FN = expected findings that were NOT reported   (missed)
  FP = NEW findings (not in baseline) that were not expected (false alarms)
"""
import argparse
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from grandmashield.engine import scan  # noqa: E402
from grandmashield.hardening import plan_remediation, remediation_for, safe_apply  # noqa: E402
from grandmashield.model import now_iso  # noqa: E402
from grandmashield.profiles import load_profile  # noqa: E402
from grandmashield.report import render_json  # noqa: E402


def fail_ids(rep):
    return {f["rule_id"] for f in rep["findings"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--profile", default="default")
    ap.add_argument("--baseline", default=os.path.join(ROOT, "results", "reports", "S0-baseline-before.json"))
    ap.add_argument("--remediate", action="store_true", help="apply every available auto-fix, then rescan")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "evaluation.csv"))
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run with sudo")

    expected_all = json.load(open(os.path.join(ROOT, "scripts", "expected_states.json")))
    expected = set(expected_all.get(a.state, []))
    rdir = os.path.join(ROOT, "results", "reports")
    os.makedirs(rdir, exist_ok=True)
    profile = load_profile(a.profile)

    before = scan(profile).to_dict()
    open(os.path.join(rdir, f"{a.state}-before.json"), "w").write(render_json(before))
    found = fail_ids(before)
    base = fail_ids(json.load(open(a.baseline))) if os.path.exists(a.baseline) and a.state != "S0-baseline" else set()
    if a.state != "S0-baseline" and not os.path.exists(a.baseline):
        print("WARNING: no baseline report yet - run --state S0-baseline first; FP not computed")
    tp, fn = expected & found, expected - found
    fp = (found - base) - expected if a.state != "S0-baseline" else set()

    print(f"State {a.state}: score {before['score']}")
    print(f"  expected : {sorted(expected)}")
    print(f"  reported : {sorted(found)}")
    print(f"  TP={len(tp)} FN={len(fn)} {sorted(fn)}  FP={len(fp)} {sorted(fp)}")
    unknown = [r["rule_id"] for r in before["results"] if r["outcome"] == "UNKNOWN"]

    rem_rows, after = [], None
    if a.remediate:
        for f in before["findings"]:
            rem = remediation_for(f["rule_id"])
            if not rem:
                continue
            plan = plan_remediation(rem)
            res = safe_apply(plan, confirm=lambda: True)
            rem_rows.append(f"{rem.id}:{res.status}")
            print(f"  remediation {rem.id}: {res.status}")
        after = scan(profile).to_dict()
        open(os.path.join(rdir, f"{a.state}-after.json"), "w").write(render_json(after))
        print(f"  after remediation: score {after['score']}, findings {sorted(fail_ids(after))}")

    new_file = not os.path.exists(a.out)
    with open(a.out, "a", newline="") as fh:
        w = csv.writer(fh)
        if new_file:
            w.writerow(["timestamp", "state", "expected", "tp", "fn", "fp", "missed", "false_alarms",
                        "unknown", "score_before", "remediations", "score_after", "remaining_findings"])
        w.writerow([now_iso(), a.state, len(expected), len(tp), len(fn), len(fp), " ".join(sorted(fn)),
                    " ".join(sorted(fp)), " ".join(unknown), before["score"], " ".join(rem_rows),
                    after["score"] if after else "", " ".join(sorted(fail_ids(after))) if after else ""])
    print(f"Row appended to {a.out}")


if __name__ == "__main__":
    main()
