"""grandmashield command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .collectors import collect_all, COLLECTORS
from .engine import scan
from .hardening import (REMEDIATIONS, audit, list_changes, plan_remediation, read_audit,
                        remediation_for, render_dry_run, rollback, safe_apply, state_dir)
from .model import now_iso
from .profiles import ProfileError, load_profile, selected_rules, thresholds
from .report import diff_reports, render_json, render_text, use_color
from .rules import REGISTRY
from .runner import is_root

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_USAGE = 0, 1, 2, 64


def _save_report(rep: dict) -> str:
    d = os.path.join(state_dir(), "reports")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f"scan-{rep['finished_at'].replace(':', '').replace('+', '_')}.json")
    with open(path, "w") as f:
        f.write(render_json(rep))
    return path


def cmd_scan(a):
    profile = load_profile(a.profile)
    rep = scan(profile, parallel=a.parallel).to_dict()
    if a.json:
        print(render_json(rep, include_observations=not a.no_observations))
    else:
        print(render_text(rep, mode="technical" if a.technical else "simple", color=use_color()))
    if a.output:
        with open(a.output, "w") as f:
            f.write(render_json(rep))
        print(f"\nReport written to {a.output}", file=sys.stderr)
    if a.save:
        print(f"Report saved to {_save_report(rep)}", file=sys.stderr)
    audit("scan", None, profile=profile["name"], score=rep["score"],
          findings=[f["rule_id"] for f in rep["findings"]])
    return EXIT_FINDINGS if rep["findings"] else EXIT_OK


def cmd_baseline(a):
    obs = collect_all()
    base = {"captured_at": now_iso(), "tool_version": __version__, "running_as_root": is_root(),
            "observations": {k: v.to_dict() for k, v in obs.items()}}
    text = json.dumps(base, indent=2, default=str)
    if a.output:
        with open(a.output, "w") as f:
            f.write(text)
        print(f"Baseline written to {a.output}")
        for k, v in obs.items():
            extra = f" - {v.error}" if v.error else (f" (partial: {'; '.join(v.partial)})" if v.partial else "")
            print(f"  {k:<17} {v.status.value:<8} {v.duration_ms:>7.1f} ms{extra}")
    else:
        print(text)
    return EXIT_OK


def cmd_collect(a):
    names = a.names or list(COLLECTORS)
    bad = [n for n in names if n not in COLLECTORS]
    if bad:
        print(f"unknown collector(s): {', '.join(bad)}. Known: {', '.join(COLLECTORS)}", file=sys.stderr)
        return EXIT_USAGE
    obs = collect_all(names)
    print(json.dumps({k: v.to_dict() for k, v in obs.items()}, indent=2, default=str))
    return EXIT_OK


def cmd_rules(a):
    profile = load_profile(a.profile)
    enabled = set(selected_rules(profile))
    thr = thresholds(profile)
    for rid, r in REGISTRY.items():
        mark = "on " if rid in enabled else "off"
        sev = profile.get("severity_overrides", {}).get(rid, r.severity.value)
        fix = f"  [auto-fix: {r.remediation}]" if r.remediation else ""
        print(f"[{mark}] {rid:<26} {sev:<8} {r.category:<12} {r.title}{fix}")
        if a.verbose:
            print(f"       needs: {', '.join(r.needs)}")
            print(f"       why:   {r.why}")
            print(f"       rationale: {r.rationale}")
            for k in r.default_thresholds:
                print(f"       threshold {k} = {thr[k]}")
    print(f"\n{len(enabled)}/{len(REGISTRY)} rules enabled in profile '{profile['name']}'.")
    return EXIT_OK


def cmd_explain(a):
    r = REGISTRY.get(a.rule_id.upper())
    if not r:
        print(f"unknown rule {a.rule_id}", file=sys.stderr)
        return EXIT_USAGE
    print(f"{r.id}: {r.title}\nSeverity: {r.severity.value}   Category: {r.category}\n")
    print(f"Why it matters:  {r.why}\nWhat to do:      {r.do}\nTechnical:       {r.recommendation}")
    print(f"Rationale:       {r.rationale}\nData used:       {', '.join(r.needs)}")
    print(f"Automatic fix:   {r.remediation or 'none (manual review)'}")
    return EXIT_OK


def _confirm_interactive(plan):
    def ask():
        print(render_dry_run(plan).replace("DRY RUN - nothing was changed.", ""))
        try:
            ans = input(f"Apply this change? Type 'yes' to continue: ")
        except EOFError:
            return False
        return ans.strip().lower() == "yes"
    return ask


def cmd_harden(a):
    rem = remediation_for(a.target.upper())
    if not rem:
        print(f"No automatic remediation for '{a.target}'. Available: "
              + ", ".join(f"{r.rule_id} ({r.id})" for r in REMEDIATIONS.values()), file=sys.stderr)
        return EXIT_USAGE
    plan = plan_remediation(rem)
    if not a.apply:
        print(render_dry_run(plan))
        audit("dry_run", plan.change_id, remediation=rem.id, ready=plan.ready)
        return EXIT_OK if plan.ready else EXIT_ERROR
    if not is_root():
        print("Applying changes requires root. Re-run with sudo.", file=sys.stderr)
        return EXIT_ERROR
    confirm = (lambda: True) if a.yes else _confirm_interactive(plan)
    if a.yes:
        print(render_dry_run(plan).replace("DRY RUN - nothing was changed.", ""))
    res = safe_apply(plan, confirm, simulate_failure=a.simulate_failure)
    print(f"\nResult: {res.status}   (change id: {res.change_id})")
    for m in res.messages:
        print(f"  {m}")
    if res.status == "SUCCESS":
        print(f"\nTo undo later: sudo grandmashield rollback {res.change_id}")
    return EXIT_OK if res.status == "SUCCESS" else EXIT_ERROR


def cmd_verify(a):
    rem = remediation_for(a.target.upper())
    if not rem:
        print(f"no remediation for {a.target}", file=sys.stderr)
        return EXIT_USAGE
    ok, details = rem.verify()
    print(f"{rem.id}: {'VERIFIED' if ok else 'NOT VERIFIED'}")
    for d in details:
        print(f"  {d}")
    audit("verify", None, remediation=rem.id, verified=ok, details=details)
    return EXIT_OK if ok else EXIT_FINDINGS


def cmd_rollback(a):
    if not is_root():
        print("Rollback requires root. Re-run with sudo.", file=sys.stderr)
        return EXIT_ERROR
    cid = a.change_id
    if cid == "last":
        done = [c for c in list_changes() if c.get("status") == "applied_verified"]
        if not done:
            print("No applied change to roll back.")
            return EXIT_ERROR
        cid = done[-1]["change_id"]
    try:
        res = rollback(cid)
    except FileNotFoundError:
        print(f"No backup manifest for change '{cid}'. See: grandmashield history", file=sys.stderr)
        return EXIT_ERROR
    print(f"Rollback of {cid}: {res.status}")
    for m in res.messages:
        print(f"  {m}")
    return EXIT_OK if res.status == "ROLLED_BACK" else EXIT_ERROR


def cmd_history(a):
    changes = list_changes()
    if not changes:
        print("No changes recorded.")
    for c in changes:
        print(f"{c.get('change_id'):<45} {c.get('status', '?'):<20} {c.get('rule_id', '')}")
    if a.audit:
        print("\nAudit log (last %d):" % a.audit)
        for r in read_audit(a.audit):
            print(f"  {r['ts']}  {r['event']:<24} {r.get('change_id') or '':<40} {r.get('user')}")
    return EXIT_OK


def cmd_report(a):
    with open(a.file) as f:
        rep = json.load(f)
    print(render_text(rep, mode="technical" if a.technical else "simple", color=use_color()))
    return EXIT_OK


def cmd_diff(a):
    with open(a.a) as f:
        ra = json.load(f)
    with open(a.b) as f:
        rb = json.load(f)
    d = diff_reports(ra, rb)
    print(f"Score: {d['score'][0]} -> {d['score'][1]}")
    if d["identical_conclusions"]:
        print("Security conclusions are identical.")
    for rid, (x, y) in d["changed"].items():
        print(f"  {rid:<26} {x} -> {y}")
    return EXIT_OK if d["identical_conclusions"] else EXIT_FINDINGS


def build_parser():
    p = argparse.ArgumentParser(
        prog="grandmashield",
        description="Explainable Linux security assessment with safe, reversible hardening.",
        epilog="Typical use:  sudo grandmashield scan   |   sudo grandmashield harden "
               "FIREWALL_INACTIVE --dry-run   |   sudo grandmashield harden FIREWALL_INACTIVE --apply")
    p.add_argument("--version", action="version", version=f"grandmashield {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    s = sub.add_parser("scan", help="assess the machine (never changes anything)")
    s.add_argument("--profile", "-p", default="default", help="profile name or JSON path")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--no-observations", action="store_true", help="with --json: omit raw observations")
    s.add_argument("--technical", "-t", action="store_true", help="show evidence and score breakdown")
    s.add_argument("--output", "-o", help="also write full JSON report to this file")
    s.add_argument("--save", action="store_true", help="save JSON report in the state directory")
    s.add_argument("--parallel", action="store_true", help="run collectors concurrently")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("baseline", help="capture raw observations (week 1 baseline)")
    s.add_argument("--output", "-o")
    s.set_defaults(fn=cmd_baseline)

    s = sub.add_parser("collect", help="run individual collectors and print their data")
    s.add_argument("names", nargs="*")
    s.set_defaults(fn=cmd_collect)

    s = sub.add_parser("rules", help="list rules and whether the profile enables them")
    s.add_argument("--profile", "-p", default="default")
    s.add_argument("--verbose", "-v", action="store_true")
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("explain", help="explain one rule in plain language")
    s.add_argument("rule_id")
    s.set_defaults(fn=cmd_explain)

    s = sub.add_parser("harden", help="plan (default: dry-run) or apply a remediation")
    s.add_argument("target", help="rule id (e.g. FIREWALL_INACTIVE) or remediation id")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true", help="show the plan only (default)")
    g.add_argument("--apply", action="store_true", help="apply after confirmation")
    s.add_argument("--yes", action="store_true", help="with --apply: skip the interactive prompt")
    s.add_argument("--simulate-failure", choices=["apply", "verify"],
                   help="testing only: inject a failure to exercise rollback")
    s.set_defaults(fn=cmd_harden)

    s = sub.add_parser("verify", help="check whether a remediation's intended state holds now")
    s.add_argument("target")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("rollback", help="undo an applied change ('last' for the latest)")
    s.add_argument("change_id")
    s.set_defaults(fn=cmd_rollback)

    s = sub.add_parser("history", help="list applied changes (and audit log)")
    s.add_argument("--audit", type=int, nargs="?", const=20, default=0, metavar="N")
    s.set_defaults(fn=cmd_history)

    s = sub.add_parser("report", help="render a saved JSON report")
    s.add_argument("file")
    s.add_argument("--technical", "-t", action="store_true")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("diff", help="compare conclusions of two JSON reports")
    s.add_argument("a")
    s.add_argument("b")
    s.set_defaults(fn=cmd_diff)
    return p


def main(argv=None):
    p = build_parser()
    a = p.parse_args(argv)
    if not getattr(a, "cmd", None):
        p.print_help()
        return EXIT_USAGE
    try:
        return a.fn(a)
    except ProfileError as e:
        print(f"Profile error: {e}", file=sys.stderr)
        return EXIT_USAGE
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_ERROR
