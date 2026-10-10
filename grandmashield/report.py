"""Rendering. Works on the report *dict* (Report.to_dict()), so a live scan and
a saved JSON report are displayed by exactly the same code."""
from __future__ import annotations

import json
import os
import sys
from .scoring import explain_score

SEV_COLOR = {"CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m",
             "LOW": "\033[36m", "INFO": "\033[37m"}
RESET = "\033[0m"


def _c(text, sev, color):
    return f"{SEV_COLOR.get(sev, '')}{text}{RESET}" if color else text


def use_color(stream=sys.stdout) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def score_label(score: int) -> str:
    if score >= 90:
        return "Good"
    if score >= 70:
        return "Fair - a few things to look at"
    if score >= 50:
        return "Needs attention"
    return "Poor - please get help with the items below"


def render_text(rep: dict, mode: str = "simple", color: bool = False) -> str:
    """mode: 'simple' (non-expert), 'technical' (evidence + recommendation)."""
    out = []
    w = out.append
    w("GrandmaShield Security Assessment")
    w("-" * 34)
    host = rep.get("host", {})
    w(f"Computer: {host.get('hostname', '?')}  ({host.get('pretty_name', '?')})")
    w(f"Profile:  {rep['profile']}    Scanned: {rep['finished_at']}")
    if not rep.get("running_as_root"):
        w("Note: not running as root - some checks could not be completed. "
          "Run with sudo for full results.")
    w("")
    w(f"Overall score: {rep['score']}/100  - {score_label(rep['score'])}")
    if rep.get("score_note"):
        w(f"  ({rep['score_note']})")
    w("")
    findings = rep["findings"]
    if not findings:
        w("No problems found by the enabled checks.")
    for f in findings:
        w(_c(f"[{f['severity']}] {f['title']}", f["severity"], color))
        w(f"  What we found:  {f['what']}")
        w(f"  Why it matters: {f['why']}")
        w(f"  What to do:     {f['do']}")
        if f.get("remediation"):
            w(f"  Automatic fix available: grandmashield harden {f['rule_id']} --dry-run")
        if mode == "technical":
            w(f"  Rule:           {f['rule_id']} ({f['category']})")
            w(f"  Recommendation: {f['recommendation']}")
            w("  Evidence:       " + json.dumps(f["evidence"], sort_keys=True)
              .replace("\n", " ")[:600])
        w("")
    unknown = [r for r in rep["results"] if r["outcome"] == "UNKNOWN"]
    if unknown:
        w(f"Could not check ({len(unknown)}):")
        for r in unknown:
            w(f"  ? {r['rule_id']}: {r['reason']}")
        w("")
    if mode == "technical":
        by_severity = explain_score(rep["score_breakdown"])
        w("Why this score:")
        w("  Starting score: 100")
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if severity in by_severity:
                w(f"  {severity} findings: -{by_severity[severity]}")
        w(f"  Final score: {rep['score']}")
        w("")
        w("Score breakdown:")
        for b in rep["score_breakdown"]:
            w(f"  -{b['penalty']:>3}  {b['severity']:<8} {b['rule_id']}")
        passed = [r["rule_id"] for r in rep["results"] if r["outcome"] == "PASS"]
        na = [r["rule_id"] for r in rep["results"] if r["outcome"] == "NOT_APPLICABLE"]
        w(f"Passed ({len(passed)}): {', '.join(passed) or '-'}")
        w(f"Not applicable ({len(na)}): {', '.join(na) or '-'}")
        w("")
    s = rep["summary"]
    w(f"{s['findings']} finding(s) require attention"
      + (f", {s['unknown']} check(s) unknown." if s["unknown"] else "."))
    return "\n".join(out)


def render_json(rep: dict, include_observations: bool = True) -> str:
    d = dict(rep)
    if not include_observations:
        d.pop("observations", None)
    return json.dumps(d, indent=2, sort_keys=False, default=str)


def diff_reports(a: dict, b: dict) -> dict:
    """Compare security conclusions of two reports (ignores volatile fields)."""
    def outcomes(r):
        return {x["rule_id"]: x["outcome"] for x in r["results"]}
    oa, ob = outcomes(a), outcomes(b)
    changed = {k: (oa.get(k), ob.get(k)) for k in sorted(set(oa) | set(ob)) if oa.get(k) != ob.get(k)}
    return {"score": (a["score"], b["score"]), "changed": changed,
            "identical_conclusions": not changed}
