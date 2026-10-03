"""Transparent scoring.

score = 100 - sum(penalty[severity] for each finding), clamped to [0, 100].
If any CRITICAL finding exists the score is additionally capped at
CRITICAL_CAP so a long list of passing checks can never make a machine with
a critical problem look "mostly fine".

The weights are a documented policy choice, not an objective truth; they can
be changed per profile ("penalties"). Rules that could not be evaluated
(UNKNOWN) do not change the score but are reported next to it.
"""
from __future__ import annotations

from .model import Severity

DEFAULT_PENALTIES = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
CRITICAL_CAP = 40


def calculate_score(findings, penalties=None, unknown_count=0):
    pen = dict(DEFAULT_PENALTIES)
    pen.update(penalties or {})
    breakdown = []
    score = 100
    for f in sorted(findings, key=lambda f: (f.severity.rank, f.rule_id)):
        p = pen[f.severity.value]
        score -= p
        breakdown.append({"rule_id": f.rule_id, "severity": f.severity.value, "penalty": p})
    score = max(0, min(100, score))
    notes = []
    if any(f.severity == Severity.CRITICAL for f in findings) and score > CRITICAL_CAP:
        breakdown.append({"rule_id": "(critical cap)", "severity": "CRITICAL",
                          "penalty": score - CRITICAL_CAP})
        score = CRITICAL_CAP
        notes.append(f"capped at {CRITICAL_CAP} because a CRITICAL finding exists")
    if unknown_count:
        notes.append(f"incomplete: {unknown_count} check(s) could not be evaluated")
    return score, breakdown, "; ".join(notes)


def explain_score(breakdown):
    by_sev = {}
    for b in breakdown:
        by_sev.setdefault(b["severity"], 0)
        by_sev[b["severity"]] += b["penalty"]
    return by_sev
