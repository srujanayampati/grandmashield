"""Scan pipeline: collect -> evaluate rules -> score -> Report."""
from __future__ import annotations

import platform

from . import __version__
from .collectors import collect_all
from .model import Finding, Outcome, Report, RuleResult, Severity, now_iso
from .profiles import selected_rules, thresholds
from .rules import REGISTRY, Hit, NotApplicable, Unknown
from .runner import is_root
from .scoring import calculate_score


def evaluate(rule, observations, thr, severity_override=None) -> RuleResult:
    for need in rule.needs:
        o = observations.get(need)
        if o is None or not o.ok:
            why = o.error if o is not None else "not collected"
            return RuleResult(rule.id, Outcome.UNKNOWN, reason=f"{need}: {why}".replace("\n", " "))
    try:
        res = rule.check(observations, thr)
    except (KeyError, TypeError, ValueError) as e:
        # malformed / unexpected observation: say so, never assume 'secure'
        return RuleResult(rule.id, Outcome.UNKNOWN,
                          reason=f"unexpected data: {type(e).__name__}: {e}")
    if res is None:
        return RuleResult(rule.id, Outcome.PASS, reason="condition not met")
    if isinstance(res, NotApplicable):
        return RuleResult(rule.id, Outcome.NOT_APPLICABLE, reason=res.reason)
    if isinstance(res, Unknown):
        return RuleResult(rule.id, Outcome.UNKNOWN, reason=res.reason)
    if isinstance(res, Hit):
        sev = Severity(severity_override) if severity_override else (res.severity or rule.severity)
        f = Finding(rule_id=rule.id, title=rule.title, category=rule.category, severity=sev,
                    evidence=res.evidence, what=res.what, why=rule.why, do=rule.do,
                    recommendation=rule.recommendation, remediation=rule.remediation)
        return RuleResult(rule.id, Outcome.FAIL, finding=f)
    raise TypeError(f"rule {rule.id} returned {res!r}")


def run_rules(observations, profile) -> list:
    thr = thresholds(profile)
    overrides = profile.get("severity_overrides", {})
    return [evaluate(REGISTRY[rid], observations, thr, overrides.get(rid))
            for rid in selected_rules(profile)]


def scan(profile, parallel=False, observations=None) -> Report:
    started = now_iso()
    obs = observations if observations is not None else collect_all(parallel=parallel)
    results = run_rules(obs, profile)
    findings = [r.finding for r in results if r.outcome == Outcome.FAIL]
    unknown = sum(1 for r in results if r.outcome == Outcome.UNKNOWN)
    score, breakdown, note = calculate_score(findings, profile.get("penalties"), unknown)
    host = dict(obs["os"].data) if "os" in obs and obs["os"].ok else {"hostname": platform.node()}
    return Report(tool_version=__version__, profile=profile["name"], started_at=started,
                  finished_at=now_iso(), host=host, running_as_root=is_root(),
                  observations=obs, results=results, score=score,
                  score_breakdown=breakdown, score_note=note)
