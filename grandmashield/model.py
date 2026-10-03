"""Core data model: Observation -> (rule) -> RuleResult/Finding.

Vocabulary (from the project brief):
  Observation    what the OS reports (produced by collectors)
  Finding        rule-based interpretation of an observation
  Risk           why the finding matters (Finding.why)
  Recommendation what the user could do (Finding.recommendation)
  Remediation    an actual system change (hardening.py)
  Verification   evidence the change happened (hardening.py)
  Rollback       restore previous state (hardening.py)
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field, asdict
from enum import Enum


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(self.value)


class Status(str, Enum):
    OK = "OK"            # collector ran and produced data
    UNKNOWN = "UNKNOWN"  # collector could not determine the state


@dataclass
class Observation:
    name: str
    status: Status
    data: dict = field(default_factory=dict)
    source: list = field(default_factory=list)   # commands/files consulted
    error: str | None = None                     # why it is UNKNOWN / partial
    partial: list = field(default_factory=list)  # sub-fields that could not be read
    collected_at: str = field(default_factory=now_iso)
    duration_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status == Status.OK

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    evidence: dict
    what: str            # plain-language: what we saw
    why: str             # plain-language: why it matters (the risk)
    do: str              # plain-language: what to do
    recommendation: str  # technical recommendation
    remediation: str | None = None  # id of an automated remediation, if any

    def __post_init__(self):
        validate_finding(self)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


def validate_finding(f: Finding) -> None:
    """Reject findings that are not traceable or not explainable."""
    if not f.rule_id or not f.rule_id.replace("_", "").isalnum() or f.rule_id.upper() != f.rule_id:
        raise ValueError(f"invalid rule_id {f.rule_id!r}")
    if not isinstance(f.severity, Severity):
        raise ValueError(f"{f.rule_id}: severity must be a Severity, got {f.severity!r}")
    if not isinstance(f.evidence, dict) or not f.evidence:
        raise ValueError(f"{f.rule_id}: a finding must carry concrete evidence")
    for name in ("title", "category", "what", "why", "do", "recommendation"):
        if not str(getattr(f, name) or "").strip():
            raise ValueError(f"{f.rule_id}: finding is missing '{name}'")


class Outcome(str, Enum):
    PASS = "PASS"        # rule evaluated, no problem found
    FAIL = "FAIL"        # rule evaluated, finding produced
    UNKNOWN = "UNKNOWN"  # rule could not be evaluated (missing data)
    NOT_APPLICABLE = "NOT_APPLICABLE"  # e.g. SSH rule on a machine without sshd


@dataclass
class RuleResult:
    rule_id: str
    outcome: Outcome
    finding: Finding | None = None
    reason: str = ""  # for PASS / UNKNOWN / N/A: short justification

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "outcome": self.outcome.value,
            "reason": self.reason,
            "finding": self.finding.to_dict() if self.finding else None,
        }


@dataclass
class Report:
    tool_version: str
    profile: str
    started_at: str
    finished_at: str
    host: dict
    running_as_root: bool
    observations: dict          # name -> Observation
    results: list               # list[RuleResult]
    score: int
    score_breakdown: list
    score_note: str

    @property
    def findings(self) -> list:
        fs = [r.finding for r in self.results if r.outcome == Outcome.FAIL]
        return sorted(fs, key=lambda f: (f.severity.rank, f.rule_id))

    @property
    def unknown(self) -> list:
        return [r for r in self.results if r.outcome == Outcome.UNKNOWN]

    def to_dict(self) -> dict:
        return {
            "tool": "grandmashield",
            "tool_version": self.tool_version,
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "host": self.host,
            "running_as_root": self.running_as_root,
            "score": self.score,
            "score_note": self.score_note,
            "score_breakdown": self.score_breakdown,
            "summary": {
                "findings": len(self.findings),
                "unknown": len(self.unknown),
                "by_severity": {s.value: sum(1 for f in self.findings if f.severity == s)
                                for s in Severity},
            },
            "findings": [f.to_dict() for f in self.findings],
            "results": [r.to_dict() for r in self.results],
            "observations": {k: v.to_dict() for k, v in self.observations.items()},
        }
