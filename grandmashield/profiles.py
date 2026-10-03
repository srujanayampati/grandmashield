"""Policy profiles (JSON). Policy data lives here, not in code.

A profile can enable/disable rules, change thresholds, override severities
and change score penalties. It can NOT change safety behaviour of the
hardening engine (confirmation, backup, verification, rollback) - there are
deliberately no keys for that, and unknown keys are rejected.
"""
from __future__ import annotations

import json
import os

from .model import Severity
from .rules import REGISTRY

ALLOWED_KEYS = {"name", "description", "enabled_rules", "disabled_rules", "thresholds",
                "severity_overrides", "penalties"}
PROFILE_DIRS = [os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "profiles"),
                "/etc/grandmashield/profiles"]


class ProfileError(ValueError):
    pass


def default_thresholds() -> dict:
    t = {}
    for r in REGISTRY.values():
        t.update(r.default_thresholds)
    return t


def validate(p: dict) -> dict:
    if not isinstance(p, dict):
        raise ProfileError("profile must be a JSON object")
    unknown = set(p) - ALLOWED_KEYS
    if unknown:
        raise ProfileError(f"unknown profile key(s): {', '.join(sorted(unknown))}")
    if not isinstance(p.get("name"), str) or not p["name"]:
        raise ProfileError("profile needs a non-empty 'name'")
    en = p.get("enabled_rules", "all")
    if en != "all":
        if not isinstance(en, list):
            raise ProfileError("'enabled_rules' must be \"all\" or a list of rule ids")
        _check_ids(en, "enabled_rules")
    _check_ids(p.get("disabled_rules", []), "disabled_rules")
    defaults = default_thresholds()
    for k, v in p.get("thresholds", {}).items():
        if k not in defaults:
            raise ProfileError(f"unknown threshold '{k}' (known: {', '.join(sorted(defaults))})")
        if type(v) is not type(defaults[k]):
            raise ProfileError(f"threshold '{k}' must be {type(defaults[k]).__name__}")
        if isinstance(v, int) and v < 0:
            raise ProfileError(f"threshold '{k}' must be >= 0")
    for rid, sev in p.get("severity_overrides", {}).items():
        _check_ids([rid], "severity_overrides")
        if sev not in Severity.__members__:
            raise ProfileError(f"invalid severity '{sev}' for {rid}")
    for sev, val in p.get("penalties", {}).items():
        if sev not in Severity.__members__:
            raise ProfileError(f"invalid severity '{sev}' in penalties")
        if not isinstance(val, int) or not 0 <= val <= 100:
            raise ProfileError(f"penalty for {sev} must be an integer 0-100")
    return p


def _check_ids(ids, field):
    if not isinstance(ids, list):
        raise ProfileError(f"'{field}' must be a list")
    bad = [i for i in ids if i not in REGISTRY]
    if bad:
        raise ProfileError(f"unknown rule id(s) in {field}: {', '.join(bad)}")


def load_profile(name_or_path: str | None) -> dict:
    if not name_or_path:
        name_or_path = "default"
    path = name_or_path
    if not os.path.isfile(path):
        for d in PROFILE_DIRS:
            cand = os.path.join(d, f"{name_or_path}.json")
            if os.path.isfile(cand):
                path = cand
                break
        else:
            raise ProfileError(f"profile '{name_or_path}' not found")
    try:
        with open(path) as f:
            p = json.load(f)
    except json.JSONDecodeError as e:
        raise ProfileError(f"{path}: invalid JSON: {e}") from None
    return validate(p)


def selected_rules(profile: dict) -> list:
    en = profile.get("enabled_rules", "all")
    ids = list(REGISTRY) if en == "all" else list(en)
    dis = set(profile.get("disabled_rules", []))
    return [i for i in ids if i not in dis]


def thresholds(profile: dict) -> dict:
    t = default_thresholds()
    t.update(profile.get("thresholds", {}))
    return t
