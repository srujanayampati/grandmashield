import json
import os
import tempfile
import unittest

from grandmashield.model import Finding, Severity
from grandmashield.profiles import ProfileError, load_profile, validate, selected_rules
from grandmashield.scoring import calculate_score, CRITICAL_CAP


def F(rid="X_RULE", sev=Severity.LOW, **kw):
    base = dict(rule_id=rid, title="t", category="c", severity=sev, evidence={"k": 1},
                what="w", why="y", do="d", recommendation="r")
    base.update(kw)
    return Finding(**base)


class FindingTests(unittest.TestCase):
    def test_valid_and_serialisable(self):
        d = F().to_dict()
        self.assertEqual(json.loads(json.dumps(d))["severity"], "LOW")

    def test_rejects_missing_evidence(self):
        with self.assertRaises(ValueError):
            F(evidence={})

    def test_rejects_missing_explanation(self):
        with self.assertRaises(ValueError):
            F(why="  ")

    def test_rejects_bad_severity(self):
        with self.assertRaises(ValueError):
            F(sev="HIGH")


class ScoringTests(unittest.TestCase):
    def test_no_findings(self):
        self.assertEqual(calculate_score([])[0], 100)

    def test_penalties_add_up(self):
        s, br, _ = calculate_score([F("A", Severity.HIGH), F("B", Severity.MEDIUM), F("C", Severity.LOW)])
        self.assertEqual(s, 100 - 15 - 8 - 3)
        self.assertEqual(sum(b["penalty"] for b in br), 26)

    def test_severity_penalties_are_predictable(self):
        medium_score, medium_breakdown, _ = calculate_score(
            [F("SSH_PASSWORD_AUTH", Severity.MEDIUM)]
        )
        high_score, high_breakdown, _ = calculate_score(
            [F("SSH_PASSWORD_AUTH", Severity.HIGH)]
        )

        self.assertEqual(medium_score, 92)
        self.assertEqual(medium_breakdown[0]["penalty"], 8)

        self.assertEqual(high_score, 85)
        self.assertEqual(high_breakdown[0]["penalty"], 15)

        self.assertEqual(medium_score - high_score, 7)

    def test_critical_cap(self):
        s, br, note = calculate_score([F("A", Severity.CRITICAL)])
        self.assertEqual(s, CRITICAL_CAP)
        self.assertIn("capped", note)
        self.assertEqual(100 - sum(b["penalty"] for b in br), s)

    def test_clamped(self):
        self.assertEqual(calculate_score([F(str(i) * 1 + "R", Severity.CRITICAL) for i in range(9)])[0], 0)

    def test_custom_penalties_and_unknown_note(self):
        s, _, note = calculate_score([F("A", Severity.LOW)], {"LOW": 10}, unknown_count=2)
        self.assertEqual(s, 90)
        self.assertIn("2 check(s)", note)

    def test_deterministic(self):
        fs = [F("A", Severity.HIGH), F("B", Severity.LOW)]
        self.assertEqual(calculate_score(fs), calculate_score(list(reversed(fs))))


class ProfileTests(unittest.TestCase):
    def test_shipped_profiles_load(self):
        for name in ("default", "strict", "grandma"):
            self.assertEqual(load_profile(name)["name"], name)

    def test_disabled_rules(self):
        p = load_profile("grandma")
        self.assertNotIn("SSH_PASSWORD_AUTH", selected_rules(p))

    def test_rejects_unknown_key(self):
        with self.assertRaises(ProfileError):
            validate({"name": "x", "skip_backups": True})

    def test_rejects_unknown_rule_and_threshold(self):
        with self.assertRaises(ProfileError):
            validate({"name": "x", "disabled_rules": ["NOPE"]})
        with self.assertRaises(ProfileError):
            validate({"name": "x", "thresholds": {"nope": 1}})
        with self.assertRaises(ProfileError):
            validate({"name": "x", "thresholds": {"max_admins": "two"}})

    def test_rejects_bad_json_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{not json")
        try:
            with self.assertRaises(ProfileError):
                load_profile(f.name)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
