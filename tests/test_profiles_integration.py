import unittest

from grandmashield.model import Observation, Status, Outcome
from grandmashield.profiles import (
    load_profile,
    selected_rules,
    thresholds,
    validate,
    ProfileError,
)
from grandmashield.engine import evaluate
from grandmashield.rules import REGISTRY


class ProfileIntegrationTests(unittest.TestCase):

    def test_default_and_grandma_select_different_rules(self):
        default = load_profile("default")
        grandma = load_profile("grandma")

        self.assertIn(
            "SSH_PASSWORD_AUTH",
            selected_rules(default)
        )

        self.assertNotIn(
            "SSH_PASSWORD_AUTH",
            selected_rules(grandma)
        )

    def test_threshold_changes_security_result(self):
        observation = {
            "privileges": Observation(
                name="privileges",
                status=Status.OK,
                data={
                    "admin_users": [
                        "admin1",
                        "admin2",
                        "admin3",
                        "admin4",
                        "admin5"
                    ]
                }
            )
        }

        rule = REGISTRY["TOO_MANY_ADMINS"]
        profile = load_profile("default")

        strict = dict(profile)
        strict["thresholds"] = dict(profile["thresholds"])
        strict["thresholds"]["max_admins"] = 2

        relaxed = dict(profile)
        relaxed["thresholds"] = dict(profile["thresholds"])
        relaxed["thresholds"]["max_admins"] = 100

        strict_result = evaluate(
            rule, observation, thresholds(strict)
        )

        relaxed_result = evaluate(
            rule, observation, thresholds(relaxed)
        )

        self.assertEqual(strict_result.outcome, Outcome.FAIL)
        self.assertEqual(relaxed_result.outcome, Outcome.PASS)

    def test_rejects_negative_threshold(self):
        with self.assertRaises(ProfileError):
            validate({
                "name": "invalid",
                "thresholds": {
                    "max_admins": -1
                }
            })


if __name__ == "__main__":
    unittest.main()
