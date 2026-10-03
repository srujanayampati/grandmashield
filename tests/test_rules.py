"""Positive and negative test for every rule, plus UNKNOWN handling."""
import unittest

from grandmashield.engine import evaluate, run_rules, scan
from grandmashield.model import Outcome, Severity
from grandmashield.profiles import thresholds
from grandmashield.rules import REGISTRY
from tests.fixtures import make_obs, HARDENED

PROFILE = {"name": "test", "enabled_rules": "all"}
THR = thresholds(PROFILE)


def outcome(rule_id, obs):
    return evaluate(REGISTRY[rule_id], obs, THR)


# rule_id -> changes that must trigger it
TRIGGERS = {
    "FIREWALL_INACTIVE": dict(firewall={"active": False}),
    "FIREWALL_DEFAULT_ALLOW": dict(firewall={"default_incoming": "allow"}),
    "SSH_ROOT_LOGIN": dict(ssh={"config": {"permitrootlogin": "yes"}}),
    "SSH_PASSWORD_AUTH": dict(ssh={"config": {"passwordauthentication": "yes"}}),
    "SSH_EMPTY_PASSWORDS": dict(ssh={"config": {"permitemptypasswords": "yes"}}),
    "EMPTY_PASSWORD_ACCOUNT": dict(users={"users": [
        {"name": "bob", "uid": 1001, "gid": 1001, "can_login": True, "password": "empty"}]}),
    "EXTRA_UID0": dict(privileges={"uid0_accounts": ["root", "toor"]}),
    "TOO_MANY_ADMINS": dict(privileges={"admin_users": ["a", "b", "c"]}),
    "SUDO_NOPASSWD": dict(privileges={"nopasswd_rules": ["/etc/sudoers.d/x: bob ALL=(ALL) NOPASSWD: ALL"]}),
    "SENSITIVE_FILE_PERMS": dict(file_permissions={"files": {
        **HARDENED["file_permissions"]["files"],
        "/etc/shadow": {"mode": "0o644", "owner": "root", "group": "shadow"}}}),
    "WORLD_WRITABLE_ETC": dict(world_writable={"count": 1, "items": [{"path": "/etc/x", "mode": "0o666"}]}),
    "RISKY_SERVICE": dict(services={"active": ["ssh.service", "vsftpd.service"]}),
    "EXPOSED_PORTS": dict(ports={"listening": [
        {"protocol": "tcp", "state": "LISTEN", "address": "0.0.0.0", "port": 3306, "scope": "all",
         "process": "mysqld", "pid": 9}]}),
    "SECURITY_UPDATES_PENDING": dict(updates={"security": 3, "upgradable": 5,
                                              "security_packages": ["openssl", "libc6", "sudo"]}),
    "AUTO_UPDATES_DISABLED": dict(updates={"periodic_unattended": "0"}),
    "REBOOT_REQUIRED": dict(updates={"reboot_required": True}),
    "ASLR_DISABLED": dict(kernel={"aslr": "0"}),
}


class RuleTests(unittest.TestCase):
    def test_every_rule_has_a_trigger_test(self):
        self.assertEqual(set(TRIGGERS), set(REGISTRY))

    def test_hardened_state_passes_everything(self):
        res = run_rules(make_obs(), PROFILE)
        bad = [(r.rule_id, r.outcome) for r in res if r.outcome not in (Outcome.PASS,)]
        self.assertEqual(bad, [])

    def test_each_rule_triggers_only_on_its_condition(self):
        for rid, change in TRIGGERS.items():
            with self.subTest(rule=rid):
                res = run_rules(make_obs(**change), PROFILE)
                failed = {r.rule_id for r in res if r.outcome == Outcome.FAIL}
                self.assertIn(rid, failed)
                # a single change must not trigger unrelated rules
                self.assertEqual(failed - {rid}, set(), f"{rid} change also triggered {failed - {rid}}")
                f = next(r.finding for r in res if r.rule_id == rid)
                self.assertTrue(f.evidence)

    def test_missing_observation_gives_unknown_not_pass(self):
        for rid, rule in REGISTRY.items():
            with self.subTest(rule=rid):
                obs = make_obs(**{rule.needs[0]: None})
                self.assertEqual(outcome(rid, obs).outcome, Outcome.UNKNOWN)

    def test_malformed_observation_gives_unknown(self):
        obs = make_obs()
        obs["privileges"].data = {"unexpected": True}
        self.assertEqual(outcome("EXTRA_UID0", obs).outcome, Outcome.UNKNOWN)

    def test_ssh_rules_not_applicable_without_sshd(self):
        obs = make_obs(ssh={"installed": False, "running": False, "config": {}})
        for rid in ("SSH_ROOT_LOGIN", "SSH_PASSWORD_AUTH", "SSH_EMPTY_PASSWORDS"):
            self.assertEqual(outcome(rid, obs).outcome, Outcome.NOT_APPLICABLE)

    def test_prohibit_password_is_acceptable(self):
        obs = make_obs(ssh={"config": {"permitrootlogin": "prohibit-password"}})
        self.assertEqual(outcome("SSH_ROOT_LOGIN", obs).outcome, Outcome.PASS)

    def test_shadow_unreadable_is_unknown(self):
        obs = make_obs(users={"shadow_readable": False})
        self.assertEqual(outcome("EMPTY_PASSWORD_ACCOUNT", obs).outcome, Outcome.UNKNOWN)

    def test_stale_apt_lists_unknown(self):
        obs = make_obs(updates={"package_lists_age_days": 30})
        self.assertEqual(outcome("SECURITY_UPDATES_PENDING", obs).outcome, Outcome.UNKNOWN)

    def test_threshold_from_profile(self):
        obs = make_obs(privileges={"admin_users": ["a", "b"]})
        self.assertEqual(evaluate(REGISTRY["TOO_MANY_ADMINS"], obs, {"max_admins": 2}).outcome, Outcome.PASS)
        self.assertEqual(evaluate(REGISTRY["TOO_MANY_ADMINS"], obs, {"max_admins": 1}).outcome, Outcome.FAIL)

    def test_exposed_ports_raised_when_firewall_off(self):
        ch = dict(TRIGGERS["EXPOSED_PORTS"])
        r1 = outcome("EXPOSED_PORTS", make_obs(**ch))
        r2 = outcome("EXPOSED_PORTS", make_obs(firewall={"active": False}, **ch))
        self.assertEqual(r1.finding.severity, Severity.LOW)
        self.assertEqual(r2.finding.severity, Severity.MEDIUM)

    def test_severity_override(self):
        p = {"name": "x", "severity_overrides": {"SSH_PASSWORD_AUTH": "HIGH"}}
        res = run_rules(make_obs(**TRIGGERS["SSH_PASSWORD_AUTH"]), p)
        f = next(r.finding for r in res if r.rule_id == "SSH_PASSWORD_AUTH")
        self.assertEqual(f.severity, Severity.HIGH)

    def test_scan_with_injected_observations_is_sorted(self):
        obs = make_obs(**TRIGGERS["REBOOT_REQUIRED"], **TRIGGERS["EXTRA_UID0"],
                       **TRIGGERS["FIREWALL_INACTIVE"])
        rep = scan(PROFILE, observations=obs)
        self.assertEqual([f.severity for f in rep.findings],
                         [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW])


if __name__ == "__main__":
    unittest.main()
