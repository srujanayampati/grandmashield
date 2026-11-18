"""Hardening engine tests on temporary files (no real system files touched)."""
import os
import stat
import tempfile
import unittest

from grandmashield import hardening as H


class HardeningEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["GRANDMASHIELD_STATE_DIR"] = os.path.join(self.tmp.name, "state")
        self.cfg = os.path.join(self.tmp.name, "app.conf")
        self.secret = os.path.join(self.tmp.name, "secret")
        with open(self.cfg, "w") as f:
            f.write("Insecure yes\n")
        with open(self.secret, "w") as f:
            f.write("s3cret\n")
        os.chmod(self.secret, 0o644)
        self.verify_ok = True

    def tearDown(self):
        self.tmp.cleanup()

    def rem(self, pre_ok=True):
        def verify():
            with open(self.cfg) as f:
                content_ok = f.read() == "Insecure no\n"
            mode_ok = stat.S_IMODE(os.stat(self.secret).st_mode) == 0o600
            return (content_ok and mode_ok and self.verify_ok), ["checked"]
        return H.Remediation(
            "TEST_FIX", "TEST_RULE", "test", "test",
            preconditions=lambda: [(pre_ok, "precondition")],
            build_actions=lambda: [H.WriteFile(self.cfg, "Insecure no\n", 0o644),
                                   H.SetPerms(self.secret, 0o600)],
            verify=verify, verification_plan="content + mode")

    def state(self):
        with open(self.cfg) as f:
            return f.read(), stat.S_IMODE(os.stat(self.secret).st_mode)

    def test_dry_run_changes_nothing(self):
        before = self.state()
        plan = H.plan_remediation(self.rem())
        text = H.render_dry_run(plan)
        self.assertIn("DRY RUN", text)
        self.assertIn(self.cfg, text)
        self.assertEqual(self.state(), before)

    def test_success_then_manual_rollback(self):
        plan = H.plan_remediation(self.rem())
        res = H.safe_apply(plan, confirm=lambda: True)
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(self.state(), ("Insecure no\n", 0o600))
        rb = H.rollback(res.change_id)  # reconstructed from manifest on disk
        self.assertEqual(rb.status, "ROLLED_BACK")
        self.assertEqual(self.state(), ("Insecure yes\n", 0o644))
        self.assertEqual(H.rollback(res.change_id).status, "ABORTED")  # not twice

    def test_apply_failure_rolls_back(self):
        plan = H.plan_remediation(self.rem())
        res = H.safe_apply(plan, confirm=lambda: True, simulate_failure="apply")
        self.assertEqual(res.status, "ROLLED_BACK")
        self.assertEqual(self.state(), ("Insecure yes\n", 0o644))

    def test_verification_failure_rolls_back(self):
        self.verify_ok = False
        res = H.safe_apply(H.plan_remediation(self.rem()), confirm=lambda: True)
        self.assertEqual(res.status, "ROLLED_BACK")
        self.assertEqual(self.state(), ("Insecure yes\n", 0o644))
        events = [r["event"] for r in H.read_audit()]
        for e in ("plan", "backup_created", "action_applied", "verification_failed", "rollback_done"):
            self.assertIn(e, events)

    def test_precondition_failure_aborts(self):
        before = self.state()
        res = H.safe_apply(H.plan_remediation(self.rem(pre_ok=False)), confirm=lambda: True)
        self.assertEqual(res.status, "ABORTED")
        self.assertEqual(self.state(), before)

    def test_not_confirmed_aborts(self):
        before = self.state()
        res = H.safe_apply(H.plan_remediation(self.rem()), confirm=lambda: False)
        self.assertEqual(res.status, "ABORTED")
        self.assertEqual(self.state(), before)

    def test_new_file_removed_on_undo(self):
        new = os.path.join(self.tmp.name, "new.conf")
        a = H.WriteFile(new, "x\n")
        rec = a.backup(self.tmp.name)
        a.apply()
        self.assertTrue(os.path.exists(new))
        a.undo(rec)
        self.assertFalse(os.path.exists(new))
        self.assertTrue(a.check_undone(rec))

    def test_every_real_remediation_maps_to_a_rule(self):
        from grandmashield.rules import REGISTRY
        for r in H.REMEDIATIONS.values():
            self.assertIn(r.rule_id, REGISTRY)
            self.assertEqual(REGISTRY[r.rule_id].remediation, r.id)

    def test_rollback_detects_wrong_permissions(self):
        """Rollback verification must detect incorrect file permissions."""
        a = H.WriteFile(self.cfg, "Insecure no\n", 0o600)

        rec = a.backup(self.tmp.name)
        a.apply()
        a.undo(rec)

        # Simulate incorrect permissions after restoration.
        os.chmod(self.cfg, 0o777)

        # Verification must reject the incorrectly restored permissions.
        self.assertFalse(a.check_undone(rec))

    def test_backup_failure_aborts_without_changes(self):
        """A failed backup must prevent all remediation changes."""
        from unittest.mock import patch

        before = self.state()
        plan = H.plan_remediation(self.rem())

        with patch.object(H.WriteFile, "backup",
                          side_effect=OSError("Simulated backup failure")):
            result = H.safe_apply(plan, confirm=lambda: True)

        self.assertEqual(result.status, "ABORTED")
        self.assertEqual(self.state(), before)

        events = [record["event"] for record in H.read_audit()]
        self.assertIn("aborted_backup_failed", events)

    def test_partial_action_failure_restores_original(self):
        """A partially completed action must be rolled back."""
        from unittest.mock import patch

        before = self.state()
        plan = H.plan_remediation(self.rem())

        original_apply = H.WriteFile.apply

        def fail_after_write(action):
            original_apply(action)
            raise H.ActionError("Simulated failure after file modification")

        with patch.object(H.WriteFile, "apply", fail_after_write):
            result = H.safe_apply(plan, confirm=lambda: True)

        self.assertEqual(result.status, "ROLLED_BACK")
        self.assertEqual(self.state(), before)

    def test_command_failure_before_execution_skips_undo(self):
            """Do not run an undo command if execution never started."""
            from unittest.mock import patch
            command = H.Command(
                ["simulated-apply"],
                undo_argv=["simulated-undo"],
                label="test command"
            )
            remediation = H.Remediation(
                "TEST_COMMAND",
                "TEST_RULE",
                "test command",
                "test command failure",
                preconditions=lambda: [(True, "ready")],
                build_actions=lambda: [command],
                verify=lambda: (True, ["checked"]),
                verification_plan="mocked command"
            )
            plan = H.plan_remediation(remediation)
            with patch.object(
                H.Command,
                "apply",
                side_effect=H.CommandNotStartedError("Failed before execution")
            ), patch.object(H.Command, "undo") as mock_undo:
                result = H.safe_apply(plan, confirm=lambda: True)
            self.assertEqual(result.status, "ROLLED_BACK")
            mock_undo.assert_not_called()

if __name__ == "__main__":
    unittest.main()
