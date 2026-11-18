import unittest
from unittest.mock import patch

from grandmashield import collectors as C
from grandmashield.model import Status
from grandmashield.runner import CmdResult


class CollectorRobustnessTests(unittest.TestCase):

    @patch("grandmashield.collectors.run")
    def test_service_command_failure_returns_unknown(self, mock_run):
        mock_run.return_value = CmdResult(
            ["systemctl"], 1, "", "systemctl unavailable", error="failed"
        )

        result = C.collect_services()

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("systemctl", result.error)

    @patch("grandmashield.collectors.run")
    def test_port_command_missing_returns_unknown(self, mock_run):
        mock_run.return_value = CmdResult(
            ["ss"], None, "", "ss: command not found", error="missing"
        )

        result = C.collect_ports()

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("ss", result.error)

    def test_unexpected_collector_error_is_visible(self):
        def broken_collector():
            raise RuntimeError("simulated collector crash")

        result = C._timed("test_collector", broken_collector)

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("collector crashed", result.error)
        self.assertIn("RuntimeError", result.error)

    @patch("grandmashield.collectors.run")
    def test_service_unexpected_state_is_preserved(self, mock_run):
        mock_run.side_effect = [
            CmdResult(["systemctl"], 0,
                      "unknown.service strange-state\n", "", error=None),
            CmdResult(["systemctl"], 0,
                      "unknown.service loaded strange-state waiting\n", "",
                      error=None)
        ]

        result = C.collect_services()

        self.assertEqual(result.status, Status.OK)
        self.assertIn("unknown.service", result.data["services"])
        self.assertEqual(
            result.data["services"]["unknown.service"]["active"],
            "strange-state"
        )



    @patch("grandmashield.collectors.run")
    @patch("grandmashield.collectors.which")
    def test_malformed_ufw_output_returns_unknown(self, mock_which, mock_run):
        mock_which.side_effect = lambda name: "/usr/sbin/ufw" if name == "ufw" else None
        mock_run.return_value = CmdResult(
            ["ufw", "status", "verbose"],
            0,
            "this is not valid ufw status output",
            "",
            error=None
        )

        result = C.collect_firewall()

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("unrecognized ufw output", result.error)

    @patch("grandmashield.collectors.read_file")
    def test_group_permission_denied_returns_unknown(self, mock_read):
        def fake_read(path):
            if path == "/etc/group":
                return None, "permission"
            return "root:x:0:\n", None

        mock_read.side_effect = fake_read

        result = C.collect_privileges()

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("permission", result.error)

    @patch("grandmashield.collectors.glob.glob", return_value=[])
    @patch("grandmashield.collectors.read_file")
    def test_sudoers_permission_denied_is_reported_as_partial(
        self, mock_read, mock_glob
    ):
        def fake_read(path):
            if path == "/etc/group":
                return "sudo:x:27:\n", None
            if path == "/etc/passwd":
                return "root:x:0:0:root:/root:/bin/bash\n", None
            if path == "/etc/sudoers":
                return None, "permission"
            return None, "missing"

        mock_read.side_effect = fake_read

        result = C.collect_privileges()

        self.assertEqual(result.status, Status.OK)
        self.assertFalse(result.data["sudoers_readable"])
        self.assertTrue(any("permission" in item for item in result.partial))


    @patch("grandmashield.collectors.os.walk")
    def test_world_writable_directory_permission_error_is_reported(self, mock_walk):
        def simulated_walk(root, onerror):
            onerror(PermissionError("permission denied"))
            return iter(())

        mock_walk.side_effect = simulated_walk

        result = C.collect_world_writable(roots=("/simulated/restricted",))

        self.assertEqual(result.status, Status.OK)
        self.assertTrue(
            any("directories could not be inspected" in item
                for item in result.partial)
        )


if __name__ == "__main__":
    unittest.main()