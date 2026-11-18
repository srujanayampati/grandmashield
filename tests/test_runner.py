import subprocess
import unittest
from unittest.mock import patch, mock_open

from grandmashield import runner


class RunnerRobustnessTests(unittest.TestCase):

    @patch("grandmashield.runner.which", return_value=None)
    def test_missing_command(self, mock_which):
        result = runner.run(["missing-command"])
        self.assertEqual(result.error, "missing")
        self.assertFalse(result.ok)

    @patch("grandmashield.runner.subprocess.run",
           side_effect=subprocess.TimeoutExpired("slow-command", 2))
    @patch("grandmashield.runner.which", return_value="/usr/bin/example")
    def test_command_timeout(self, mock_which, mock_run):
        result = runner.run(["example"], timeout=2)
        self.assertEqual(result.error, "timeout")
        self.assertFalse(result.ok)

    @patch("grandmashield.runner.subprocess.run",
           side_effect=PermissionError("permission denied"))
    @patch("grandmashield.runner.which", return_value="/usr/bin/example")
    def test_permission_denied(self, mock_which, mock_run):
        result = runner.run(["example"])
        self.assertEqual(result.error, "permission")
        self.assertFalse(result.ok)

    @patch("grandmashield.runner.subprocess.run",
           side_effect=OSError("simulated operating system error"))
    @patch("grandmashield.runner.which", return_value="/usr/bin/example")
    def test_unexpected_os_error(self, mock_which, mock_run):
        result = runner.run(["example"])
        self.assertEqual(result.error, "failed")
        self.assertFalse(result.ok)

    @patch("builtins.open", side_effect=PermissionError)
    def test_read_file_permission_error(self, mock_file):
        content, error = runner.read_file("/simulated/restricted-file")
        self.assertIsNone(content)
        self.assertEqual(error, "permission")

    def test_read_file_missing(self):
        content, error = runner.read_file(
            "/this/path/does/not/exist/grandmashield-test"
        )
        self.assertIsNone(content)
        self.assertEqual(error, "missing")


if __name__ == "__main__":
    unittest.main()
