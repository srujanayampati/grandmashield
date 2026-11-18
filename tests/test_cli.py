import contextlib
import io
import json
import os
import tempfile
import unittest

from grandmashield.cli import main
from grandmashield.engine import scan
from tests.fixtures import make_obs


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["GRANDMASHIELD_STATE_DIR"] = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_command_shows_help(self):
        code, out, _ = run_cli()
        self.assertEqual(code, 64)
        self.assertIn("usage", out)

    def test_invalid_argument(self):
        self.assertEqual(run_cli("scan", "--bogus")[0], 2)

    def test_unknown_profile(self):
        self.assertEqual(run_cli("rules", "--profile", "nope")[0], 64)

    def test_rules_and_explain(self):
        code, out, _ = run_cli("rules")
        self.assertEqual(code, 0)
        self.assertIn("FIREWALL_INACTIVE", out)
        self.assertIn("Why it matters", run_cli("explain", "ssh_root_login")[1])

    def test_harden_unknown_target(self):
        self.assertEqual(run_cli("harden", "NOPE")[0], 64)

    def test_report_and_diff_from_saved_json(self):
        a = scan({"name": "t"}, observations=make_obs()).to_dict()
        b = scan({"name": "t"}, observations=make_obs(firewall={"active": False})).to_dict()
        pa, pb = os.path.join(self.tmp.name, "a.json"), os.path.join(self.tmp.name, "b.json")
        for p, r in ((pa, a), (pb, b)):
            with open(p, "w") as f:
                json.dump(r, f, default=str)
        code, out, _ = run_cli("report", pb)
        self.assertIn("Firewall is turned off", out)
        code, out, _ = run_cli("diff", pa, pb)
        self.assertEqual(code, 1)
        self.assertIn("FIREWALL_INACTIVE", out)
        self.assertEqual(run_cli("diff", pa, pa)[0], 0)


if __name__ == "__main__":
    unittest.main()
