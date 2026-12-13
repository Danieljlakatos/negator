"""CLI tests: entrypoints run and exit cleanly."""
import io
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from negator import cli
from negator.missions import BUILDERS


def capture(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(argv)
    return code, buf.getvalue()


class TestCLI(unittest.TestCase):
    def test_list(self):
        code, out = capture(["--list", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("Missions:", out)

    def test_each_mission_plays_and_clears(self):
        for mid in range(1, len(BUILDERS) + 1):
            code, out = capture(["--mission", str(mid), "--no-color"])
            self.assertEqual(code, 0, "mission %d returned %d" % (mid, code))
            self.assertIn("MISSION CLEARED", out, "mission %d not cleared" % mid)

    def test_demo_all(self):
        code, out = capture(["--demo", "--no-color"])
        self.assertEqual(code, 0)
        self.assertEqual(out.count("MISSION CLEARED"), len(BUILDERS))

    def test_bad_mission_number_errors(self):
        code, out = capture(["--mission", "999", "--no-color"])
        self.assertNotEqual(code, 0)

    def test_mission_missing_arg(self):
        code, out = capture(["--mission"])
        self.assertEqual(code, 2)

    def test_free_cmd_parsing(self):
        from negator.api import Process
        from negator.missions import get_mission
        m = get_mission(2)
        pp = Process(m.kernel, next(iter(m.kernel.tasks.values())))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertTrue(cli._free_cmd(m, pp, "caps"))
            self.assertTrue(cli._free_cmd(m, pp, "mint 0 READ,WRITE"))  # amplify
            self.assertTrue(cli._free_cmd(m, pp, "garbage"))
            self.assertFalse(cli._free_cmd(m, pp, "quit"))
        out = buf.getvalue()
        self.assertIn("NEGATES", out)  # amplify was negated and shown


if __name__ == "__main__":
    unittest.main()
