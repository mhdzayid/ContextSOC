import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from evaluation import prereg


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = prereg.main(list(args))
    return rc, out.getvalue()


class Prereg(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        Path("preregistration").mkdir()
        Path("a.py").write_bytes(b"x = 1\r\n")

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def test_write_once_then_check_ignores_line_endings(self):
        self.assertEqual(run("--write", "preregistration/r.json", "a.py")[0], 0)
        self.assertEqual(run("--write", "preregistration/r.json", "a.py")[0], 2)
        Path("a.py").write_bytes(b"x = 1\n")
        self.assertEqual(run("--check")[0], 0)

    def test_any_change_fails_the_check(self):
        run("--write", "preregistration/r.json", "a.py")
        Path("a.py").write_bytes(b"x = 2\n")
        rc, out = run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("a.py", out)


if __name__ == "__main__":
    unittest.main()
