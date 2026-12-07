import contextlib
import io
import unittest
from unittest import mock

from passaudit.__main__ import main


class MainTest(unittest.TestCase):
    def run_main(self, **getpass_behaviour):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("getpass.getpass", **getpass_behaviour), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main()
        return code, out.getvalue() + err.getvalue()

    def test_never_prints_password(self):
        code, output = self.run_main(return_value="S3cret-unique")
        self.assertEqual(code, 0)
        self.assertIn("bits", output)
        self.assertNotIn("S3cret-unique", output)

    def test_empty_password(self):
        self.assertEqual(self.run_main(return_value="")[0], 2)

    def test_cancelled(self):
        self.assertEqual(self.run_main(side_effect=KeyboardInterrupt)[0], 130)


if __name__ == "__main__":
    unittest.main()
