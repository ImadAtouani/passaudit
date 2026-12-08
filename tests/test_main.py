import contextlib
import io
import unittest
from unittest import mock

from passaudit.__main__ import main
from passaudit.breach import BreachError


class MainTest(unittest.TestCase):
    def run_main(self, *argv, **getpass_behaviour):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("getpass.getpass", **getpass_behaviour), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def test_never_prints_password(self):
        code, output = self.run_main(return_value="S3cret-unique")
        self.assertEqual(code, 0)
        self.assertIn("bits", output)
        self.assertNotIn("S3cret-unique", output)

    def test_reports_patterns_without_their_text(self):
        code, output = self.run_main(return_value="Soleil2024")
        self.assertEqual(code, 0)
        self.assertIn("mot courant (caractères 1 à 6)", output)
        self.assertIn("date (caractères 7 à 10)", output)
        self.assertNotIn("soleil", output.lower())
        self.assertNotIn("2024", output)

    def test_no_pattern(self):
        self.assertIn("aucun détecté", self.run_main(return_value="vK9#tqL2&xWm")[1])

    def test_network_only_on_request(self):
        with mock.patch("passaudit.__main__.count_leaks", return_value=42) as count:
            self.run_main(return_value="Soleil2024")
            count.assert_not_called()
            self.assertIn("42 fois", self.run_main("--fuites", return_value="Soleil2024")[1])

    def test_network_failure(self):
        with mock.patch("passaudit.__main__.count_leaks", side_effect=BreachError("hors ligne")):
            code, output = self.run_main("--fuites", return_value="Soleil2024")
        self.assertEqual(code, 1)
        self.assertIn("hors ligne", output)

    def test_empty_password(self):
        self.assertEqual(self.run_main(return_value="")[0], 2)

    def test_cancelled(self):
        self.assertEqual(self.run_main(side_effect=KeyboardInterrupt)[0], 130)


if __name__ == "__main__":
    unittest.main()
