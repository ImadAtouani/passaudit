import io
import unittest
import urllib.error
from unittest import mock

from passaudit.breach import API_URL, BreachError, count_leaks

# SHA-1 de « password » : 5BAA6 + 1E4C9B93F3F0682250B6CF8331B7EE68FD8
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
OTHER = "0" * 35


class BreachTest(unittest.TestCase):
    """Le réseau est simulé : aucun test ne contacte le vrai service."""

    def query(self, body=b"", **behaviour):
        behaviour = behaviour or {"return_value": io.BytesIO(body)}
        with mock.patch("urllib.request.urlopen", **behaviour) as self.urlopen:
            return count_leaks("password")

    def test_found(self):
        self.assertEqual(self.query(f"{OTHER}:3\r\n{SUFFIX}:42\r\n".encode()), 42)

    def test_not_found(self):
        self.assertEqual(self.query(f"{OTHER}:3".encode()), 0)

    def test_padding_line_is_not_a_leak(self):
        self.assertEqual(self.query(f"{SUFFIX}:0".encode()), 0)

    def test_only_prefix_is_sent(self):
        self.query(f"{OTHER}:3".encode())
        request = self.urlopen.call_args.args[0]
        self.assertEqual(request.full_url, API_URL + "5BAA6")
        self.assertIsNone(request.data)
        sent = request.full_url + repr(request.header_items())
        self.assertNotIn(SUFFIX, sent)
        self.assertEqual(request.get_header("Add-padding"), "true")

    def test_unusable_answers(self):
        for body in (b"", b"<html>portail wifi</html>", b"ABC:xyz", b"\xff\xfe"):
            with self.subTest(body), self.assertRaises(BreachError):
                self.query(body)

    def test_network_errors(self):
        for error in (urllib.error.URLError("dns"), TimeoutError(),
                      urllib.error.HTTPError(API_URL, 503, "indisponible", {}, None)):
            with self.subTest(error), self.assertRaises(BreachError):
                self.query(side_effect=error)


if __name__ == "__main__":
    unittest.main()
