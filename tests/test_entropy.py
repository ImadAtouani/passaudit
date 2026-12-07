import math
import unittest

from passaudit.entropy import OTHER_NAME, OTHER_SIZE, analyze_entropy


class EntropyTest(unittest.TestCase):
    def test_empty(self):
        result = analyze_entropy("")
        self.assertEqual((result.length, result.charsets, result.pool_size, result.max_bits), (0, (), 0, 0.0))

    def test_single_charsets(self):
        for password, name, size in (("abc", "minuscules", 26), ("ABC", "majuscules", 26),
                                     ("123", "chiffres", 10), ("!? ", "symboles", 33)):
            with self.subTest(name):
                result = analyze_entropy(password)
                self.assertEqual((result.charsets, result.pool_size), ((name,), size))
                self.assertAlmostEqual(result.max_bits, 3 * math.log2(size))

    def test_all_ascii_charsets(self):
        result = analyze_entropy("aA1!")
        self.assertEqual(result.pool_size, 95)  # les 95 caractères ASCII affichables

    def test_unicode(self):
        result = analyze_entropy("é")
        self.assertEqual((result.charsets, result.pool_size), ((OTHER_NAME,), OTHER_SIZE))
        self.assertEqual(analyze_entropy("aé").pool_size, 26 + OTHER_SIZE)

    def test_longer_is_stronger(self):
        self.assertGreater(analyze_entropy("a" * 20).max_bits, analyze_entropy("a" * 10).max_bits)

    def test_result_never_contains_password(self):
        self.assertNotIn("S3cret-unique", repr(analyze_entropy("S3cret-unique")))


if __name__ == "__main__":
    unittest.main()
