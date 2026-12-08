import unittest

from passaudit.strength import LEAKED_LEVEL, WORD_BITS, assess, format_duration

RANDOM = "vK9#tqL2&xWm4!Rz"


class AssessTest(unittest.TestCase):
    def test_random_password_keeps_its_entropy(self):
        result = assess(RANDOM)
        self.assertAlmostEqual(result.bits, result.entropy.max_bits)
        self.assertEqual((result.score, result.level), (100, "très fort"))

    def test_patterns_lower_the_score(self):
        result = assess("Password1!")
        self.assertGreater(result.entropy.max_bits, 65)
        self.assertEqual(result.level, "très faible")

    def test_weak_passwords(self):
        for password in ("a", "123456", "azerty", "aaaaaaaaaaaaaaaaaaaa", "azertyazertyazerty",
                         "P@$$w0rd", "14071998", "Soleil2024"):
            with self.subTest(password):
                self.assertEqual(assess(password).level, "très faible")

    def test_never_above_max_entropy(self):
        for password in ("", "a", "123", "1998", "aaa", "Soleil2024azerty", RANDOM, "日本語🔐"):
            with self.subTest(password):
                result = assess(password)
                self.assertLessEqual(result.bits, result.entropy.max_bits + 1e-9)

    def test_overlapping_patterns_count_once(self):
        # « motdepasse » contient aussi le mot « passe »
        self.assertLessEqual(assess("motdepasse").bits, WORD_BITS)

    def test_leaked(self):
        result = assess(RANDOM, leaks=3)
        self.assertEqual((result.score, result.level), (0, LEAKED_LEVEL))
        self.assertIn("fuites", result.advice[0])
        self.assertTrue(all(t.seconds < 1 for t in result.crack_times))

    def test_checked_and_clean_changes_nothing(self):
        self.assertEqual(assess(RANDOM, leaks=0).score, assess(RANDOM).score)

    def test_advice(self):
        advice = " ".join(assess("Soleil2024").advice)
        for word in ("Allongez", "mots courants", "dates", "gestionnaire"):
            self.assertIn(word, advice)
        self.assertEqual(len(assess(RANDOM).advice), 1)

    def test_very_long_password(self):
        self.assertEqual(assess(RANDOM * 5 + "".join(map(chr, range(200, 900)))).score, 100)

    def test_result_never_contains_password(self):
        self.assertNotIn("soleil", repr(assess("Soleil2024")).lower())


class FormatDurationTest(unittest.TestCase):
    def test_units(self):
        year = 365.25 * 86400
        for seconds, expected in (
            (0.2, "moins d'une seconde"), (1, "1 seconde"), (59, "59 secondes"), (120, "2 minutes"),
            (3600, "1 heure"), (3 * 86400, "3 jours"), (70 * 86400, "2 mois"), (year, "1 an"),
            (12_500 * year, "12 500 ans"), (1.5e6 * year, "1 million d'années"),
            (12e6 * year, "12 millions d'années"), (1e300, "plus d'un milliard d'années"),
        ):
            with self.subTest(expected):
                self.assertEqual(format_duration(seconds), expected)


if __name__ == "__main__":
    unittest.main()
