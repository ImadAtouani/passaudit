import unittest

from passaudit.patterns import DATE, KEYBOARD, REPETITION, SEQUENCE, WORD, find_patterns
from passaudit.words import COMMON_WORDS


class PatternsTest(unittest.TestCase):
    def check(self, cases):
        """Chaque cas : mot de passe → liste de (type, début, fin)."""
        for password, expected in cases.items():
            with self.subTest(password):
                found = [(m.kind, m.start, m.end) for m in find_patterns(password)]
                self.assertEqual(found, expected)

    def test_words(self):
        self.check({
            "Password1!": [(WORD, 0, 8)],
            "P@$$w0rd": [(WORD, 0, 8)],
            "xxSoleil": [(WORD, 2, 8)],
            "Février": [(WORD, 0, 7)],
            "so1eil": [(WORD, 0, 6)],   # 1 lu comme un l
            "adm1n": [(WORD, 0, 5)],    # 1 lu comme un i
            "trustno1": [(WORD, 0, 8)],
        })

    def test_sequences(self):
        self.check({
            "123": [(SEQUENCE, 0, 3)],
            "x9876x": [(SEQUENCE, 1, 5)],
            "ABCD": [(SEQUENCE, 0, 4)],
            "first": [],
            "12": [],
            "89:;": [],  # voisins dans la table ASCII, mais pas une suite
        })

    def test_keyboard(self):
        self.check({
            "azerty": [(KEYBOARD, 0, 6)],
            "QWERTY": [(KEYBOARD, 0, 6)],
            "ytreza": [(KEYBOARD, 0, 6)],
            "1qaz2wsx": [(KEYBOARD, 0, 8)],
            "aze": [],
        })

    def test_repetitions(self):
        self.check({
            "aaa": [(REPETITION, 0, 3)],
            "xkxkxk": [(REPETITION, 0, 6)],
            "Kz7Kz7": [(REPETITION, 0, 6)],
            "111111": [(REPETITION, 0, 6)],
            "aa": [],
        })

    def test_dates(self):
        self.check({
            "14/07/1998": [(DATE, 0, 10)],
            "14071998": [(DATE, 0, 8)],
            "140798": [(DATE, 0, 6)],
            "1998-07-14": [(DATE, 0, 10)],
            "07/14/1998": [(DATE, 0, 10)],
            "kx1998": [(DATE, 2, 6)],
            "457193": [],   # ni jour ni mois valides
            "719984": [],   # « 1998 » au milieu d'un nombre plus long
        })

    def test_several_patterns(self):
        self.check({"Soleil2024azerty": [(WORD, 0, 6), (DATE, 6, 10), (KEYBOARD, 10, 16)]})

    def test_no_pattern(self):
        self.check({"": [], "a": [], "vK9#tqL2&xWm": [], "日本語🔐": []})

    def test_positions_survive_unicode(self):
        # « İ » devient deux caractères en minuscules : les positions ne doivent pas se décaler
        self.check({"İazerty": [(KEYBOARD, 1, 7)]})

    def test_result_never_contains_password(self):
        self.assertNotIn("soleil", repr(find_patterns("Soleil2024")).lower())

    def test_word_list_format(self):
        for word in COMMON_WORDS:
            with self.subTest(word):
                self.assertTrue(len(word) >= 4 and word.isascii() and word == word.lower())


if __name__ == "__main__":
    unittest.main()
