import dataclasses
import time
import unittest
from unittest import mock

try:
    import tkinter as tk

    tk.Tk().destroy()
    HAS_DISPLAY = True
except (ImportError, tk.TclError):
    HAS_DISPLAY = False

if HAS_DISPLAY:
    from passaudit import app
    from passaudit.breach import BreachError


@unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
class AppTest(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = app.App(self.root)

    def wait_for(self, condition):
        deadline = time.monotonic() + 5
        while not condition():
            self.assertLess(time.monotonic(), deadline, "délai dépassé")
            self.root.update()
            time.sleep(0.01)

    def check(self, **behaviour):
        with mock.patch.object(app, "count_leaks", **behaviour):
            self.app.check.invoke()
            self.wait_for(lambda: "en cours" not in self.app.leak_status["text"])

    def test_empty(self):
        self.assertEqual(self.app.check["state"], "disabled")
        self.assertEqual(self.app.score["text"], "")

    def test_updates_while_typing(self):
        self.app.password.set("Soleil2024")
        self.assertEqual(self.app.level["text"], "Très faible")
        self.assertIn("Mot courant (caractères 1 à 6)", self.app.patterns["text"])
        self.app.password.set("vK9#tqL2&xWm4!Rz")
        self.assertEqual(self.app.level["text"], "Très fort")
        self.app.password.set("")
        self.assertEqual(self.app.level["text"], "Saisissez un mot de passe")

    def test_everything_fits(self):
        # Le pire cas : tous les types de motifs et tous les conseils à la fois
        result = app.assess(app.WORST_CASE, leaks=5)
        self.assertEqual(len(result.advice), 6)
        self.app.show(dataclasses.replace(result, patterns=result.patterns * 2))
        self.root.update_idletasks()
        for column in self.app.columns:
            needed = sum(card.winfo_reqheight() + self.app.px(app.GAP) for card in column.winfo_children())
            self.assertLessEqual(needed, self.app.body.winfo_reqheight())

    def test_masked_by_default(self):
        self.assertEqual(self.app.entry["show"], "•")
        self.app.toggle.invoke()
        self.assertEqual(self.app.entry["show"], "")
        self.app.toggle.invoke()
        self.assertEqual(self.app.entry["show"], "•")

    def test_no_network_without_click(self):
        with mock.patch.object(app, "count_leaks") as count:
            self.app.password.set("Soleil2024")
            self.root.update()
            count.assert_not_called()

    def test_leaked(self):
        self.app.password.set("vK9#tqL2&xWm4!Rz")
        self.check(return_value=1234)
        self.assertIn("1 234 fois", self.app.leak_status["text"])
        self.assertEqual(self.app.level["text"], "Compromis")

    def test_leak_result_is_cleared_when_password_changes(self):
        self.app.password.set("vK9#tqL2&xWm4!Rz")
        self.check(return_value=1234)
        self.app.password.set("vK9#tqL2&xWm4!Rz7")
        self.assertEqual(self.app.leak_status["text"], app.LEAK_HINT)
        self.assertEqual(self.app.level["text"], "Très fort")

    def test_late_answer_is_ignored(self):
        self.app.password.set("vK9#tqL2&xWm4!Rz")
        self.app.answers.put((self.app.request_id - 1, 1234))  # réponse à l'ancien mot de passe
        self.check(return_value=0)
        self.assertIn("Jamais vu", self.app.leak_status["text"])

    def test_network_error_can_be_retried(self):
        self.app.password.set("Soleil2024")
        self.check(side_effect=BreachError("hors ligne"))
        self.assertIn("hors ligne", self.app.leak_status["text"])
        self.assertEqual(self.app.check["state"], "normal")


if __name__ == "__main__":
    unittest.main()
