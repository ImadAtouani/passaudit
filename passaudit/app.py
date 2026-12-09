"""Application de bureau (Tkinter) : python -m passaudit.app

Toute l'analyse est locale et suit la frappe. Le réseau ne sert que si l'utilisateur clique sur
« Vérifier les fuites ». Le mot de passe reste en mémoire : il n'est ni enregistré, ni journalisé.
"""

from __future__ import annotations

import dataclasses
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path

from .breach import BreachError, count_leaks
from .strength import ATTACKS, LEAKED_LEVEL, Assessment, assess, format_duration

BACKGROUND, CARD, FIELD = "#0f172a", "#1e293b", "#334155"
TEXT, MUTED, ACCENT = "#f1f5f9", "#a3b1c6", "#2563eb"
RED, GREEN = "#f87171", "#34d399"
LEVEL_COLORS = {
    LEAKED_LEVEL: RED, "très faible": RED, "faible": "#fb923c", "moyen": "#facc15",
    "fort": "#4ade80", "très fort": GREEN,
}
FONT = "Segoe UI" if sys.platform == "win32" else "TkDefaultFont"
# Dimensions en pixels, à l'échelle 100 %
COLUMN, GAP = 450, 12
WIDTH = 2 * COLUMN + GAP
MAX_PATTERNS = 4  # motifs détaillés à l'écran
# Pire cas pour la hauteur de la fenêtre : tous les conseils et le maximum de motifs
WORST_CASE = "lion1998aaa12"
LONGEST_LEAK_STATUS = "Vérification impossible : service injoignable, vérifiez votre connexion."
POLL_MS = 100

ICON = Path(__file__).parent / "assets" / "icon.png"
LEAK_HINT = "Envoie 5 caractères de l'empreinte, jamais le mot de passe."


def describe_patterns(result: Assessment) -> str:
    """Type et position des motifs, jamais leur texte."""
    if not result.patterns:
        return "Aucun détecté"
    lines = [f"•  {m.kind.capitalize()} (caractères {m.start + 1} à {m.end})"
             for m in result.patterns[:MAX_PATTERNS]]
    hidden = len(result.patterns) - MAX_PATTERNS
    if hidden > 0:
        lines.append(f"•  et {hidden} de plus")
    return "\n".join(lines)


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.scale = root.winfo_fpixels("1i") / 96
        self.answers: queue.Queue[tuple[int, int | str]] = queue.Queue()
        self.request_id = 0  # change à chaque frappe : une réponse en retard est ignorée
        self.password = tk.StringVar(root)
        self.visible = False

        root.title("PassAudit")
        try:
            self.icon = tk.PhotoImage(file=ICON)  # garder une référence, sinon l'image disparaît
            root.iconphoto(True, self.icon)
        except tk.TclError:  # icône absente : la fenêtre reste utilisable
            pass
        root.configure(bg=BACKGROUND, padx=self.px(24), pady=self.px(20))
        self._build()
        self.password.trace_add("write", lambda *_: self.on_change())
        self.on_change()
        self.entry.focus_set()

    def px(self, size: float) -> int:
        return round(size * self.scale)

    # --- Construction de la fenêtre ---------------------------------------------------

    def _label(self, parent: tk.Misc, text: str = "", size: int = 10, color: str = TEXT, bold: bool = False,
               **options) -> tk.Label:
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **options)

    def _button(self, parent: tk.Misc, text: str, command, color: str, **options) -> tk.Button:
        return tk.Button(parent, text=text, command=command, bg=color, fg=TEXT, activebackground=FIELD,
                         activeforeground=TEXT, disabledforeground=MUTED, relief="flat", bd=0,
                         font=(FONT, 10, "bold"), cursor="hand2", padx=self.px(14), pady=self.px(7),
                         **options)

    def _card(self, parent: tk.Misc, title: str, last: bool = False) -> tk.Frame:
        card = tk.Frame(parent, bg=CARD, padx=self.px(16), pady=self.px(12))
        card.pack(fill="both", expand=last, pady=(self.px(GAP), 0))  # la dernière va jusqu'en bas
        self._label(card, title, size=9, color=MUTED, bold=True).pack(fill="x", pady=(0, self.px(4)))
        return card

    def _build(self) -> None:
        self._label(self.root, "PassAudit", size=20, bold=True).pack(fill="x")
        privacy = "Votre mot de passe est analysé sur cet ordinateur et n'est jamais enregistré."
        self._label(self.root, privacy, color=MUTED).pack(fill="x")

        row = tk.Frame(self.root, bg=BACKGROUND)
        row.pack(fill="x", pady=(self.px(16), 0))
        self.toggle = self._button(row, "Afficher", self.toggle_visibility, FIELD, width=8)
        self.toggle.pack(side="right", fill="y", padx=(self.px(8), 0))
        self.entry = tk.Entry(row, textvariable=self.password, show="•", font=(FONT, 14), bg=FIELD, fg=TEXT,
                              insertbackground=TEXT, relief="flat", bd=self.px(8))
        self.entry.pack(side="left", fill="x", expand=True)

        head = tk.Frame(self.root, bg=BACKGROUND)
        head.pack(fill="x", pady=(self.px(14), self.px(6)))
        self.level = self._label(head, size=14, bold=True)
        self.level.pack(side="left")
        self.score = self._label(head, size=11, color=MUTED)
        self.score.pack(side="right")
        self.gauge = tk.Canvas(self.root, width=self.px(WIDTH), height=self.px(12), bg=FIELD,
                               highlightthickness=0)
        self.gauge.pack(fill="x")
        self.bar = self.gauge.create_rectangle(0, 0, 0, self.px(12), width=0)

        # Deux colonnes de taille fixe : la fenêtre ne bouge pas pendant la frappe
        self.body = body = tk.Frame(self.root, bg=BACKGROUND)
        body.pack(fill="x")
        body.pack_propagate(False)
        self.columns = left, right = tuple(
            tk.Frame(body, bg=BACKGROUND, width=self.px(COLUMN)) for _ in range(2))
        for column, side in ((left, "left"), (right, "right")):
            column.pack(side=side, fill="y")
            column.pack_propagate(False)
        wrap = self.px(COLUMN - 36)

        card = self._card(left, "TEMPS DE CASSAGE ESTIMÉ")
        self.times: list[tk.Label] = []
        for attack, _ in ATTACKS:
            line = tk.Frame(card, bg=CARD)
            line.pack(fill="x")
            self._label(line, attack).pack(side="left")
            value = self._label(line, bold=True)
            value.pack(side="right")
            self.times.append(value)

        card = self._card(left, "FUITES CONNUES (HAVE I BEEN PWNED)", last=True)
        self.leak_status = self._label(card, wraplength=wrap)
        self.leak_status.pack(fill="x")
        self.check = self._button(card, "Vérifier les fuites", self.check_leaks, ACCENT)
        self.check.pack(anchor="w", pady=(self.px(10), self.px(4)))

        self.patterns = self._label(self._card(right, "MOTIFS FAIBLES"), wraplength=wrap)
        self.patterns.pack(fill="x")
        self.advice = self._label(self._card(right, "CONSEILS", last=True), wraplength=wrap)
        self.advice.pack(fill="x")
        self._fit_body()

    def _fit_body(self) -> None:
        """Hauteur mesurée sur le pire cas : la taille du texte en pixels dépend du système
        (96 points par pouce sous Windows, 72 sous macOS), une valeur fixe ne convient pas partout."""
        worst = assess(WORST_CASE, leaks=1)
        self.show(dataclasses.replace(worst, patterns=worst.patterns * 2))
        self.leak_status.configure(text=LONGEST_LEAK_STATUS)
        self.root.update_idletasks()
        needed = max(sum(card.winfo_reqheight() + self.px(GAP) for card in column.winfo_children())
                     for column in self.columns)
        self.body.configure(height=needed)

    # --- Réactions --------------------------------------------------------------------

    def toggle_visibility(self) -> None:
        self.visible = not self.visible
        self.entry.configure(show="" if self.visible else "•")
        self.toggle.configure(text="Masquer" if self.visible else "Afficher")

    def on_change(self) -> None:
        self.request_id += 1  # le résultat des fuites concernait l'ancien mot de passe
        self.leak_status.configure(text=LEAK_HINT, fg=MUTED)
        password = self.password.get()
        self.check.configure(state="normal" if password else "disabled", bg=ACCENT if password else FIELD)
        self.show(assess(password) if password else None)

    def show(self, result: Assessment | None) -> None:
        if result is None:
            self.level.configure(text="Saisissez un mot de passe", fg=MUTED)
            self.score.configure(text="")
            self.gauge.coords(self.bar, 0, 0, 0, self.px(12))
            for label in (*self.times, self.patterns, self.advice):
                label.configure(text="—")
            return
        color = LEVEL_COLORS[result.level]
        self.level.configure(text=result.level.capitalize(), fg=color)
        self.score.configure(text=f"{result.score}/100")
        width = max(self.gauge.winfo_width(), self.px(WIDTH))
        # Un minimum visible, pour qu'un score de 0 reste rouge et non vide
        self.gauge.coords(self.bar, 0, 0, width * max(result.score, 3) / 100, self.px(12))
        self.gauge.itemconfigure(self.bar, fill=color)
        for label, crack in zip(self.times, result.crack_times, strict=True):
            label.configure(text=format_duration(crack.seconds))
        self.patterns.configure(text=describe_patterns(result))
        self.advice.configure(text="\n".join(f"•  {line}" for line in result.advice))

    def check_leaks(self) -> None:
        """Interroge le service dans un thread, pour ne pas figer la fenêtre."""
        self.check.configure(state="disabled", bg=FIELD)
        self.leak_status.configure(text="Vérification en cours...", fg=MUTED)
        threading.Thread(target=self._fetch, args=(self.request_id, self.password.get()), daemon=True).start()
        self.root.after(POLL_MS, self._poll, self.request_id)

    def _fetch(self, request_id: int, password: str) -> None:
        # Tkinter n'est pas prévu pour plusieurs threads : la réponse passe par une file
        try:
            self.answers.put((request_id, count_leaks(password)))
        except BreachError as exc:
            self.answers.put((request_id, str(exc)))

    def _poll(self, request_id: int) -> None:
        if request_id != self.request_id:
            return  # le mot de passe a changé entre-temps
        try:
            answered_id, answer = self.answers.get_nowait()
        except queue.Empty:
            self.root.after(POLL_MS, self._poll, request_id)
            return
        if answered_id != request_id:  # réponse à une ancienne demande
            self.root.after(0, self._poll, request_id)
            return
        self.show_leaks(answer)

    def show_leaks(self, answer: int | str) -> None:
        if isinstance(answer, str):
            self.leak_status.configure(text=f"Vérification impossible : {answer}.", fg=RED)
            self.check.configure(state="normal", bg=ACCENT)
            return
        if answer:
            count = f"{answer:,}".replace(",", " ")
            self.leak_status.configure(text=f"Trouvé {count} fois dans des fuites.", fg=RED)
        else:
            self.leak_status.configure(text="Jamais vu dans les fuites connues.", fg=GREEN)
        self.show(assess(self.password.get(), answer))


def main() -> None:
    if sys.platform == "win32":  # sans cela, la fenêtre est floue sur un écran à plus de 100 %
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.resizable(False, False)
    root.eval("tk::PlaceWindow . center")
    root.mainloop()


if __name__ == "__main__":
    main()
