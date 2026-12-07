"""Détection des motifs qui rendent un mot de passe prévisible.

Les outils de cassage n'essaient pas les combinaisons au hasard : ils commencent par les mots
courants, les suites, les touches voisines, les répétitions et les dates. Un mot de passe qui en
contient est donc bien plus faible que son entropie maximale ne le laisse croire.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass

from .words import COMMON_WORDS

REPETITION = "répétition"
SEQUENCE = "suite"
KEYBOARD = "clavier"
WORD = "mot courant"
DATE = "date"

MIN_DIGIT_SEQUENCE = 3   # 123
MIN_LETTER_SEQUENCE = 4  # abcd (à 3 lettres, « first » contiendrait la suite « rst »)
MIN_KEYBOARD = 4         # azer

# Rangées AZERTY et QWERTY, puis colonnes. Chacune est aussi cherchée à l'envers.
KEYBOARD_ROWS = (
    "azertyuiop", "qsdfghjklm", "wxcvbn",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "1qaz2wsx3edc4rfv", "1aqw2zsx3edc4rfv",
)

# Substitutions « leet » : P@ssw0rd → password. Le 1 remplace un i ou un l : on essaie les deux.
_LEET = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "€": "e", "!": "i"}
LEET_TABLES = (str.maketrans(_LEET | {"1": "i"}), str.maketrans(_LEET | {"1": "l"}))

# Un caractère répété au moins 3 fois (aaa), ou un bloc répété (abab). La taille du bloc est
# bornée pour que la recherche reste rapide sur un texte très long.
_REPETITION_RE = re.compile(r"(.)\1{2,}|(.{2,32}?)\2+", re.DOTALL)

_DAY = r"(?:0[1-9]|[12][0-9]|3[01])"
_MONTH = r"(?:0[1-9]|1[0-2])"
_YEAR = r"(?:19|20)[0-9]{2}"
_SEP = r"[-/._ ]?"
_DATE_RE = re.compile(
    r"(?<![0-9])(?:"
    rf"{_DAY}{_SEP}{_MONTH}{_SEP}(?:{_YEAR}|[0-9]{{2}})"    # 14/07/1998, 140798
    rf"|{_MONTH}{_SEP}{_DAY}{_SEP}(?:{_YEAR}|[0-9]{{2}})"   # 07/14/1998 (format américain)
    rf"|{_YEAR}{_SEP}{_MONTH}{_SEP}{_DAY}"                  # 1998-07-14
    rf"|{_YEAR}"                                            # 1998
    r")(?![0-9])"
)


@dataclass(frozen=True)
class PatternMatch:
    """Motif trouvé : son type et sa position, jamais le texte lui-même."""

    kind: str
    start: int  # indice du premier caractère
    end: int    # indice après le dernier caractère


def _normalize(password: str) -> str:
    """Minuscules sans accents, un caractère pour un caractère : les positions restent justes."""
    return "".join(unicodedata.normalize("NFD", char.lower())[0] for char in password)


def _find_repetitions(text: str) -> Iterator[PatternMatch]:
    for match in _REPETITION_RE.finditer(text):
        yield PatternMatch(REPETITION, *match.span())


def _is_step(left: str, right: str, step: int) -> bool:
    both_digits = "0" <= left <= "9" and "0" <= right <= "9"
    both_letters = "a" <= left <= "z" and "a" <= right <= "z"
    return (both_digits or both_letters) and ord(right) - ord(left) == step


def _find_sequences(text: str) -> Iterator[PatternMatch]:
    for step in (1, -1):
        start = 0
        for i in range(1, len(text) + 1):
            if i < len(text) and _is_step(text[i - 1], text[i], step):
                continue
            minimum = MIN_DIGIT_SEQUENCE if text[start] in "0123456789" else MIN_LETTER_SEQUENCE
            if i - start >= minimum:
                yield PatternMatch(SEQUENCE, start, i)
            start = i


def _find_keyboard(text: str) -> Iterator[PatternMatch]:
    rows = [direction for row in KEYBOARD_ROWS for direction in (row, row[::-1])]
    for start in range(len(text) - MIN_KEYBOARD + 1):
        for row in rows:
            end = start + MIN_KEYBOARD
            if text[start:end] not in row:
                continue
            while end < len(text) and text[start:end + 1] in row:
                end += 1
            yield PatternMatch(KEYBOARD, start, end)


def _find_words(text: str) -> Iterator[PatternMatch]:
    for variant in {text, *(text.translate(table) for table in LEET_TABLES)}:
        for word in COMMON_WORDS:
            start = variant.find(word)
            while start != -1:
                yield PatternMatch(WORD, start, start + len(word))
                start = variant.find(word, start + 1)


def _find_dates(text: str) -> Iterator[PatternMatch]:
    for match in _DATE_RE.finditer(text):
        yield PatternMatch(DATE, *match.span())


# Par priorité : à position égale, « 111111 » est une répétition plutôt que le 11/11/11.
_DETECTORS = (_find_repetitions, _find_sequences, _find_keyboard, _find_words, _find_dates)


def find_patterns(password: str) -> tuple[PatternMatch, ...]:
    """Motifs faibles de `password`, dans l'ordre. Un motif inclus dans un plus long est ignoré."""
    text = _normalize(password)
    found = [match for detector in _DETECTORS for match in detector(text)]
    found.sort(key=lambda match: match.start - match.end)  # les plus longs d'abord (tri stable)
    kept: list[PatternMatch] = []
    for match in found:
        if not any(other.start <= match.start and match.end <= other.end for other in kept):
            kept.append(match)
    return tuple(sorted(kept, key=lambda match: match.start))
