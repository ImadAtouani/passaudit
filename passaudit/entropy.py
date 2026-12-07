"""Calcul d'entropie d'un mot de passe.

L'entropie mesure, en bits, le nombre d'essais nécessaires pour trouver un mot de
passe : n bits correspondent à 2^n possibilités.

La formule `longueur × log2(taille de l'alphabet)` suppose que chaque caractère a
été tiré au hasard. C'est donc un MAXIMUM : « Password1! » obtient environ 66 bits
alors qu'un dictionnaire le trouve tout de suite.
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass

# Alphabets supposés essayés par un attaquant, dès qu'un de leurs caractères est présent.
CHARSETS = {
    "minuscules": frozenset(string.ascii_lowercase),
    "majuscules": frozenset(string.ascii_uppercase),
    "chiffres": frozenset(string.digits),
    "symboles": frozenset(string.punctuation + " "),
}
ASCII_CHARS = frozenset().union(*CHARSETS.values())

# Accents, autres alphabets, emojis... Unicode compte plus de 100 000 caractères, mais les
# compter tous gonflerait le score d'un simple « é » : estimation volontairement prudente.
OTHER_NAME = "autres (Unicode)"
OTHER_SIZE = 100


@dataclass(frozen=True)
class EntropyResult:
    """Résultat du calcul. Ne contient jamais le mot de passe lui-même."""

    length: int
    charsets: tuple[str, ...]
    pool_size: int
    max_bits: float


def analyze_entropy(password: str) -> EntropyResult:
    """Entropie maximale de `password`, exacte seulement s'il a été généré au hasard."""
    chars = set(password)
    names = [name for name, charset in CHARSETS.items() if chars & charset]
    pool_size = sum(len(CHARSETS[name]) for name in names)
    if chars - ASCII_CHARS:
        names.append(OTHER_NAME)
        pool_size += OTHER_SIZE
    max_bits = len(password) * math.log2(pool_size) if pool_size else 0.0
    return EntropyResult(len(password), tuple(names), pool_size, max_bits)
