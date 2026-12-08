"""Score global : entropie corrigée des motifs, temps de cassage et conseils.

L'entropie maximale suppose un mot de passe aléatoire. Ici, chaque motif faible ne compte que pour
le nombre d'essais nécessaires à un attaquant qui le connaît : « Password » vaut environ 15 bits,
pas 46. Le résultat est une ESTIMATION : un mot absent de notre liste est compté comme aléatoire.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .entropy import EntropyResult, analyze_entropy
from .patterns import DATE, KEYBOARD, REPETITION, SEQUENCE, WORD, PatternMatch, find_patterns, normalize

# Coût d'un motif en bits (ordres de grandeur)
WORD_BITS = 15.0      # dictionnaire de 10 000 mots × quelques variantes (majuscule, leet)
SEQUENCE_BITS = 8.0   # départ × sens × longueur
KEYBOARD_BITS = 10.0  # rangée × départ × sens × longueur
YEAR_BITS = 8.0       # 200 années
DATE_BITS = 18.0      # 365 jours × 100 ans × quelques formats

# Niveaux par score minimal. Le score vaut un point par bit estimé, plafonné à 100.
LEVELS = ((80, "très fort"), (60, "fort"), (45, "moyen"), (30, "faible"), (0, "très faible"))
LEAKED_LEVEL = "compromis"

# Essais par seconde selon la situation (ordres de grandeur, une machine avec un GPU récent)
ATTACKS = (
    ("En ligne, essais limités", 10),
    ("Base volée, hachage lent (bcrypt)", 1e4),
    ("Base volée, hachage rapide (MD5)", 1e11),
)

MIN_LENGTH = 14


@dataclass(frozen=True)
class CrackTime:
    attack: str
    seconds: float


@dataclass(frozen=True)
class Assessment:
    """Bilan complet. Ne contient jamais le mot de passe lui-même."""

    entropy: EntropyResult
    patterns: tuple[PatternMatch, ...]
    leaks: int | None  # None : fuites non vérifiées
    bits: float
    score: int
    level: str
    crack_times: tuple[CrackTime, ...]
    advice: tuple[str, ...]


def _repetition_bits(block: str, char_bits: float) -> float:
    """« Kz7Kz7Kz7 » coûte le prix de « Kz7 », plus le choix du nombre de répétitions."""
    text = normalize(block)
    period = next(size for size in range(1, len(text) + 1) if text[:size] * (len(text) // size) == text)
    unit = block[:period]
    return _estimate_bits(unit, find_patterns(unit), char_bits) + math.log2(len(text) / period)


def _pattern_bits(password: str, match: PatternMatch, char_bits: float) -> float:
    if match.kind == REPETITION:
        return _repetition_bits(password[match.start:match.end], char_bits)
    if match.kind == DATE:
        return YEAR_BITS if match.end - match.start == 4 else DATE_BITS
    return {WORD: WORD_BITS, SEQUENCE: SEQUENCE_BITS, KEYBOARD: KEYBOARD_BITS}[match.kind]


def _estimate_bits(password: str, patterns: tuple[PatternMatch, ...], char_bits: float) -> float:
    """Découpage le moins coûteux du mot de passe en motifs et en caractères isolés.

    best[i] est le coût des i premiers caractères : le suivant est soit un caractère tiré au
    hasard, soit la fin d'un motif. Les motifs qui se chevauchent ne sont donc pas comptés deux fois.
    """
    best = [0.0]
    for end in range(1, len(password) + 1):
        options = [best[end - 1] + char_bits]
        options += [best[m.start] + _pattern_bits(password, m, char_bits) for m in patterns if m.end == end]
        best.append(min(options))
    return best[-1]


def _build_advice(length: int, kinds: set[str], leaks: int | None, score: int) -> tuple[str, ...]:
    advice = []
    if leaks:
        advice.append("Ne l'utilisez plus, et changez-le partout où il sert : il figure dans des fuites.")
    if length < MIN_LENGTH:
        advice.append(f"Allongez-le : visez au moins {MIN_LENGTH} caractères.")
    if WORD in kinds:
        advice.append("Évitez les mots courants, même déguisés (@ pour a, 0 pour o).")
    if kinds & {SEQUENCE, KEYBOARD, REPETITION}:
        advice.append("Évitez les suites, les touches voisines et les répétitions.")
    if DATE in kinds:
        advice.append("Évitez les dates : elles se devinent ou se trouvent en ligne.")
    if leaks or score < 60:
        advice.append("Laissez un gestionnaire de mots de passe en générer un au hasard.")
    else:
        advice.append("Réservez-le à un seul compte et activez la double authentification.")
    return tuple(advice)


def assess(password: str, leaks: int | None = None) -> Assessment:
    """Bilan de `password`. `leaks` : résultat de `count_leaks`, ou None s'il n'a pas été demandé."""
    entropy = analyze_entropy(password)
    patterns = find_patterns(password)
    char_bits = math.log2(entropy.pool_size) if entropy.pool_size else 0.0
    # Un mot de passe présent dans une fuite est dans les listes essayées en premier
    bits = 0.0 if leaks else _estimate_bits(password, patterns, char_bits)
    score = min(100, int(bits))
    level = LEAKED_LEVEL if leaks else next(name for minimum, name in LEVELS if score >= minimum)
    # En moyenne, la moitié des essais suffit. Exposant borné : 2**2000 dépasse un float.
    guesses = 2 ** (min(bits, 1000) - 1)
    crack_times = tuple(CrackTime(attack, guesses / rate) for attack, rate in ATTACKS)
    advice = _build_advice(entropy.length, {m.kind for m in patterns}, leaks, score)
    return Assessment(entropy, patterns, leaks, bits, score, level, crack_times, advice)


def format_duration(seconds: float) -> str:
    """Durée lisible, arrondie : « 3 heures », « 12 millions d'années »."""
    if seconds < 1:
        return "moins d'une seconde"
    year = 365.25 * 86400
    if seconds >= 1e9 * year:
        return "plus d'un milliard d'années"
    if seconds >= 1e6 * year:
        count = int(seconds / (1e6 * year))
        return f"{count} million{'s' if count > 1 else ''} d'années"
    for size, name in ((year, "an"), (30.44 * 86400, "mois"), (86400, "jour"),
                       (3600, "heure"), (60, "minute"), (1, "seconde")):
        if seconds >= size:
            count = int(seconds / size)
            plural = "s" if count > 1 and not name.endswith("s") else ""
            return f"{count:,} {name}{plural}".replace(",", " ")
    raise AssertionError("inaccessible")
