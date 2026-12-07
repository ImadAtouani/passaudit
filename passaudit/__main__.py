"""Point d'entrée : python -m passaudit"""

from __future__ import annotations

import getpass
import sys

from .entropy import analyze_entropy
from .patterns import find_patterns


def main() -> int:
    # Saisie masquée. Pas de mot de passe en argument : il resterait dans l'historique du
    # shell et serait visible dans la liste des processus.
    try:
        password = getpass.getpass("Mot de passe à analyser (saisie masquée) : ")
    except (EOFError, KeyboardInterrupt):
        print("\nAnalyse annulée.", file=sys.stderr)
        return 130
    if not password:
        print("Erreur : mot de passe vide.", file=sys.stderr)
        return 2

    result = analyze_entropy(password)
    print(f"Longueur          : {result.length}")
    print(f"Caractères        : {', '.join(result.charsets)}")
    print(f"Taille alphabet   : {result.pool_size}")
    print(f"Entropie maximale : {result.max_bits:.1f} bits (valable seulement s'il est aléatoire)")

    # On affiche le type et la position des motifs, jamais leur texte.
    patterns = find_patterns(password)
    if patterns:
        print("Motifs faibles    :")
        for match in patterns:
            print(f"  - {match.kind} (caractères {match.start + 1} à {match.end})")
    else:
        print("Motifs faibles    : aucun détecté")
    return 0


if __name__ == "__main__":
    sys.exit(main())
