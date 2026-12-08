"""Point d'entrée : python -m passaudit"""

from __future__ import annotations

import argparse
import getpass
import sys

from .breach import BreachError, count_leaks
from .strength import Assessment, assess, format_duration


def print_report(result: Assessment) -> None:
    """Affiche le bilan : le type et la position des motifs, jamais leur texte."""
    print(f"Robustesse        : {result.level} ({result.score}/100)")
    print(f"Longueur          : {result.entropy.length}")
    print(f"Caractères        : {', '.join(result.entropy.charsets)}")
    print(f"Entropie estimée  : {result.bits:.1f} bits "
          f"(maximum {result.entropy.max_bits:.1f} s'il était aléatoire)")
    if result.leaks is not None:
        found = f"trouvé {result.leaks} fois" if result.leaks else "jamais vu"
        print(f"Fuites connues    : {found}")

    print("Motifs faibles    :" + ("" if result.patterns else " aucun détecté"))
    for match in result.patterns:
        print(f"  - {match.kind} (caractères {match.start + 1} à {match.end})")
    print("Temps de cassage  :")
    for crack in result.crack_times:
        print(f"  - {crack.attack} : {format_duration(crack.seconds)}")
    print("Conseils          :")
    for advice in result.advice:
        print(f"  - {advice}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="passaudit", description="Analyse la robustesse d'un mot de passe.")
    parser.add_argument("--fuites", action="store_true",
                        help="chercher dans les fuites connues (envoie 5 caractères de l'empreinte SHA-1)")
    args = parser.parse_args(argv)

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

    leaks, code = None, 0
    if args.fuites:
        try:
            leaks = count_leaks(password)
        except BreachError as exc:  # l'analyse locale reste utile
            print(f"Erreur : recherche dans les fuites impossible ({exc}).", file=sys.stderr)
            code = 1
    print_report(assess(password, leaks))
    return code


if __name__ == "__main__":
    sys.exit(main())
