"""Recherche d'un mot de passe dans les fuites connues, avec Have I Been Pwned.

Le mot de passe ne quitte jamais la machine (k-anonymity) :

    1. on calcule son empreinte SHA-1 (40 caractères hexadécimaux) ;
    2. on envoie seulement les 5 premiers : des centaines d'empreintes partagent ce préfixe ;
    3. le service renvoie toutes les fins d'empreintes connues pour ce préfixe ;
    4. la comparaison se fait ici, en local.

SHA-1 est imposé par le service. Il sert d'index, pas à protéger un mot de passe stocké.
"""

from __future__ import annotations

import hashlib
import http.client
import urllib.error
import urllib.request

from . import __version__

API_URL = "https://api.pwnedpasswords.com/range/"
PREFIX_LENGTH = 5


class BreachError(RuntimeError):
    """Vérification impossible (pas de réseau, service indisponible, réponse inattendue)."""


def _fetch_range(prefix: str, timeout: float) -> str:
    request = urllib.request.Request(API_URL + prefix, headers={
        "User-Agent": f"passaudit/{__version__}",
        # Réponse complétée avec de fausses lignes (compteur à 0) : sa taille ne trahit pas le préfixe
        "Add-Padding": "true",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("ascii")
    except urllib.error.HTTPError as exc:
        raise BreachError(f"le service a répondu avec l'erreur {exc.code}") from exc
    except (OSError, http.client.HTTPException) as exc:  # URLError et délai dépassé compris
        raise BreachError("service injoignable, vérifiez votre connexion") from exc
    except UnicodeDecodeError as exc:
        raise BreachError("réponse inattendue du service") from exc


def count_leaks(password: str, timeout: float = 10.0) -> int:
    """Nombre d'apparitions de `password` dans les fuites connues (0 : jamais vu)."""
    data = password.encode("utf-8", "surrogatepass")
    digest = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:PREFIX_LENGTH], digest[PREFIX_LENGTH:]
    body = _fetch_range(prefix, timeout)
    try:
        counts = {key: int(count) for key, count in (line.split(":") for line in body.split())}
    except ValueError as exc:
        raise BreachError("réponse inattendue du service") from exc
    if not counts:  # un préfixe a toujours des résultats : ne pas conclure « jamais vu » à tort
        raise BreachError("réponse vide du service")
    return counts.get(suffix, 0)
