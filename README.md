# 🔐 PassAudit

Analyseur de robustesse de mots de passe en Python, sans dépendance. Le mot de passe est saisi de façon masquée, analysé en mémoire, et n'est **jamais affiché ni enregistré**.

> 🚧 Projet en cours de développement : voir la feuille de route.

## Utilisation

```bash
python -m passaudit
```

```
Mot de passe à analyser (saisie masquée) :
Longueur          : 10
Caractères        : minuscules, majuscules, chiffres, symboles
Taille alphabet   : 95
Entropie maximale : 65.7 bits (valable seulement s'il est aléatoire)
Motifs faibles    :
  - mot courant (caractères 1 à 8)
```

Le mot de passe ne se passe pas en argument : il resterait dans l'historique du shell et serait visible dans la liste des processus.

## L'entropie, et ses limites

`entropie = longueur × log2(taille de l'alphabet)`

Cette formule suppose des caractères tirés au hasard : c'est un **maximum**. L'exemple ci-dessus est `Password1!`, qui obtient 65,7 bits alors qu'un dictionnaire le trouve tout de suite. C'est pourquoi l'outil cherche aussi les motifs prévisibles.

## Motifs détectés

Les outils de cassage essaient d'abord ce que les humains choisissent le plus souvent :

| Motif | Exemples |
|---|---|
| Mot courant, même déguisé | `password`, `P@$$w0rd`, `Soleil` |
| Suite | `1234`, `9876`, `abcd` |
| Clavier (AZERTY et QWERTY) | `azerty`, `qwerty`, `1qaz2wsx` |
| Répétition | `aaaa`, `xkxkxk` |
| Date ou année | `14/07/1998`, `140798`, `2024` |

Seuls le type et la position du motif sont affichés, jamais son texte. La liste de mots est courte : « aucun motif détecté » ne prouve pas qu'un mot de passe est solide.

## Recherche dans les fuites

```bash
python -m passaudit --fuites
```

Cette option interroge [Have I Been Pwned](https://haveibeenpwned.com/Passwords) **sans lui envoyer le mot de passe** (principe de *k-anonymity*) :

1. l'empreinte SHA-1 du mot de passe est calculée sur votre machine ;
2. seuls ses 5 premiers caractères, sur 40, sont envoyés ;
3. le service renvoie toutes les empreintes connues qui commencent ainsi ;
4. la comparaison se fait sur votre machine.

Sans cette option, l'outil n'utilise pas le réseau. « Jamais vu » signifie seulement que le mot de passe n'est pas dans cette base.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Feuille de route

- [x] Calcul d'entropie
- [x] Détection des motifs faibles (mots courants, suites, clavier, répétitions, dates)
- [x] Recherche dans les fuites avec Have I Been Pwned (k-anonymity)
- [ ] Score global, temps de cassage estimé et conseils
- [ ] Interface en ligne de commande complète et export JSON
- [ ] Intégration continue, documentation et version 1.0.0

## Licence

MIT
