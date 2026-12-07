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
```

Le mot de passe ne se passe pas en argument : il resterait dans l'historique du shell et serait visible dans la liste des processus.

## L'entropie, et ses limites

`entropie = longueur × log2(taille de l'alphabet)`

Cette formule suppose des caractères tirés au hasard : c'est un **maximum**. L'exemple ci-dessus est `Password1!`, qui obtient 65,7 bits alors qu'un dictionnaire le trouve tout de suite. C'est pourquoi les étapes suivantes ajoutent la détection de motifs et la recherche dans les fuites connues.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Feuille de route

- [x] Calcul d'entropie
- [ ] Détection des motifs faibles (mots courants, suites, clavier, répétitions, dates)
- [ ] Recherche dans les fuites avec Have I Been Pwned (k-anonymity)
- [ ] Score global, temps de cassage estimé et conseils
- [ ] Interface en ligne de commande complète et export JSON
- [ ] Intégration continue, documentation et version 1.0.0

## Licence

MIT
