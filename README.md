# 🔐 PassAudit

[![CI](https://github.com/ImadAtouani/passaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/ImadAtouani/passaudit/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/ImadAtouani/passaudit)](https://github.com/ImadAtouani/passaudit/releases/latest)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Analyseur de robustesse de mots de passe en Python, sans dépendance. Le mot de passe est saisi de façon masquée, analysé en mémoire, et n'est **jamais affiché ni enregistré**.

![Fenêtre de PassAudit : Password1! est compromis, trouvé 585 195 fois dans des fuites](docs/app.png)

## Télécharger l'application (Windows)

Téléchargez **PassAudit.exe** depuis la [dernière version](https://github.com/ImadAtouani/passaudit/releases/latest), puis lancez-le : rien à installer, pas besoin de Python.

L'exécutable n'est pas signé (un certificat de signature est payant). Au premier lancement, Windows SmartScreen peut afficher « Windows a protégé votre ordinateur » : cliquez sur **Informations complémentaires**, puis **Exécuter quand même**.

Le fichier est construit par la [CI](.github/workflows/ci.yml) de ce dépôt, à partir du code source publié. Son empreinte SHA-256 figure dans la note de version. Pour la comparer :

```powershell
Get-FileHash PassAudit.exe
```

## Utilisation depuis le code source

### Application

```bash
python -m passaudit.app
```

Le bilan se met à jour pendant la frappe. La recherche dans les fuites ne part que si vous cliquez sur « Vérifier les fuites ».

L'application utilise Tkinter, fourni avec Python sous Windows. Sous Debian ou Ubuntu : `sudo apt install python3-tk`.

### Terminal

```bash
python -m passaudit
```

```
Mot de passe à analyser (saisie masquée) :
Robustesse        : très faible (28/100)
Longueur          : 10
Caractères        : minuscules, majuscules, chiffres, symboles
Entropie estimée  : 28.1 bits (maximum 65.7 s'il était aléatoire)
Motifs faibles    :
  - mot courant (caractères 1 à 8)
Temps de cassage  :
  - En ligne, essais limités : 5 mois
  - Base volée, hachage lent (bcrypt) : 4 heures
  - Base volée, hachage rapide (MD5) : moins d'une seconde
Conseils          :
  - Allongez-le : visez au moins 14 caractères.
  - Évitez les mots courants, même déguisés (@ pour a, 0 pour o).
  - Laissez un gestionnaire de mots de passe en générer un au hasard.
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

Dans l'application, c'est le bouton « Vérifier les fuites ». Sans cette demande, l'outil n'utilise pas le réseau. « Jamais vu » signifie seulement que le mot de passe n'est pas dans cette base.

## Score et temps de cassage

Chaque motif faible ne compte que pour le nombre d'essais nécessaires à un attaquant qui le connaît : `Password` vaut environ 15 bits, pas les 46 de 8 lettres tirées au hasard. Le reste est compté comme aléatoire. Le score vaut un point par bit estimé, jusqu'à 100 :

| Score | Niveau |
|---|---|
| 0 à 29 | très faible |
| 30 à 44 | faible |
| 45 à 59 | moyen |
| 60 à 79 | fort |
| 80 et plus | très fort |

Un mot de passe trouvé dans une fuite est « compromis » et tombe à 0, quelle que soit sa longueur.

Les temps de cassage sont des ordres de grandeur, pour 10 essais par seconde en ligne, 10 000 sur un hachage lent et 100 milliards sur un hachage rapide.

**Limite :** un mot absent de la liste est compté comme aléatoire. Le score d'une phrase faite de mots ordinaires est donc surestimé.

## Confidentialité

- Le mot de passe n'est jamais enregistré, ni affiché, ni journalisé, ni passé en argument.
- L'analyse se fait sur votre ordinateur. Seule la recherche dans les fuites utilise le réseau, et seulement si vous la demandez.
- Les résultats donnent le type et la position des motifs, jamais leur texte.

## Construire l'exécutable

```bash
pip install . pyinstaller
pyinstaller --onefile --windowed --name PassAudit --icon passaudit/assets/icon.ico --add-data "passaudit/assets;passaudit/assets" packaging/passaudit_app.py
```

L'exécutable est créé dans `dist/`.

## Tests

```bash
python -m unittest discover -s tests -v
```

La CI exécute les tests sous Linux, Windows et macOS (Python 3.10 et 3.13), construit l'exécutable et vérifie qu'il démarre. Pour un tag de version, elle publie la release avec l'exécutable et son empreinte.

## Feuille de route

- [x] Calcul d'entropie
- [x] Détection des motifs faibles (mots courants, suites, clavier, répétitions, dates)
- [x] Recherche dans les fuites avec Have I Been Pwned (k-anonymity)
- [x] Score global, temps de cassage estimé et conseils
- [x] Application de bureau
- [x] Intégration continue, documentation et version 1.0.0 avec un `.exe` Windows

## Licence

MIT
