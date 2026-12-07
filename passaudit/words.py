"""Mots très fréquents dans les mots de passe (français et anglais).

Liste courte et volontairement lisible : elle repère les cas évidents, elle ne remplace pas un
vrai dictionnaire d'attaque. Mots en minuscules, sans accents, d'au moins 4 caractères.
Les suites (123456) et le clavier (azerty) sont détectés par des règles, pas par cette liste.
"""

COMMON_WORDS = frozenset("""
password passw0rd pass passe motdepasse mdp123 secret admin administrateur administrator root
user utilisateur login connexion welcome bienvenue bonjour bonsoir salut hello test guest invite
default changeme letmein access master server serveur system windows google facebook

iloveyou love jetaime amour moncoeur coeur doudou loulou chouchou cheri cherie bebe princesse
princess sunshine soleil etoile star angel ange lucky freedom liberte bonheur famille maman papa

dragon monkey tiger lion shadow superman batman spiderman pokemon naruto starwars ninja killer
pirate chocolat chocolate cookie cheese banana orange pepper ginger flower fleur chat chien

football soccer baseball basketball hockey liverpool arsenal chelsea barcelona realmadrid juventus
marseille paris lyon france maroc morocco casablanca algerie tunisie belgique canada london

michael jennifer jordan thomas nicolas julien camille charlie daniel jessica ashley robert
alexandre mohamed sophie marie pierre

summer winter spring autumn printemps automne hiver janvier fevrier avril juin juillet aout
septembre octobre novembre decembre january february march april june july august september october
november december lundi mardi mercredi jeudi vendredi samedi dimanche monday tuesday wednesday
thursday friday saturday sunday

abc123 trustno1 whatever computer ordinateur internet samsung iphone mustang ferrari mercedes
matrix hunter ranger harley
""".split())
