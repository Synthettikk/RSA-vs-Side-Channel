# RSA AVEC CONTRE-MESURES VS SIDE CHANNEL

## Contexte et objectifs du projet

Une implémentation naïve du cryptosystème RSA avec l'algorithme classique d'exponentiation modulaire, dit "square and multiply", est vulnérable à des attaques par canaux auxiliaires (side channel) comme la Simple Power Analysis (SPA). En effet, square and multiply effectue une mise au carré du résultat pour chaque bit de l'exposant secret d, mais ne fait une multiplication que lorsque le bit de l'exposant est 1. Cela peut se lire directement sur les traces de courant, permettant de retrouver le secret d.

Il existe aussi d'autres attaques comme la Differential Power Analysis (DPA) ou la Correlation Power Analysis (CPA) qui vont utiliser un grand nombre de traces de courant et qui vont tenter de donner un score de corrélation entre une hypothèse sur le secret et les traces de courant. Cela permet de savoir quelle hypothèse de clé était la bonne, et donc de retrouver le secret.

Un dernier type d'attaque dont nous allons parler est l'analyse de faute ou Differential Fault Analysis (DFA). Elle consiste à injecter une faute lors de l'exécution de l'algorithme à un instant précis, et d'en déduire de l'information par rapport à une exécution non fautée, que ce soit en prédisant des résultats intermédiaires pendant l'exponentiation ou autre.

L'objectif de ce projet est donc d'implémenter RSA avec des protections contre les attaques citées ci-dessus.

## Installation et utilisation

### Prérequis

Le code utilise des appels système Linux (`getrandom`, `mlock`), il faut donc être sous Linux avec :

- gcc et make ;
- la librairie GMP et ses en-têtes ;
- Python 3 avec pandas et matplotlib pour tracer le graphique.

Sous Debian/Ubuntu :

```bash
sudo apt install build-essential libgmp-dev python3-pandas python3-matplotlib
```

### Compiler et lancer

```bash
git clone https://github.com/Synthettikk/RSA-vs-Side-Channel.git
cd RSA-vs-Side-Channel
make          # compile le benchmark (build/main) et les tests (build/tests)
make test     # lance les tests
make bench    # mesure les temps d'exécution et écrit docs/results.csv
make plot     # trace docs/rsa_times.png à partir de docs/results.csv et l'affiche
make clean    # supprime build/
```

`make bench` fait la moyenne de 30 exécutions par taille de clé, de 2048 à 4096 bits, et peut prendre quelques minutes : `make bench BENCH_ITERS=5` va plus vite.

Par défaut on compile sans optimisation (`-O0`), pour que le compilateur ne réécrive pas le code défensif. `make OPT=-O2` permet de comparer. Attention, compiler en `-O0` ne garantit pas pour autant un temps d'exécution constant (voir les limites).

### Structure du dépôt

```
includes/   en-têtes
src/        RSA, masquages, exponentiations modulaires, génération de premiers et benchmark (main.c)
tests/      tests de chaque module (tests.c les lance tous)
script/     plot_results.py, qui trace le graphique
docs/       résultats du benchmark (results.csv, rsa_times.png)
Makefile
```

## Choix d'implémentation

### Primitives RSA

- KeyGen
- Encryption
- Decryption
- Signature
- Verification

### Génération de premiers

On récupère une graine depuis l'entropie système (`getrandom` sous Linux). Elle est stockée dans une zone mémoire verrouillée avec mlock, pour qu'elle ne puisse pas fuiter dans le swap, puis écrasée avec des 0 (secure_zero) avant de libérer l'espace mémoire.

Cette graine initialise le générateur de GMP, qui sert ensuite à tirer les candidats premiers (impairs et de la bonne taille, testés avec `mpz_probab_prime_p`) et les aléas des masquages de message/module/exposant.

Attention : le générateur par défaut de GMP (`gmp_randinit_default`) est un Mersenne Twister, qui n'est pas cryptographique : son état interne peut être reconstruit à partir de 624 sorties consécutives. Les premiers et les masques ne sont donc pas cryptographiquement sûrs pour l'instant (voir les limites).

### Exponentiation modulaire

Nous avons plusieurs fonctions d'exponentiation à notre disposition :
les square and multiply classiques, les square and multiply always, la Montgomery ladder et la Joye ladder.

Ici on fait le choix d'utiliser la Montgomery ladder pour avoir un algorithme régulier (protège contre la SPA), et qui permet de détecter des injections de faute.

### Masquages de message, d'exposant et de module

Les masquages (blindings) se font toujours du côté du détenteur de la
clé privée, lors des opérations qui la manipulent, afin de la protéger.
Concrètement : on masque avant de déchiffrer/signer
puis on démasque juste après, avant d'envoyer le résultat.

#### Masquage de message

- on choisit $r$ random entre $0$ et $n$, inversible $\mod n$
- masquer : $m' \equiv (m r^e) \mod n$
- calcul privé : $s' = (m')^d \mod n = m^d r \mod n$
- démasquer : $s = s' r^{-1} \mod n = m^d \mod n$

Notons que l'on utilise un masquage multiplicatif du message
(et non additif : $m' = m + rn$ car cela disparait dès le premier mod $n$)

#### Masquage d'exposant

- on choisit $k$ random de 128 bits (non nul)
- $d' = d + k \phi(n)$
- $s \equiv m^d \mod n = m^{d'} \mod n$ par Euler

Des masques de 32 à 64 bits sont courants, mais des attaques publiées par le [BSI](https://labh-curien.univ-st-etienne.fr/cryptarchi/workshop15/documents/14_schindler.pdf) en cassent encore à 64 bits quand chaque trace laisse fuir un peu d'information : 128 bits laisse de la marge.

#### Masquage de module

- on choisit $r$ random de 128 bits (non nul) : pas trop grand pour ne pas trop alourdir les calculs
- $N' = rN$ puis on fait les calculs mod $N'$
- pour démasquer il suffit de réduire mod $N$ le résultat

Pourquoi cela fonctionne :
pour tout entier $x$ et tout $N' = rN$ ($r$ entier $\geq 1$),
$(x \mod N') \mod N = x \mod N$

Preuve :
$x ≡ x \mod N' (\mod N')$, donc $x − (x \mod N')$ est multiple de N' donc multiple de N, donc $x ≡ x \mod N' (\mod N)$. Ainsi les restes modulo N coïncident.

## Sécurité apportée par notre implémentation

L'algorithme de la Montgomery ladder est régulier et protège donc contre la SPA. De plus, à chaque tour de boucle on vérifie que $R_1 = R_0 \times m \mod N$ : une faute qui corrompt l'un des deux registres est détectée, et la ladder renvoie alors 1 au lieu du résultat. Cette vérification ne détecte pas tout : une faute sur un bit de l'exposant donne un résultat faux mais cohérent (voir les limites). Comme on n'utilise pas le CRT, l'attaque de Bellcore (une seule signature fautée en mode CRT suffit à factoriser N) ne s'applique pas.

Ensuite, le masquage d'exposant protège contre les attaques qui utilisent plusieurs traces de courant : DPA, CPA, ... car pour chaque trace l'exposant est différent, ce qui empêche de trouver des corrélations entre les traces.

Le masquage de module complique la prédiction de valeurs intermédiaires liées à la valeur du module $N$.

Enfin le masquage de message protège contre certaines attaques en empêchant les corrélations entre le message et les fuites que ce soit de courant, temps, etc.
Il permet aussi de renforcer le masquage de module en compliquant les prédictions de valeurs intermédiaires.

## Complexité et surcoût de notre implémentation

### Coût de l'exponentiation modulaire

Pour un square and multiply classique, si l'exposant a $n$ bits, et le module $k$ bits, on a un coût de $O(n k^2)$. En effet la multiplication modulaire coûte $O(k^2)$, et on fait ~ 1.5 multiplication par bit d'exposant, ce qui donne $O(1.5n  k^2) = O(n k^2)$.

Avec la montgomery ladder, c'est similaire sauf que pour chaque bit d'exposant on fait une multiplication et une mise au carré, donc la constante multiplicative passe de 1.5 à 2 -> on a un coût de $O(2n k^2) = O(n k^2)$, soit un surcoût de ~$4/3 \times$ par rapport à un square and multiply classique.

Mais notre algorithme de Montgomery ladder fait aussi une vérification pour prévenir les injections de faute : cela coûte une multiplication modulaire supplémentaire à chaque itération de boucle et une condition dans laquelle on teste l'égalité entre deux mpz_t... ce qui peut amener à rajouter ~$k^3$ opérations. On fait alors 3 multiplications par bit au lieu de 2, soit un surcoût de ~$1.5 \times$ par rapport à la ladder seule, et de ~$2 \times$ par rapport à un square and multiply classique.

Concrètement ici pour un exposant public e petit, l'exponentiation coûte $O(k^2)$ (rapide).
Par contre pour un exposant privé d d'environ k bits, on a un coût de $O(k^3)$ : ~ $1.5k^3$ pour le square and multiply classique et ~ $2k^3$ pour la Montgomery ladder.

En principe mpz_powm est optimisée et est plus rapide.

### Coût du masquage de message

Ce masquage demande de générer $r$, de l'inverser, de calculer $r^e \mod n$ (une exponentiation avec le petit exposant public, donc en $O(k^2)$), puis de faire une multiplication modulaire par $r^e$, et une multiplication modulaire par $r^{-1}$ pour démasquer à la fin. Les multiplications modulaires coûtent $O(k^2)$ et l'inversion aussi avec l'algorithme d'Euclide étendu (mpz_invert utilise même des algorithmes plus rapides), donc le surcoût du masquage de message est en $O(k^2)$, négligeable devant l'exponentiation en $O(k^3)$.

### Coût du masquage d'exposant

On génère un nombre relativement petit, qui augmente peu la taille de l'exposant secret d, donc le surcoût est relativement faible. Plus précisément, les exponentiations modulaires passent de $O(k^3)$ à $O((k + \lambda)k^2)$ si le masque est de longueur $\lambda$ bits.

### Coût du masquage de module

Lorsque l'on calcule $N' = rN$, et que l'on fait les exponentiations modulaires modulo $N'$ au lieu de $N$, leur coût passe de $O(k^3)$ à $O(k(k + \lambda)^2)$ si $r$ est de longueur $\lambda$ bits.

Avec les deux masquages, on passe donc à $O((k + \lambda)^3)$, soit un surcoût de $(1 + \lambda/k)^3$ : avec $\lambda = 128$, environ $1.20 \times$ à 2048 bits et $1.10 \times$ à 4096 bits. Ce surcoût relatif diminue quand la taille de clé augmente.

Au final, notre implémentation coûte en théorie plus cher qu'un RSA
naïf : on multiplie le temps par un petit facteur constant, surtout à cause de la vérification de faute dans la Montgomery Ladder, puis de l'augmentation de la taille du module et de l'exposant due aux masquages.

### Résultats expérimentaux et conclusion

![Comparaison des temps d'exécution suivant l'algorithme de déchiffrement utilisé](docs/rsa_times.png)

Suite au test de notre code (`make bench` puis `make plot`), on voit que mpz_powm est environ 1.6 fois plus rapide qu'un square and multiply classique, et que notre
algorithme de déchiffrement est environ 4 fois plus lent que mpz_powm (de 3.4 à 4.4 fois selon la taille de clé) et environ 2.4 fois plus lent que sq&mul. Ceci est cohérent avec
l'analyse théorique précédente :

- la Montgomery ladder seule coûte ~1.36 fois un sq&mul, pour 4/3 attendu ;
- avec la vérification de faute, on passe à ~2.1 fois un sq&mul, pour 2 attendu ;
- les masquages ajoutent ~15 % en moyenne : ~22 % à 2048 bits et ~13 % à 4096 bits, pour respectivement 20 % et 10 % attendus.

Ce qui coûte le plus reste donc la vérification sur l'injection de faute dans notre algorithme de Montgomery ladder (~1.5 fois le temps de la ladder seule), devant les masquages.

Notons aussi que la fonction mpz_powm_sec de gmp, qui utilise un algorithme régulier d'exponentiation, n'est que 10 à 20 % plus lente que mpz_powm, par contre on perd le contrôle sur l'injection de fautes.

## Limites connues et améliorations prévues

Ce code a encore plusieurs limites, dont certaines sont faciles à corriger. Voici ce qui reste à faire :

- [ ] **Générateur aléatoire** : `gmp_randinit_default` est un Mersenne Twister, qui n'est pas cryptographique. Tirer les premiers et les masques directement avec `getrandom`, avec rejet pour les tirages < n.
- [ ] **Échec de la graine non détecté** : `main.c` ignore le retour de `crypto_seed` ; en cas d'échec, le générateur garde une graine fixe. Arrêter le programme si l'aléa échoue.
- [ ] **Accès mémoire dépendant du secret** : la ladder écrit dans `R[d_i]`. Le remplacer par un échange conditionnel sans branchement (`mpn_cnd_swap`).
- [ ] **Pas de temps constant** : `mpz_mul` et `mpz_mod` ont un temps d'exécution variable.
- [ ] **Vérification finale** : vérifier $s^e \mod N = m$ avant de renvoyer le résultat.
- [ ] **Faute détectée** : renvoyer un code d'erreur au lieu d'un résultat démasqué.
- [ ] **Génération de clés** : regénérer p et q si e n'est pas inversible modulo $\phi(N)$, au lieu d'échouer.
- [ ] **Tests** : comparer les exponentiations à `mpz_powm` sur des valeurs aléatoires de 2048 bits, et vérifier que les masquages sont réellement appliqués.
- [ ] **Pas de padding** : sans OAEP ni PSS, RSA reste déterministe et malléable.

Plus en détail :

Tout d'abord nous venons de voir que ce code est environ 3 fois plus lent que la fonction sécurisée mpz_powm_sec de gmp. Ceci est en grande partie dû à la vérification d'injection de faute à chaque tour de boucle. Étant donné que les masquages compliquent déjà l'exploitation des fautes, il pourrait être judicieux de ne faire cette vérification que quelques fois, et pas à chaque tour, ce qui réduirait grandement le coût. On la compléterait par une vérification finale $s^e \mod N = m$ : avec $e = 65537$, elle ne coûte que 17 multiplications modulaires et détecte aussi les fautes sur les bits de l'exposant, qui donnent un résultat faux mais cohérent que la vérification de la ladder ne voit pas.

Ensuite, l'implémentation n'est pas en temps constant, du fait de l'utilisation de gmp qui n'est pas intrinsèquement sécurisée : le temps de `mpz_mul` et `mpz_mod` dépend des opérandes. Une attaque temporelle avancée peut donc en théorie retrouver les secrets.
Il faudrait réécrire une librairie Bignum en temps constant pour les opérations que l'on utilise : multiplication, modulo, addition, ou utiliser les fonctions `mpn_sec_*` de GMP, prévues pour ça.
Cependant cela ajouterait des problèmes : les masquages (en particulier de module) augmentent la taille du module, ce qui risque de faire dépasser les tailles fixes qu'imposent une librairie Bignum en temps constant.

Aussi, notre implémentation de la Montgomery ladder n'est pas complètement sécurisée. En effet, il y a des accès mémoire qui se font en dépendant du secret : on accède à R[0] quand le bit de l'exposant $d$ est à 1, et R[1] sinon. Un adversaire puissant (par une attaque par cache par exemple) peut en théorie s'en servir pour retrouver $d$. Le masquage d'exposant protège quand même $d$, mais ici cela ne suffit pas puisqu'en connaissant $d'$ on peut aussi déchiffrer et signer. La correction classique est de toujours calculer sur les mêmes registres, et de les échanger ou non avant et après chaque tour selon le bit, avec un échange conditionnel sans branchement (cswap), par exemple avec `mpn_cnd_swap` de GMP.

Par ailleurs nous avons uniquement mis en oeuvre RSA en mode classique.
Le mode CRT augmente la surface d'attaque et les masquages sont plus difficiles à faire correctement. Cependant le mode CRT permet en théorie de diviser par 4 le temps de déchiffrement/signature car les tailles des modules sont dans ce cas divisées par 2, mais demande deux exponentiations coûtant : $O((k/2)^3) = O(\frac{1}{8} k^3)$.

Une dernière faiblesse notable de ce RSA est due au fait que l'on n'utilise pas de "padding" ni d'ajout de sel. Cela rend RSA déterministe et ouvre la porte à d'éventuelles attaques par message choisi.

Enfin, ce projet est avant tout un exercice pour implémenter des contre-mesures contre des attaques classiques de side channel, et pas une implémentation de RSA optimisée pour la production. Il ne faut donc pas l'utiliser dans des cas réels. Préférer des librairies éprouvées et auditées pour des applications de production comme openssl.