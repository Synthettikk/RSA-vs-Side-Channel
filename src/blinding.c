/* 
Les masquages (blindings) se font toujours du côté du détenteur de la 
clé privée, lors des opérations qui la manipulent, afin de la protéger.
Concrètement : on masque avant de déchiffrer/signer 
puis on démasque juste après, avant d'envoyer le résultat.

Masquage de message : 
- on choisit r random entre 0 et n, inversible mod n
- masquer : m' = (m * r^e) mod n
- calcul privé : s' = (m')^d mod n = m^d * r mod n
- démasquer : s = s' * r^{-1} mod n = m^d mod n
Surcoût : demande de calculer r^e mod n (même coût qu'un chiffrement : O(n^2)) et r^-1 mod n 
(coûte << qu'une exp modulaire : O(n^3) grâce à des optimisations de gmp)
Notons qu'on utilise un masquage multiplicatif du message 
(et non additif : m' = m + rn car ca disparait dès le premier mod n)
-> Protège contre les attaques qui tentent de prédire des valeurs
intermédiaires pendant l'exponentiation, en particulier les attaques par faute.

Masquage d'exposant : 
- on choisit k random entre 0 et n
- d' = d + k phi(n)
- s = m^d mod n = m^d' mod n par Euler
Pas de surcoût car d' a environ le même nombre de bits que d
-> Protège contre les attaques side-chanel qui utilisent plusieurs traces (DPA, CPA, ...): 
les traces sont alors toutes différentes car r est différent à chaque fois.

Masquage de module:
- on choisit r random entre 0 et n, concrètement on prend r pas trop grand 
pour ne pas trop alourdir les calculs (128 bits max)
- N' = rN puis on fait les calculs mod N'
- pour démasquer il suffit de réduire mod N le résultat
Preuve que cela fonctionne 
(Pour tout entier x et tout N' = r·N (r entier ≥ 1),
(x mod N') mod N = x mod N.) : 
x ≡ x mod N' (mod N'), donc x − (x mod N') est multiple de N' donc multiple de N, donc x ≡ x mod N' (mod N). Ainsi les restes modulo N coïncident.

masquage message -> module -> démasquage module -> message
*/


#include "../includes/blinding.h"
#include "../includes/gen_primes.h"
#include <stdio.h>
#include "gmp.h"

/* m' = (m * r^e) mod n avec r random entre 0 et n inversible mod MODIFIE L'ENTRÉE m */
void blinding_message(gmp_randstate_t state, mpz_t m, const mpz_t e, const mpz_t n, mpz_t r_inv){
    mpz_t r; mpz_init(r);
    /* tant que r est pas inv mod n on regen r */
    while(1){
        gen_big_int_m(state, n, r);
        if(mpz_invert(r_inv, r, n)) break;
    }

    /* masquage : m' = (m * r^e) mod n*/
    mpz_t r_e; mpz_init(r_e);
    mpz_powm(r_e, r, e, n); // r_e <- r^e mod n (calcul publique : pas besoin d'une exp reg)
    mpz_mul(m, m, r_e); // m <- m x r^e
    mpz_mod(m, m, n); // m %= n

    mpz_clears(r, r_e, NULL);
}

// démasquer : s = s' * r^{-1} mod n = m^d mod n car s' = (m')^d mod n = m^d * r mod n MODIFIE L ENTREE s
void unblinding_message(mpz_t s, mpz_t r_inv, const mpz_t n){
    mpz_mul(s, s, r_inv); // s <- s.r^-1
    mpz_mod(s, s, n); // s =% n
}

/* N' = rN, r de 128bits, ne modifie pas l'entrée N, modifie N' */
void blinding_modulus(const mpz_t N, mpz_t N_prime, gmp_randstate_t randstate){
    /* gen r random de 128 bits, 
    concretement on prefere que pgcd(r, N) = 1 
    pour pas modifier la structure factorielle
    -> toujours vrai si N = pq avec p et q de + de 128bits 
    (dans ce cas il ne peut pas y avoir de facteur commun) */
    mpz_t r; mpz_init(r);
    mpz_urandomb(r, randstate, 128); // k de 128 bits est suffisant (l'augmenter améliore quasi pas la sécu)
    /* évite r == 0 */
    while (mpz_cmp_ui(r, 0) == 0) {
        mpz_urandomb(r, randstate, 128);
    }
    /* N' <- rN */
    mpz_mul(N_prime, r, N);

    /* clear */
    mpz_set_ui(r, 0);
    mpz_clear(r);
}

/* d' = d + k phi(n) et s = m^d mod n = m^d' mod n par Euler, pas besoin d'unmask MODIFIE L ENTREE d*/
void blinding_exponent(gmp_randstate_t state, mpz_t d, const mpz_t phi_n){
    mpz_t k, tmp;
    mpz_inits(k, tmp, NULL);

    mpz_urandomb(k, state, 128); // k de 128 bits est suffisant (l'augmenter améliore quasi pas la sécu)
    /* évite k == 0 */
    while (mpz_cmp_ui(k, 0) == 0) {
        mpz_urandomb(k, state, 128);
    }

    /* tmp = k * phi_n */
    mpz_mul(tmp, k, phi_n);

    /* d = d + tmp */
    mpz_add(d, d, tmp);

    /* clear */
    mpz_set_ui(k, 0);
    mpz_clears(k, tmp, NULL);
}
