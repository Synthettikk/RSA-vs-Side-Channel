#ifndef TESTS_H
#define TESTS_H

#include <stddef.h>
#include <gmp.h>

/* Récupère une seed sûre depuis l'entropie système et la met dans state 
ne laisse rien en RAM sauf si mlock échoue
renvoie 0 si succès, -1 sinon */
int crypto_seed(gmp_randstate_t state, size_t seed_bytes);

int test_exp(void);

int test_blinding(gmp_randstate_t state);

int test_rsa(gmp_randstate_t state);

// genere un certain nombre de premiers et vérifie s'ils sont bien premiers, de la bonne taille, et que le code ne renvoie pas d'erreur
int test_primes(gmp_randstate_t randstate, int nb_primes, size_t size);

#endif
