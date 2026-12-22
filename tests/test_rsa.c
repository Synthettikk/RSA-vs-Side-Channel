#include "../includes/rsa.h"
#include <assert.h>
#include <stdio.h>
#include "gmp.h"

/* renvoie 1 si ok */
int test_rsa(gmp_randstate_t state){
    int ok = 1;

    public_key pk; private_key sk;
    public_key_init(&pk); private_key_init(&sk);

    /* Génération 1024 bits (pour test rapide). Adapter à 2048+ en prod */
    int ret = RSA_Key_Gen(&pk, &sk, 1024, state);
    assert(ret == 1);
    printf("KeyGen OK \n");

    /* Choix d'un message m < N */
    mpz_t m, c, dec, sig;
    mpz_inits(m, c, dec, sig, NULL);

    /* m = 42 */
    mpz_set_ui(m, 42);
    assert(mpz_cmp(m, pk.N) < 0);

    /* Chiffrement / déchiffrement */
    RSA_Encrypt(c, m, &pk);
    RSA_Decrypt(dec, c, &pk, &sk, state);
    assert(mpz_cmp(dec, m) == 0);
    printf("Encrypt / Decrypt OK \n");

    /* Signature / vérif */
    RSA_Sign(sig, m, &pk, &sk, state);
    int ver = RSA_Verif(m, sig, &pk);
    assert(ver == 0); /* 0 == OK */
    printf("Sign / Verif OK \n");

    /* Test d'inversion d'un message différent pour éviter faux positifs */
    mpz_set_ui(m, 43);
    RSA_Encrypt(c, m, &pk);
    RSA_Decrypt(dec, c, &pk, &sk, state);
    assert(mpz_cmp(dec, m) == 0);

    /* cleanup */
    mpz_clears(m, c, dec, sig, NULL);
    public_key_clear(&pk); private_key_clear(&sk);

    return ok;
}
