#include "../includes/blinding.h"
#include "../includes/gen_primes.h"
#include <stdio.h>
#include "gmp.h"

int test_blinding(gmp_randstate_t state){
    /* paramètres RSA très petits pour test */
    mpz_t p, q, n, n_prime, phi_n, e, d, m, m_orig, m_blinded, s_prime, s_unblinded, r_inv;
    mpz_inits(p,q,n, n_prime, phi_n, e,d,m,m_orig,m_blinded,s_prime,s_unblinded,r_inv,NULL);

    /* prendre p,q petits premiers (ex pour test) */
    mpz_set_ui(p, 10007);
    mpz_set_ui(q, 10009);
    mpz_mul(n, p, q);
    /* phi = (p-1)*(q-1) */
    mpz_t t1, t2;
    mpz_inits(t1, t2, NULL);
    mpz_sub_ui(t1, p, 1);
    mpz_sub_ui(t2, q, 1);
    mpz_mul(phi_n, t1, t2);

    /* public exponent e */
    mpz_set_ui(e, 65537);
    /* compute d = e^{-1} mod phi_n */
    if (mpz_invert(d, e, phi_n) == 0){
        printf("e not invertible mod phi(n)\n");
        return 1;
    }

    /* message m (1 < m < n) */
    mpz_set_ui(m_orig, 42);
    mpz_set(m, m_orig); /* m sera modifié par blinding_message */

    /* test blinding_message */
    blinding_message(state, m, e, n, r_inv);
    mpz_set(m_blinded, m);

    /* simulate signer: s' = (m')^d mod n */
    mpz_powm(s_prime, m_blinded, d, n);

    /* unblind */
    mpz_set(s_unblinded, s_prime);
    unblinding_message(s_unblinded, r_inv, n);

    /* verification: s_unblinded^e mod n == m_orig */
    mpz_t verify; mpz_init(verify);
    mpz_powm(verify, s_unblinded, e, n);

    if (mpz_cmp(verify, m_orig) == 0){
        gmp_printf("TEST OK: signature verified. m = %Zd\n", m_orig);
    } else {
        gmp_printf("TEST FAIL:\n expected m = %Zd\n got      = %Zd\n", m_orig, verify);
    }

    /* test blinding_exponent: take d2 = d and blind it */
    mpz_t d2, s2;
    mpz_inits(d2, s2, NULL);
    mpz_set(d2, d);
    blinding_exponent(state, d2, phi_n);

    /* s2 = m_orig ^ d2 mod n  should equal m_orig^d mod n */
    mpz_powm(s2, m_orig, d2, n);
    mpz_t s_expected; mpz_init(s_expected);
    mpz_powm(s_expected, m_orig, d, n);

    if (mpz_cmp(s2, s_expected) == 0){
        gmp_printf("EXPONENT BLINDING OK\n");
    } else {
        gmp_printf("EXPONENT BLINDING FAIL\n");
    }

    /* test blinding_modulus */
    blinding_modulus(n, n_prime, state);
    /* s2 = m_orig ^ d mod n' mod should equal m_orig ^ d mod n */
    mpz_powm(s2, m_orig, d, n_prime);
    mpz_mod(s2, s2, n); // unmask = reduce mod n

    if (mpz_cmp(s2, s_expected) == 0){
        gmp_printf("MODULUS BLINDING OK\n");
    } else {
        gmp_printf("MODULUS BLINDING FAIL\n");
    }
    

    /* clear */
    mpz_clears(p,q,n, n_prime, phi_n,e,d,m,m_orig,m_blinded,s_prime,s_unblinded,r_inv,t1,t2,verify,d2,s2,s_expected,NULL);

    return 0;
}