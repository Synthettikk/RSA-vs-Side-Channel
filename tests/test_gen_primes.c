#define _GNU_SOURCE

#include "../includes/gen_primes.h"
#include <sys/random.h> // pour entropie systeme
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h> // pour mlock etc -> gestion mémoire safe
#include <stdio.h>
#include <gmp.h>

// genere un certain nombre de premiers et vérifie s'ils sont bien premiers, de la bonne taille, et que le code ne renvoie pas d'erreur
int test_primes(gmp_randstate_t randstate, int nb_primes, size_t size){
    mpz_t prime;
    mpz_init(prime);
    for(int i = 0; i < nb_primes; i++){

        if(gen_prime(randstate, size, prime) != 0){ // si gen_prime a échoué
            mpz_clear(prime);
            return 0;
        }

        // affichage
        printf("Nombre généré : ");
        gmp_printf("%Zd\n", prime); 

        size_t size_prime = mpz_sizeinbase(prime, 2);
        printf("Taille en bits : %zu\n", size_prime);
        if(size_prime != size){
            mpz_clear(prime);
            return 0;
        }

        int is_probable = mpz_probab_prime_p(prime, 100); /* renvoie 0/1/2 */
        printf("Premier ? : %d\n", is_probable);
        if(is_probable == 0){
            mpz_clear(prime);
            return 0;
        }

        printf("\n");
    }

    mpz_clear(prime);
    return 1;
}
