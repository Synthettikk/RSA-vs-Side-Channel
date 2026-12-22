#include <sys/types.h>
#include "../includes/modular_exp.h"
#include <stdio.h>

/* test python : 
m=9876543210987654321
e=1234567890123456789
n=18446744073709551557 
expected=3593709867514795551

print(pow(m, e, n) == expected)
True */

/* tests for modular exp methods */
int test_exp(){
    mpz_t m, n, e, expected;
    mpz_inits(m, n, e, expected, NULL);
    mpz_set_ui(m, 9876543210987654321UL);
    mpz_set_ui(e, 1234567890123456789UL);
    mpz_set_ui(n, 18446744073709551557UL);
    mpz_set_ui(expected, 3593709867514795551UL);

    mpz_t result;
    mpz_init(result);

    /* square and mult left to right */
    square_and_muliply_left_to_right(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("square and mult left to right OK \n");
    } else{
        printf("PROBLEM square and mult left to right \n");
        return 1;
    }

    /* square and mult right to left */
    square_and_muliply_right_to_left(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("square and mult right to left OK \n");
    } else{
        printf("PROBLEM square and mult right to left \n");
        return 1;
    }

    /* square and mult always left to right */
    square_and_muliply_always_left_to_right(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("square and mult always left to right OK \n");
    } else{
        printf("PROBLEM square and mult always left to right \n");
        return 1;
    }

    /* square and mult always right to left */
    square_and_muliply_always_right_to_left(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("square and mult always right to left OK \n");
    } else{
        printf("PROBLEM square and mult always right to left \n");
        return 1;
    }

    /* Montgomery Ladder */
    Montgomery_ladder(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("Montgomery Ladder OK \n");
    } else{
        printf("PROBLEM Montgomery Ladder \n");
        return 1;
    }

    /* Montgomery Ladder with fault prevention */
    Montgomery_ladder_fault(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("Montgomery Ladder with fault prevention OK \n");
    } else{
        printf("PROBLEM Montgomery Ladder with fault prevention \n");
        return 1;
    }

    /* Joye Ladder */
    Joye_ladder(result, m, e, n);
    if(mpz_cmp(result, expected) == 0){ // mpz_cmp return 0 iff result == expected
        printf("Joye Ladder OK \n");
    } else{
        printf("PROBLEM Joye Ladder \n");
        return 1;
    }

    mpz_clears(m, n, e, expected, result, NULL);

    return 0;
}
