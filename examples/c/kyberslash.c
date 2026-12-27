/*
 * kyberslash.c - the SECRET timing checks (C007-C009) on real C.
 * The C twin of examples/kyberslash_lab.tj.
 *
 *   python -m minicomp check-c examples/c/kyberslash.c    -> 3 findings, all in *_leaky
 *   gcc -Wall -o kyberslash examples/c/kyberslash.c && ./kyberslash
 */
#include <stdint.h>
#include <stdio.h>

/* Clang keeps this mark in its syntax tree, so check-c can see it.
   Other compilers do not need it, so it becomes nothing there. */
#ifdef __clang__
#define SECRET __attribute__((annotate("secret")))
#else
#define SECRET
#endif
#define KYBER_Q 3329
#define PW_LEN  8

/* KyberSlash: the reference code divided a secret coefficient by q. */
uint32_t compress_leaky(SECRET uint32_t coeff) {
    uint32_t t = (coeff << 1) + KYBER_Q / 2;
    return (t / KYBER_Q) & 1;                 /* C009: secret division */
}

/* The fix: multiply by 80635 and shift by 28 (80635 / 2^28 is about 1/3329). */
uint32_t compress_fixed(SECRET uint32_t coeff) {
    uint32_t t = (coeff << 1) + 1665;
    return ((t * 80635) >> 28) & 1;
}

/* Early-exit compare: the time reveals how many bytes matched. */
int equal_leaky(SECRET const uint8_t pw[PW_LEN], const uint8_t guess[PW_LEN]) {
    for (size_t i = 0; i < PW_LEN; i++)
        if (pw[i] != guess[i])                /* C007: secret branch */
            return 0;
    return 1;
}

/* Constant time: look at every byte and decide once. */
int equal_fixed(SECRET const uint8_t pw[PW_LEN], const uint8_t guess[PW_LEN]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < PW_LEN; i++)
        diff |= pw[i] ^ guess[i];
    return diff == 0;
}

/* Table lookup with a secret index (the AES T-table cache attack). */
uint8_t lookup_leaky(const uint8_t table[256], SECRET uint8_t x) {
    return table[x];                          /* C008: secret index */
}

int main(void) {
    int mismatches = 0;
    for (uint32_t c = 0; c < KYBER_Q; c++)
        mismatches += compress_leaky(c) != compress_fixed(c);
    printf("compress: %d mismatches out of %d\n", mismatches, KYBER_Q);
    const uint8_t a[PW_LEN] = "hunter2", b[PW_LEN] = "hunter2";
    printf("equal: leaky %d, fixed %d\n", equal_leaky(a, b), equal_fixed(a, b));
    return 0;
}
