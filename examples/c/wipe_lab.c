/*
 * wipe_lab.c - does your "wipe the password" line survive the compiler?
 *
 *   python -m minicomp binary-diff examples/c/wipe_lab.c
 *
 * The tool compiles this file twice with GCC (-O0 and -O2), reads GCC's own
 * dump of the optimized code and reports every memset() that disappeared.
 * check_leaky() loses its wipe at -O2 (CWE-14, "compiler removal of code to
 * clear buffers"): buf is never read again, so the store looks useless to
 * the optimizer, and the password stays in stack memory.
 */
#include <string.h>
#include <stdio.h>

/* Pretend password check; reads the password into `buf`. */
static int read_and_compare(char *buf, size_t n) {
    if (!fgets(buf, (int)n, stdin))
        return 0;
    return strcmp(buf, "letmein\n") == 0;
}

int check_leaky(void) {
    char buf[64];
    int ok = read_and_compare(buf, sizeof buf);
    memset(buf, 0, sizeof buf);          /* REMOVED at -O2: dead store */
    return ok;
}

/* Fix 1: a write through a volatile pointer must be kept by the compiler. */
int check_fixed(void) {
    char buf[64];
    int ok = read_and_compare(buf, sizeof buf);
    volatile char *p = buf;
    for (size_t i = 0; i < sizeof buf; i++)
        p[i] = 0;
    return ok;
}

/* Fix 2 (glibc 2.25+, BSD): explicit_bzero is never optimized away.
 * On Windows use SecureZeroMemory(buf, sizeof buf) from <windows.h>.
 *
 * int check_fixed2(void) {
 *     char buf[64];
 *     int ok = read_and_compare(buf, sizeof buf);
 *     explicit_bzero(buf, sizeof buf);
 *     return ok;
 * }
 */

int main(void) {
    printf("%d %d\n", check_leaky(), check_fixed());
    return 0;
}
