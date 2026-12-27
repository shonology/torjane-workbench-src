/*
 * vuln_lab.c - a small C program with classic security bugs, and a fixed
 * twin next to each one.  It is the C companion of overflow_lab.tj.
 *
 *   python -m minicomp check-c examples/c/vuln_lab.c
 *
 * Every "vulnerable_" function should get a finding and every "safe_"
 * function should not.  The program also compiles and runs:
 *   gcc -Wall -o vuln_lab examples/c/vuln_lab.c && ./vuln_lab
 * (Only run it on your own machine: it is a teaching lab.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF 16
static const char stored_password[] = "hunter2";

/* --- 1. Copy with a caller-chosen length (CWE-1284, Heartbleed pattern) --- */
void vulnerable_copy(char *dst, const char *src, int n) {
    for (int i = 0; i < n; i++)          /* n is never compared with BUF */
        dst[i] = src[i];
}

int safe_copy(char *dst, const char *src, int n) {
    if (n < 0 || n > BUF)                /* the check that was missing above */
        return -1;
    for (int i = 0; i < n; i++)
        dst[i] = src[i];
    return 0;
}

/* --- 2. memcpy with an unchecked length (CWE-1284) --- */
void vulnerable_echo(char *out, const char *msg, size_t claimed_len) {
    memcpy(out, msg, claimed_len);       /* trusts the length the peer sent */
}

int safe_echo(char *out, const char *msg, size_t claimed_len, size_t real_len) {
    if (claimed_len > real_len || claimed_len > BUF)
        return -1;
    memcpy(out, msg, claimed_len);
    return 0;
}

/* --- 3. Unsafe string functions (CWE-120) --- */
void vulnerable_greet(const char *name) {
    char buf[BUF];
    strcpy(buf, "Hello, ");
    strcat(buf, name);                   /* overflows when name is long */
    puts(buf);
}

void safe_greet(const char *name) {
    char buf[BUF];
    snprintf(buf, sizeof buf, "Hello, %s", name);   /* cuts instead of overflowing */
    puts(buf);
}

/* --- 4. Format string (CWE-134) --- */
void vulnerable_log(const char *user_text) {
    printf(user_text);                   /* "%x %x %n" reads or writes memory */
}

void safe_log(const char *user_text) {
    printf("%s", user_text);
}

/* --- 5. Timing leak in a password check (CWE-208) --- */
int vulnerable_login(const char *password) {
    return strcmp(password, stored_password) == 0;   /* stops at first mismatch */
}

int safe_login(const char *guess) {
    /* Constant time: look at every byte, no early exit. */
    size_t n = sizeof stored_password;
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (unsigned char)(guess[i] ^ stored_password[i]);
    return diff == 0;
}

/* --- 6. Allocation size overflow (CWE-680) --- */
int *vulnerable_table(size_t count) {
    return malloc(count * sizeof(int));  /* count * 4 can wrap to a tiny number */
}

int *safe_table(size_t count) {
    return calloc(count, sizeof(int));   /* calloc checks the multiplication */
}

/* --- 7. Command injection (CWE-78) --- */
void vulnerable_ping(const char *host) {
    char cmd[64];
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    system(cmd);                         /* host = "x; rm -rf ~" */
}

int main(void) {
    char out[BUF] = {0};
    char guess[sizeof stored_password] = "hunter2";
    safe_copy(out, "abc", 3);
    safe_greet("Ada");
    safe_log("ok\n");
    printf("login: %d\n", safe_login(guess));
    free(safe_table(4));
    return 0;
}
