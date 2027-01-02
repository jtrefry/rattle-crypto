/* SPDX-License-Identifier: MIT */

/* Valgrind can't run a program that starts in Rattle: it gives the first thread a
 * stack that grows, and Rattle wants all of its own at once. So this starts in
 * C, which has another use. Each secret is read here, and only the library's
 * work on it is in Rattle. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SECRET 1088
#define OUT 4096

size_t steps(size_t name_len, const uint8_t (*name)[32], const uint8_t (*secret)[SECRET], uint8_t (*out)[OUT]);

/* scripts/timing.py looks at what happens between these two. Before and after that,
 * the system's own library does things that differ each time. */
__attribute__((noinline, noclone)) void work_begins(void) { __asm__ volatile(""); }
__attribute__((noinline, noclone)) void work_ends(void) { __asm__ volatile(""); }

int main(int argc, char **argv) {
    static uint8_t name[32], secret[SECRET], out[OUT];
    if (argc != 3 || strlen(argv[1]) > sizeof name) return 2;
    memcpy(name, argv[1], strlen(argv[1]));
    FILE *file = fopen(argv[2], "rb");
    if (!file || fread(secret, 1, SECRET, file) == 0) return 2;
    fclose(file);
    size_t name_len = strlen(argv[1]);
    work_begins();
    size_t len = steps(name_len, &name, &secret, &out);
    work_ends();
    return fwrite(out, 1, len, stdout) == len ? 0 : 1;
}
