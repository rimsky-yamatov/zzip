#ifndef ZZ_TESTUTIL_H
#define ZZ_TESTUTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"
#include "zzip.h"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

#define TEST_DONE()                                                          \
    do {                                                                     \
        printf("%s: %d checks, %d failures\n", __FILE__, g_checks, g_failures); \
        return g_failures ? 1 : 0;                                           \
    } while (0)

/* xorshift PRNG so tests are deterministic */
static uint64_t g_rng = 0x9E3779B97F4A7C15ull;
static inline uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 11);
}

static void rmtree(const char *path) {
    zz_stat_t st;
    if (zz_lstat(path, &st) != ZZ_ST_OK) return;
    if (st.kind == ZZ_K_DIR) {
        char **names;
        size_t n;
        if (zz_list_dir(path, &names, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                char *c = zz_join(path, names[i]);
                rmtree(c);
                free(c);
            }
            zz_free_names(names, n);
        }
        zz_rmdir(path);
    } else {
        zz_remove(path);
    }
}

/* creates a fresh unique directory under the current directory */
static char *make_testdir(const char *tag) {
    uint8_t r[4];
    char name[128];
    zz_random(r, 4);
    snprintf(name, sizeof name, "zztest_%s_%02x%02x%02x%02x", tag, r[0], r[1], r[2], r[3]);
    zz_mkdir(name);
    return zz_strdup(name);
}

static int write_file(const char *path, const void *data, size_t n) {
    FILE *f = zz_fopen(path, "wb");
    if (!f) return -1;
    int ok = fwrite(data, 1, n, f) == n;
    fclose(f);
    return ok ? 0 : -1;
}

static uint8_t *read_file(const char *path, size_t *n) {
    FILE *f = zz_fopen(path, "rb");
    if (!f) return NULL;
    zz_fseek(f, 0, SEEK_END);
    int64_t sz = zz_ftell(f);
    zz_fseek(f, 0, SEEK_SET);
    uint8_t *b = (uint8_t *)malloc((size_t)sz + 1);
    if (fread(b, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f);
        free(b);
        return NULL;
    }
    fclose(f);
    *n = (size_t)sz;
    return b;
}

#endif
