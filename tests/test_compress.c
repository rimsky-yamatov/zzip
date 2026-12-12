#include "testutil.h"

static void fill(uint8_t *p, size_t n, int kind) {
    for (size_t i = 0; i < n; i++) {
        switch (kind) {
        case 0: p[i] = 0; break;                                   /* zeros */
        case 1: p[i] = (uint8_t)rnd(); break;                      /* random */
        case 2: p[i] = (uint8_t)("abcabcabd"[i % 9]); break;       /* periodic */
        case 3: p[i] = (uint8_t)((rnd() % 4) ? 'a' + (i / 50) % 7 : rnd()); break;
        default: p[i] = (uint8_t)(i * 31 + (i >> 8)); break;
        }
    }
}

static void roundtrip(zz_lz *lz, size_t n, int kind, int level) {
    uint8_t *src = (uint8_t *)malloc(n ? n : 1);
    uint8_t *cmp = (uint8_t *)malloc(n ? n : 1);
    uint8_t *dec = (uint8_t *)malloc(n ? n : 1);
    fill(src, n, kind);
    size_t c = n ? zz_lz_compress(lz, src, n, cmp, n - 1, level) : 0;
    if (c) {
        CHECK(c < n);
        memset(dec, 0xEE, n);
        CHECK(zz_lz_decompress(cmp, c, dec, n) == ZZ_OK);
        CHECK(memcmp(src, dec, n) == 0);
    } else if (kind == 0 && n > 64) {
        CHECK(0 && "zeros must compress");
    }
    free(src);
    free(cmp);
    free(dec);
}

static void test_roundtrips(void) {
    zz_lz *lz = zz_lz_new();
    size_t sizes[] = {1, 2, 3, 4, 5, 7, 8, 9, 100, 4096, 65535, 65536, 65537,
                      200000, ZZ_BLOCK_SIZE - 1, ZZ_BLOCK_SIZE};
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++)
        for (int kind = 0; kind < 5; kind++)
            for (int level = 1; level <= 9; level += (sizes[s] > 100000 ? 4 : 1))
                roundtrip(lz, sizes[s], kind, level);
    zz_lz_free(lz);
}

static void test_ratio(void) {
    zz_lz *lz = zz_lz_new();
    size_t n = 1 << 20;
    uint8_t *src = (uint8_t *)malloc(n), *cmp = (uint8_t *)malloc(n);
    fill(src, n, 2);
    size_t c = zz_lz_compress(lz, src, n, cmp, n - 1, 5);
    CHECK(c > 0 && c < n / 100);
    fill(src, n, 1);
    CHECK(zz_lz_compress(lz, src, n, cmp, n - 1, 5) == 0); /* incompressible */
    free(src);
    free(cmp);
    zz_lz_free(lz);
}

static void test_decoder_rejects(void) {
    uint8_t out[64];
    /* unknown tag */
    uint8_t t1[] = {0x02, 0, 0};
    CHECK(zz_lz_decompress(t1, sizeof t1, out, 4) == ZZ_E_FORMAT);
    /* truncated literal */
    uint8_t t2[] = {0x00, 0x05, 0x00, 'a', 'b'};
    CHECK(zz_lz_decompress(t2, sizeof t2, out, 5) == ZZ_E_FORMAT);
    /* zero-length literal */
    uint8_t t3[] = {0x00, 0x00, 0x00};
    CHECK(zz_lz_decompress(t3, sizeof t3, out, 0) == ZZ_E_FORMAT);
    /* match before any data */
    uint8_t t4[] = {0x01, 0x01, 0x00, 0x04, 0x00};
    CHECK(zz_lz_decompress(t4, sizeof t4, out, 4) == ZZ_E_FORMAT);
    /* distance zero */
    uint8_t t5[] = {0x00, 0x04, 0x00, 'a', 'b', 'c', 'd', 0x01, 0x00, 0x00, 0x04, 0x00};
    CHECK(zz_lz_decompress(t5, sizeof t5, out, 8) == ZZ_E_FORMAT);
    /* match too short */
    uint8_t t6[] = {0x00, 0x04, 0x00, 'a', 'b', 'c', 'd', 0x01, 0x04, 0x00, 0x03, 0x00};
    CHECK(zz_lz_decompress(t6, sizeof t6, out, 7) == ZZ_E_FORMAT);
    /* output larger than declared */
    uint8_t t7[] = {0x00, 0x04, 0x00, 'a', 'b', 'c', 'd', 0x01, 0x04, 0x00, 0x04, 0x00};
    CHECK(zz_lz_decompress(t7, sizeof t7, out, 7) == ZZ_E_FORMAT);
    /* output smaller than declared */
    CHECK(zz_lz_decompress(t7, sizeof t7, out, 9) == ZZ_E_FORMAT);
    /* valid, overlapping match (run-length style) */
    uint8_t t8[] = {0x00, 0x01, 0x00, 'x', 0x01, 0x01, 0x00, 0x09, 0x00};
    CHECK(zz_lz_decompress(t8, sizeof t8, out, 10) == ZZ_OK);
    CHECK(memcmp(out, "xxxxxxxxxx", 10) == 0);
}

static void test_fuzz(void) {
    zz_lz *lz = zz_lz_new();
    size_t n = 20000;
    uint8_t *src = (uint8_t *)malloc(n), *cmp = (uint8_t *)malloc(n), *dec = (uint8_t *)malloc(n);
    fill(src, n, 3);
    size_t c = zz_lz_compress(lz, src, n, cmp, n - 1, 6);
    CHECK(c > 0);
    for (int i = 0; i < 3000; i++) {
        uint8_t *m = (uint8_t *)malloc(c);
        memcpy(m, cmp, c);
        int flips = 1 + (int)(rnd() % 4);
        for (int k = 0; k < flips; k++) m[rnd() % c] ^= (uint8_t)(1u << (rnd() % 8));
        size_t cut = (rnd() % 8 == 0) ? (rnd() % c) : c;
        (void)zz_lz_decompress(m, cut, dec, n); /* must never crash or overrun */
        free(m);
    }
    free(src);
    free(cmp);
    free(dec);
    zz_lz_free(lz);
}

static void test_crc(void) {
    CHECK(zz_crc32(0, "123456789", 9) == 0xCBF43926u);
    CHECK(zz_crc32(0, "", 0) == 0);
    uint32_t a = zz_crc32(0, "1234", 4);
    CHECK(zz_crc32(a, "56789", 5) == 0xCBF43926u);
}

int main(void) {
    test_crc();
    test_roundtrips();
    test_ratio();
    test_decoder_rejects();
    test_fuzz();
    TEST_DONE();
}
