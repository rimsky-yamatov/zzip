#include "testutil.h"
#include "util.h"

/* portable replacement for mytmp() (which needs special rights on Windows) */
static FILE *mytmp(void) {
    char *path = NULL;
    FILE *f = zz_tmp_create(".", 1, &path);
    if (f) {
        /* the file stays until the test directory is cleaned; remove at exit is
           not portable, so unlink right away where supported */
#ifndef _WIN32
        zz_remove(path);
#endif
    }
    free(path);
    return f;
}

static void make_hdr(uint8_t hdr[64]) {
    zz_header h;
    memset(&h, 0, sizeof h);
    h.version = 1;
    h.comp_id = ZZ_COMP_LZ77;
    h.flags = ZZ_FLAG_ENCRYPTED;
    h.enc_id = ZZ_ENC_AES256GCM;
    h.kdf_id = ZZ_KDF_ARGON2ID;
    h.kdf_mem_kib = 64;
    h.kdf_iters = 1;
    h.kdf_par = 1;
    memset(h.salt, 0x5A, 16);
    memset(h.nonce_prefix, 0x11, 4);
    h.meta_len = 8;
    h.data_len = 20;
    zz_header_encode(&h, hdr);
}

static FILE *encrypt_to_file(const uint8_t *data, size_t n, const uint8_t key[32],
                             const uint8_t hdr[64], const uint8_t mh[32],
                             const uint8_t pre[4], size_t piece) {
    FILE *f = mytmp();
    zz_enc *e = NULL;
    CHECK(zz_enc_begin(&e, f, key, hdr, mh, pre) == ZZ_OK);
    for (size_t off = 0; off < n; off += piece) {
        size_t k = n - off < piece ? n - off : piece;
        CHECK(zz_enc_write(e, data + off, k) == ZZ_OK);
    }
    CHECK(zz_enc_finish(e) == ZZ_OK);
    fflush(f);
    return f;
}

static uint8_t *slurp(FILE *f, size_t *n) {
    zz_fseek(f, 0, SEEK_END);
    *n = (size_t)zz_ftell(f);
    zz_fseek(f, 0, SEEK_SET);
    uint8_t *b = (uint8_t *)malloc(*n + 1);
    CHECK(fread(b, 1, *n, f) == *n);
    return b;
}

static int decrypt_buf(const uint8_t *ct, size_t n, const uint8_t key[32],
                       const uint8_t hdr[64], const uint8_t mh[32],
                       const uint8_t pre[4], uint8_t **plain, size_t *plen) {
    FILE *in = mytmp(), *out = mytmp();
    fwrite(ct, 1, n, in);
    fflush(in);
    zz_fseek(in, 0, SEEK_SET);
    uint64_t pl = 0;
    int rc = zz_decrypt_stream(in, n, out, key, hdr, mh, pre, &pl);
    fflush(out);
    if (rc == ZZ_OK) {
        size_t got;
        *plain = slurp(out, &got);
        *plen = got;
        CHECK(got == pl);
    }
    fclose(in);
    fclose(out);
    return rc;
}

static void test_kdf(void) {
    zz_header h;
    uint8_t raw[64], k1[32], k2[32], k3[32];
    make_hdr(raw);
    CHECK(zz_header_decode(raw, &h) == ZZ_OK);
    CHECK(zz_kdf("password", 8, &h, k1) == ZZ_OK);
    CHECK(zz_kdf("password", 8, &h, k2) == ZZ_OK);
    CHECK(memcmp(k1, k2, 32) == 0);
    CHECK(zz_kdf("passwore", 8, &h, k3) == ZZ_OK);
    CHECK(memcmp(k1, k3, 32) != 0);
    h.salt[0] ^= 1;
    CHECK(zz_kdf("password", 8, &h, k3) == ZZ_OK);
    CHECK(memcmp(k1, k3, 32) != 0);
}

static void test_stream(void) {
    uint8_t key[32], hdr[64], mh[32], pre[4] = {1, 2, 3, 4};
    memset(key, 7, 32);
    memset(mh, 3, 32);
    make_hdr(hdr);
    size_t sizes[] = {0, 1, 15, 16, 1000, ZZ_CHUNK_SIZE - 1, ZZ_CHUNK_SIZE,
                      ZZ_CHUNK_SIZE + 1, 2 * ZZ_CHUNK_SIZE, 2 * ZZ_CHUNK_SIZE + 12345};
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
        size_t n = sizes[s];
        uint8_t *data = (uint8_t *)malloc(n ? n : 1);
        for (size_t i = 0; i < n; i++) data[i] = (uint8_t)rnd();
        FILE *f = encrypt_to_file(data, n, key, hdr, mh, pre, n % 3 == 0 ? 777 : 100000);
        size_t cn;
        uint8_t *ct = slurp(f, &cn);
        fclose(f);
        CHECK(cn == zz_enc_stream_len(n));
        uint8_t *pt = NULL;
        size_t pn = 0;
        CHECK(decrypt_buf(ct, cn, key, hdr, mh, pre, &pt, &pn) == ZZ_OK);
        CHECK(pn == n && (n == 0 || memcmp(pt, data, n) == 0));
        free(pt);

        /* wrong key / header / meta hash / prefix */
        uint8_t bad[32];
        memcpy(bad, key, 32);
        bad[0] ^= 1;
        CHECK(decrypt_buf(ct, cn, bad, hdr, mh, pre, &pt, &pn) == ZZ_E_AUTH);
        uint8_t h2[64];
        memcpy(h2, hdr, 64);
        h2[44] ^= 1;
        CHECK(decrypt_buf(ct, cn, key, h2, mh, pre, &pt, &pn) == ZZ_E_AUTH);
        memcpy(bad, mh, 32);
        bad[5] ^= 1;
        CHECK(decrypt_buf(ct, cn, key, hdr, bad, pre, &pt, &pn) == ZZ_E_AUTH);
        uint8_t p2[4] = {1, 2, 3, 5};
        CHECK(decrypt_buf(ct, cn, key, hdr, mh, p2, &pt, &pn) == ZZ_E_AUTH);

        /* any single-byte modification must be detected */
        uint8_t *m = (uint8_t *)malloc(cn);
        for (int t = 0; t < 40; t++) {
            memcpy(m, ct, cn);
            size_t pos = rnd() % cn;
            m[pos] ^= (uint8_t)(1u << (rnd() % 8));
            int rc = decrypt_buf(m, cn, key, hdr, mh, pre, &pt, &pn);
            CHECK(rc == ZZ_E_AUTH || rc == ZZ_E_FORMAT);
        }
        /* truncation: drop the tail */
        for (size_t cut = 1; cut < cn && cut < 40; cut += 7) {
            int rc = decrypt_buf(ct, cn - cut, key, hdr, mh, pre, &pt, &pn);
            CHECK(rc == ZZ_E_AUTH || rc == ZZ_E_FORMAT);
        }
        free(m);
        free(ct);
        free(data);
    }
}

static void test_chunk_reorder_and_drop(void) {
    uint8_t key[32], hdr[64], mh[32], pre[4] = {1, 2, 3, 4};
    memset(key, 9, 32);
    memset(mh, 0, 32);
    make_hdr(hdr);
    size_t n = 3 * (size_t)ZZ_CHUNK_SIZE + 10;
    uint8_t *data = (uint8_t *)malloc(n);
    for (size_t i = 0; i < n; i++) data[i] = (uint8_t)rnd();
    FILE *f = encrypt_to_file(data, n, key, hdr, mh, pre, 65536);
    size_t cn;
    uint8_t *ct = slurp(f, &cn);
    fclose(f);
    size_t full = ZZ_CHUNK_SIZE + 20; /* size of one full chunk record */

    /* swap chunk 0 and chunk 1 */
    uint8_t *sw = (uint8_t *)malloc(cn);
    memcpy(sw, ct, cn);
    memcpy(sw, ct + full, full);
    memcpy(sw + full, ct, full);
    uint8_t *pt;
    size_t pn;
    CHECK(decrypt_buf(sw, cn, key, hdr, mh, pre, &pt, &pn) == ZZ_E_AUTH);
    /* drop chunk 1 */
    uint8_t *dr = (uint8_t *)malloc(cn);
    memcpy(dr, ct, full);
    memcpy(dr + full, ct + 2 * full, cn - 2 * full);
    CHECK(decrypt_buf(dr, cn - full, key, hdr, mh, pre, &pt, &pn) == ZZ_E_AUTH);
    /* drop the final chunk: the new last chunk is not marked final */
    CHECK(decrypt_buf(ct, 3 * full, key, hdr, mh, pre, &pt, &pn) == ZZ_E_AUTH);
    /* duplicate chunk 0 */
    uint8_t *du = (uint8_t *)malloc(cn + full);
    memcpy(du, ct, full);
    memcpy(du + full, ct, cn);
    CHECK(decrypt_buf(du, cn + full, key, hdr, mh, pre, &pt, &pn) == ZZ_E_AUTH);
    free(sw);
    free(dr);
    free(du);
    free(ct);
    free(data);
}

int main(void) {
    test_kdf();
    test_stream();
    test_chunk_reorder_and_drop();
    TEST_DONE();
}
