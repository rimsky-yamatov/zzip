#include "testutil.h"
#include "util.h"

static zz_header sample_header(void) {
    zz_header h;
    memset(&h, 0, sizeof h);
    h.version = 1;
    h.comp_id = ZZ_COMP_LZ77;
    h.meta_len = 100;
    h.data_len = 200;
    return h;
}

static zz_header enc_header(void) {
    zz_header h = sample_header();
    h.flags = ZZ_FLAG_ENCRYPTED;
    h.enc_id = ZZ_ENC_AES256GCM;
    h.kdf_id = ZZ_KDF_ARGON2ID;
    h.kdf_mem_kib = 1024;
    h.kdf_iters = 2;
    h.kdf_par = 2;
    for (int i = 0; i < 16; i++) h.salt[i] = (uint8_t)(i + 1);
    h.nonce_prefix[0] = 9;
    h.data_len = 1000;
    return h;
}

static int decode_ok(const zz_header *h) {
    uint8_t raw[64];
    zz_header d;
    zz_header_encode(h, raw);
    return zz_header_decode(raw, &d) == ZZ_OK;
}

static void test_header(void) {
    zz_header h = sample_header(), d;
    uint8_t raw[64];
    zz_header_encode(&h, raw);
    CHECK(memcmp(raw, "ZZIP", 4) == 0);
    CHECK(raw[4] == 1);
    CHECK(zz_get64(raw + 44) == 100 && zz_get64(raw + 52) == 200);
    CHECK(zz_header_decode(raw, &d) == ZZ_OK);
    CHECK(d.meta_len == 100 && d.data_len == 200 && d.comp_id == ZZ_COMP_LZ77);

    zz_header e = enc_header();
    zz_header_encode(&e, raw);
    CHECK(zz_get32(raw + 12) == 1024 && zz_get32(raw + 16) == 2 && zz_get32(raw + 20) == 2);
    CHECK(raw[24] == 1 && raw[39] == 16 && raw[40] == 9);
    CHECK(zz_header_decode(raw, &d) == ZZ_OK);
    CHECK(memcmp(d.salt, e.salt, 16) == 0);

    /* private metadata */
    zz_header p = enc_header();
    p.flags |= ZZ_FLAG_PRIVATE;
    p.meta_len = 0;
    CHECK(decode_ok(&p));
    p.meta_len = 5;
    CHECK(!decode_ok(&p));
    p = enc_header();
    p.flags = ZZ_FLAG_PRIVATE; /* private without encryption */
    CHECK(!decode_ok(&p));
}

static void test_header_rejects(void) {
    zz_header h = sample_header(), d;
    uint8_t raw[64];
    zz_header_encode(&h, raw);

    uint8_t bad[64];
    memcpy(bad, raw, 64);
    bad[0] = 'X';
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[4] = 2;
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[5] = 0x04; /* reserved flag bit */
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[6] = 7; /* unknown compression */
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[10] = 1; /* reserved bytes */
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[62] = 1;
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[24] = 1; /* salt in a plain archive */
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);
    memcpy(bad, raw, 64);
    bad[7] = 1; /* encryption id without the flag */
    CHECK(zz_header_decode(bad, &d) == ZZ_E_FORMAT);

    zz_header e = enc_header();
    e.enc_id = 9;
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.kdf_id = 0;
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.kdf_mem_kib = ZZ_KDF_MAX_MEM_KIB + 1; /* memory bomb */
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.kdf_iters = 1000;
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.kdf_par = 0;
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.kdf_mem_kib = 8;
    e.kdf_par = 4; /* memory < 8 * parallelism */
    CHECK(!decode_ok(&e));
    e = enc_header();
    e.data_len = 3;
    CHECK(!decode_ok(&e));
    h = sample_header();
    h.meta_len = 4; /* too short for a manifest */
    CHECK(!decode_ok(&h));
    h = sample_header();
    h.meta_len = ZZ_MAX_MANIFEST_SIZE + 1;
    CHECK(!decode_ok(&h));
}

static void test_paths(void) {
#define OK(s) CHECK(zz_path_valid(s, strlen(s)))
#define BAD(s) CHECK(!zz_path_valid(s, strlen(s)))
    OK("a");
    OK("dir/file.txt");
    OK("a/b/c/d.tar.gz");
    OK("\xE6\x97\xA5\xE6\x9C\xAC.txt");
    OK(".hidden");
    OK("a..b");
#ifdef _WIN32
    BAD("...");      /* names ending in a dot are not allowed on Windows */
    BAD("a/b.");
    BAD("a/b ");
#else
    OK("...");
#endif
    BAD("");
    BAD("/abs");
    BAD("trailing/");
    BAD("a//b");
    BAD("./a");
    BAD("a/./b");
    BAD("../x");
    BAD("a/../b");
    BAD("a/..");
    BAD("C:/x");
    BAD("c:foo");
    BAD("a\\b");
    BAD("\\\\server\\share");
    BAD("a\nb");
    BAD("\xC0\xAF");         /* overlong UTF-8 */
    BAD("\xED\xA0\x80");     /* surrogate */
    BAD("\xFF");
    BAD("\xE3\x81");         /* truncated sequence */
    CHECK(!zz_path_valid("a\0b", 3));
    char longp[ZZ_MAX_PATH_LEN + 2];
    memset(longp, 'a', sizeof longp);
    CHECK(zz_path_valid(longp, ZZ_MAX_PATH_LEN));
    CHECK(!zz_path_valid(longp, ZZ_MAX_PATH_LEN + 1));
}

/* builds a manifest with: dir "d", file "d/a" (2.5 blocks), empty file "e" */
static void build(zz_manifest *m) {
    memset(m, 0, sizeof *m);
    m->n_entries = 3;
    m->entries = (zz_entry *)calloc(3, sizeof(zz_entry));
    m->entries[0].type = ZZ_ENTRY_DIR;
    m->entries[0].path = zz_strdup("d");
    m->entries[0].mtime = 1700000000;
    m->entries[1].type = ZZ_ENTRY_FILE;
    m->entries[1].path = zz_strdup("d/a");
    m->entries[1].size = 2 * (uint64_t)ZZ_BLOCK_SIZE + 500000;
    m->entries[1].mtime = -5;
    m->entries[1].block_count = 3;
    m->entries[1].first_block = 0;
    m->entries[2].type = ZZ_ENTRY_FILE;
    m->entries[2].path = zz_strdup("e");
    m->blocks = (zz_block *)calloc(3, sizeof(zz_block));
    uint64_t off = 0;
    for (int i = 0; i < 3; i++) {
        zz_block *b = &m->blocks[i];
        b->raw_size = i < 2 ? ZZ_BLOCK_SIZE : 500000;
        b->method = i == 1 ? ZZ_COMP_LZ77 : ZZ_COMP_NONE;
        b->stored_size = i == 1 ? 1000 : b->raw_size;
        b->crc = 0xABC00000u + (uint32_t)i;
        b->offset = off;
        off += b->stored_size;
    }
    m->n_blocks = 3;
    m->payload_len = off;
}

static int decode_buf(const uint8_t *b, size_t n) {
    zz_manifest m;
    int rc = zz_manifest_decode(b, n, &m);
    if (rc == ZZ_OK) zz_manifest_free(&m);
    return rc;
}

/* re-seals the trailing CRC after a deliberate modification */
static void reseal(uint8_t *b, size_t n) { zz_put32(b + n - 4, zz_crc32(0, b, n - 4)); }

static void test_manifest(void) {
    zz_manifest m, d;
    build(&m);
    size_t n = (size_t)zz_manifest_size(&m);
    uint8_t *buf = (uint8_t *)malloc(n);
    zz_manifest_encode(&m, buf);
    CHECK(zz_get32(buf) == 3);
    CHECK(zz_manifest_decode(buf, n, &d) == ZZ_OK);
    CHECK(d.n_entries == 3 && d.n_blocks == 3);
    CHECK(strcmp(d.entries[1].path, "d/a") == 0);
    CHECK(d.entries[1].mtime == -5 && d.entries[0].mtime == 1700000000);
    CHECK(d.entries[1].size == m.entries[1].size);
    CHECK(d.blocks[1].method == ZZ_COMP_LZ77 && d.blocks[1].stored_size == 1000);
    CHECK(d.blocks[2].offset == m.blocks[2].offset);
    CHECK(d.payload_len == m.payload_len);
    zz_manifest_free(&d);

    /* corruption is caught by the CRC */
    uint8_t *c = (uint8_t *)malloc(n);
    for (size_t i = 0; i < n; i += 7) {
        memcpy(c, buf, n);
        c[i] ^= 0x10;
        CHECK(decode_buf(c, n) == ZZ_E_FORMAT);
    }
    /* truncation */
    for (size_t k = 0; k < n; k += 5) CHECK(decode_buf(buf, k) == ZZ_E_FORMAT);

    /* structural violations with a valid CRC */
    memcpy(c, buf, n);
    c[4 + 4] = 'x'; /* first path "d" -> "x": still valid, must decode */
    reseal(c, n);
    CHECK(decode_buf(c, n) == ZZ_OK);

    memcpy(c, buf, n);
    c[0] = 99; /* entry count mismatch */
    reseal(c, n);
    CHECK(decode_buf(c, n) == ZZ_E_FORMAT);

    memcpy(c, buf, n);
    c[4] = 7; /* bad entry type */
    reseal(c, n);
    CHECK(decode_buf(c, n) == ZZ_E_FORMAT);

    /* path traversal / absolute path inside a valid manifest */
    for (int variant = 0; variant < 3; variant++) {
        zz_manifest bad;
        build(&bad);
        free(bad.entries[0].path);
        bad.entries[0].path = zz_strdup(variant == 0 ? "/" : variant == 1 ? ".." : "x/../y");
        size_t bn = (size_t)zz_manifest_size(&bad);
        uint8_t *bb = (uint8_t *)malloc(bn);
        zz_manifest_encode(&bad, bb);
        CHECK(decode_buf(bb, bn) == ZZ_E_FORMAT);
        free(bb);
        zz_manifest_free(&bad);
    }

    /* duplicate paths */
    {
        zz_manifest dup;
        build(&dup);
        free(dup.entries[2].path);
        dup.entries[2].path = zz_strdup("d");
        size_t dn = (size_t)zz_manifest_size(&dup);
        uint8_t *db = (uint8_t *)malloc(dn);
        zz_manifest_encode(&dup, db);
        CHECK(decode_buf(db, dn) == ZZ_E_FORMAT);
        free(db);
        zz_manifest_free(&dup);
    }
    /* inconsistent block fields */
    struct {
        int field;
    } cases[] = {{0}, {1}, {2}, {3}, {4}};
    for (size_t k = 0; k < sizeof cases / sizeof *cases; k++) {
        zz_manifest bad;
        build(&bad);
        switch (cases[k].field) {
        case 0: bad.blocks[0].raw_size = 1; break;               /* wrong raw size */
        case 1: bad.blocks[1].stored_size = ZZ_BLOCK_SIZE; break; /* LZ77 not smaller */
        case 2: bad.blocks[2].offset += 1; break;                 /* gap */
        case 3: bad.blocks[0].method = 9; break;                  /* unknown method */
        case 4: bad.entries[1].block_count = 2; break;            /* count != size */
        }
        size_t bn = (size_t)zz_manifest_size(&bad);
        uint8_t *bb = (uint8_t *)malloc(bn);
        zz_manifest_encode(&bad, bb);
        CHECK(decode_buf(bb, bn) == ZZ_E_FORMAT);
        free(bb);
        zz_manifest_free(&bad);
    }
    free(c);
    free(buf);
    zz_manifest_free(&m);
}

int main(void) {
    test_header();
    test_header_rejects();
    test_paths();
    test_manifest();
    TEST_DONE();
}
