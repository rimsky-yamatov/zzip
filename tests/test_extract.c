#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "testutil.h"
#include "util.h"

#ifndef _WIN32
#include <unistd.h>
#endif

static char *J(const char *a, const char *b) { return zz_join(a, b); }

static void put(const char *root, const char *rel, size_t n, int kind) {
    char *p = J(root, rel);
    uint8_t *b = (uint8_t *)malloc(n ? n : 1);
    for (size_t i = 0; i < n; i++) {
        if (kind == 0) b[i] = (uint8_t)rnd();
        else b[i] = (uint8_t)("hello zzip "[(i + (i >> 10)) % 11]);
    }
    CHECK(write_file(p, b, n) == 0);
    free(b);
    free(p);
}

static void mk(const char *root, const char *rel) {
    char *p = J(root, rel);
    CHECK(zz_mkdir(p) == 0);
    free(p);
}

/* builds <root>/src with a varied tree */
static char *make_tree(const char *root) {
    char *src = J(root, "src");
    CHECK(zz_mkdir(src) == 0);
    put(src, "text.txt", 123456, 1);
    put(src, "random.bin", 2 * (size_t)ZZ_BLOCK_SIZE + 4321, 0);
    put(src, "exact.bin", ZZ_BLOCK_SIZE, 1);
    put(src, "one", 1, 0);
    put(src, "empty", 0, 0);
    mk(src, "sub");
    mk(src, "sub/deeper");
    mk(src, "emptydir");
    put(src, "sub/a.dat", 70000, 1);
    put(src, "sub/deeper/b.dat", 5000, 0);
    put(src, "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.txt", 3000, 1);
    return src;
}

static int same_tree(const char *a, const char *b) {
    zz_stat_t sa, sb;
    if (zz_lstat(a, &sa) != 0 || zz_lstat(b, &sb) != 0) return 0;
    if (sa.kind != sb.kind) return 0;
    if (sa.kind == ZZ_K_FILE) {
        size_t na, nb;
        uint8_t *x = read_file(a, &na), *y = read_file(b, &nb);
        int ok = x && y && na == nb && memcmp(x, y, na) == 0;
        free(x);
        free(y);
        return ok;
    }
    char **n1, **n2;
    size_t c1, c2;
    if (zz_list_dir(a, &n1, &c1) || zz_list_dir(b, &n2, &c2)) return 0;
    int ok = c1 == c2;
    for (size_t i = 0; ok && i < c1; i++) {
        ok = strcmp(n1[i], n2[i]) == 0;
        if (ok) {
            char *pa = J(a, n1[i]), *pb = J(b, n2[i]);
            ok = same_tree(pa, pb);
            free(pa);
            free(pb);
        }
    }
    zz_free_names(n1, c1);
    zz_free_names(n2, c2);
    return ok;
}

static zz_create_opts base_opts(void) {
    zz_create_opts o;
    memset(&o, 0, sizeof o);
    o.quiet = 1;
    o.kdf_mem_kib = 64; /* keep the tests fast */
    o.kdf_iters = 1;
    o.kdf_par = 1;
    return o;
}

static int extract_to(const char *arc, const char *pw, const char *out, int force,
                      int *load_rc) {
    zz_archive a;
    int rc = zz_archive_open(&a, arc);
    if (rc) return rc;
    zz_archive_set_tmpdir(&a, out);
    rc = zz_archive_load(&a, pw, 1);
    if (load_rc) *load_rc = rc;
    if (rc == ZZ_OK) {
        zz_extract_opts eo;
        memset(&eo, 0, sizeof eo);
        eo.out_dir = out;
        eo.force = force;
        eo.quiet = 1;
        rc = zz_extract(&a, &eo);
    }
    zz_archive_close(&a);
    return rc;
}

static int verify(const char *arc, const char *pw) {
    zz_archive a;
    int rc = zz_archive_open(&a, arc);
    if (rc) return rc;
    rc = zz_archive_load(&a, pw, 1);
    if (rc == ZZ_OK) rc = zz_test(&a, 0, NULL);
    zz_archive_close(&a);
    return rc;
}

static void roundtrip(const char *root, const char *src, const char *name,
                      zz_create_opts o) {
    char *arc = J(root, name);
    char *out = J(root, "out_");
    char *outn = (char *)malloc(strlen(out) + strlen(name) + 2);
    sprintf(outn, "%s%s", out, name);
    const char *in[] = {src};
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);
    CHECK(verify(arc, o.password) == ZZ_OK);
    CHECK(extract_to(arc, o.password, outn, 0, NULL) == ZZ_OK);
    char *got = J(outn, "src");
    CHECK(same_tree(src, got));
    free(got);
    free(outn);
    free(out);
    free(arc);
}

static void test_roundtrips(const char *root, const char *src) {
    for (int level = 1; level <= 9; level += 4) {
        for (int threads = 1; threads <= 3; threads += 2) {
            zz_create_opts o = base_opts();
            o.level = level;
            o.threads = threads;
            char name[64];
            snprintf(name, sizeof name, "plain_l%d_t%d.zz", level, threads);
            roundtrip(root, src, name, o);
        }
    }
    zz_create_opts o = base_opts();
    o.encrypt = 1;
    o.password = "correct horse";
    roundtrip(root, src, "enc.zz", o);
    o.private_meta = 1;
    roundtrip(root, src, "priv.zz", o);
}

static void flip_byte(const char *path, size_t pos) {
    size_t n;
    uint8_t *b = read_file(path, &n);
    if (b && pos < n) {
        b[pos] ^= 0x04;
        write_file(path, b, n);
    }
    free(b);
}

static void test_encryption_modes(const char *root, const char *src) {
    char *arc = J(root, "m_enc.zz");
    char *arcp = J(root, "m_priv.zz");
    const char *in[] = {src};
    zz_create_opts o = base_opts();
    o.encrypt = 1;
    o.password = "pw-one";
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);
    o.private_meta = 1;
    CHECK(zz_create(arcp, in, 1, &o) == ZZ_OK);

    /* public metadata of an encrypted archive can be listed without a password */
    zz_archive a;
    CHECK(zz_archive_open(&a, arc) == ZZ_OK);
    CHECK(zz_archive_is_encrypted(&a) && !zz_archive_is_private(&a));
    CHECK(zz_archive_load(&a, NULL, 0) == ZZ_OK);
    CHECK(a.m.n_entries == 12);
    CHECK(zz_archive_load(&a, NULL, 1) == ZZ_E_AUTH);
    zz_archive_close(&a);

    /* private metadata needs the password, and file names are not visible */
    CHECK(zz_archive_open(&a, arcp) == ZZ_OK);
    CHECK(zz_archive_is_private(&a));
    CHECK(zz_archive_load(&a, NULL, 0) == ZZ_E_AUTH);
    CHECK(zz_archive_load(&a, "wrong", 0) == ZZ_E_AUTH);
    CHECK(!a.manifest_loaded);
    CHECK(zz_archive_load(&a, "pw-one", 0) == ZZ_OK);
    CHECK(a.m.n_entries == 12);
    zz_archive_close(&a);
    size_t n;
    uint8_t *raw = read_file(arcp, &n);
    int found = 0;
    for (size_t i = 0; i + 8 <= n; i++)
        if (memcmp(raw + i, "text.txt", 8) == 0 || memcmp(raw + i, "random.b", 8) == 0) found = 1;
    CHECK(!found);
    free(raw);
    raw = read_file(arc, &n);
    found = 0;
    for (size_t i = 0; i + 8 <= n; i++)
        if (memcmp(raw + i, "text.txt", 8) == 0) found = 1;
    CHECK(found); /* public mode keeps names in plaintext */
    free(raw);

    /* wrong password: no output at all */
    char *out = J(root, "out_wrong");
    int lrc = 0;
    CHECK(extract_to(arc, "nope", out, 0, &lrc) == ZZ_E_AUTH);
    zz_stat_t st;
    CHECK(zz_lstat(out, &st) == ZZ_ST_NOENT);
    CHECK(extract_to(arcp, "nope", out, 0, &lrc) == ZZ_E_AUTH);
    CHECK(zz_lstat(out, &st) == ZZ_ST_NOENT);
    free(out);

    /* tampering anywhere in an encrypted archive is detected */
    char *t = J(root, "tamper.zz");
    const char *srcs[] = {arc, arcp};
    for (int k = 0; k < 2; k++) {
        size_t sz;
        uint8_t *orig = read_file(srcs[k], &sz);
        int bad_accept = 0;
        for (size_t pos = 0; pos < sz; pos += (sz / 97) | 1) {
            write_file(t, orig, sz);
            flip_byte(t, pos);
            if (verify(t, "pw-one") == ZZ_OK) bad_accept++;
        }
        CHECK(bad_accept == 0);
        /* every header byte */
        for (size_t pos = 0; pos < 64; pos++) {
            write_file(t, orig, sz);
            flip_byte(t, pos);
            CHECK(verify(t, "pw-one") != ZZ_OK);
        }
        free(orig);
    }
    free(t);
    free(arc);
    free(arcp);
}

static void test_plain_corruption(const char *root, const char *src) {
    char *arc = J(root, "c_plain.zz");
    const char *in[] = {src};
    zz_create_opts o = base_opts();
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);
    size_t sz;
    uint8_t *orig = read_file(arc, &sz);
    char *t = J(root, "c_tamper.zz");
    int accepted = 0;
    for (size_t pos = 0; pos < sz; pos += (sz / 211) | 1) {
        if (pos == 6) continue; /* informational compression id */
        write_file(t, orig, sz);
        flip_byte(t, pos);
        if (verify(t, NULL) == ZZ_OK) accepted++;
    }
    CHECK(accepted == 0);
    /* truncation at many points */
    int ok_cut = 0;
    for (size_t cut = 0; cut < sz; cut += (sz / 53) | 1) {
        write_file(t, orig, cut);
        if (verify(t, NULL) == ZZ_OK) ok_cut++;
    }
    CHECK(ok_cut == 0);
    /* trailing garbage */
    uint8_t *ext = (uint8_t *)malloc(sz + 1);
    memcpy(ext, orig, sz);
    ext[sz] = 0;
    write_file(t, ext, sz + 1);
    CHECK(verify(t, NULL) == ZZ_E_FORMAT);
    free(ext);
    free(orig);
    free(t);
    free(arc);
}

static void test_overwrite(const char *root, const char *src) {
    char *arc = J(root, "ow.zz");
    const char *in[] = {src};
    zz_create_opts o = base_opts();
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);
    CHECK(zz_create(arc, in, 1, &o) == ZZ_E_EXISTS);
    o.force = 1;
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);

    char *out = J(root, "ow_out");
    CHECK(extract_to(arc, NULL, out, 0, NULL) == ZZ_OK);
    /* second run: refuses, leaves the first extraction untouched */
    char *victim = J(out, "src/one");
    CHECK(write_file(victim, "KEEP", 4) == 0);
    CHECK(extract_to(arc, NULL, out, 0, NULL) == ZZ_E_EXISTS);
    size_t n;
    uint8_t *b = read_file(victim, &n);
    CHECK(b && n == 4 && memcmp(b, "KEEP", 4) == 0);
    free(b);
    CHECK(extract_to(arc, NULL, out, 1, NULL) == ZZ_OK);
    b = read_file(victim, &n);
    CHECK(b && n == 1);
    free(b);

    /* no stray temporary files remain */
    char **names;
    size_t cnt;
    CHECK(zz_list_dir(out, &names, &cnt) == 0);
    for (size_t i = 0; i < cnt; i++) CHECK(strncmp(names[i], ".zzip-", 6) != 0);
    zz_free_names(names, cnt);
    free(victim);
    free(out);
    free(arc);
}

static void write_crafted(const char *path, const char *evil_path) {
    zz_manifest m;
    memset(&m, 0, sizeof m);
    m.n_entries = 1;
    m.entries = (zz_entry *)calloc(1, sizeof(zz_entry));
    m.entries[0].type = ZZ_ENTRY_FILE;
    m.entries[0].path = zz_strdup(evil_path);
    m.entries[0].size = 4;
    m.entries[0].block_count = 1;
    m.blocks = (zz_block *)calloc(1, sizeof(zz_block));
    m.blocks[0].raw_size = 4;
    m.blocks[0].stored_size = 4;
    m.blocks[0].crc = zz_crc32(0, "evil", 4);
    m.n_blocks = 1;
    size_t mn = (size_t)zz_manifest_size(&m);
    uint8_t *mb = (uint8_t *)malloc(mn);
    zz_manifest_encode(&m, mb);
    zz_header h;
    memset(&h, 0, sizeof h);
    h.version = 1;
    h.comp_id = 1;
    h.meta_len = mn;
    h.data_len = 4;
    uint8_t hb[64];
    zz_header_encode(&h, hb);
    FILE *f = zz_fopen(path, "wb");
    fwrite(hb, 1, 64, f);
    fwrite(mb, 1, mn, f);
    fwrite("evil", 1, 4, f);
    fclose(f);
    free(mb);
    zz_manifest_free(&m);
}

static void test_malicious(const char *root) {
    const char *evil[] = {"../evil.txt", "/tmp/zzip_evil.txt", "a/../../evil.txt",
                          "C:/evil.txt", "a\\..\\evil.txt"};
    for (size_t i = 0; i < sizeof evil / sizeof *evil; i++) {
        char *arc = J(root, "evil.zz");
        write_crafted(arc, evil[i]);
        zz_archive a;
        CHECK(zz_archive_open(&a, arc) == ZZ_OK);
        CHECK(zz_archive_load(&a, NULL, 1) == ZZ_E_FORMAT);
        zz_archive_close(&a);
        zz_remove(arc);
        free(arc);
    }
    /* sanity: a benign crafted archive works, proving the harness is valid */
    char *arc = J(root, "good.zz");
    write_crafted(arc, "ok.txt");
    char *out = J(root, "good_out");
    CHECK(extract_to(arc, NULL, out, 0, NULL) == ZZ_OK);
    char *f = J(out, "ok.txt");
    size_t n;
    uint8_t *b = read_file(f, &n);
    CHECK(b && n == 4 && memcmp(b, "evil", 4) == 0);
    free(b);
    free(f);
    free(out);
    free(arc);
}

#ifndef _WIN32
static void test_symlink_escape(const char *root, const char *src) {
    char *arc = J(root, "sl.zz");
    const char *in[] = {src};
    zz_create_opts o = base_opts();
    CHECK(zz_create(arc, in, 1, &o) == ZZ_OK);

    char *out = J(root, "sl_out");
    char *outside = J(root, "sl_outside");
    CHECK(zz_mkdir(out) == 0);
    CHECK(zz_mkdir(outside) == 0);
    char *link = J(out, "src");
    CHECK(symlink("../sl_outside", link) == 0);
    CHECK(extract_to(arc, NULL, out, 1, NULL) != ZZ_OK);
    char **names;
    size_t cnt;
    CHECK(zz_list_dir(outside, &names, &cnt) == 0);
    CHECK(cnt == 0); /* nothing escaped through the link */
    zz_free_names(names, cnt);

    /* symbolic links in the input are skipped, not followed */
    char *src2 = J(root, "src_with_link");
    CHECK(zz_mkdir(src2) == 0);
    put(src2, "real.txt", 100, 1);
    char *lk = J(src2, "link.txt");
    CHECK(symlink("real.txt", lk) == 0);
    char *arc2 = J(root, "sl2.zz");
    const char *in2[] = {src2};
    CHECK(zz_create(arc2, in2, 1, &o) == ZZ_OK);
    zz_archive a;
    CHECK(zz_archive_open(&a, arc2) == ZZ_OK);
    CHECK(zz_archive_load(&a, NULL, 0) == ZZ_OK);
    CHECK(a.m.n_entries == 2); /* directory + real.txt */
    zz_archive_close(&a);
    free(lk);
    free(src2);
    free(arc2);
    free(link);
    free(outside);
    free(out);
    free(arc);
}
#endif

static void test_misc(const char *root, const char *src) {
    /* the archive is never stored inside itself */
    char *inside = J(src, "self.zz");
    const char *in[] = {src};
    zz_create_opts o = base_opts();
    CHECK(zz_create(inside, in, 1, &o) == ZZ_OK);
    o.force = 1;
    CHECK(zz_create(inside, in, 1, &o) == ZZ_OK);
    zz_archive a;
    CHECK(zz_archive_open(&a, inside) == ZZ_OK);
    CHECK(zz_archive_load(&a, NULL, 0) == ZZ_OK);
    int self = 0;
    for (uint32_t i = 0; i < a.m.n_entries; i++)
        if (strstr(a.m.entries[i].path, "self.zz")) self = 1;
    CHECK(!self);
    zz_archive_close(&a);
    zz_remove(inside);
    free(inside);

    /* duplicate names are rejected */
    char *arc = J(root, "dup.zz");
    char *f1 = J(src, "one");
    const char *dup[] = {f1, f1};
    o.force = 0;
    CHECK(zz_create(arc, dup, 2, &o) == ZZ_E_USAGE);
    zz_stat_t st;
    CHECK(zz_lstat(arc, &st) == ZZ_ST_NOENT); /* no partial output left behind */
    /* missing input */
    char *missing = J(root, "does_not_exist");
    const char *mi[] = {missing};
    CHECK(zz_create(arc, mi, 1, &o) == ZZ_E_IO);
    CHECK(zz_lstat(arc, &st) == ZZ_ST_NOENT);
    free(missing);
    /* bad parameters */
    o.level = 12;
    CHECK(zz_create(arc, in, 1, &o) == ZZ_E_USAGE);
    o = base_opts();
    o.encrypt = 1;
    o.password = "";
    CHECK(zz_create(arc, in, 1, &o) == ZZ_E_USAGE);
    free(f1);
    free(arc);

    /* modification times survive a round trip */
    char *tf = J(root, "mtime_src");
    CHECK(zz_mkdir(tf) == 0);
    put(tf, "f.txt", 10, 1);
    char *ff = J(tf, "f.txt");
    CHECK(zz_set_mtime(ff, 1500000000) == 0);
    char *arc3 = J(root, "mt.zz");
    const char *mt[] = {tf};
    o = base_opts();
    CHECK(zz_create(arc3, mt, 1, &o) == ZZ_OK);
    char *outm = J(root, "mt_out");
    CHECK(extract_to(arc3, NULL, outm, 0, NULL) == ZZ_OK);
    char *p1 = J(outm, "mtime_src");
    char *p2 = J(p1, "f.txt");
    CHECK(zz_lstat(p2, &st) == ZZ_ST_OK && st.mtime == 1500000000);
    free(p2);
    free(p1);
    free(outm);
    free(arc3);
    free(ff);
    free(tf);

    /* "." means: store the contents at the archive root */
    char *arc4 = J(root, "dot.zz");
    char *dotsrc = J(src, ".");
    const char *dt[] = {dotsrc};
    o = base_opts();
    CHECK(zz_create(arc4, dt, 1, &o) == ZZ_OK);
    CHECK(zz_archive_open(&a, arc4) == ZZ_OK);
    CHECK(zz_archive_load(&a, NULL, 0) == ZZ_OK);
    int rooted = 0;
    for (uint32_t i = 0; i < a.m.n_entries; i++)
        if (strcmp(a.m.entries[i].path, "text.txt") == 0) rooted = 1;
    CHECK(rooted);
    zz_archive_close(&a);
    free(dotsrc);
    free(arc4);
}

int main(void) {
    zz_crc32_init();
    char *root = make_testdir("x");
    char *src = make_tree(root);
    test_roundtrips(root, src);
    test_encryption_modes(root, src);
    test_plain_corruption(root, src);
    test_overwrite(root, src);
    test_malicious(root);
#ifndef _WIN32
    test_symlink_escape(root, src);
#endif
    test_misc(root, src);
    rmtree(root);
    free(src);
    free(root);
    TEST_DONE();
}
