/* Opening archives, listing, info, and archive creation. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"
#include "util.h"
#include "zzip.h"

/* ====================================================================== */
/* opening / loading                                                      */
/* ====================================================================== */

static char *dir_of(const char *path) {
    const char *s = strrchr(path, '/');
#ifdef _WIN32
    const char *b = strrchr(path, '\\');
    if (b && (!s || b > s)) s = b;
#endif
    if (!s) return zz_strdup("");
    size_t n = (size_t)(s - path);
    if (n == 0) n = 1; /* "/" */
    char *d = (char *)malloc(n + 1);
    if (!d) return NULL;
    memcpy(d, path, n);
    d[n] = 0;
    return d;
}

int zz_archive_is_encrypted(const zz_archive *a) {
    return (a->hdr.flags & ZZ_FLAG_ENCRYPTED) != 0;
}
int zz_archive_is_private(const zz_archive *a) {
    return (a->hdr.flags & ZZ_FLAG_PRIVATE) != 0;
}

void zz_archive_close(zz_archive *a) {
    if (a->payload && a->payload_is_temp) fclose(a->payload);
    if (a->tmp_path) {
        zz_remove(a->tmp_path);
        free(a->tmp_path);
    }
    if (a->f) fclose(a->f);
    zz_manifest_free(&a->m);
    free(a->path);
    free(a->tmp_dir);
    memset(a, 0, sizeof *a);
}

void zz_archive_set_tmpdir(zz_archive *a, const char *dir) {
    free(a->tmp_dir);
    a->tmp_dir = dir ? zz_strdup(dir) : NULL;
}

int zz_archive_open(zz_archive *a, const char *path) {
    memset(a, 0, sizeof *a);
    a->path = zz_strdup(path);
    a->f = zz_fopen(path, "rb");
    if (!a->f) {
        int e = errno;
        zz_archive_close(a);
        return zz_fail(ZZ_E_IO, "cannot open '%s': %s", path, strerror(e));
    }
    if (zz_fseek(a->f, 0, SEEK_END) != 0) {
        zz_archive_close(a);
        return zz_fail(ZZ_E_IO, "cannot seek in '%s'", path);
    }
    int64_t sz = zz_ftell(a->f);
    if (sz < 0 || zz_fseek(a->f, 0, SEEK_SET) != 0) {
        zz_archive_close(a);
        return zz_fail(ZZ_E_IO, "cannot determine size of '%s'", path);
    }
    a->file_size = (uint64_t)sz;
    if (a->file_size < ZZ_HEADER_SIZE ||
        fread(a->hdr_raw, 1, ZZ_HEADER_SIZE, a->f) != ZZ_HEADER_SIZE) {
        zz_archive_close(a);
        return zz_fail(ZZ_E_FORMAT, "file is too small to be a zzip archive");
    }
    int rc = zz_header_decode(a->hdr_raw, &a->hdr);
    if (rc) {
        zz_archive_close(a);
        return rc;
    }
    uint64_t body = a->file_size - ZZ_HEADER_SIZE;
    if (a->hdr.meta_len > body || a->hdr.data_len > body - a->hdr.meta_len ||
        a->hdr.meta_len + a->hdr.data_len != body) {
        zz_archive_close(a);
        return zz_fail(ZZ_E_FORMAT, "archive is truncated or has trailing data");
    }
    return ZZ_OK;
}

static FILE *make_tmp(zz_archive *a, char **path) {
    FILE *f = NULL;
    if (a->tmp_dir) f = zz_tmp_create(a->tmp_dir, 1, path);
    if (!f) {
        char *d = dir_of(a->path);
        if (d) {
            f = zz_tmp_create(d, 1, path);
            free(d);
        }
    }
    if (!f) {
        const char *envs[] = {"TMPDIR", "TEMP", "TMP"};
        for (size_t i = 0; i < 3 && !f; i++) {
            const char *v = getenv(envs[i]);
            if (v && *v) f = zz_tmp_create(v, 1, path);
        }
    }
    if (!f) f = zz_tmp_create("", 1, path);
    return f;
}

int zz_archive_load(zz_archive *a, const char *password, int need_payload) {
    const zz_header *h = &a->hdr;
    int enc = (h->flags & ZZ_FLAG_ENCRYPTED) != 0;
    int priv = (h->flags & ZZ_FLAG_PRIVATE) != 0;
    uint8_t meta_hash[32];
    memset(meta_hash, 0, sizeof meta_hash);

    if (a->manifest_loaded && (!need_payload || a->payload)) return ZZ_OK;

    if (!priv) {
        uint8_t *meta = (uint8_t *)malloc((size_t)h->meta_len);
        if (!meta) return zz_fail(ZZ_E_RESOURCE, "out of memory");
        if (zz_fseek(a->f, ZZ_HEADER_SIZE, SEEK_SET) != 0 ||
            fread(meta, 1, (size_t)h->meta_len, a->f) != (size_t)h->meta_len) {
            free(meta);
            return zz_fail(ZZ_E_IO, "read error");
        }
        if (enc) {
            int rc = zz_sha256(meta, (size_t)h->meta_len, meta_hash);
            if (rc) {
                free(meta);
                return rc;
            }
        }
        if (!a->manifest_loaded) {
            int rc = zz_manifest_decode(meta, (size_t)h->meta_len, &a->m);
            if (rc) {
                free(meta);
                return rc;
            }
            if (!enc && a->m.payload_len != h->data_len) {
                free(meta);
                zz_manifest_free(&a->m);
                return zz_fail(ZZ_E_FORMAT, "metadata does not match the data area");
            }
            a->manifest_loaded = 1;
        }
        free(meta);
    }

    if (!enc) {
        a->payload = a->f;
        a->payload_is_temp = 0;
        a->payload_base = ZZ_HEADER_SIZE + h->meta_len;
        return ZZ_OK;
    }
    if (!need_payload && !priv) return ZZ_OK;

    if (!password || !*password)
        return zz_fail(ZZ_E_AUTH, "a password is required for this archive");

    uint8_t key[ZZ_KEY_SIZE];
    int rc = zz_kdf(password, strlen(password), h, key);
    if (rc) return rc;

    char *tpath = NULL;
    FILE *tmp = make_tmp(a, &tpath);
    if (!tmp) {
        memset(key, 0, sizeof key);
        return zz_fail(ZZ_E_IO, "cannot create a temporary file");
    }
    uint64_t plain_len = 0;
    if (zz_fseek(a->f, (int64_t)(ZZ_HEADER_SIZE + h->meta_len), SEEK_SET) != 0) {
        rc = zz_fail(ZZ_E_IO, "seek error");
    } else {
        rc = zz_decrypt_stream(a->f, h->data_len, tmp, key, a->hdr_raw,
                               meta_hash, h->nonce_prefix, &plain_len);
    }
    memset(key, 0, sizeof key);
    if (rc == ZZ_OK && fflush(tmp) != 0) rc = zz_fail(ZZ_E_IO, "write error");

    uint64_t base = 0;
    if (rc == ZZ_OK && priv) {
        uint8_t lb[8];
        if (plain_len < 8 || zz_fseek(tmp, 0, SEEK_SET) != 0 ||
            fread(lb, 1, 8, tmp) != 8) {
            rc = zz_fail(ZZ_E_FORMAT, "invalid private metadata");
        } else {
            uint64_t ml = zz_get64(lb);
            if (ml < 8 || ml > ZZ_MAX_MANIFEST_SIZE || ml > plain_len - 8) {
                rc = zz_fail(ZZ_E_FORMAT, "invalid private metadata length");
            } else {
                uint8_t *mb = (uint8_t *)malloc((size_t)ml);
                if (!mb) {
                    rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
                } else {
                    if (fread(mb, 1, (size_t)ml, tmp) != (size_t)ml) {
                        rc = zz_fail(ZZ_E_IO, "read error");
                    } else {
                        rc = zz_manifest_decode(mb, (size_t)ml, &a->m);
                        if (rc == ZZ_OK) {
                            a->manifest_loaded = 1;
                            base = 8 + ml;
                        }
                    }
                    free(mb);
                }
            }
        }
    }
    if (rc == ZZ_OK && plain_len - base != a->m.payload_len)
        rc = zz_fail(ZZ_E_FORMAT, "metadata does not match the data area");
    if (rc != ZZ_OK) {
        fclose(tmp);
        zz_remove(tpath);
        free(tpath);
        return rc;
    }
    a->payload = tmp;
    a->payload_is_temp = 1;
    a->payload_base = base;
    a->tmp_path = tpath;
    return ZZ_OK;
}

/* ====================================================================== */
/* list / info                                                            */
/* ====================================================================== */

static uint64_t stored_size_of(const zz_manifest *m, const zz_entry *e) {
    uint64_t s = 0;
    for (uint32_t k = 0; k < e->block_count; k++)
        s += m->blocks[e->first_block + k].stored_size;
    return s;
}

int zz_list(zz_archive *a, FILE *out, int verbose) {
    const zz_manifest *m = &a->m;
    uint64_t nfiles = 0, ndirs = 0, total = 0, packed = 0;
    if (verbose)
        fprintf(out, "%14s %14s  %-19s  %s\n", "Size", "Packed", "Modified (UTC)", "Name");
    else
        fprintf(out, "%14s  %-19s  %s\n", "Size", "Modified (UTC)", "Name");
    for (uint32_t i = 0; i < m->n_entries; i++) {
        const zz_entry *e = &m->entries[i];
        char tbuf[32];
        zz_format_time(e->mtime, tbuf);
        if (e->type == ZZ_ENTRY_DIR) {
            ndirs++;
            if (verbose)
                fprintf(out, "%14s %14s  %s  %s/\n", "<dir>", "", tbuf, e->path);
            else
                fprintf(out, "%14s  %s  %s/\n", "<dir>", tbuf, e->path);
        } else {
            uint64_t st = stored_size_of(m, e);
            nfiles++;
            total += e->size;
            packed += st;
            if (verbose)
                fprintf(out, "%14llu %14llu  %s  %s\n", (unsigned long long)e->size,
                        (unsigned long long)st, tbuf, e->path);
            else
                fprintf(out, "%14llu  %s  %s\n", (unsigned long long)e->size, tbuf,
                        e->path);
        }
    }
    fprintf(out, "%llu files, %llu directories, %llu bytes\n",
            (unsigned long long)nfiles, (unsigned long long)ndirs,
            (unsigned long long)total);
    (void)packed;
    return ZZ_OK;
}

int zz_info(zz_archive *a, FILE *out) {
    const zz_header *h = &a->hdr;
    int enc = zz_archive_is_encrypted(a);
    fprintf(out, "Format version : %u\n", h->version);
    fprintf(out, "Compression    : %s\n",
            h->comp_id == ZZ_COMP_LZ77 ? "zzip LZ77 (blocks up to 1 MiB)" : "none");
    fprintf(out, "Encryption     : %s\n", enc ? "AES-256-GCM" : "none");
    if (enc)
        fprintf(out, "KDF            : Argon2id (memory %u KiB, iterations %u, parallelism %u)\n",
                h->kdf_mem_kib, h->kdf_iters, h->kdf_par);
    else
        fprintf(out, "KDF            : none\n");
    fprintf(out, "Metadata       : %s\n", zz_archive_is_private(a) ? "private" : "public");
    fprintf(out, "Archive size   : %llu bytes\n", (unsigned long long)a->file_size);
    if (a->manifest_loaded) {
        uint64_t nf = 0, nd = 0, raw = 0, st = 0;
        for (uint32_t i = 0; i < a->m.n_entries; i++) {
            const zz_entry *e = &a->m.entries[i];
            if (e->type == ZZ_ENTRY_DIR) {
                nd++;
            } else {
                nf++;
                raw += e->size;
                st += stored_size_of(&a->m, e);
            }
        }
        fprintf(out, "Entries        : %llu files, %llu directories\n",
                (unsigned long long)nf, (unsigned long long)nd);
        fprintf(out, "Original size  : %llu bytes\n", (unsigned long long)raw);
        fprintf(out, "Stored size    : %llu bytes\n", (unsigned long long)st);
    }
    return ZZ_OK;
}

/* ====================================================================== */
/* create                                                                 */
/* ====================================================================== */

typedef struct {
    char *fs;
    char *name;
    uint8_t type;
    uint64_t size;
    int64_t mtime;
} item;

typedef struct {
    item *v;
    size_t n, cap;
} items;

static void items_free(items *it) {
    for (size_t i = 0; i < it->n; i++) {
        free(it->v[i].fs);
        free(it->v[i].name);
    }
    free(it->v);
    memset(it, 0, sizeof *it);
}

static int items_push(items *it, const char *fs, const char *name, uint8_t type,
                      uint64_t size, int64_t mtime) {
    if (it->n >= ZZ_MAX_ENTRIES) return zz_fail(ZZ_E_RESOURCE, "too many entries");
    if (!zz_path_valid(name, strlen(name)))
        return zz_fail(ZZ_E_GENERAL, "unsupported file name '%s'", fs);
    if (it->n == it->cap) {
        size_t nc = it->cap ? it->cap * 2 : 64;
        item *nv = (item *)realloc(it->v, nc * sizeof *nv);
        if (!nv) return zz_fail(ZZ_E_RESOURCE, "out of memory");
        it->v = nv;
        it->cap = nc;
    }
    item *x = &it->v[it->n];
    x->fs = zz_strdup(fs);
    x->name = zz_strdup(name);
    if (!x->fs || !x->name) {
        free(x->fs);
        free(x->name);
        return zz_fail(ZZ_E_RESOURCE, "out of memory");
    }
    x->type = type;
    x->size = size;
    x->mtime = mtime;
    it->n++;
    return ZZ_OK;
}

static const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
#ifdef _WIN32
    const char *b = strrchr(p, '\\');
    if (b && (!s || b > s)) s = b;
#endif
    return s ? s + 1 : p;
}

static int scan(const char *fs, const char *name, items *it, const char *out_abs,
                int quiet) {
    zz_stat_t st;
    if (zz_lstat(fs, &st) != ZZ_ST_OK)
        return zz_fail(ZZ_E_IO, "cannot access '%s'", fs);
    if (st.kind == ZZ_K_LINK || st.kind == ZZ_K_OTHER) {
        if (!quiet)
            fprintf(stderr, "zzip: skipping '%s' (symbolic link or special file)\n", fs);
        return ZZ_OK;
    }
    if (st.kind == ZZ_K_FILE) {
        if (out_abs) {
            char *ab = zz_abspath(fs);
            int same = ab && strcmp(ab, out_abs) == 0;
            free(ab);
            if (same) return ZZ_OK; /* never archive the archive itself */
        }
        return items_push(it, fs, name, ZZ_ENTRY_FILE, st.size, st.mtime);
    }
    int rc = ZZ_OK;
    if (name[0]) {
        rc = items_push(it, fs, name, ZZ_ENTRY_DIR, 0, st.mtime);
        if (rc) return rc;
    }
    char **names = NULL;
    size_t n = 0;
    if (zz_list_dir(fs, &names, &n) != 0)
        return zz_fail(ZZ_E_IO, "cannot read directory '%s'", fs);
    for (size_t i = 0; i < n && rc == ZZ_OK; i++) {
        char *cfs = zz_join(fs, names[i]);
        char *cn = name[0] ? zz_join(name, names[i]) : zz_strdup(names[i]);
        if (!cfs || !cn) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
        } else {
            rc = scan(cfs, cn, it, out_abs, quiet);
        }
        free(cfs);
        free(cn);
    }
    zz_free_names(names, n);
    return rc;
}

static int cmp_item_ptr(const void *a, const void *b) {
    return strcmp((*(const item *const *)a)->name, (*(const item *const *)b)->name);
}

typedef struct {
    zz_lz *lz;
    uint8_t *in;
    uint8_t *out;
    size_t in_len;
    size_t stored;
    int method;
    uint32_t crc;
    int level;
} job;

static void job_run(void *arg) {
    job *j = (job *)arg;
    j->crc = zz_crc32(0, j->in, j->in_len);
    size_t cap = j->in_len > 0 ? j->in_len - 1 : 0;
    size_t n = zz_lz_compress(j->lz, j->in, j->in_len, j->out, cap, j->level);
    if (n) {
        j->method = ZZ_COMP_LZ77;
        j->stored = n;
    } else {
        j->method = ZZ_COMP_NONE;
        j->stored = j->in_len;
    }
}

static int compress_file(const char *fs, uint64_t size, zz_block *blocks,
                         FILE *sink, uint64_t *poff, job *jobs, int nj,
                         uint64_t *stored_total) {
    FILE *f = zz_fopen(fs, "rb");
    if (!f) return zz_fail(ZZ_E_IO, "cannot open '%s': %s", fs, strerror(errno));
    uint64_t remaining = size;
    uint32_t bi = 0;
    int rc = ZZ_OK;
    zz_thread *th[64];
    while (remaining && rc == ZZ_OK) {
        int cnt = 0;
        for (; cnt < nj && remaining; cnt++) {
            size_t want = remaining > ZZ_BLOCK_SIZE ? ZZ_BLOCK_SIZE : (size_t)remaining;
            if (fread(jobs[cnt].in, 1, want, f) != want) {
                rc = zz_fail(ZZ_E_IO, "'%s' changed while reading", fs);
                break;
            }
            jobs[cnt].in_len = want;
            remaining -= want;
        }
        if (rc != ZZ_OK) break;
        for (int i = 1; i < cnt; i++) {
            th[i] = zz_thread_start(job_run, &jobs[i]);
            if (!th[i]) job_run(&jobs[i]);
        }
        job_run(&jobs[0]);
        for (int i = 1; i < cnt; i++) zz_thread_join(th[i]);
        for (int i = 0; i < cnt; i++) {
            job *j = &jobs[i];
            const uint8_t *data = j->method == ZZ_COMP_LZ77 ? j->out : j->in;
            if (fwrite(data, 1, j->stored, sink) != j->stored) {
                rc = zz_fail(ZZ_E_IO, "write error");
                break;
            }
            zz_block *b = &blocks[bi++];
            b->method = (uint8_t)j->method;
            b->raw_size = (uint32_t)j->in_len;
            b->stored_size = (uint32_t)j->stored;
            b->crc = j->crc;
            b->offset = *poff;
            *poff += j->stored;
            *stored_total += j->stored;
        }
    }
    if (rc == ZZ_OK) {
        uint8_t extra;
        if (fread(&extra, 1, 1, f) == 1)
            rc = zz_fail(ZZ_E_IO, "'%s' changed while reading", fs);
    }
    fclose(f);
    return rc;
}

static int write_zeros(FILE *f, uint64_t n) {
    static const uint8_t z[4096] = {0};
    while (n) {
        size_t k = n > sizeof z ? sizeof z : (size_t)n;
        if (fwrite(z, 1, k, f) != k) return -1;
        n -= k;
    }
    return 0;
}

int zz_create(const char *archive, const char *const *inputs, size_t n_inputs,
              const zz_create_opts *o) {
    int rc = ZZ_OK;
    items it;
    zz_manifest m;
    FILE *out = NULL, *ptmp = NULL;
    char *out_tmp = NULL, *p_tmp = NULL, *out_dir = NULL, *out_abs = NULL;
    uint8_t *mbuf = NULL;
    job *jobs = NULL;
    int nj = 0;
    uint8_t key[ZZ_KEY_SIZE];
    zz_enc *enc = NULL;
    memset(&it, 0, sizeof it);
    memset(&m, 0, sizeof m);
    memset(key, 0, sizeof key);

    int level = o->level ? o->level : 5;
    if (level < 1 || level > 9) return zz_fail(ZZ_E_USAGE, "level must be between 1 and 9");
    int encrypt = o->encrypt || o->private_meta;
    if (encrypt && (!o->password || !*o->password))
        return zz_fail(ZZ_E_USAGE, "a non-empty password is required for encryption");
    zz_crc32_init();

    zz_stat_t st;
    int sr = zz_lstat(archive, &st);
    if (sr == ZZ_ST_OK) {
        if (st.kind == ZZ_K_DIR)
            return zz_fail(ZZ_E_IO, "'%s' is a directory", archive);
        if (!o->force)
            return zz_fail(ZZ_E_EXISTS, "'%s' already exists (use --force to overwrite)", archive);
    } else if (sr == ZZ_ST_ERR) {
        return zz_fail(ZZ_E_IO, "cannot access '%s'", archive);
    }

    /* header parameters */
    zz_header h;
    memset(&h, 0, sizeof h);
    h.version = ZZ_FORMAT_VERSION;
    h.comp_id = ZZ_COMP_LZ77;
    if (encrypt) {
        h.flags = ZZ_FLAG_ENCRYPTED | (o->private_meta ? ZZ_FLAG_PRIVATE : 0);
        h.enc_id = ZZ_ENC_AES256GCM;
        h.kdf_id = ZZ_KDF_ARGON2ID;
        h.kdf_mem_kib = o->kdf_mem_kib ? o->kdf_mem_kib : ZZ_KDF_DEFAULT_MEM_KIB;
        h.kdf_iters = o->kdf_iters ? o->kdf_iters : ZZ_KDF_DEFAULT_ITERS;
        h.kdf_par = o->kdf_par ? o->kdf_par : ZZ_KDF_DEFAULT_PAR;
        if (h.kdf_par > ZZ_KDF_MAX_PAR || h.kdf_iters > ZZ_KDF_MAX_ITERS ||
            h.kdf_mem_kib > ZZ_KDF_MAX_MEM_KIB || h.kdf_mem_kib < 8u * h.kdf_par)
            return zz_fail(ZZ_E_USAGE, "KDF parameters are out of range");
        if (zz_random(h.salt, sizeof h.salt) != 0 ||
            zz_random(h.nonce_prefix, sizeof h.nonce_prefix) != 0)
            return zz_fail(ZZ_E_GENERAL, "cannot obtain random bytes");
    }

    out_abs = zz_abspath(archive);

    /* ---- scan inputs ---- */
    for (size_t i = 0; i < n_inputs && rc == ZZ_OK; i++) {
        char *p = zz_strdup(inputs[i]);
        if (!p) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            break;
        }
        size_t len = strlen(p);
        while (len > 1 && (p[len - 1] == '/'
#ifdef _WIN32
                           || p[len - 1] == '\\'
#endif
                           ))
            p[--len] = 0;
        const char *bn = base_name(p);
        if (len == 0 || strcmp(bn, "..") == 0 || bn[0] == 0) {
            rc = zz_fail(ZZ_E_USAGE, "cannot determine an archive name for '%s'", inputs[i]);
        } else if (strcmp(bn, ".") == 0) {
            rc = scan(p, "", &it, out_abs, o->quiet);
        } else {
            rc = scan(p, bn, &it, out_abs, o->quiet);
        }
        free(p);
    }
    if (rc) goto done;

    /* duplicate names */
    if (it.n > 1) {
        const item **idx = (const item **)malloc(it.n * sizeof *idx);
        if (!idx) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            goto done;
        }
        for (size_t i = 0; i < it.n; i++) idx[i] = &it.v[i];
        qsort(idx, it.n, sizeof *idx, cmp_item_ptr);
        for (size_t i = 1; i < it.n; i++) {
            if (strcmp(idx[i - 1]->name, idx[i]->name) == 0) {
                rc = zz_fail(ZZ_E_USAGE, "duplicate entry name '%s'", idx[i]->name);
                break;
            }
        }
        free(idx);
        if (rc) goto done;
    }

    /* ---- build the manifest skeleton ---- */
    uint64_t total_blocks = 0;
    for (size_t i = 0; i < it.n; i++) {
        if (it.v[i].type == ZZ_ENTRY_FILE)
            total_blocks += (it.v[i].size + ZZ_BLOCK_SIZE - 1) / ZZ_BLOCK_SIZE;
    }
    if (total_blocks > ZZ_MAX_MANIFEST_SIZE / ZZ_BLOCK_RECORD_SIZE) {
        rc = zz_fail(ZZ_E_RESOURCE, "too much data for a single archive");
        goto done;
    }
    m.n_entries = (uint32_t)it.n;
    m.entries = (zz_entry *)calloc(it.n ? it.n : 1, sizeof(zz_entry));
    m.blocks = (zz_block *)calloc(total_blocks ? (size_t)total_blocks : 1, sizeof(zz_block));
    if (!m.entries || !m.blocks) {
        rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
        goto done;
    }
    m.n_blocks = total_blocks;
    {
        uint64_t nb = 0;
        for (size_t i = 0; i < it.n; i++) {
            zz_entry *e = &m.entries[i];
            e->type = it.v[i].type;
            e->path = it.v[i].name; /* borrowed; detached before freeing */
            e->size = it.v[i].size;
            e->mtime = it.v[i].mtime;
            e->first_block = nb;
            e->block_count = e->type == ZZ_ENTRY_FILE
                                 ? (uint32_t)((e->size + ZZ_BLOCK_SIZE - 1) / ZZ_BLOCK_SIZE)
                                 : 0;
            nb += e->block_count;
        }
    }
    uint64_t mlen = zz_manifest_size(&m);
    if (mlen > ZZ_MAX_MANIFEST_SIZE) {
        rc = zz_fail(ZZ_E_RESOURCE, "metadata is too large");
        goto done;
    }

    /* ---- outputs ---- */
    out_dir = dir_of(archive);
    if (!out_dir) {
        rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
        goto done;
    }
    out = zz_tmp_create(out_dir, 0, &out_tmp);
    if (!out) {
        rc = zz_fail(ZZ_E_IO, "cannot create output file in '%s'", out_dir[0] ? out_dir : ".");
        goto done;
    }
    FILE *sink = out;
    if (encrypt) {
        rc = zz_kdf(o->password, strlen(o->password), &h, key);
        if (rc) goto done;
        ptmp = zz_tmp_create(out_dir, 1, &p_tmp);
        if (!ptmp) {
            rc = zz_fail(ZZ_E_IO, "cannot create a temporary file");
            goto done;
        }
        sink = ptmp;
    } else {
        if (write_zeros(out, ZZ_HEADER_SIZE + mlen) != 0) {
            rc = zz_fail(ZZ_E_IO, "write error");
            goto done;
        }
    }

    /* ---- compress ---- */
    nj = o->threads > 0 ? o->threads : zz_cpu_count();
    if (nj > 64) nj = 64;
    if (nj < 1) nj = 1;
    jobs = (job *)calloc((size_t)nj, sizeof(job));
    if (!jobs) {
        rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
        goto done;
    }
    for (int i = 0; i < nj; i++) {
        jobs[i].lz = zz_lz_new();
        jobs[i].in = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
        jobs[i].out = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
        jobs[i].level = level;
        if (!jobs[i].lz || !jobs[i].in || !jobs[i].out) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            goto done;
        }
    }
    uint64_t poff = 0, raw_total = 0, nfiles = 0, ndirs = 0;
    for (size_t i = 0; i < it.n && rc == ZZ_OK; i++) {
        zz_entry *e = &m.entries[i];
        if (e->type == ZZ_ENTRY_DIR) {
            ndirs++;
            if (o->verbose && !o->quiet) printf("adding: %s/\n", e->path);
            continue;
        }
        uint64_t stored = 0;
        rc = compress_file(it.v[i].fs, e->size, &m.blocks[e->first_block], sink,
                           &poff, jobs, nj, &stored);
        if (rc) break;
        nfiles++;
        raw_total += e->size;
        if (o->verbose && !o->quiet)
            printf("adding: %s (%llu -> %llu bytes)\n", e->path,
                   (unsigned long long)e->size, (unsigned long long)stored);
    }
    if (rc) goto done;
    m.payload_len = poff;

    /* ---- finalize ---- */
    mbuf = (uint8_t *)malloc((size_t)mlen);
    if (!mbuf) {
        rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
        goto done;
    }
    zz_manifest_encode(&m, mbuf);
    int priv = o->private_meta != 0;
    h.meta_len = priv ? 0 : mlen;
    uint64_t plain_len = priv ? 8 + mlen + poff : poff;
    h.data_len = encrypt ? zz_enc_stream_len(plain_len) : poff;
    uint8_t hdr[ZZ_HEADER_SIZE];
    zz_header_encode(&h, hdr);

    if (!encrypt) {
        if (zz_fseek(out, 0, SEEK_SET) != 0 ||
            fwrite(hdr, 1, ZZ_HEADER_SIZE, out) != ZZ_HEADER_SIZE ||
            fwrite(mbuf, 1, (size_t)mlen, out) != (size_t)mlen) {
            rc = zz_fail(ZZ_E_IO, "write error");
            goto done;
        }
    } else {
        uint8_t meta_hash[32];
        memset(meta_hash, 0, sizeof meta_hash);
        if (!priv) {
            rc = zz_sha256(mbuf, (size_t)mlen, meta_hash);
            if (rc) goto done;
        }
        if (fwrite(hdr, 1, ZZ_HEADER_SIZE, out) != ZZ_HEADER_SIZE ||
            (!priv && fwrite(mbuf, 1, (size_t)mlen, out) != (size_t)mlen)) {
            rc = zz_fail(ZZ_E_IO, "write error");
            goto done;
        }
        rc = zz_enc_begin(&enc, out, key, hdr, meta_hash, h.nonce_prefix);
        if (rc) goto done;
        if (priv) {
            uint8_t lb[8];
            zz_put64(lb, mlen);
            rc = zz_enc_write(enc, lb, 8);
            if (rc == ZZ_OK) rc = zz_enc_write(enc, mbuf, (size_t)mlen);
            if (rc) goto done;
        }
        if (fflush(ptmp) != 0 || zz_fseek(ptmp, 0, SEEK_SET) != 0) {
            rc = zz_fail(ZZ_E_IO, "seek error");
            goto done;
        }
        uint64_t left = poff;
        while (left) {
            size_t k = left > ZZ_BLOCK_SIZE ? ZZ_BLOCK_SIZE : (size_t)left;
            if (fread(jobs[0].in, 1, k, ptmp) != k) {
                rc = zz_fail(ZZ_E_IO, "read error");
                goto done;
            }
            rc = zz_enc_write(enc, jobs[0].in, k);
            if (rc) goto done;
            left -= k;
        }
        rc = zz_enc_finish(enc);
        enc = NULL;
        if (rc) goto done;
    }
    if (fflush(out) != 0 || ferror(out)) {
        rc = zz_fail(ZZ_E_IO, "write error");
        goto done;
    }
    int64_t fsz = zz_ftell(out);
    if (fclose(out) != 0) {
        out = NULL;
        rc = zz_fail(ZZ_E_IO, "write error");
        goto done;
    }
    out = NULL;
    if (!o->force) {
        zz_stat_t s2;
        if (zz_lstat(archive, &s2) == ZZ_ST_OK) {
            rc = zz_fail(ZZ_E_EXISTS, "'%s' already exists (use --force to overwrite)", archive);
            goto done;
        }
    }
    if (zz_rename_replace(out_tmp, archive) != 0) {
        rc = zz_fail(ZZ_E_IO, "cannot write '%s': %s", archive, strerror(errno));
        goto done;
    }
    free(out_tmp);
    out_tmp = NULL;
    if (!o->quiet) {
        double ratio = raw_total ? 100.0 * (double)fsz / (double)raw_total : 100.0;
        printf("Created %s: %llu files, %llu directories, %llu -> %lld bytes (%.1f%%)\n",
               archive, (unsigned long long)nfiles, (unsigned long long)ndirs,
               (unsigned long long)raw_total, (long long)fsz, ratio);
    }

done:
    if (enc) zz_enc_abort(enc);
    memset(key, 0, sizeof key);
    if (out) fclose(out);
    if (out_tmp) {
        zz_remove(out_tmp);
        free(out_tmp);
    }
    if (ptmp) fclose(ptmp);
    if (p_tmp) {
        zz_remove(p_tmp);
        free(p_tmp);
    }
    if (jobs) {
        for (int i = 0; i < nj; i++) {
            zz_lz_free(jobs[i].lz);
            free(jobs[i].in);
            free(jobs[i].out);
        }
        free(jobs);
    }
    free(mbuf);
    if (m.entries)
        for (uint32_t i = 0; i < m.n_entries; i++) m.entries[i].path = NULL;
    zz_manifest_free(&m);
    items_free(&it);
    free(out_dir);
    free(out_abs);
    return rc;
}
