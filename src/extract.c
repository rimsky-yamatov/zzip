/* Extraction and integrity testing. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"
#include "util.h"
#include "zzip.h"

/* Reads one block, decompresses it and verifies its CRC-32. */
static int read_block(zz_archive *a, const zz_block *b, uint8_t *sbuf,
                      uint8_t *rbuf) {
    if (!a->payload) return zz_fail(ZZ_E_GENERAL, "payload is not available");
    if (zz_fseek(a->payload, (int64_t)(a->payload_base + b->offset), SEEK_SET) != 0)
        return zz_fail(ZZ_E_IO, "seek error");
    if (b->method == ZZ_COMP_NONE) {
        if (fread(rbuf, 1, b->raw_size, a->payload) != b->raw_size)
            return zz_fail(ZZ_E_FORMAT, "unexpected end of data");
    } else {
        if (fread(sbuf, 1, b->stored_size, a->payload) != b->stored_size)
            return zz_fail(ZZ_E_FORMAT, "unexpected end of data");
        int rc = zz_lz_decompress(sbuf, b->stored_size, rbuf, b->raw_size);
        if (rc) return rc;
    }
    if (zz_crc32(0, rbuf, b->raw_size) != b->crc)
        return zz_fail(ZZ_E_FORMAT, "CRC-32 mismatch (the archive is corrupted)");
    return ZZ_OK;
}

int zz_test(zz_archive *a, int verbose, FILE *log) {
    int rc = ZZ_OK;
    uint8_t *sbuf = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
    uint8_t *rbuf = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
    if (!sbuf || !rbuf) {
        free(sbuf);
        free(rbuf);
        return zz_fail(ZZ_E_RESOURCE, "out of memory");
    }
    zz_crc32_init();
    for (uint32_t i = 0; i < a->m.n_entries && rc == ZZ_OK; i++) {
        const zz_entry *e = &a->m.entries[i];
        if (e->type != ZZ_ENTRY_FILE) continue;
        for (uint32_t k = 0; k < e->block_count && rc == ZZ_OK; k++)
            rc = read_block(a, &a->m.blocks[e->first_block + k], sbuf, rbuf);
        if (rc) {
            char msg[400];
            snprintf(msg, sizeof msg, "%s: %s", e->path, zz_last_error());
            zz_fail(rc, "%s", msg);
        } else if (verbose && log) {
            fprintf(log, "testing: %s OK\n", e->path);
        }
    }
    free(sbuf);
    free(rbuf);
    return rc;
}

/* ---- extraction ---- */

typedef struct {
    char *tmp;
    char *final;
    int64_t mtime;
} pending;

typedef struct {
    char *path;
    int64_t mtime;
} dirrec;

typedef struct {
    pending *pend;
    size_t n_pend, cap_pend;
    dirrec *dirs;
    size_t n_dirs, cap_dirs;
    char **created;
    size_t n_created, cap_created;
} state;

static int grow(void **v, size_t *cap, size_t n, size_t elt) {
    if (n < *cap) return 0;
    size_t nc = *cap ? *cap * 2 : 64;
    void *nv = realloc(*v, nc * elt);
    if (!nv) return -1;
    *v = nv;
    *cap = nc;
    return 0;
}

static int record_created(state *s, const char *path) {
    if (grow((void **)&s->created, &s->cap_created, s->n_created, sizeof(char *)))
        return -1;
    s->created[s->n_created] = zz_strdup(path);
    if (!s->created[s->n_created]) return -1;
    s->n_created++;
    return 0;
}

static char *parent_of(const char *path) {
    const char *s = strrchr(path, '/');
    if (!s) return zz_strdup("");
    size_t n = (size_t)(s - path);
    if (n == 0) n = 1;
    char *d = (char *)malloc(n + 1);
    if (d) {
        memcpy(d, path, n);
        d[n] = 0;
    }
    return d;
}

static int mkdirs(state *s, const char *p) {
    zz_stat_t st;
    int r = zz_lstat(p, &st);
    if (r == ZZ_ST_OK) {
        if (st.kind == ZZ_K_DIR || st.kind == ZZ_K_LINK) return ZZ_OK;
        return zz_fail(ZZ_E_EXISTS, "'%s' exists and is not a directory", p);
    }
    if (r == ZZ_ST_ERR) return zz_fail(ZZ_E_IO, "cannot access '%s'", p);
    char *par = parent_of(p);
    if (!par) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    int rc = ZZ_OK;
    if (par[0] && strcmp(par, p) != 0) rc = mkdirs(s, par);
    free(par);
    if (rc) return rc;
    if (zz_mkdir(p) != 0 && errno != EEXIST)
        return zz_fail(ZZ_E_IO, "cannot create directory '%s': %s", p, strerror(errno));
    if (record_created(s, p)) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    return ZZ_OK;
}

/* A directory below the output root: never follow symbolic links. */
static int ensure_dir(state *s, const char *p) {
    zz_stat_t st;
    int r = zz_lstat(p, &st);
    if (r == ZZ_ST_OK) {
        if (st.kind == ZZ_K_DIR) return ZZ_OK;
        if (st.kind == ZZ_K_LINK)
            return zz_fail(ZZ_E_FORMAT, "refusing to extract through symbolic link '%s'", p);
        return zz_fail(ZZ_E_EXISTS, "'%s' exists and is not a directory", p);
    }
    if (r == ZZ_ST_ERR) return zz_fail(ZZ_E_IO, "cannot access '%s'", p);
    if (zz_mkdir(p) != 0)
        return zz_fail(ZZ_E_IO, "cannot create directory '%s': %s", p, strerror(errno));
    if (record_created(s, p)) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    return ZZ_OK;
}

static int ensure_parents(state *s, const char *root, const char *rel) {
    for (const char *c = rel; (c = strchr(c, '/')) != NULL; c++) {
        size_t n = (size_t)(c - rel);
        char *sub = (char *)malloc(n + 1);
        if (!sub) return zz_fail(ZZ_E_RESOURCE, "out of memory");
        memcpy(sub, rel, n);
        sub[n] = 0;
        char *full = zz_join(root, sub);
        free(sub);
        if (!full) return zz_fail(ZZ_E_RESOURCE, "out of memory");
        int rc = ensure_dir(s, full);
        free(full);
        if (rc) return rc;
    }
    return ZZ_OK;
}

static void state_cleanup(state *s, int rollback_dirs) {
    for (size_t i = 0; i < s->n_pend; i++) {
        if (s->pend[i].tmp) {
            zz_remove(s->pend[i].tmp);
            free(s->pend[i].tmp);
        }
        free(s->pend[i].final);
    }
    free(s->pend);
    for (size_t i = 0; i < s->n_dirs; i++) free(s->dirs[i].path);
    free(s->dirs);
    for (size_t i = s->n_created; i-- > 0;) {
        if (rollback_dirs) zz_rmdir(s->created[i]);
        free(s->created[i]);
    }
    free(s->created);
    memset(s, 0, sizeof *s);
}

int zz_extract(zz_archive *a, const zz_extract_opts *o) {
    const zz_manifest *m = &a->m;
    const char *root = (o->out_dir && *o->out_dir) ? o->out_dir : ".";
    state s;
    memset(&s, 0, sizeof s);
    int rc = ZZ_OK;
    uint8_t *sbuf = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
    uint8_t *rbuf = (uint8_t *)malloc(ZZ_BLOCK_SIZE);
    uint64_t nfiles = 0, ndirs = 0, nbytes = 0;
    int promoted = 0;
    if (!sbuf || !rbuf) {
        free(sbuf);
        free(rbuf);
        return zz_fail(ZZ_E_RESOURCE, "out of memory");
    }
    zz_crc32_init();

    /* Phase 0: refuse to overwrite anything before touching the disk. */
    for (uint32_t i = 0; i < m->n_entries && rc == ZZ_OK; i++) {
        const zz_entry *e = &m->entries[i];
        char *full = zz_join(root, e->path);
        if (!full) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            break;
        }
        zz_stat_t st;
        int r = zz_lstat(full, &st);
        if (r == ZZ_ST_OK) {
            if (e->type == ZZ_ENTRY_DIR) {
                if (st.kind != ZZ_K_DIR)
                    rc = zz_fail(ZZ_E_EXISTS, "'%s' exists and is not a directory", full);
            } else if (st.kind == ZZ_K_DIR) {
                rc = zz_fail(ZZ_E_EXISTS, "'%s' is an existing directory", full);
            } else if (!o->force) {
                rc = zz_fail(ZZ_E_EXISTS, "'%s' already exists (use --force to overwrite)", full);
            }
        } else if (r == ZZ_ST_ERR) {
            rc = zz_fail(ZZ_E_IO, "cannot access '%s'", full);
        }
        free(full);
    }
    if (rc) goto fail;

    rc = mkdirs(&s, root);
    if (rc) goto fail;

    /* Phase 1: write every file to a temporary name. */
    for (uint32_t i = 0; i < m->n_entries && rc == ZZ_OK; i++) {
        const zz_entry *e = &m->entries[i];
        char *full = zz_join(root, e->path);
        if (!full) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            break;
        }
        rc = ensure_parents(&s, root, e->path);
        if (rc) {
            free(full);
            break;
        }
        if (e->type == ZZ_ENTRY_DIR) {
            rc = ensure_dir(&s, full);
            if (rc == ZZ_OK) {
                if (grow((void **)&s.dirs, &s.cap_dirs, s.n_dirs, sizeof(dirrec))) {
                    rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
                } else {
                    s.dirs[s.n_dirs].path = full;
                    s.dirs[s.n_dirs].mtime = e->mtime;
                    s.n_dirs++;
                    full = NULL;
                    ndirs++;
                    if (o->verbose && !o->quiet) printf("creating: %s/\n", e->path);
                }
            }
            free(full);
            continue;
        }
        char *par = parent_of(full);
        char *tmp = NULL;
        FILE *f = par ? zz_tmp_create(par, 0, &tmp) : NULL;
        free(par);
        if (!f) {
            free(full);
            rc = zz_fail(ZZ_E_IO, "cannot create a file for '%s'", e->path);
            break;
        }
        if (grow((void **)&s.pend, &s.cap_pend, s.n_pend, sizeof(pending))) {
            fclose(f);
            zz_remove(tmp);
            free(tmp);
            free(full);
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            break;
        }
        s.pend[s.n_pend].tmp = tmp;
        s.pend[s.n_pend].final = full;
        s.pend[s.n_pend].mtime = e->mtime;
        s.n_pend++;
        for (uint32_t k = 0; k < e->block_count && rc == ZZ_OK; k++) {
            const zz_block *b = &m->blocks[e->first_block + k];
            rc = read_block(a, b, sbuf, rbuf);
            if (rc) {
                char msg[400];
                snprintf(msg, sizeof msg, "%s: %s", e->path, zz_last_error());
                zz_fail(rc, "%s", msg);
                break;
            }
            if (fwrite(rbuf, 1, b->raw_size, f) != b->raw_size)
                rc = zz_fail(ZZ_E_IO, "write error while extracting '%s'", e->path);
        }
        if (fclose(f) != 0 && rc == ZZ_OK)
            rc = zz_fail(ZZ_E_IO, "write error while extracting '%s'", e->path);
        if (rc == ZZ_OK) {
            nfiles++;
            nbytes += e->size;
            if (o->verbose && !o->quiet) printf("extracting: %s\n", e->path);
        }
    }
    if (rc) goto fail;

    /* Phase 2: move everything into place. */
    promoted = 1;
    for (size_t i = 0; i < s.n_pend && rc == ZZ_OK; i++) {
        pending *p = &s.pend[i];
        zz_stat_t st;
        int r = zz_lstat(p->final, &st);
        if (r == ZZ_ST_OK) {
            if (st.kind == ZZ_K_DIR)
                rc = zz_fail(ZZ_E_EXISTS, "'%s' is an existing directory", p->final);
            else if (!o->force)
                rc = zz_fail(ZZ_E_EXISTS, "'%s' already exists (use --force to overwrite)", p->final);
        }
        if (rc) break;
        zz_set_mtime(p->tmp, p->mtime);
        if (zz_rename_replace(p->tmp, p->final) != 0) {
            rc = zz_fail(ZZ_E_IO, "cannot write '%s': %s", p->final, strerror(errno));
            break;
        }
        free(p->tmp);
        p->tmp = NULL;
    }
    if (rc) goto fail;
    for (size_t i = s.n_dirs; i-- > 0;) zz_set_mtime(s.dirs[i].path, s.dirs[i].mtime);

    if (!o->quiet)
        printf("Extracted %llu files, %llu directories (%llu bytes)\n",
               (unsigned long long)nfiles, (unsigned long long)ndirs,
               (unsigned long long)nbytes);
    state_cleanup(&s, 0);
    free(sbuf);
    free(rbuf);
    return ZZ_OK;

fail:
    state_cleanup(&s, !promoted);
    free(sbuf);
    free(rbuf);
    return rc;
}
