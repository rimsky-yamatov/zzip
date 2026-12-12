/* Manifest serialization and path validation. */
#include <stdlib.h>
#include <string.h>

#include "util.h"
#include "zzip.h"

/* ---- paths ---- */

static int utf8_valid(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c < 0x80) {
            i++;
        } else if (c >= 0xC2 && c <= 0xDF) {
            if (i + 1 >= n || (s[i + 1] & 0xC0) != 0x80) return 0;
            i += 2;
        } else if (c >= 0xE0 && c <= 0xEF) {
            if (i + 2 >= n || (s[i + 1] & 0xC0) != 0x80 ||
                (s[i + 2] & 0xC0) != 0x80)
                return 0;
            if (c == 0xE0 && s[i + 1] < 0xA0) return 0;
            if (c == 0xED && s[i + 1] > 0x9F) return 0;
            i += 3;
        } else if (c >= 0xF0 && c <= 0xF4) {
            if (i + 3 >= n || (s[i + 1] & 0xC0) != 0x80 ||
                (s[i + 2] & 0xC0) != 0x80 || (s[i + 3] & 0xC0) != 0x80)
                return 0;
            if (c == 0xF0 && s[i + 1] < 0x90) return 0;
            if (c == 0xF4 && s[i + 1] > 0x8F) return 0;
            i += 4;
        } else {
            return 0;
        }
    }
    return 1;
}

int zz_path_valid(const char *p, size_t len) {
    if (len == 0 || len > ZZ_MAX_PATH_LEN) return 0;
    if (memchr(p, 0, len)) return 0;
    if (p[0] == '/' || p[len - 1] == '/') return 0;
    if (!utf8_valid((const uint8_t *)p, len)) return 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || p[i] == '/') {
            size_t cl = i - start;
            const char *c = p + start;
            if (cl == 0) return 0;
            if (cl == 1 && c[0] == '.') return 0;
            if (cl == 2 && c[0] == '.' && c[1] == '.') return 0;
            /* drive-letter style first component ("C:", "C:foo") */
            if (start == 0 && cl >= 2 && c[1] == ':' &&
                ((c[0] >= 'a' && c[0] <= 'z') || (c[0] >= 'A' && c[0] <= 'Z')))
                return 0;
#ifdef _WIN32
            if (c[cl - 1] == ' ' || c[cl - 1] == '.') return 0;
#endif
            for (size_t k = 0; k < cl; k++) {
                unsigned char ch = (unsigned char)c[k];
                if (ch < 0x20 || ch == 0x7F || ch == '\\') return 0;
#ifdef _WIN32
                if (ch == ':' || ch == '<' || ch == '>' || ch == '"' ||
                    ch == '|' || ch == '?' || ch == '*')
                    return 0;
#endif
            }
            start = i + 1;
        }
    }
    return 1;
}

/* ---- manifest ---- */

#define ENTRY_FIXED (1 + 1 + 2 + 8 + 8 + 4)

uint64_t zz_manifest_size(const zz_manifest *m) {
    uint64_t n = 4 + 4;
    for (uint32_t i = 0; i < m->n_entries; i++) {
        const zz_entry *e = &m->entries[i];
        n += ENTRY_FIXED + strlen(e->path) +
             (uint64_t)e->block_count * ZZ_BLOCK_RECORD_SIZE;
    }
    return n;
}

void zz_manifest_encode(const zz_manifest *m, uint8_t *out) {
    uint8_t *p = out;
    zz_put32(p, m->n_entries);
    p += 4;
    for (uint32_t i = 0; i < m->n_entries; i++) {
        const zz_entry *e = &m->entries[i];
        size_t pl = strlen(e->path);
        p[0] = e->type;
        p[1] = 0;
        zz_put16(p + 2, (uint16_t)pl);
        p += 4;
        memcpy(p, e->path, pl);
        p += pl;
        zz_put64(p, e->size);
        zz_put64(p + 8, (uint64_t)e->mtime);
        zz_put32(p + 16, e->block_count);
        p += 20;
        for (uint32_t k = 0; k < e->block_count; k++) {
            const zz_block *b = &m->blocks[e->first_block + k];
            p[0] = b->method;
            zz_put32(p + 1, b->raw_size);
            zz_put32(p + 5, b->stored_size);
            zz_put32(p + 9, b->crc);
            zz_put64(p + 13, b->offset);
            p += ZZ_BLOCK_RECORD_SIZE;
        }
    }
    zz_put32(p, zz_crc32(0, out, (size_t)(p - out)));
}

void zz_manifest_free(zz_manifest *m) {
    if (m->entries) {
        for (uint32_t i = 0; i < m->n_entries; i++) free(m->entries[i].path);
    }
    free(m->entries);
    free(m->blocks);
    memset(m, 0, sizeof *m);
}

static int cmp_entry_ptr(const void *a, const void *b) {
    const zz_entry *x = *(const zz_entry *const *)a;
    const zz_entry *y = *(const zz_entry *const *)b;
    return strcmp(x->path, y->path);
}

int zz_manifest_decode(const uint8_t *buf, size_t len, zz_manifest *m) {
    memset(m, 0, sizeof *m);
    int rc = ZZ_E_FORMAT;
    if (len < 8) return zz_fail(ZZ_E_FORMAT, "metadata is too short");
    if (zz_get32(buf + len - 4) != zz_crc32(0, buf, len - 4))
        return zz_fail(ZZ_E_FORMAT, "metadata checksum mismatch");
    size_t end = len - 4, pos = 0;
    uint32_t n = zz_get32(buf);
    pos = 4;
    if (n > ZZ_MAX_ENTRIES || (uint64_t)n * (ENTRY_FIXED + 1) > end - pos)
        return zz_fail(ZZ_E_FORMAT, "invalid entry count");
    m->entries = (zz_entry *)calloc(n ? n : 1, sizeof(zz_entry));
    if (!m->entries) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    uint64_t cap_blocks = 0;
    uint64_t offset = 0;

    for (uint32_t i = 0; i < n; i++) {
        zz_entry *e = &m->entries[i];
        m->n_entries = i + 1; /* so zz_manifest_free releases partial state */
        if (end - pos < ENTRY_FIXED) {
            zz_fail(ZZ_E_FORMAT, "truncated entry");
            goto bad;
        }
        e->type = buf[pos];
        size_t pl = zz_get16(buf + pos + 2);
        if (buf[pos + 1] != 0 || (e->type != ZZ_ENTRY_FILE && e->type != ZZ_ENTRY_DIR)) {
            zz_fail(ZZ_E_FORMAT, "invalid entry type");
            goto bad;
        }
        pos += 4;
        if (pl == 0 || pl > ZZ_MAX_PATH_LEN || end - pos < pl + 20) {
            zz_fail(ZZ_E_FORMAT, "invalid path length");
            goto bad;
        }
        if (!zz_path_valid((const char *)buf + pos, pl)) {
            zz_fail(ZZ_E_FORMAT, "unsafe or invalid path in archive");
            goto bad;
        }
        e->path = (char *)malloc(pl + 1);
        if (!e->path) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            goto bad_rc;
        }
        memcpy(e->path, buf + pos, pl);
        e->path[pl] = 0;
        pos += pl;
        e->size = zz_get64(buf + pos);
        e->mtime = (int64_t)zz_get64(buf + pos + 8);
        e->block_count = zz_get32(buf + pos + 16);
        pos += 20;

        uint64_t expect_blocks =
            e->type == ZZ_ENTRY_DIR ? 0 : (e->size + ZZ_BLOCK_SIZE - 1) / ZZ_BLOCK_SIZE;
        if (e->type == ZZ_ENTRY_DIR && e->size != 0) {
            zz_fail(ZZ_E_FORMAT, "directory with non-zero size");
            goto bad;
        }
        if (e->block_count != expect_blocks ||
            (uint64_t)e->block_count > (end - pos) / ZZ_BLOCK_RECORD_SIZE) {
            zz_fail(ZZ_E_FORMAT, "block count does not match file size");
            goto bad;
        }
        if (m->n_blocks + e->block_count > cap_blocks) {
            uint64_t nc = cap_blocks ? cap_blocks : 64;
            while (nc < m->n_blocks + e->block_count) nc *= 2;
            if (nc > (uint64_t)SIZE_MAX / sizeof(zz_block)) {
                rc = zz_fail(ZZ_E_RESOURCE, "too many blocks");
                goto bad_rc;
            }
            zz_block *nb = (zz_block *)realloc(m->blocks, (size_t)nc * sizeof(zz_block));
            if (!nb) {
                rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
                goto bad_rc;
            }
            m->blocks = nb;
            cap_blocks = nc;
        }
        e->first_block = m->n_blocks;
        uint64_t total = 0;
        for (uint32_t k = 0; k < e->block_count; k++) {
            const uint8_t *r = buf + pos;
            zz_block *b = &m->blocks[m->n_blocks++];
            b->method = r[0];
            b->raw_size = zz_get32(r + 1);
            b->stored_size = zz_get32(r + 5);
            b->crc = zz_get32(r + 9);
            b->offset = zz_get64(r + 13);
            pos += ZZ_BLOCK_RECORD_SIZE;
            uint64_t want = (k + 1 < e->block_count)
                                ? ZZ_BLOCK_SIZE
                                : e->size - (uint64_t)k * ZZ_BLOCK_SIZE;
            if (b->raw_size != want || b->raw_size == 0 ||
                b->raw_size > ZZ_BLOCK_SIZE) {
                zz_fail(ZZ_E_FORMAT, "invalid block size");
                goto bad;
            }
            if (b->method == ZZ_COMP_NONE) {
                if (b->stored_size != b->raw_size) {
                    zz_fail(ZZ_E_FORMAT, "invalid stored block size");
                    goto bad;
                }
            } else if (b->method == ZZ_COMP_LZ77) {
                if (b->stored_size == 0 || b->stored_size >= b->raw_size) {
                    zz_fail(ZZ_E_FORMAT, "invalid compressed block size");
                    goto bad;
                }
            } else {
                zz_fail(ZZ_E_FORMAT, "unknown block method %u", b->method);
                goto bad;
            }
            if (b->offset != offset) {
                zz_fail(ZZ_E_FORMAT, "blocks are not contiguous");
                goto bad;
            }
            offset += b->stored_size;
            total += b->raw_size;
        }
        if (total != e->size) {
            zz_fail(ZZ_E_FORMAT, "block sizes do not add up to the file size");
            goto bad;
        }
    }
    if (pos != end) {
        zz_fail(ZZ_E_FORMAT, "trailing bytes in metadata");
        goto bad;
    }
    m->payload_len = offset;

    /* duplicate path detection */
    if (n > 1) {
        const zz_entry **idx = (const zz_entry **)malloc((size_t)n * sizeof *idx);
        if (!idx) {
            rc = zz_fail(ZZ_E_RESOURCE, "out of memory");
            goto bad_rc;
        }
        for (uint32_t i = 0; i < n; i++) idx[i] = &m->entries[i];
        qsort(idx, n, sizeof *idx, cmp_entry_ptr);
        for (uint32_t i = 1; i < n; i++) {
            if (strcmp(idx[i - 1]->path, idx[i]->path) == 0) {
                free(idx);
                zz_fail(ZZ_E_FORMAT, "duplicate path in archive");
                goto bad;
            }
        }
        free(idx);
    }
    return ZZ_OK;

bad:
    rc = ZZ_E_FORMAT;
bad_rc:
    zz_manifest_free(m);
    return rc;
}
