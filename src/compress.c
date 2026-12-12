/*
 * zzip LZ77 block compressor.
 *
 * Token stream (see docs/FORMAT.md):
 *   literal: 0x00, u16 length (1..65535), bytes
 *   match:   0x01, u16 distance (1..65535), u16 length (4..65535)
 */
#include <stdlib.h>
#include <string.h>

#include "util.h"
#include "zzip.h"

#define HASH_BITS 16
#define HASH_SIZE (1u << HASH_BITS)
#define WIN_MASK 0xFFFFu
/* A match token costs 5 bytes and splits a literal run (3 more bytes), so
 * the encoder only emits matches that are clearly profitable. The format
 * itself allows matches from ZZ_MIN_MATCH. */
#define ENC_MIN_MATCH 7u

struct zz_lz {
    uint32_t head[HASH_SIZE];
    uint32_t prev[WIN_MASK + 1];
};

zz_lz *zz_lz_new(void) { return (zz_lz *)malloc(sizeof(zz_lz)); }
void zz_lz_free(zz_lz *st) { free(st); }

static const struct {
    unsigned chain;
    int lazy;
} PARAMS[10] = {{1, 0},  {1, 0},  {2, 0},  {4, 0},  {8, 0},
                {16, 1}, {32, 1}, {64, 1}, {128, 1}, {512, 1}};

static inline uint32_t hash4(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                 ((uint32_t)p[3] << 24);
    return (v * 2654435761u) >> (32 - HASH_BITS);
}

static inline size_t match_len(const uint8_t *a, const uint8_t *b, size_t max) {
    size_t l = 0;
    while (l + 8 <= max) {
        uint64_t x, y;
        memcpy(&x, a + l, 8);
        memcpy(&y, b + l, 8);
        if (x != y) break;
        l += 8;
    }
    while (l < max && a[l] == b[l]) l++;
    return l;
}

static size_t find_match(const zz_lz *st, const uint8_t *src, size_t n,
                         size_t ip, unsigned chain, size_t *dist_out) {
    uint32_t c1 = st->head[hash4(src + ip)];
    size_t best = 0, bdist = 0;
    size_t maxlen = n - ip;
    if (maxlen > ZZ_MAX_MATCH) maxlen = ZZ_MAX_MATCH;
    while (c1 && chain--) {
        size_t cand = c1 - 1;
        size_t dist = ip - cand;
        if (dist > ZZ_MAX_DIST) break;
        if (best >= maxlen) break;
        if (src[cand + best] == src[ip + best]) {
            size_t l = match_len(src + cand, src + ip, maxlen);
            if (l > best) {
                best = l;
                bdist = dist;
                if (best >= maxlen) break;
            }
        }
        uint32_t nx = st->prev[cand & WIN_MASK];
        if (nx == 0 || (size_t)nx - 1 >= cand) break;
        c1 = nx;
    }
    *dist_out = bdist;
    return best;
}

static inline void insert_pos(zz_lz *st, const uint8_t *src, size_t ip) {
    uint32_t h = hash4(src + ip);
    st->prev[ip & WIN_MASK] = st->head[h];
    st->head[h] = (uint32_t)(ip + 1);
}

static int emit_literals(uint8_t *dst, size_t *op, size_t cap, const uint8_t *p,
                         size_t n) {
    while (n) {
        size_t k = n > ZZ_MAX_LITERAL ? ZZ_MAX_LITERAL : n;
        if (*op + 3 + k > cap) return 0;
        dst[(*op)++] = 0x00;
        zz_put16(dst + *op, (uint16_t)k);
        *op += 2;
        memcpy(dst + *op, p, k);
        *op += k;
        p += k;
        n -= k;
    }
    return 1;
}

size_t zz_lz_compress(zz_lz *st, const uint8_t *src, size_t n, uint8_t *dst,
                      size_t cap, int level) {
    if (level < 1) level = 1;
    if (level > 9) level = 9;
    if (cap == 0 || n == 0) return 0;
    unsigned chain = PARAMS[level].chain;
    int lazy = PARAMS[level].lazy;
    int accel = level <= 5;
    memset(st->head, 0, sizeof st->head);

    size_t op = 0, ip = 0, lit = 0;
    size_t limit = n >= 4 ? n - 3 : 0; /* positions with 4 bytes available */

    while (ip < limit) {
        size_t dist = 0;
        size_t len = find_match(st, src, n, ip, chain, &dist);
        insert_pos(st, src, ip);
        if (len >= ENC_MIN_MATCH && lazy && ip + 1 < limit) {
            size_t d2 = 0;
            size_t l2 = find_match(st, src, n, ip + 1, chain, &d2);
            if (l2 > len + 1) {
                ip++;
                continue;
            }
        }
        if (len >= ENC_MIN_MATCH) {
            if (!emit_literals(dst, &op, cap, src + lit, ip - lit)) return 0;
            if (op + 5 > cap) return 0;
            dst[op++] = 0x01;
            zz_put16(dst + op, (uint16_t)dist);
            zz_put16(dst + op + 2, (uint16_t)len);
            op += 4;
            for (size_t k = 1; k < len && ip + k < limit; k++)
                insert_pos(st, src, ip + k);
            ip += len;
            lit = ip;
        } else {
            ip += 1;
            if (accel) ip += (ip - lit) >> 6;
        }
    }
    if (!emit_literals(dst, &op, cap, src + lit, n - lit)) return 0;
    return op;
}

int zz_lz_decompress(const uint8_t *src, size_t n, uint8_t *dst,
                     size_t raw_size) {
    size_t ip = 0, op = 0;
    while (ip < n) {
        uint8_t tag = src[ip++];
        if (tag == 0x00) {
            if (n - ip < 2) return zz_fail(ZZ_E_FORMAT, "truncated literal token");
            size_t len = zz_get16(src + ip);
            ip += 2;
            if (len == 0) return zz_fail(ZZ_E_FORMAT, "empty literal token");
            if (len > n - ip) return zz_fail(ZZ_E_FORMAT, "literal exceeds input");
            if (len > raw_size - op)
                return zz_fail(ZZ_E_FORMAT, "output exceeds declared size");
            memcpy(dst + op, src + ip, len);
            ip += len;
            op += len;
        } else if (tag == 0x01) {
            if (n - ip < 4) return zz_fail(ZZ_E_FORMAT, "truncated match token");
            size_t dist = zz_get16(src + ip);
            size_t len = zz_get16(src + ip + 2);
            ip += 4;
            if (dist == 0 || dist > op)
                return zz_fail(ZZ_E_FORMAT, "match distance out of range");
            if (len < ZZ_MIN_MATCH)
                return zz_fail(ZZ_E_FORMAT, "match length too short");
            if (len > raw_size - op)
                return zz_fail(ZZ_E_FORMAT, "output exceeds declared size");
            uint8_t *d = dst + op;
            const uint8_t *s = d - dist;
            if (dist >= len) {
                memcpy(d, s, len);
            } else {
                for (size_t k = 0; k < len; k++) d[k] = s[k];
            }
            op += len;
        } else {
            return zz_fail(ZZ_E_FORMAT, "unknown token tag 0x%02x", tag);
        }
    }
    if (op != raw_size)
        return zz_fail(ZZ_E_FORMAT, "decompressed size mismatch");
    return ZZ_OK;
}
