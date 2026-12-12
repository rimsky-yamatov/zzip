/* Key derivation (Argon2id) and the AES-256-GCM chunk stream (OpenSSL). */
#include <argon2.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"
#include "zzip.h"

int zz_random(void *buf, size_t n) {
    return RAND_bytes((unsigned char *)buf, (int)n) == 1 ? 0 : -1;
}

int zz_sha256(const void *data, size_t n, uint8_t out[32]) {
    unsigned int len = 0;
    if (EVP_Digest(data, n, out, &len, EVP_sha256(), NULL) != 1 || len != 32)
        return zz_fail(ZZ_E_GENERAL, "SHA-256 failed");
    return ZZ_OK;
}

int zz_kdf(const char *pw, size_t pwlen, const zz_header *h,
           uint8_t key[ZZ_KEY_SIZE]) {
    int rc = argon2id_hash_raw(h->kdf_iters, h->kdf_mem_kib, h->kdf_par, pw,
                               pwlen, h->salt, ZZ_SALT_SIZE, key, ZZ_KEY_SIZE);
    if (rc != ARGON2_OK) {
        int code = (rc == ARGON2_MEMORY_ALLOCATION_ERROR) ? ZZ_E_RESOURCE
                                                           : ZZ_E_GENERAL;
        return zz_fail(code, "key derivation failed: %s", argon2_error_message(rc));
    }
    return ZZ_OK;
}

uint64_t zz_enc_stream_len(uint64_t plain_len) {
    uint64_t chunks = plain_len == 0 ? 1 : (plain_len + ZZ_CHUNK_SIZE - 1) / ZZ_CHUNK_SIZE;
    return plain_len + chunks * (4 + ZZ_TAG_SIZE);
}

/* AAD = header(64) | meta_hash(32) | chunk index (u64 LE) | final flag (u8) */
#define AAD_LEN (ZZ_HEADER_SIZE + 32 + 8 + 1)

static void make_aad(uint8_t aad[AAD_LEN], const uint8_t hdr[ZZ_HEADER_SIZE],
                     const uint8_t meta_hash[32], uint64_t idx, int final) {
    memcpy(aad, hdr, ZZ_HEADER_SIZE);
    memcpy(aad + ZZ_HEADER_SIZE, meta_hash, 32);
    zz_put64(aad + ZZ_HEADER_SIZE + 32, idx);
    aad[AAD_LEN - 1] = final ? 1 : 0;
}

static void make_nonce(uint8_t nonce[12], const uint8_t prefix[4], uint64_t idx) {
    memcpy(nonce, prefix, 4);
    zz_put64(nonce + 4, idx);
}

static int gcm_seal(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len, const uint8_t *in,
                    size_t n, uint8_t *out, uint8_t tag[16]) {
    int ok = 0, l = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) return -1;
    if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) goto done;
    if (EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) != 1) goto done;
    if (EVP_EncryptUpdate(c, NULL, &l, aad, (int)aad_len) != 1) goto done;
    if (n && EVP_EncryptUpdate(c, out, &l, in, (int)n) != 1) goto done;
    if (EVP_EncryptFinal_ex(c, out + n, &l) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) goto done;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

/* returns 0 on success, 1 on authentication failure, -1 on other errors */
static int gcm_open(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len, const uint8_t *in,
                    size_t n, uint8_t *out, const uint8_t tag[16]) {
    int rc = -1, l = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) return -1;
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(c, NULL, NULL, key, nonce) != 1) goto done;
    if (EVP_DecryptUpdate(c, NULL, &l, aad, (int)aad_len) != 1) goto done;
    if (n && EVP_DecryptUpdate(c, out, &l, in, (int)n) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) != 1) goto done;
    rc = EVP_DecryptFinal_ex(c, out + n, &l) > 0 ? 0 : 1;
done:
    EVP_CIPHER_CTX_free(c);
    return rc;
}

struct zz_enc {
    FILE *out;
    uint8_t key[32];
    uint8_t hdr[ZZ_HEADER_SIZE];
    uint8_t meta_hash[32];
    uint8_t prefix[4];
    uint64_t idx;
    uint8_t *buf;
    uint8_t *ct;
    size_t fill;
};

int zz_enc_begin(zz_enc **pe, FILE *out, const uint8_t key[ZZ_KEY_SIZE],
                 const uint8_t hdr[ZZ_HEADER_SIZE], const uint8_t meta_hash[32],
                 const uint8_t prefix[ZZ_NONCE_PREFIX_SIZE]) {
    zz_enc *e = (zz_enc *)calloc(1, sizeof *e);
    if (!e) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    e->buf = (uint8_t *)malloc(ZZ_CHUNK_SIZE);
    e->ct = (uint8_t *)malloc(ZZ_CHUNK_SIZE);
    if (!e->buf || !e->ct) {
        free(e->buf);
        free(e->ct);
        free(e);
        return zz_fail(ZZ_E_RESOURCE, "out of memory");
    }
    e->out = out;
    memcpy(e->key, key, 32);
    memcpy(e->hdr, hdr, ZZ_HEADER_SIZE);
    memcpy(e->meta_hash, meta_hash, 32);
    memcpy(e->prefix, prefix, 4);
    *pe = e;
    return ZZ_OK;
}

void zz_enc_abort(zz_enc *e) {
    if (!e) return;
    free(e->buf);
    free(e->ct);
    memset(e->key, 0, sizeof e->key);
    free(e);
}

static int enc_flush(zz_enc *e, int final) {
    uint8_t aad[AAD_LEN], nonce[12], tag[16], lenb[4];
    make_aad(aad, e->hdr, e->meta_hash, e->idx, final);
    make_nonce(nonce, e->prefix, e->idx);
    if (gcm_seal(e->key, nonce, aad, sizeof aad, e->buf, e->fill, e->ct, tag) != 0)
        return zz_fail(ZZ_E_GENERAL, "encryption failed");
    zz_put32(lenb, (uint32_t)e->fill);
    if (fwrite(lenb, 1, 4, e->out) != 4 ||
        (e->fill && fwrite(e->ct, 1, e->fill, e->out) != e->fill) ||
        fwrite(tag, 1, 16, e->out) != 16)
        return zz_fail(ZZ_E_IO, "write error");
    e->idx++;
    e->fill = 0;
    return ZZ_OK;
}

int zz_enc_write(zz_enc *e, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    while (n) {
        if (e->fill == ZZ_CHUNK_SIZE) {
            int rc = enc_flush(e, 0);
            if (rc) return rc;
        }
        size_t take = ZZ_CHUNK_SIZE - e->fill;
        if (take > n) take = n;
        memcpy(e->buf + e->fill, p, take);
        e->fill += take;
        p += take;
        n -= take;
    }
    return ZZ_OK;
}

int zz_enc_finish(zz_enc *e) {
    int rc = enc_flush(e, 1);
    zz_enc_abort(e);
    return rc;
}

int zz_decrypt_stream(FILE *in, uint64_t data_len, FILE *out,
                      const uint8_t key[ZZ_KEY_SIZE],
                      const uint8_t hdr[ZZ_HEADER_SIZE],
                      const uint8_t meta_hash[32],
                      const uint8_t prefix[ZZ_NONCE_PREFIX_SIZE],
                      uint64_t *plain_len) {
    uint8_t *ct = (uint8_t *)malloc(ZZ_CHUNK_SIZE);
    uint8_t *pt = (uint8_t *)malloc(ZZ_CHUNK_SIZE);
    int rc = ZZ_OK;
    uint64_t consumed = 0, idx = 0, total = 0;
    if (!ct || !pt) {
        free(ct);
        free(pt);
        return zz_fail(ZZ_E_RESOURCE, "out of memory");
    }
    while (consumed < data_len) {
        uint8_t lenb[4], tag[16], aad[AAD_LEN], nonce[12];
        if (data_len - consumed < 4 + ZZ_TAG_SIZE) {
            rc = zz_fail(ZZ_E_FORMAT, "truncated encrypted chunk");
            break;
        }
        if (fread(lenb, 1, 4, in) != 4) {
            rc = zz_fail(ZZ_E_IO, "read error");
            break;
        }
        uint32_t cl = zz_get32(lenb);
        if (cl > ZZ_CHUNK_SIZE || (uint64_t)cl + 4 + ZZ_TAG_SIZE > data_len - consumed) {
            rc = zz_fail(ZZ_E_FORMAT, "invalid encrypted chunk length");
            break;
        }
        uint64_t need = (uint64_t)cl + 4 + ZZ_TAG_SIZE;
        int final = (consumed + need == data_len);
        if (!final && cl != ZZ_CHUNK_SIZE) {
            rc = zz_fail(ZZ_E_FORMAT, "invalid encrypted chunk length");
            break;
        }
        if ((cl && fread(ct, 1, cl, in) != cl) || fread(tag, 1, 16, in) != 16) {
            rc = zz_fail(ZZ_E_IO, "read error");
            break;
        }
        make_aad(aad, hdr, meta_hash, idx, final);
        make_nonce(nonce, prefix, idx);
        int r = gcm_open(key, nonce, aad, sizeof aad, ct, cl, pt, tag);
        if (r == 1) {
            rc = zz_fail(ZZ_E_AUTH, "authentication failed (wrong password or corrupted archive)");
            break;
        }
        if (r != 0) {
            rc = zz_fail(ZZ_E_GENERAL, "decryption failed");
            break;
        }
        if (cl && fwrite(pt, 1, cl, out) != cl) {
            rc = zz_fail(ZZ_E_IO, "write error");
            break;
        }
        consumed += need;
        total += cl;
        idx++;
    }
    free(ct);
    free(pt);
    if (rc == ZZ_OK && plain_len) *plain_len = total;
    return rc;
}
