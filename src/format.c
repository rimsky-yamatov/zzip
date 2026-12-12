/* .zz fixed header (64 bytes, little endian). */
#include <string.h>

#include "util.h"
#include "zzip.h"

static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

void zz_header_encode(const zz_header *h, uint8_t out[ZZ_HEADER_SIZE]) {
    memset(out, 0, ZZ_HEADER_SIZE);
    memcpy(out, ZZ_MAGIC, 4);
    out[4] = h->version;
    out[5] = h->flags;
    out[6] = h->comp_id;
    out[7] = h->enc_id;
    out[8] = h->kdf_id;
    zz_put32(out + 12, h->kdf_mem_kib);
    zz_put32(out + 16, h->kdf_iters);
    zz_put32(out + 20, h->kdf_par);
    memcpy(out + 24, h->salt, ZZ_SALT_SIZE);
    memcpy(out + 40, h->nonce_prefix, ZZ_NONCE_PREFIX_SIZE);
    zz_put64(out + 44, h->meta_len);
    zz_put64(out + 52, h->data_len);
}

int zz_header_decode(const uint8_t in[ZZ_HEADER_SIZE], zz_header *h) {
    memset(h, 0, sizeof *h);
    if (memcmp(in, ZZ_MAGIC, 4) != 0)
        return zz_fail(ZZ_E_FORMAT, "not a zzip archive (bad magic number)");
    h->version = in[4];
    if (h->version != ZZ_FORMAT_VERSION)
        return zz_fail(ZZ_E_FORMAT, "unsupported format version %u", h->version);
    h->flags = in[5];
    h->comp_id = in[6];
    h->enc_id = in[7];
    h->kdf_id = in[8];
    if (h->flags & 0xFC)
        return zz_fail(ZZ_E_FORMAT, "reserved flag bits are set");
    if (!all_zero(in + 9, 3) || !all_zero(in + 60, 4))
        return zz_fail(ZZ_E_FORMAT, "reserved header bytes are not zero");
    if (h->comp_id != ZZ_COMP_NONE && h->comp_id != ZZ_COMP_LZ77)
        return zz_fail(ZZ_E_FORMAT, "unknown compression method %u", h->comp_id);
    h->kdf_mem_kib = zz_get32(in + 12);
    h->kdf_iters = zz_get32(in + 16);
    h->kdf_par = zz_get32(in + 20);
    memcpy(h->salt, in + 24, ZZ_SALT_SIZE);
    memcpy(h->nonce_prefix, in + 40, ZZ_NONCE_PREFIX_SIZE);
    h->meta_len = zz_get64(in + 44);
    h->data_len = zz_get64(in + 52);

    int enc = (h->flags & ZZ_FLAG_ENCRYPTED) != 0;
    int priv = (h->flags & ZZ_FLAG_PRIVATE) != 0;
    if (priv && !enc)
        return zz_fail(ZZ_E_FORMAT, "private metadata requires encryption");
    if (enc) {
        if (h->enc_id != ZZ_ENC_AES256GCM)
            return zz_fail(ZZ_E_FORMAT, "unknown encryption method %u", h->enc_id);
        if (h->kdf_id != ZZ_KDF_ARGON2ID)
            return zz_fail(ZZ_E_FORMAT, "unknown KDF %u", h->kdf_id);
        if (h->kdf_par < 1 || h->kdf_par > ZZ_KDF_MAX_PAR ||
            h->kdf_iters < 1 || h->kdf_iters > ZZ_KDF_MAX_ITERS ||
            h->kdf_mem_kib > ZZ_KDF_MAX_MEM_KIB ||
            h->kdf_mem_kib < 8u * h->kdf_par)
            return zz_fail(ZZ_E_FORMAT, "KDF parameters are out of range");
        if (h->data_len < ZZ_TAG_SIZE + 4)
            return zz_fail(ZZ_E_FORMAT, "encrypted data area is too short");
    } else {
        if (h->enc_id != 0 || h->kdf_id != 0 || h->kdf_mem_kib || h->kdf_iters ||
            h->kdf_par || !all_zero(h->salt, ZZ_SALT_SIZE) ||
            !all_zero(h->nonce_prefix, ZZ_NONCE_PREFIX_SIZE))
            return zz_fail(ZZ_E_FORMAT,
                           "encryption fields must be zero in a plain archive");
    }
    if (priv) {
        if (h->meta_len != 0)
            return zz_fail(ZZ_E_FORMAT, "private archive has public metadata");
    } else {
        if (h->meta_len < 8 || h->meta_len > ZZ_MAX_MANIFEST_SIZE)
            return zz_fail(ZZ_E_FORMAT, "invalid public metadata length");
    }
    return ZZ_OK;
}
