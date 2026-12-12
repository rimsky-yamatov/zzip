/*
 * zzip - public API
 *
 * Format version 1. See docs/FORMAT.md for the exact byte layout.
 */
#ifndef ZZIP_H
#define ZZIP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__)
#define ZZ_PRINTF(a, b) __attribute__((format(printf, a, b)))
#else
#define ZZ_PRINTF(a, b)
#endif

#define ZZ_VERSION_STRING "1.0.0"
#define ZZ_FORMAT_VERSION 1

/* ---- format constants ---- */
#define ZZ_MAGIC "ZZIP"
#define ZZ_HEADER_SIZE 64
#define ZZ_BLOCK_SIZE 1048576u
#define ZZ_CHUNK_SIZE 1048576u
#define ZZ_MAX_DIST 65535u
#define ZZ_MIN_MATCH 4u
#define ZZ_MAX_MATCH 65535u
#define ZZ_MAX_LITERAL 65535u
#define ZZ_SALT_SIZE 16
#define ZZ_KEY_SIZE 32
#define ZZ_NONCE_PREFIX_SIZE 4
#define ZZ_TAG_SIZE 16
#define ZZ_BLOCK_RECORD_SIZE 21

/* ---- limits (defence against malicious archives) ---- */
#define ZZ_MAX_PATH_LEN 4096u
#define ZZ_MAX_ENTRIES 4194304u
#define ZZ_MAX_MANIFEST_SIZE (1ull << 30)
#define ZZ_KDF_MAX_MEM_KIB (1u << 20) /* 1 GiB */
#define ZZ_KDF_MAX_ITERS 64u
#define ZZ_KDF_MAX_PAR 64u
#define ZZ_KDF_DEFAULT_MEM_KIB 65536u /* 64 MiB */
#define ZZ_KDF_DEFAULT_ITERS 3u
#define ZZ_KDF_DEFAULT_PAR 4u

/* ---- ids ---- */
#define ZZ_FLAG_ENCRYPTED 0x01
#define ZZ_FLAG_PRIVATE 0x02
#define ZZ_COMP_NONE 0
#define ZZ_COMP_LZ77 1
#define ZZ_ENC_NONE 0
#define ZZ_ENC_AES256GCM 1
#define ZZ_KDF_NONE 0
#define ZZ_KDF_ARGON2ID 1
#define ZZ_ENTRY_FILE 0
#define ZZ_ENTRY_DIR 1

/* ---- error codes (also the CLI exit codes) ---- */
enum {
    ZZ_OK = 0,
    ZZ_E_GENERAL = 1,
    ZZ_E_USAGE = 2,
    ZZ_E_IO = 3,
    ZZ_E_FORMAT = 4,
    ZZ_E_AUTH = 5,
    ZZ_E_RESOURCE = 6,
    ZZ_E_EXISTS = 7
};

/* Records a message and returns `code`. */
int zz_fail(int code, const char *fmt, ...) ZZ_PRINTF(2, 3);
const char *zz_last_error(void);

/* ---- helpers ---- */
void zz_crc32_init(void);
uint32_t zz_crc32(uint32_t crc, const void *buf, size_t len);
int zz_random(void *buf, size_t n);
int zz_sha256(const void *data, size_t n, uint8_t out[32]);
char *zz_strdup(const char *s);
char *zz_join(const char *a, const char *b);
void zz_format_time(int64_t t, char out[32]);

/* ---- LZ77 block compression ---- */
typedef struct zz_lz zz_lz;
zz_lz *zz_lz_new(void);
void zz_lz_free(zz_lz *st);
/* Returns compressed size, or 0 if the result would not fit in `cap`. */
size_t zz_lz_compress(zz_lz *st, const uint8_t *src, size_t n, uint8_t *dst,
                      size_t cap, int level);
/* Decodes exactly `raw_size` bytes; returns ZZ_OK or ZZ_E_FORMAT. */
int zz_lz_decompress(const uint8_t *src, size_t n, uint8_t *dst,
                     size_t raw_size);

/* ---- header ---- */
typedef struct zz_header {
    uint8_t version;
    uint8_t flags;
    uint8_t comp_id;
    uint8_t enc_id;
    uint8_t kdf_id;
    uint32_t kdf_mem_kib;
    uint32_t kdf_iters;
    uint32_t kdf_par;
    uint8_t salt[ZZ_SALT_SIZE];
    uint8_t nonce_prefix[ZZ_NONCE_PREFIX_SIZE];
    uint64_t meta_len;
    uint64_t data_len;
} zz_header;

void zz_header_encode(const zz_header *h, uint8_t out[ZZ_HEADER_SIZE]);
int zz_header_decode(const uint8_t in[ZZ_HEADER_SIZE], zz_header *h);

/* ---- manifest (metadata) ---- */
typedef struct zz_block {
    uint8_t method; /* ZZ_COMP_NONE / ZZ_COMP_LZ77 */
    uint32_t raw_size;
    uint32_t stored_size;
    uint32_t crc;
    uint64_t offset; /* relative to the start of the payload */
} zz_block;

typedef struct zz_entry {
    uint8_t type;
    char *path;
    uint64_t size;
    int64_t mtime;
    uint32_t block_count;
    uint64_t first_block; /* index into zz_manifest.blocks */
} zz_entry;

typedef struct zz_manifest {
    zz_entry *entries;
    uint32_t n_entries;
    zz_block *blocks;
    uint64_t n_blocks;
    uint64_t payload_len;
} zz_manifest;

int zz_path_valid(const char *p, size_t len);
uint64_t zz_manifest_size(const zz_manifest *m);
/* `out` must hold zz_manifest_size(m) bytes. */
void zz_manifest_encode(const zz_manifest *m, uint8_t *out);
int zz_manifest_decode(const uint8_t *buf, size_t len, zz_manifest *m);
void zz_manifest_free(zz_manifest *m);

/* ---- crypto ---- */
int zz_kdf(const char *pw, size_t pwlen, const zz_header *h,
           uint8_t key[ZZ_KEY_SIZE]);
uint64_t zz_enc_stream_len(uint64_t plain_len);

typedef struct zz_enc zz_enc;
int zz_enc_begin(zz_enc **e, FILE *out, const uint8_t key[ZZ_KEY_SIZE],
                 const uint8_t hdr[ZZ_HEADER_SIZE], const uint8_t meta_hash[32],
                 const uint8_t prefix[ZZ_NONCE_PREFIX_SIZE]);
int zz_enc_write(zz_enc *e, const void *data, size_t n);
int zz_enc_finish(zz_enc *e); /* always frees */
void zz_enc_abort(zz_enc *e);
int zz_decrypt_stream(FILE *in, uint64_t data_len, FILE *out,
                      const uint8_t key[ZZ_KEY_SIZE],
                      const uint8_t hdr[ZZ_HEADER_SIZE],
                      const uint8_t meta_hash[32],
                      const uint8_t prefix[ZZ_NONCE_PREFIX_SIZE],
                      uint64_t *plain_len);

/* ---- archive ---- */
typedef struct zz_archive {
    FILE *f;
    char *path;
    uint64_t file_size;
    uint8_t hdr_raw[ZZ_HEADER_SIZE];
    zz_header hdr;
    zz_manifest m;
    int manifest_loaded;
    FILE *payload; /* NULL if the payload is not available */
    uint64_t payload_base;
    int payload_is_temp;
    char *tmp_path;
    char *tmp_dir;
} zz_archive;

int zz_archive_open(zz_archive *a, const char *path);
void zz_archive_set_tmpdir(zz_archive *a, const char *dir);
/* Loads the manifest. If need_payload is set the payload is made available
 * (decrypting and authenticating the whole data area when encrypted). */
int zz_archive_load(zz_archive *a, const char *password, int need_payload);
int zz_archive_is_encrypted(const zz_archive *a);
int zz_archive_is_private(const zz_archive *a);
void zz_archive_close(zz_archive *a);

int zz_list(zz_archive *a, FILE *out, int verbose);
int zz_info(zz_archive *a, FILE *out);
int zz_test(zz_archive *a, int verbose, FILE *log);

typedef struct zz_create_opts {
    int level;   /* 1..9, 0 = default (5) */
    int threads; /* 0 = auto */
    int force;
    int verbose;
    int quiet;
    int encrypt;
    int private_meta;
    const char *password;
    uint32_t kdf_mem_kib; /* 0 = default */
    uint32_t kdf_iters;   /* 0 = default */
    uint32_t kdf_par;     /* 0 = default */
} zz_create_opts;

int zz_create(const char *archive, const char *const *inputs, size_t n_inputs,
              const zz_create_opts *opts);

typedef struct zz_extract_opts {
    const char *out_dir; /* NULL = current directory */
    int force;
    int verbose;
    int quiet;
} zz_extract_opts;

int zz_extract(zz_archive *a, const zz_extract_opts *opts);

int zz_cli_main(int argc, char **argv);

#ifdef __cplusplus
}
#endif

#endif
