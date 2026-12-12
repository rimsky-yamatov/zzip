#ifndef ZZIP_PLATFORM_H
#define ZZIP_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum { ZZ_K_FILE = 1, ZZ_K_DIR = 2, ZZ_K_LINK = 3, ZZ_K_OTHER = 4 };

typedef struct {
    int kind;
    uint64_t size;
    int64_t mtime;
} zz_stat_t;

#define ZZ_ST_OK 0
#define ZZ_ST_NOENT 1
#define ZZ_ST_ERR (-1)

FILE *zz_fopen(const char *path, const char *mode);
int zz_fseek(FILE *f, int64_t off, int whence);
int64_t zz_ftell(FILE *f);
int zz_lstat(const char *path, zz_stat_t *st);
int zz_mkdir(const char *path);
int zz_rmdir(const char *path);
int zz_remove(const char *path);
int zz_rename_replace(const char *from, const char *to);
int zz_set_mtime(const char *path, int64_t mtime);
int zz_list_dir(const char *path, char ***names, size_t *count);
void zz_free_names(char **names, size_t n);
/* Creates a new, uniquely named temporary file inside `dir` ("" = cwd). */
FILE *zz_tmp_create(const char *dir, int secret, char **out_path);
char *zz_abspath(const char *path);
int zz_cpu_count(void);

typedef struct zz_thread zz_thread;
zz_thread *zz_thread_start(void (*fn)(void *), void *arg);
void zz_thread_join(zz_thread *t);

/* Reads a line without echo (when stdin is a terminal). Returns the length
 * or -1. */
int zz_read_password(const char *prompt, char *buf, size_t cap);
int zz_stdin_is_tty(void);

#endif
