#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include "platform.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "zzip.h"

static void hex_name(char *out, size_t n_bytes) {
    uint8_t r[16];
    static const char *H = "0123456789abcdef";
    if (n_bytes > sizeof r) n_bytes = sizeof r;
    if (zz_random(r, n_bytes) != 0) {
        for (size_t i = 0; i < n_bytes; i++) r[i] = (uint8_t)(rand() & 0xFF);
    }
    for (size_t i = 0; i < n_bytes; i++) {
        out[2 * i] = H[r[i] >> 4];
        out[2 * i + 1] = H[r[i] & 15];
    }
    out[2 * n_bytes] = 0;
}

static int cmp_names(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

void zz_free_names(char **names, size_t n) {
    for (size_t i = 0; i < n; i++) free(names[i]);
    free(names);
}

#ifdef _WIN32
/* ====================================================================== */
/* Windows                                                                */
/* ====================================================================== */
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <share.h>
#include <sys/stat.h>
#include <windows.h>

static wchar_t *to_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static char *to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    char *s = (char *)malloc((size_t)n);
    if (!s) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

FILE *zz_fopen(const char *path, const char *mode) {
    wchar_t *w = to_wide(path);
    wchar_t wm[16];
    size_t i = 0;
    if (!w) return NULL;
    for (; mode[i] && i < 15; i++) wm[i] = (wchar_t)mode[i];
    wm[i] = 0;
    FILE *f = _wfopen(w, wm);
    free(w);
    return f;
}

int zz_fseek(FILE *f, int64_t off, int whence) {
    return _fseeki64(f, off, whence);
}
int64_t zz_ftell(FILE *f) { return _ftelli64(f); }

static int64_t ft_to_unix(FILETIME ft) {
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (int64_t)(t / 10000000ULL) - 11644473600LL;
}

int zz_lstat(const char *path, zz_stat_t *st) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    wchar_t *w = to_wide(path);
    if (!w) return ZZ_ST_ERR;
    BOOL ok = GetFileAttributesExW(w, GetFileExInfoStandard, &d);
    free(w);
    if (!ok) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            return ZZ_ST_NOENT;
        return ZZ_ST_ERR;
    }
    if (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        st->kind = ZZ_K_LINK;
    else if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        st->kind = ZZ_K_DIR;
    else
        st->kind = ZZ_K_FILE;
    st->size = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    st->mtime = ft_to_unix(d.ftLastWriteTime);
    return ZZ_ST_OK;
}

int zz_mkdir(const char *path) {
    wchar_t *w = to_wide(path);
    if (!w) return -1;
    int r = _wmkdir(w);
    free(w);
    return r;
}
int zz_rmdir(const char *path) {
    wchar_t *w = to_wide(path);
    if (!w) return -1;
    int r = _wrmdir(w);
    free(w);
    return r;
}
int zz_remove(const char *path) {
    wchar_t *w = to_wide(path);
    if (!w) return -1;
    int r = _wremove(w);
    free(w);
    return r;
}
int zz_rename_replace(const char *from, const char *to) {
    wchar_t *a = to_wide(from), *b = to_wide(to);
    int r = -1;
    if (a && b)
        r = MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
                ? 0
                : -1;
    free(a);
    free(b);
    return r;
}

int zz_set_mtime(const char *path, int64_t mtime) {
    wchar_t *w = to_wide(path);
    if (!w) return -1;
    HANDLE h = CreateFileW(w, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint64_t t = (uint64_t)((mtime + 11644473600LL) * 10000000LL);
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(t >> 32);
    BOOL ok = SetFileTime(h, NULL, NULL, &ft);
    CloseHandle(h);
    return ok ? 0 : -1;
}

int zz_list_dir(const char *path, char ***names, size_t *count) {
    char *pat = zz_join(path, "*");
    if (!pat) return -1;
    wchar_t *w = to_wide(pat);
    free(pat);
    if (!w) return -1;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -1;
    size_t cap = 16, n = 0;
    char **v = (char **)malloc(cap * sizeof *v);
    if (!v) {
        FindClose(h);
        return -1;
    }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        char *u = to_utf8(fd.cFileName);
        if (!u) goto fail;
        if (n == cap) {
            cap *= 2;
            char **nv = (char **)realloc(v, cap * sizeof *v);
            if (!nv) {
                free(u);
                goto fail;
            }
            v = nv;
        }
        v[n++] = u;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    qsort(v, n, sizeof *v, cmp_names);
    *names = v;
    *count = n;
    return 0;
fail:
    FindClose(h);
    zz_free_names(v, n);
    return -1;
}

FILE *zz_tmp_create(const char *dir, int secret, char **out_path) {
    (void)secret;
    for (int tries = 0; tries < 100; tries++) {
        char name[48];
        char h[17];
        hex_name(h, 8);
        snprintf(name, sizeof name, ".zzip-%s.tmp", h);
        char *p = zz_join(dir, name);
        if (!p) return NULL;
        wchar_t *w = to_wide(p);
        if (!w) {
            free(p);
            return NULL;
        }
        int fd = -1;
        errno_t e = _wsopen_s(&fd, w, _O_RDWR | _O_CREAT | _O_EXCL | _O_BINARY,
                              _SH_DENYNO, _S_IREAD | _S_IWRITE);
        free(w);
        if (e == 0 && fd >= 0) {
            FILE *f = _fdopen(fd, "w+b");
            if (!f) {
                _close(fd);
                free(p);
                return NULL;
            }
            *out_path = p;
            return f;
        }
        free(p);
        if (e != EEXIST) return NULL;
    }
    return NULL;
}

char *zz_abspath(const char *path) {
    wchar_t *w = to_wide(path);
    if (!w) return NULL;
    wchar_t *full = _wfullpath(NULL, w, 0);
    free(w);
    if (!full) return NULL;
    char *u = to_utf8(full);
    free(full);
    if (u)
        for (char *c = u; *c; c++)
            if (*c == '\\') *c = '/';
    return u;
}

int zz_cpu_count(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? (int)si.dwNumberOfProcessors : 1;
}

struct zz_thread {
    HANDLE h;
    void (*fn)(void *);
    void *arg;
};
static unsigned __stdcall thunk(void *p) {
    struct zz_thread *t = (struct zz_thread *)p;
    t->fn(t->arg);
    return 0;
}
zz_thread *zz_thread_start(void (*fn)(void *), void *arg) {
    struct zz_thread *t = (struct zz_thread *)malloc(sizeof *t);
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    t->h = (HANDLE)_beginthreadex(NULL, 0, thunk, t, 0, NULL);
    if (!t->h) {
        free(t);
        return NULL;
    }
    return t;
}
void zz_thread_join(zz_thread *t) {
    if (!t) return;
    WaitForSingleObject(t->h, INFINITE);
    CloseHandle(t->h);
    free(t);
}

int zz_stdin_is_tty(void) {
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
}

int zz_read_password(const char *prompt, char *buf, size_t cap) {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    int tty = GetConsoleMode(in, &mode) != 0;
    if (tty) {
        fputs(prompt, stderr);
        fflush(stderr);
        SetConsoleMode(in, mode & ~(DWORD)ENABLE_ECHO_INPUT);
    }
    char *r = fgets(buf, (int)cap, stdin);
    if (tty) {
        SetConsoleMode(in, mode);
        fputc('\n', stderr);
    }
    if (!r) return -1;
    size_t n = strlen(buf);
    if (n == 0 || buf[n - 1] != '\n') {
        if (!feof(stdin)) return -1;
    }
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return (int)n;
}

#else
/* ====================================================================== */
/* POSIX                                                                  */
/* ====================================================================== */
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>

FILE *zz_fopen(const char *path, const char *mode) { return fopen(path, mode); }

int zz_fseek(FILE *f, int64_t off, int whence) {
    return fseeko(f, (off_t)off, whence);
}
int64_t zz_ftell(FILE *f) { return (int64_t)ftello(f); }

int zz_lstat(const char *path, zz_stat_t *st) {
    struct stat s;
    if (lstat(path, &s) != 0)
        return (errno == ENOENT || errno == ENOTDIR) ? ZZ_ST_NOENT : ZZ_ST_ERR;
    if (S_ISREG(s.st_mode))
        st->kind = ZZ_K_FILE;
    else if (S_ISDIR(s.st_mode))
        st->kind = ZZ_K_DIR;
    else if (S_ISLNK(s.st_mode))
        st->kind = ZZ_K_LINK;
    else
        st->kind = ZZ_K_OTHER;
    st->size = (uint64_t)s.st_size;
    st->mtime = (int64_t)s.st_mtime;
    return ZZ_ST_OK;
}

int zz_mkdir(const char *path) { return mkdir(path, 0777); }
int zz_rmdir(const char *path) { return rmdir(path); }
int zz_remove(const char *path) { return remove(path); }
int zz_rename_replace(const char *from, const char *to) {
    return rename(from, to);
}

int zz_set_mtime(const char *path, int64_t mtime) {
    struct timeval tv[2];
    tv[0].tv_sec = (time_t)mtime;
    tv[0].tv_usec = 0;
    tv[1] = tv[0];
    return utimes(path, tv);
}

int zz_list_dir(const char *path, char ***names, size_t *count) {
    DIR *d = opendir(path[0] ? path : ".");
    if (!d) return -1;
    size_t cap = 16, n = 0;
    char **v = (char **)malloc(cap * sizeof *v);
    if (!v) {
        closedir(d);
        return -1;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (n == cap) {
            cap *= 2;
            char **nv = (char **)realloc(v, cap * sizeof *v);
            if (!nv) goto fail;
            v = nv;
        }
        char *s = zz_strdup(e->d_name);
        if (!s) goto fail;
        v[n++] = s;
    }
    closedir(d);
    qsort(v, n, sizeof *v, cmp_names);
    *names = v;
    *count = n;
    return 0;
fail:
    closedir(d);
    zz_free_names(v, n);
    return -1;
}

FILE *zz_tmp_create(const char *dir, int secret, char **out_path) {
    for (int tries = 0; tries < 100; tries++) {
        char name[48];
        char h[17];
        hex_name(h, 8);
        snprintf(name, sizeof name, ".zzip-%s.tmp", h);
        char *p = zz_join(dir, name);
        if (!p) return NULL;
        int flags = O_RDWR | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int fd = open(p, flags, secret ? 0600 : 0666);
        if (fd >= 0) {
            FILE *f = fdopen(fd, "w+b");
            if (!f) {
                close(fd);
                unlink(p);
                free(p);
                return NULL;
            }
            *out_path = p;
            return f;
        }
        free(p);
        if (errno != EEXIST) return NULL;
    }
    return NULL;
}

char *zz_abspath(const char *path) {
    char *r = realpath(path, NULL);
    if (r) return r;
    const char *slash = strrchr(path, '/');
    char *dir;
    const char *base;
    if (!slash) {
        dir = zz_strdup(".");
        base = path;
    } else {
        size_t n = (size_t)(slash - path);
        dir = (char *)malloc(n + 2);
        if (!dir) return NULL;
        if (n == 0) {
            dir[0] = '/';
            dir[1] = 0;
        } else {
            memcpy(dir, path, n);
            dir[n] = 0;
        }
        base = slash + 1;
    }
    if (!dir) return NULL;
    char *rd = realpath(dir, NULL);
    free(dir);
    if (!rd) return NULL;
    char *out = zz_join(rd, base);
    free(rd);
    return out;
}

int zz_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
}

struct zz_thread {
    pthread_t t;
    void (*fn)(void *);
    void *arg;
};
static void *thunk(void *p) {
    struct zz_thread *t = (struct zz_thread *)p;
    t->fn(t->arg);
    return NULL;
}
zz_thread *zz_thread_start(void (*fn)(void *), void *arg) {
    struct zz_thread *t = (struct zz_thread *)malloc(sizeof *t);
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&t->t, NULL, thunk, t) != 0) {
        free(t);
        return NULL;
    }
    return t;
}
void zz_thread_join(zz_thread *t) {
    if (!t) return;
    pthread_join(t->t, NULL);
    free(t);
}

int zz_stdin_is_tty(void) { return isatty(STDIN_FILENO); }

int zz_read_password(const char *prompt, char *buf, size_t cap) {
    int tty = isatty(STDIN_FILENO);
    struct termios old, nw;
    if (tty) {
        fputs(prompt, stderr);
        fflush(stderr);
        if (tcgetattr(STDIN_FILENO, &old) != 0) {
            tty = 0;
        } else {
            nw = old;
            nw.c_lflag &= ~(tcflag_t)ECHO;
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &nw);
        }
    }
    char *r = fgets(buf, (int)cap, stdin);
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
    }
    if (!r) return -1;
    size_t n = strlen(buf);
    if (n == 0 || buf[n - 1] != '\n') {
        if (!feof(stdin)) return -1; /* line too long */
    }
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return (int)n;
}
#endif
