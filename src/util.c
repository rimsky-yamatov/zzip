#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zzip.h"

static char g_err[512];

int zz_fail(int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err, sizeof g_err, fmt, ap);
    va_end(ap);
    return code;
}

const char *zz_last_error(void) { return g_err; }

char *zz_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

char *zz_join(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la == 0) return zz_strdup(b);
    int sep = 1;
#ifdef _WIN32
    if (a[la - 1] == '/' || a[la - 1] == '\\') sep = 0;
#else
    if (a[la - 1] == '/') sep = 0;
#endif
    char *p = (char *)malloc(la + (size_t)sep + lb + 1);
    if (!p) return NULL;
    memcpy(p, a, la);
    if (sep) p[la] = '/';
    memcpy(p + la + sep, b, lb + 1);
    return p;
}

void zz_format_time(int64_t t, char out[32]) {
    if (t > 253402300799LL) t = 253402300799LL;
    if (t < -62135596800LL) t = -62135596800LL;
    int64_t days = t / 86400;
    int64_t rem = t % 86400;
    if (rem < 0) {
        rem += 86400;
        days--;
    }
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    snprintf(out, 32, "%04d-%02d-%02d %02d:%02d:%02d", (int)y, (int)m, (int)d,
             (int)(rem / 3600), (int)((rem / 60) % 60), (int)(rem % 60));
}
