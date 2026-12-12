/* Command line interface. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"
#include "zzip.h"

enum {
    OPT_O = 1 << 0,
    OPT_L = 1 << 1,
    OPT_J = 1 << 2,
    OPT_F = 1 << 3,
    OPT_Q = 1 << 4,
    OPT_VERBOSE = 1 << 5,
    OPT_PASSWORD = 1 << 6,
    OPT_META = 1 << 7
};

typedef struct {
    const char *lname;
    char sname;
    int bit;
    int takes_arg;
} optdef;

static const optdef OPTS[] = {
    {"output", 'o', OPT_O, 1},       {"level", 'l', OPT_L, 1},
    {"threads", 'j', OPT_J, 1},      {"force", 'f', OPT_F, 0},
    {"quiet", 'q', OPT_Q, 0},        {"verbose", 0, OPT_VERBOSE, 0},
    {"password", 0, OPT_PASSWORD, 0}, {"metadata", 0, OPT_META, 1},
};

typedef struct {
    const char *output;
    int level, threads;
    int force, verbose, quiet, password, priv;
    const char **pos;
    int npos;
} cli;

static const char *USAGE =
    "zzip " ZZ_VERSION_STRING " - fast archiver for the .zz format\n"
    "\n"
    "Usage:\n"
    "  zzip create  <archive.zz> <input...> [options]   (c)  create an archive\n"
    "  zzip extract <archive.zz> [options]              (x)  extract an archive\n"
    "  zzip list    <archive.zz>                        (l)  list the contents\n"
    "  zzip test    <archive.zz>                        (t)  verify integrity\n"
    "  zzip info    <archive.zz>                        (i)  show archive information\n"
    "  zzip version                                     (v)  show the version\n"
    "  zzip help                                        (h)  show this help\n"
    "\n"
    "Options for create:\n"
    "  -o, --output <file>     archive path (then every positional argument is an input)\n"
    "  -l, --level <1-9>       1 = fastest, 5 = default, 9 = best compression\n"
    "      --password          encrypt with a password (AES-256-GCM, Argon2id)\n"
    "      --metadata <mode>   public (default) or private (hides names; implies --password)\n"
    "  -j, --threads <n>       worker threads (default: number of CPUs)\n"
    "  -f, --force             overwrite an existing archive\n"
    "      --verbose           print every entry\n"
    "  -q, --quiet             suppress normal output\n"
    "\n"
    "Options for extract:\n"
    "  -o, --output <dir>      destination directory (default: current directory)\n"
    "      --password          (the password is asked for automatically when needed)\n"
    "  -f, --force             overwrite existing files\n"
    "      --verbose, -q\n"
    "\n"
    "Passwords are read from the terminal without echo and never from arguments.\n"
    "Exit codes: 0 ok, 1 error, 2 usage, 3 I/O, 4 format/corrupt, 5 password/auth,\n"
    "            6 out of resources, 7 refused to overwrite\n";

static int usage_err(const char *fmt, const char *arg) {
    return zz_fail(ZZ_E_USAGE, fmt, arg);
}

static int parse_int(const char *s, int lo, int hi, int *out) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !end || *end || end == s || v < lo || v > hi) return -1;
    *out = (int)v;
    return 0;
}

static int apply(cli *c, const optdef *d, const char *val) {
    switch (d->bit) {
    case OPT_O: c->output = val; break;
    case OPT_L:
        if (parse_int(val, 1, 9, &c->level)) return usage_err("invalid level '%s' (expected 1-9)", val);
        break;
    case OPT_J:
        if (parse_int(val, 1, 64, &c->threads)) return usage_err("invalid thread count '%s'", val);
        break;
    case OPT_F: c->force = 1; break;
    case OPT_Q: c->quiet = 1; break;
    case OPT_VERBOSE: c->verbose = 1; break;
    case OPT_PASSWORD: c->password = 1; break;
    case OPT_META:
        if (strcmp(val, "private") == 0) c->priv = 1;
        else if (strcmp(val, "public") == 0) c->priv = 0;
        else return usage_err("invalid metadata mode '%s' (expected public or private)", val);
        break;
    }
    return ZZ_OK;
}

static int parse(cli *c, int argc, char **argv, int start, int allowed) {
    int dd = 0;
    memset(c, 0, sizeof *c);
    c->pos = (const char **)calloc((size_t)argc + 1, sizeof(char *));
    if (!c->pos) return zz_fail(ZZ_E_RESOURCE, "out of memory");
    for (int i = start; i < argc; i++) {
        const char *a = argv[i];
        if (!dd && strcmp(a, "--") == 0) {
            dd = 1;
        } else if (!dd && a[0] == '-' && a[1] == '-') {
            const char *name = a + 2;
            const char *eq = strchr(name, '=');
            size_t nl = eq ? (size_t)(eq - name) : strlen(name);
            const optdef *d = NULL;
            for (size_t k = 0; k < sizeof OPTS / sizeof *OPTS; k++)
                if (strlen(OPTS[k].lname) == nl && strncmp(OPTS[k].lname, name, nl) == 0)
                    d = &OPTS[k];
            if (!d) return usage_err("unknown option '%s'", a);
            if (!(allowed & d->bit)) return usage_err("option '%s' is not valid for this command", a);
            const char *val = NULL;
            if (d->takes_arg) {
                if (eq) val = eq + 1;
                else if (i + 1 < argc) val = argv[++i];
                else return usage_err("option '%s' needs a value", a);
            } else if (eq) {
                return usage_err("option '%s' does not take a value", a);
            }
            int rc = apply(c, d, val);
            if (rc) return rc;
        } else if (!dd && a[0] == '-' && a[1]) {
            for (const char *p = a + 1; *p; p++) {
                const optdef *d = NULL;
                for (size_t k = 0; k < sizeof OPTS / sizeof *OPTS; k++)
                    if (OPTS[k].sname && OPTS[k].sname == *p) d = &OPTS[k];
                if (!d) {
                    char buf[3] = {'-', *p, 0};
                    return usage_err("unknown option '%s'", buf);
                }
                if (!(allowed & d->bit)) {
                    char buf[3] = {'-', *p, 0};
                    return usage_err("option '%s' is not valid for this command", buf);
                }
                const char *val = NULL;
                if (d->takes_arg) {
                    if (p[1]) val = p + 1;
                    else if (i + 1 < argc) val = argv[++i];
                    else return usage_err("option '-%c' needs a value", (const char[]){*p, 0});
                    int rc = apply(c, d, val);
                    if (rc) return rc;
                    break;
                }
                int rc = apply(c, d, NULL);
                if (rc) return rc;
            }
        } else {
            c->pos[c->npos++] = a;
        }
    }
    return ZZ_OK;
}

static int read_pw(const char *prompt, char *buf, size_t cap) {
    int n = zz_read_password(prompt, buf, cap);
    if (n < 0) return zz_fail(ZZ_E_USAGE, "cannot read the password");
    return ZZ_OK;
}

static int get_new_password(char *buf, size_t cap) {
    int rc = read_pw("Password: ", buf, cap);
    if (rc) return rc;
    if (!buf[0]) return zz_fail(ZZ_E_USAGE, "the password must not be empty");
    if (zz_stdin_is_tty()) {
        char again[1024];
        rc = read_pw("Confirm password: ", again, sizeof again);
        if (rc) return rc;
        int same = strcmp(buf, again) == 0;
        memset(again, 0, sizeof again);
        if (!same) return zz_fail(ZZ_E_USAGE, "passwords do not match");
    }
    return ZZ_OK;
}

static int cmd_create(int argc, char **argv) {
    cli c;
    char pw[1024];
    memset(pw, 0, sizeof pw);
    int rc = parse(&c, argc, argv, 2,
                   OPT_O | OPT_L | OPT_J | OPT_F | OPT_Q | OPT_VERBOSE | OPT_PASSWORD | OPT_META);
    if (rc) goto out;
    const char *archive;
    const char *const *inputs;
    int n_inputs;
    if (c.output) {
        archive = c.output;
        inputs = c.pos;
        n_inputs = c.npos;
    } else {
        if (c.npos < 1) {
            rc = zz_fail(ZZ_E_USAGE, "usage: zzip create <archive.zz> <input...> [options]");
            goto out;
        }
        archive = c.pos[0];
        inputs = c.pos + 1;
        n_inputs = c.npos - 1;
    }
    if (n_inputs < 1) {
        rc = zz_fail(ZZ_E_USAGE, "no input files given");
        goto out;
    }
    zz_create_opts o;
    memset(&o, 0, sizeof o);
    o.level = c.level;
    o.threads = c.threads;
    o.force = c.force;
    o.verbose = c.verbose;
    o.quiet = c.quiet;
    o.private_meta = c.priv;
    o.encrypt = c.password || c.priv;
    if (o.encrypt) {
        rc = get_new_password(pw, sizeof pw);
        if (rc) goto out;
        o.password = pw;
    }
    rc = zz_create(archive, inputs, (size_t)n_inputs, &o);
out:
    memset(pw, 0, sizeof pw);
    free(c.pos);
    return rc;
}

/* Shared by extract / list / test / info. */
static int cmd_read(const char *cmd, int argc, char **argv) {
    cli c;
    char pw[1024];
    zz_archive a;
    int opened = 0;
    memset(pw, 0, sizeof pw);
    int allowed = OPT_PASSWORD | OPT_VERBOSE | OPT_Q;
    if (cmd[0] == 'e') allowed |= OPT_O | OPT_F;
    if (cmd[0] == 'i') allowed = 0;
    int rc = parse(&c, argc, argv, 2, allowed);
    if (rc) goto out;
    if (c.npos != 1) {
        rc = zz_fail(ZZ_E_USAGE, "usage: zzip %s <archive.zz> [options]", cmd);
        goto out;
    }
    rc = zz_archive_open(&a, c.pos[0]);
    if (rc) goto out;
    opened = 1;
    int enc = zz_archive_is_encrypted(&a);
    int priv = zz_archive_is_private(&a);

    if (cmd[0] == 'i') {
        if (!priv && zz_archive_load(&a, NULL, 0) != ZZ_OK)
            fprintf(stderr, "zzip: warning: %s\n", zz_last_error());
        rc = zz_info(&a, stdout);
        goto out;
    }
    if (cmd[0] == 'l') {
        const char *p = NULL;
        if (priv) {
            rc = read_pw("Password: ", pw, sizeof pw);
            if (rc) goto out;
            p = pw;
        }
        rc = zz_archive_load(&a, p, 0);
        if (rc == ZZ_OK) rc = zz_list(&a, stdout, c.verbose);
        goto out;
    }
    const char *p = NULL;
    if (enc) {
        rc = read_pw("Password: ", pw, sizeof pw);
        if (rc) goto out;
        p = pw;
    }
    if (cmd[0] == 'e') {
        zz_archive_set_tmpdir(&a, c.output ? c.output : ".");
        rc = zz_archive_load(&a, p, 1);
        if (rc) goto out;
        zz_extract_opts eo;
        memset(&eo, 0, sizeof eo);
        eo.out_dir = c.output;
        eo.force = c.force;
        eo.verbose = c.verbose;
        eo.quiet = c.quiet;
        rc = zz_extract(&a, &eo);
    } else { /* test */
        rc = zz_archive_load(&a, p, 1);
        if (rc) goto out;
        rc = zz_test(&a, c.verbose && !c.quiet, stdout);
        if (rc == ZZ_OK && !c.quiet) printf("Archive OK\n");
    }
out:
    if (opened) zz_archive_close(&a);
    memset(pw, 0, sizeof pw);
    free(c.pos);
    return rc;
}

int zz_cli_main(int argc, char **argv) {
    if (argc < 2) {
        fputs(USAGE, stderr);
        return ZZ_E_USAGE;
    }
    const char *cmd = argv[1];
    int rc;
    if (!strcmp(cmd, "create") || !strcmp(cmd, "c")) {
        rc = cmd_create(argc, argv);
    } else if (!strcmp(cmd, "extract") || !strcmp(cmd, "x")) {
        rc = cmd_read("extract", argc, argv);
    } else if (!strcmp(cmd, "list") || !strcmp(cmd, "l")) {
        rc = cmd_read("list", argc, argv);
    } else if (!strcmp(cmd, "test") || !strcmp(cmd, "t")) {
        rc = cmd_read("test", argc, argv);
    } else if (!strcmp(cmd, "info") || !strcmp(cmd, "i")) {
        rc = cmd_read("info", argc, argv);
    } else if (!strcmp(cmd, "version") || !strcmp(cmd, "v") ||
               !strcmp(cmd, "--version")) {
        printf("zzip %s (format version %d)\n", ZZ_VERSION_STRING, ZZ_FORMAT_VERSION);
        return 0;
    } else if (!strcmp(cmd, "help") || !strcmp(cmd, "h") || !strcmp(cmd, "--help") ||
               !strcmp(cmd, "-h")) {
        fputs(USAGE, stdout);
        return 0;
    } else {
        zz_fail(ZZ_E_USAGE, "unknown command '%s' (try 'zzip help')", cmd);
        rc = ZZ_E_USAGE;
    }
    if (rc != ZZ_OK) fprintf(stderr, "zzip: %s\n", zz_last_error());
    return rc;
}
