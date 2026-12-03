/*
 * The Chutes runtime bundle launcher (/chutes/bin/chutes and /chutes/libexec/chutes-python).
 *
 * A static-PIE musl binary, so it runs on any linux/amd64 image, including ones without a shell
 * or a glibc. It starts the bundled CPython through the bundled glibc loader:
 *
 *   /chutes/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /chutes/lib \
 *       /chutes/python/bin/python3.13 -I -B -m chutes.cli ARGS...
 *
 * No code the image supplies may run inside the bundle's Python, so before the exec it removes
 * every variable that makes the loader, Python, glibc or OpenSSL load something the image chose:
 * LD_* (LD_PRELOAD, LD_AUDIT, LD_LIBRARY_PATH, ...), PYTHON*, GCONV_PATH, GLIBC_TUNABLES,
 * OPENSSL_CONF, OPENSSL_MODULES and OPENSSL_ENGINES; then it sets OPENSSL_CONF to the bundle's own
 * configuration, and OPENSSL_MODULES and OPENSSL_ENGINES to directories that do not exist in the
 * bundle: unset, they fall back to the directories compiled into each OpenSSL copy
 * (python-build-standalone's /tools/deps/lib/ossl-modules, cryptography's /opt/pyca/...,
 * bittensor_wallet's /usr/lib64/openssl/engines), which are image paths.
 * --library-path applies to the Python process only. Programs the job starts for the image
 * inherit the cleaned environment; the job wrapper gives the application the image's own values
 * back (container_config "scrubbed_env").
 * -I ignores user site-packages and the script directory; -B never writes bytecode.
 * "chutes selftest ARGS" runs the bundle self-test instead of the SDK command line.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define LOADER "/chutes/lib/ld-linux-x86-64.so.2"
#define PYTHON "/chutes/python/bin/python3.13"
#define SELFTEST "/chutes/libexec/selftest.py"
#define OPENSSL_CONF_VALUE "OPENSSL_CONF=/chutes/etc/ssl/openssl.cnf"
#define OPENSSL_MODULES_VALUE "OPENSSL_MODULES=/chutes/lib/no-openssl-modules"
#define OPENSSL_ENGINES_VALUE "OPENSSL_ENGINES=/chutes/lib/no-openssl-engines"
#define MAX_ARGS 4096
#define MAX_ENV 4096

extern char **environ;

static int scrubbed(const char *entry)
{
    static const char *const prefixes[] = {"LD_", "PYTHON", NULL};
    static const char *const names[] = {
        "GCONV_PATH", "GLIBC_TUNABLES", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", NULL,
    };
    const char *equals = strchr(entry, '=');
    size_t length = equals ? (size_t)(equals - entry) : strlen(entry);

    for (int i = 0; prefixes[i]; i++)
        if (strncmp(entry, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    for (int i = 0; names[i]; i++)
        if (length == strlen(names[i]) && strncmp(entry, names[i], length) == 0)
            return 1;
    return 0;
}

int main(int argc, char **argv)
{
    static char *out[MAX_ARGS + 16];
    static char *env[MAX_ENV + 4];
    int n = 0, first = 1, e = 0;

    if (argc < 1 || argc > MAX_ARGS) {
        fputs("chutes runtime: argument count out of range\n", stderr);
        return 127;
    }
    for (char **entry = environ; entry && *entry; entry++) {
        if (scrubbed(*entry))
            continue;
        if (e >= MAX_ENV) {
            fputs("chutes runtime: environment too large\n", stderr);
            return 127;
        }
        env[e++] = *entry;
    }
    env[e++] = OPENSSL_CONF_VALUE;
    env[e++] = OPENSSL_MODULES_VALUE;
    env[e++] = OPENSSL_ENGINES_VALUE;
    env[e] = NULL;

    out[n++] = LOADER;
    out[n++] = "--inhibit-cache";
    out[n++] = "--library-path";
    out[n++] = "/chutes/lib";
    out[n++] = PYTHON;
    out[n++] = "-I";
    out[n++] = "-B";
#ifdef CHUTES_CLI
    if (argc > 1 && strcmp(argv[1], "selftest") == 0) {
        /* -S: verify the bundle files before any site-packages .pth file can run. */
        out[n++] = "-S";
        out[n++] = SELFTEST;
        first = 2;
    } else {
        out[n++] = "-m";
        out[n++] = "chutes.cli";
    }
#endif
    for (int i = first; i < argc; i++)
        out[n++] = argv[i];
    out[n] = NULL;
    execve(LOADER, out, env);
    perror("chutes runtime: exec " LOADER);
    return 127;
}
