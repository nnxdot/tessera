// Minimal gzip + ustar extractor for the Tessera stage0 image.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/types.h>

int g_untar_errors = 0;
int g_untar_skip_var = 0;
int g_untar_skip_danger = 0;
int g_untar_only_danger = 0;
int g_untar_skip_boot_links = 0;
int g_untar_only_boot_links = 0;
int g_untar_fsync_errors = 0;

static int is_activation_plist(const char *path)
{
    static const char suffix[] = "var/db/com.apple.xpc.launchd/disabled.plist";
    size_t n = strlen(path), s = sizeof suffix - 1;
    return n >= s && strcmp(path + n - s, suffix) == 0;
}

static int has_suffix(const char *path, const char *suffix)
{
    size_t n = strlen(path), s = strlen(suffix);
    return n >= s && strcmp(path + n - s, suffix) == 0;
}

/* These two links make Procyon run at the next boot.  They are extracted in
   a separate pass only after every backing file has been fsync'd and the
   journal has been committed. */
static int is_boot_link(const char *path)
{
    return has_suffix(path, "usr/libexec/wifiFirmwareLoaderLegacy") ||
           has_suffix(path, "etc/racoon/racoon.conf");
}

#ifdef USE_DLOPEN_ZLIB
#include <dlfcn.h>
typedef void *gzFile;
static gzFile (*p_gzopen)(const char *, const char *);
static int (*p_gzread)(gzFile, void *, unsigned);
static int (*p_gzclose)(gzFile);
static int zinit(void)
{
    void *h = dlopen("/usr/lib/libz.dylib", RTLD_NOW);
    if (!h) h = dlopen("libz.dylib", RTLD_NOW);
    if (!h) return -1;
    p_gzopen = dlsym(h, "gzopen");
    p_gzread = dlsym(h, "gzread");
    p_gzclose = dlsym(h, "gzclose");
    return (p_gzopen && p_gzread && p_gzclose) ? 0 : -1;
}
#define gzopen p_gzopen
#define gzread p_gzread
#define gzclose p_gzclose
#elif defined(NO_GZIP)
typedef int gzFile;
static int zinit(void) { return 0; }
static gzFile gzopen(const char *p, const char *m) { (void)m; return open(p, O_RDONLY); }
static int gzread(gzFile fd, void *b, unsigned n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, (char *)b + off, n - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    return (int)off;
}
static int gzclose(gzFile fd) { return close(fd); }
#else
#include <zlib.h>
static int zinit(void) { return 0; }
#endif

static void skip_member(gzFile gz, unsigned long long size)
{
    unsigned long long left = size;
    while (left) {
        unsigned char b[512];
        unsigned c = left > sizeof b ? (unsigned)sizeof b : (unsigned)left;
        gzread(gz, b, c);
        left -= c;
    }
    unsigned long long pad = (512 - (size % 512)) % 512;
    if (pad) {
        unsigned char b[512];
        gzread(gz, b, (unsigned)pad);
    }
}

#define MAXPATH 4096

struct dirmode { char *path; mode_t mode; struct dirmode *next; };
static struct dirmode *dirs;

static int mkpath(const char *path, mode_t mode)
{
    char tmp[MAXPATH];
    size_t n = strlen(path);
    if (n >= sizeof tmp) return -1;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST && errno != EISDIR) { g_untar_errors++; return -1; }
        *p = '/';
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST && errno != EISDIR) { g_untar_errors++; return -1; }
    return 0;
}

static void remember_dir(const char *path, mode_t mode)
{
    struct dirmode *d = malloc(sizeof *d);
    if (!d) return;
    d->path = strdup(path);
    d->mode = mode;
    d->next = dirs;
    dirs = d;
}

static int safe_join(char *out, size_t outsz, const char *dst, const char *name)
{
    if (!name || !*name) return -1;
    if (name[0] == '.' && name[1] == '/') name += 2;
    if (!*name) return -1;
    if (name[0] == '/' || strstr(name, "..")) return -1;
    int n = snprintf(out, outsz, "%s/%s", dst, name);
    return (n > 0 && (size_t)n < outsz) ? 0 : -1;
}

static unsigned long long octal(const char *p, size_t n)
{
    unsigned long long v = 0;
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '0')) i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) v = v * 8 + (p[i] - '0');
    return v;
}

static int write_all(int fd, const unsigned char *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

int extract_tgz(const char *archive, const char *dst)
{
    if (zinit() != 0) { syslog(LOG_NOTICE, "zlib unavailable\n"); return -1; }
    gzFile gz = gzopen(archive, "rb");
#ifdef NO_GZIP
    syslog(LOG_NOTICE, "open %s fd=%d errno=%d\n", archive, (int)gz, errno);
#endif
    if (!gz || (int)gz == -1) { syslog(LOG_NOTICE, "open %s failed: %s\n", archive, strerror(errno)); return -1; }
    unsigned char hdr[512];
    char longname[1024] = {0}, longlink[1024] = {0};

    for (;;) {
        int got = gzread(gz, hdr, 512);
#ifdef NO_GZIP
        syslog(LOG_NOTICE, "hdr got=%d type=%c name=%.20s\n", got, got == 512 ? (char)hdr[156] : '?', hdr);
#endif
        if (got == 0) break;
        if (got != 512) { syslog(LOG_NOTICE, "short header\n"); break; }
        int zero = 1;
        for (int i = 0; i < 512; i++) if (hdr[i]) { zero = 0; break; }
        if (zero) break;

        char name[256], prefix[256], linkname[256];
        memset(name, 0, sizeof name); memset(prefix, 0, sizeof prefix); memset(linkname, 0, sizeof linkname);
        memcpy(name, hdr, 100);
        memcpy(prefix, hdr + 345, 155);
        memcpy(linkname, hdr + 157, 100);
        unsigned long long size = octal((char *)hdr + 124, 12);
        mode_t mode = (mode_t)octal((char *)hdr + 100, 8);
        char type = (char)hdr[156];

        char full[1024];
        if (longname[0]) { snprintf(full, sizeof full, "%s", longname); longname[0] = 0; }
        else if (prefix[0]) snprintf(full, sizeof full, "%s/%s", prefix, name);
        else snprintf(full, sizeof full, "%s", name);
        char lnk[1024];
        if (longlink[0]) { snprintf(lnk, sizeof lnk, "%s", longlink); longlink[0] = 0; }
        else snprintf(lnk, sizeof lnk, "%s", linkname);

        if (type == 'L') { // GNU long name
            size_t take = size < sizeof longname - 1 ? (size_t)size : sizeof longname - 1;
            gzread(gz, longname, (unsigned)take);
            longname[take] = 0;
            unsigned long long rest = size - take;
            while (rest) { unsigned char skip[512]; unsigned c = rest > 512 ? 512 : (unsigned)rest; gzread(gz, skip, c); rest -= c; }
            unsigned long long pad = (512 - (size % 512)) % 512;
            if (pad) { unsigned char skip[512]; gzread(gz, skip, (unsigned)pad); }
            continue;
        }
        if (type == 'K') {
            size_t take = size < sizeof longlink - 1 ? (size_t)size : sizeof longlink - 1;
            gzread(gz, longlink, (unsigned)take);
            longlink[take] = 0;
            unsigned long long rest = size - take;
            while (rest) { unsigned char skip[512]; unsigned c = rest > 512 ? 512 : (unsigned)rest; gzread(gz, skip, c); rest -= c; }
            unsigned long long pad = (512 - (size % 512)) % 512;
            if (pad) { unsigned char skip[512]; gzread(gz, skip, (unsigned)pad); }
            continue;
        }

        if (type == 'x' || type == 'g') {
            unsigned long long left = size;
            while (left) { unsigned char skip[512]; unsigned c = left > 512 ? 512 : (unsigned)left; gzread(gz, skip, c); left -= c; }
            unsigned long long pad = (512 - (size % 512)) % 512;
            if (pad) { unsigned char skip[512]; gzread(gz, skip, (unsigned)pad); }
            continue;
        }

        if (g_untar_only_danger && !is_activation_plist(full)) {
            skip_member(gz, size);
            continue;
        }
        if (g_untar_skip_danger && is_activation_plist(full)) {
            skip_member(gz, size);
            continue;
        }
        if (g_untar_only_boot_links && !is_boot_link(full)) {
            skip_member(gz, size);
            continue;
        }
        if (g_untar_skip_boot_links && is_boot_link(full)) {
            skip_member(gz, size);
            continue;
        }
        if (g_untar_skip_var && strncmp(full, "./var", 5) == 0) {
            skip_member(gz, size);
            continue;
        }
        char path[MAXPATH];
        if (safe_join(path, sizeof path, dst, full) != 0) {
            syslog(LOG_NOTICE, "skip unsafe %s\n", full);
        } else if (type == '5') {
            mkpath(path, 0755);
            remember_dir(path, mode ? mode : 0755);
        } else if (type == '2') {
            char parent[MAXPATH];
            snprintf(parent, sizeof parent, "%s", path);
            char *slash = strrchr(parent, '/');
            if (slash) { *slash = 0; mkpath(parent, 0755); }
            unlink(path);
            if (symlink(lnk, path) != 0) { g_untar_errors++; syslog(LOG_NOTICE, "symlink %s: %s\n", path, strerror(errno)); }
        } else if (type == '1') {
            char target[MAXPATH];
            if (safe_join(target, sizeof target, dst, lnk) == 0) {
                unlink(path);
                if (link(target, path) != 0) { g_untar_errors++; syslog(LOG_NOTICE, "link %s: %s\n", path, strerror(errno)); }
            }
        } else if (type == '0' || type == '\0' || type == '7') {
            char parent[MAXPATH];
            snprintf(parent, sizeof parent, "%s", path);
            char *slash = strrchr(parent, '/');
            if (slash) { *slash = 0; if (mkpath(parent, 0755) != 0) { g_untar_errors++; syslog(LOG_NOTICE, "mkdir %s: %s\n", parent, strerror(errno)); } }
            if (strstr(path, "/var/lib/dpkg/status") && access(path, F_OK) == 0) {
                unsigned long long left = size;
                unsigned char buf[65536];
                while (left) {
                    unsigned chunk = left > sizeof buf ? (unsigned)sizeof buf : (unsigned)left;
                    int r = gzread(gz, buf, chunk);
                    if (r <= 0) break;
                    left -= (unsigned)r;
                }
            } else {
                int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode ? mode : 0644);
                if (fd < 0) { g_untar_errors++; syslog(LOG_NOTICE, "open %s: %s\n", path, strerror(errno)); }
                else {
                    unsigned long long left = size;
                    unsigned char buf[65536];
                    while (left) {
                        unsigned chunk = left > sizeof buf ? (unsigned)sizeof buf : (unsigned)left;
                        int r = gzread(gz, buf, chunk);
                        if (r <= 0) break;
                        if (write_all(fd, buf, (size_t)r) != 0) {
                            g_untar_errors++;
                            syslog(LOG_NOTICE, "write %s: %s\n", path, strerror(errno));
                            break;
                        }
                        left -= (unsigned)r;
                    }
                    /* report the size actually on the file */
                    {
                        off_t sz = lseek(fd, 0, SEEK_END);
                        if (sz < 0 || (unsigned long long)sz != size) {
                            g_untar_errors++;
                            syslog(LOG_NOTICE, "short %s: %lld/%llu\n", path,
                                   (long long)sz, (unsigned long long)size);
                        }
                    }
                    if (fsync(fd) != 0) {
                        g_untar_fsync_errors++;
                        syslog(LOG_NOTICE, "fsync %s: %s\n", path, strerror(errno));
                    }
                    fchmod(fd, mode ? mode : 0644);
                    close(fd);
                    chmod(path, mode ? mode : 0644);
                }
            }
        }
        // skip padding for members whose data we did not consume
        if (type != '0' && type != '\0' && type != '7') {
            unsigned long long pad = (512 - (size % 512)) % 512;
            if (pad) { unsigned char skip[512]; gzread(gz, skip, (unsigned)pad); }
        } else {
            unsigned long long pad = (512 - (size % 512)) % 512;
            if (pad) { unsigned char skip[512]; gzread(gz, skip, (unsigned)pad); }
        }
    }
    gzclose(gz);

    for (struct dirmode *d = dirs; d; d = d->next) chmod(d->path, d->mode);
    return 0;
}

#ifdef UNTAR_MAIN
int main(int argc, char **argv)
{
    if (argc < 3) { syslog(LOG_NOTICE, "usage: %s archive.tar.gz dest\n", argv[0]); return 2; }
    return extract_tgz(argv[1], argv[2]) == 0 ? 0 : 1;
}
#endif
