#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <sys/stat.h>
#import <spawn.h>
#import <sys/wait.h>
#import <string.h>
#import <stdlib.h>
#import "v0rtex.h"
#import "offsets.h"

extern char **environ;
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t*);

extern const unsigned char deb0_start[], deb0_end[];
extern const unsigned char deb1_start[], deb1_end[];
extern const unsigned char deb2_start[], deb2_end[];
extern const unsigned char deb3_start[], deb3_end[];
extern const unsigned char deb4_start[], deb4_end[];

struct blob { const unsigned char *s, *e; const char *name; };
static struct blob blobs[] = {
    { deb0_start, deb0_end, "apt7-lib_0.7.25.3-14_iphoneos-arm.deb" },
    { deb1_start, deb1_end, "apt7-key_0.7.25.3-3_iphoneos-arm.deb" },
    { deb2_start, deb2_end, "berkeleydb_4.6.21-5_iphoneos-arm.deb" },
    { deb3_start, deb3_end, "apt7_0.7.25.3-9_iphoneos-arm.deb" },
    { deb4_start, deb4_end, "com.breakfast.app_1.1.0_iphoneos-arm.deb" },
};

static int write_file(const char *path, const void *data, size_t n, mode_t mode)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, (const char *)data + off, n - off);
        if (w <= 0) { int e = -errno; close(fd); return e; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int run(char *const argv[])
{
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, "/var/tmp/tessera/install.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    posix_spawn_file_actions_addopen(&fa, 2, "/var/tmp/tessera/install.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return -rc;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -errno;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128 + WTERMSIG(st);
}

static kern_return_t v0_cb(task_t tfp0, kptr_t kbase, void *data)
{
    uint32_t magic = 0;
    mach_vm_size_t outsize = 0;
    kern_return_t kr = mach_vm_read_overwrite(tfp0, (mach_vm_address_t)kbase, 4,
                                              (mach_vm_address_t)&magic, &outsize);
    NSLog(@"TESSERA-CB tfp0=0x%x kbase=0x%x kr=%d magic=0x%x uid=%d euid=%d",
          (unsigned)tfp0, (unsigned)kbase, (int)kr, magic, getuid(), geteuid());

    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
    mkdir("/var/tmp", 0755);
    mkdir("/var/tmp/tessera", 0755);
    unlink("/var/tmp/tessera/install.log");

    char paths[5][128];
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        snprintf(paths[i], sizeof(paths[i]), "/var/tmp/tessera/%s", blobs[i].name);
        size_t n = (size_t)(blobs[i].e - blobs[i].s);
        int r = write_file(paths[i], blobs[i].s, n, 0644);
        NSLog(@"TESSERA-BLOB %s n=%lu r=%d", blobs[i].name, (unsigned long)n, r);
        if (r != 0) ok = 0;
    }
    if (!ok) { NSLog(@"TESSERA-FAIL blob write"); return KERN_FAILURE; }

    char *dpkg_argv[16] = {
        "/usr/bin/dpkg", "-i",
        "--force-confdef", "--force-confold", "--force-depends",
        paths[0], paths[1], paths[2], paths[3], paths[4], NULL
    };
    int st = run(dpkg_argv);
    NSLog(@"TESSERA-DPKG status=%d log=/var/tmp/tessera/install.log", st);

    const char *src = "deb http://apps.nnx.fyi/repo/ ./\n";
    mkdir("/etc/apt/sources.list.d", 0755);
    int sr = write_file("/etc/apt/sources.list.d/breakfast.list", src, strlen(src), 0644);
    NSLog(@"TESSERA-SOURCE r=%d", sr);

    char *uc_argv[] = { "/usr/bin/uicache", NULL };
    int uc = run(uc_argv);
    NSLog(@"TESSERA-UICACHE status=%d", uc);

    NSLog(@"TESSERA-DONE uid=%d apt=%d breakfast=%d",
          getuid(), access("/usr/bin/apt-get", X_OK),
          access("/Applications/Breakfast.app/Breakfast", X_OK));
    return KERN_SUCCESS;
}

__attribute__((visibility("default"))) int run_v0rtex(void)
{
    offsets_t *off = get_offsets();
    if (!off) { NSLog(@"V0RTEX-NOOFF"); return -1; }
    NSLog(@"V0RTEX-START base=0x%x ver=%s", (unsigned)off->base, off->version);
    kern_return_t kr = v0rtex(off, v0_cb, NULL);
    NSLog(@"V0RTEX-DONE kr=%d", (int)kr);
    return (int)kr;
}
