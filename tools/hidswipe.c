// hidswipe - inject a synthetic finger swipe through the HID event system.
// Used to wake and unlock a device with no passcode so that browser work can
// proceed remotely. Root + IOKit access required.

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <dlfcn.h>
#include <mach/mach_time.h>

typedef void* IOHIDEventRef;
typedef void* IOHIDEventSystemClientRef;

int main(int argc, char** argv)
{
    void* h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) { printf("dlopen failed\n"); return 1; }
    IOHIDEventSystemClientRef (*clientCreate)(void*);
    int (*dispatch)(IOHIDEventSystemClientRef, IOHIDEventRef);
    IOHIDEventRef (*createDigitizer)(void*, uint64_t, int, unsigned, unsigned,
                                     unsigned, unsigned, double, double, double,
                                     double, double, unsigned char, unsigned char, unsigned);
    void (*cfRelease)(void*);
    *(void**)(&clientCreate) = dlsym(h, "IOHIDEventSystemClientCreateSimpleClient");
    *(void**)(&dispatch) = dlsym(h, "IOHIDEventSystemClientDispatchEvent");
    *(void**)(&createDigitizer) = dlsym(h, "IOHIDEventCreateDigitizerEvent");
    void* cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_NOW);
    *(void**)(&cfRelease) = dlsym(cf ? cf : RTLD_DEFAULT, "CFRelease");
    if (!clientCreate || !dispatch || !createDigitizer) { printf("missing symbols\n"); return 1; }

    setvbuf(stdout, NULL, _IONBF, 0);
    IOHIDEventSystemClientRef client = clientCreate(NULL);
    printf("client=%p\n", client);
    if (!client) return 1;

    /* finger: transducer type 2, index 0, identity 1
       eventMask bits: range = 1, touch = 2 */
    double ys[] = {0.92, 0.80, 0.65, 0.50, 0.35, 0.20};
    for (unsigned i = 0; i < sizeof(ys)/sizeof(ys[0]); i++) {
        unsigned mask = (i == 0 || i == sizeof(ys)/sizeof(ys[0]) - 1) ? 3u : 3u;
        unsigned char touch = (i == sizeof(ys)/sizeof(ys[0]) - 1) ? 0 : 1;
        IOHIDEventRef ev = createDigitizer(NULL, mach_absolute_time(), 2, 0, 1,
                                           mask, 0, 0.5, ys[i], 0, 0, 0, 1, touch, 0);
        if (!ev) { printf("no event %u\n", i); continue; }
        int rc = dispatch(client, ev);
        printf("dispatch %u y=%.2f touch=%u rc=%d\n", i, ys[i], touch, rc);
        if (cfRelease) cfRelease(ev);
        usleep(20000);
    }
    printf("DONE\n");
    return 0;
}
