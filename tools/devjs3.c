// devjs3 - like devjs2, plus a lab-only `addrOf(typedArray)` helper that
// returns the data pointer of a typed array. This simulates the memory
// disclosure that a real exploit would need, so the fake-JSCell step of the
// type-confusion exploit can be developed on the device without a UI.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>

typedef void* Ref;

static Ref addrOf(Ref ctx, Ref function, Ref thisObject, size_t argc, const Ref* argv, Ref* exception)
{
    (void)function; (void)thisObject;
    if (argc < 1) return NULL;
    Ref (*JSValueToObject_)(Ref, Ref, Ref*);
    void* (*JSObjectGetTypedArrayBytesPtr_)(Ref, Ref, Ref*);
    Ref (*JSValueMakeNumber_)(Ref, double);
    void* h = dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", RTLD_NOW);
    *(void**)(&JSValueToObject_) = dlsym(h, "JSValueToObject");
    *(void**)(&JSObjectGetTypedArrayBytesPtr_) = dlsym(h, "JSObjectGetTypedArrayBytesPtr");
    *(void**)(&JSValueMakeNumber_) = dlsym(h, "JSValueMakeNumber");
    if (!JSValueToObject_ || !JSObjectGetTypedArrayBytesPtr_ || !JSValueMakeNumber_) return NULL;
    Ref obj = JSValueToObject_(ctx, argv[0], exception);
    if (!obj) return NULL;
    void* p = JSObjectGetTypedArrayBytesPtr_(ctx, obj, exception);
    return JSValueMakeNumber_(ctx, (double)(uintptr_t)p);
}

int main(int argc, char** argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s file.js\n", argv[0]); return 2; }
    FILE* f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 2; }
    char* src = malloc(1 << 20);
    size_t n = fread(src, 1, (1 << 20) - 1, f);
    fclose(f);
    src[n] = 0;

    void* h = dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen failed\n"); return 2; }
    Ref (*groupCreate)(void);
    Ref (*ctxCreateInGroup)(Ref, Ref);
    Ref (*stringCreate)(const char*);
    void (*stringRelease)(Ref);
    Ref (*evaluate)(Ref, Ref, Ref, Ref, int, Ref*);
    Ref (*globalObject)(Ref);
    void (*setProperty)(Ref, Ref, Ref, Ref, unsigned, Ref*);
    Ref (*makeFunctionWithCallback)(Ref, Ref, void*);
    Ref (*valueToStringCopy)(Ref, Ref, Ref*);
    size_t (*stringMax)(Ref);
    size_t (*stringUtf8)(Ref, char*, size_t);
    *(void**)(&groupCreate) = dlsym(h, "JSContextGroupCreate");
    *(void**)(&ctxCreateInGroup) = dlsym(h, "JSGlobalContextCreateInGroup");
    *(void**)(&stringCreate) = dlsym(h, "JSStringCreateWithUTF8CString");
    *(void**)(&stringRelease) = dlsym(h, "JSStringRelease");
    *(void**)(&evaluate) = dlsym(h, "JSEvaluateScript");
    *(void**)(&globalObject) = dlsym(h, "JSContextGetGlobalObject");
    *(void**)(&setProperty) = dlsym(h, "JSObjectSetProperty");
    *(void**)(&makeFunctionWithCallback) = dlsym(h, "JSObjectMakeFunctionWithCallback");
    *(void**)(&valueToStringCopy) = dlsym(h, "JSValueToStringCopy");
    *(void**)(&stringMax) = dlsym(h, "JSStringGetMaximumUTF8CStringSize");
    *(void**)(&stringUtf8) = dlsym(h, "JSStringGetUTF8CString");
    if (!groupCreate || !ctxCreateInGroup || !stringCreate || !stringRelease || !evaluate ||
        !globalObject || !setProperty || !makeFunctionWithCallback) {
        fprintf(stderr, "missing JSC symbols\n"); return 2;
    }

    Ref group = groupCreate();
    Ref ctx = ctxCreateInGroup(group, NULL);
    Ref go = globalObject(ctx);
    Ref name = stringCreate("addrOf");
    Ref fn = makeFunctionWithCallback(ctx, NULL, (void*)addrOf);
    setProperty(ctx, go, name, fn, 0, NULL);

    Ref script = stringCreate(src);
    Ref exc = NULL;
    evaluate(ctx, script, NULL, NULL, 1, &exc);
    if (exc) {
        Ref s = valueToStringCopy(ctx, exc, NULL);
        if (s) {
            size_t cap = stringMax(s);
            char* buf = malloc(cap);
            if (buf) { stringUtf8(s, buf, cap); printf("THROW: %s\n", buf); free(buf); }
            stringRelease(s);
        } else printf("THROW\n");
    } else printf("OK\n");
    fflush(stdout);
    return 0;
}
