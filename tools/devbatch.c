// devbatch.c - evaluate many JavaScript files with the device's JavaScriptCore.
//
//   devbatch <listfile> [start_index]
//
// The list file contains one path per line. Prints "IDX <n> RUN <path>" before
// each file and "IDX <n> OK" after. A per-file alarm exits with status 124 on a
// hang so the caller can resume from the next index.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <dlfcn.h>

typedef void* Ref;

static void onAlarm(int sig) { (void)sig; _exit(124); }

int main(int argc, char** argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s listfile [start]\n", argv[0]); return 2; }
    int start = argc > 2 ? atoi(argv[2]) : 0;

    void* h = dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen failed\n"); return 2; }
    Ref (*groupCreate)(void);
    Ref (*ctxCreateInGroup)(Ref, Ref);
    Ref (*stringCreate)(const char*);
    void (*stringRelease)(Ref);
    Ref (*evaluate)(Ref, Ref, Ref, Ref, int, Ref*);
    *(void**)(&groupCreate) = dlsym(h, "JSContextGroupCreate");
    *(void**)(&ctxCreateInGroup) = dlsym(h, "JSGlobalContextCreateInGroup");
    *(void**)(&stringCreate) = dlsym(h, "JSStringCreateWithUTF8CString");
    *(void**)(&stringRelease) = dlsym(h, "JSStringRelease");
    *(void**)(&evaluate) = dlsym(h, "JSEvaluateScript");
    if (!groupCreate || !ctxCreateInGroup || !stringCreate || !stringRelease || !evaluate) return 2;

    signal(SIGALRM, onAlarm);
    setvbuf(stdout, NULL, _IONBF, 0);

    FILE* list = fopen(argv[1], "r");
    if (!list) { perror("list"); return 2; }
    char* buf = malloc(1 << 20);
    Ref group = groupCreate();
    char line[512];
    int idx = 0;

    while (fgets(line, sizeof line, list)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (!len) continue;
        if (idx < start) { idx++; continue; }

        FILE* f = fopen(line, "rb");
        if (!f) { printf("IDX %d SKIP %s\n", idx, line); idx++; continue; }
        size_t n = fread(buf, 1, (1 << 20) - 1, f);
        fclose(f);
        buf[n] = 0;

        printf("IDX %d RUN %s\n", idx, line);
        alarm(6);
        Ref ctx = ctxCreateInGroup(group, NULL);
        Ref script = stringCreate(buf);
        Ref exc = NULL;
        evaluate(ctx, script, NULL, NULL, 1, &exc);
        alarm(0);
        stringRelease(script);
        printf("IDX %d OK\n", idx);
        idx++;
    }
    printf("BATCH DONE %d\n", idx);
    return 0;
}
