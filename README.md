# Tessera

Full exploitation chain for **iPhone 5,1 (A6, armv7) on iOS 10.3.3 (14G60)**, from a Safari web page to **kernel read/write**.

This repository is the working record and the code for a device-verified chain:

| # | stage | result |
|---|-------|--------|
| 1 | JavaScriptCore type confusion (CVE-2017-7117) | addrof / fakeobj / arbitrary R/W inside WebContent |
| 2 | fake JSCell / fake MethodTable + `__longjmp` pivot | controlled ROP in WebContent |
| 3 | JIT alias write + `sys_cache_control` | native code execution in WebContent |
| 4 | v0rtex IOSurfaceRoot UAF (CVE-2017-13861) via `dlopen` | sandbox escape, `tfp0` |
| 5 | `mach_vm_*` on `tfp0` | kernel read + kernel write, device-verified |

## Evidence (device syslog)

WebContent code execution:

```
com.apple.WebKit.WebContent(libsystem_trace.dylib)[2515] <Notice>: PWNED-EXEC
com.apple.WebKit.WebContent(libsystem_trace.dylib)[2517] <Notice>: PWNED-EXEC
com.apple.WebKit.WebContent(libsystem_trace.dylib)[2518] <Notice>: PWNED-EXEC
```

IOSurfaceRoot reachable from the WebContent sandbox:

```
com.apple.WebKit.WebContent(...)[2523] <Notice>: IOSVC=0
```

v0rtex inside WebContent (sandbox escape + kernel R/W):

```
V0RTEX-CB tfp0=0x304007 kbase=0xa0601000 kr=0 magic=0xfeedface out=4
V0RTEX-KALLOC addr=0x80004000 kr=0
V0RTEX-KWRITE addr=0x80004000 w=0x50574e44 wr=0 rr=0 r=0x50574e44 ro=4
V0RTEX-DONE kr=0
```

`0xfeedface` is `MH_MAGIC`, read from the kernel base through `tfp0`. The write
test allocates a page in the kernel map, writes `DNWP`, and reads it back.

## Repository layout

```
docs/report.md                 Tessera engineering log (§56–§182)
docs/ios-8.4.1-notes.md         earlier iOS 8.4.1 notes (not Tessera)
exploit/cve7117.js             JSC primitives (addrof/fakeobj/arb R/W)
exploit/cve7117.html           primitive demo page
exploit/exec22.html            WebContent native code-exec chain
exploit/alw1.html              JIT alias write + sys_cache_control chain
exploit/dyl3.html              dlopen/dlsym test (unsigned dylib in WebContent)
exploit/tmp2.html              TMPDIR probe (writable container path)
exploit/iosvc1.html            IOSurfaceRoot sandbox feasibility probe
exploit/v0run.html             dlopen("v0rtex.dylib") -> run_v0rtex()
exploit/leakserv.py            threadserv.py  lab HTTP/beacon servers
tools/devjs3.c                 device JSC runner with lab addrOf()
tools/devbatch.c               device JSC batch runner (resume on crash)
tools/devbatch2.c              batch runner that reports JS exceptions
tools/hidswipe.c               HID event injector (lock-screen experiments)
tools/dsc.py                   iOS 10 armv7s dyld shared cache reader
v0rtex/v0_entry.m              dylib entry: callback + kernel read/write proof
v0rtex/patches/                v0rtex changes for WebContent (GC non-fatal)
v0rtex/LICENSE                 v0rtex is MIT (Siguza)
artifacts/v0rtex.dylib         built armv7 iOS 10.3.3 dylib (this device)
```


## Console

The private front-end lives in `site/` and is served from
`https://tessera.nnx.fyi/` (access-key gate) and
`https://tessera.nnx.fyi/b/<token>/` (console). It is a single-screen field
console built for 320x568: terminal, hold-to-confirm jailbreak key, options,
install plan and recovery. The Worker routes and KV keys are documented in
`site/README.md`; `bootstrap/worker/deploy-worker.sh` deploys it.

## Bootstrap and Cydia-free install

`bootstrap/` contains the post-exploit installer. After v0rtex, the
WebContent process has the kernel's credentials (`uid 0`, unsandboxed), so the
callback can install packages directly with `dpkg`:

- `bootstrap/run_payload.html` fetches the debs from the private host and
  hands the buffer to the loader; `bootstrap/v0_payload.m` writes, verifies and
  installs them.
- `bootstrap/worker/` is the Cloudflare Worker at `tessera.nnx.fyi`.
- `bootstrap/retry.sh` retries across v0rtex failures.
- `bootstrap/README.md` records the verified syslog and the iOS 10 `dlopen`
  size limit (do not embed the debs in the dylib).

On the test device Cydia was purged and Breakfast became the only package
manager; a later run with apt7/Breakfast removed reinstalled them from the
exploit (`TESSERA-DPKG status=0`).

## Chain notes

1. **CVE-2017-7117.** The `for-in` index variable mutated inside a nested
   `for-of` leaves `get_direct_pname` assuming a string. Passing a typed array
   makes its `m_vector` (offset 16 on armv7) the fake `StringImpl`, giving a
   free of the backing store and then addrof/fakeobj/arbitrary R/W.
2. **Code execution.** The construct bug (`new x(x = ...)`) calls an
   attacker-chosen MethodTable entry. `__longjmp` pivots `sp`/`lr` from the
   fake object; a trampoline chain calls
   `jitWriteFunction`/`memmove` and `sys_cache_control`, then jumps into the
   JIT page. Payloads < 0x30 bytes work through memmove's small-copy path;
   larger payloads need the alias write + `sys_cache_control(2, code, size)`.
3. **Sandbox escape.** The WebContent sandbox permits `IOSurfaceRoot` and
   `dlopen` of an unsigned dylib in Safari's container `tmp/`. A patched
   v0rtex (MIT) runs in-process and tolerates the sandbox's denial of
   `mach_zone_force_gc`. The original 64 MB `FILL_MEMSIZE` works in WebContent;
   the successful runs used it unchanged.
4. **Kernel R/W.** The v0rtex callback receives `tfp0` and `kbase`; the dylib
   proves a read (`MH_MAGIC`) and a write/read round-trip via `mach_vm_*`.

## Build / run

Compile the dylib (upstream v0rtex checkout + patch):

```sh
clang -target armv7-apple-ios10.3 -isysroot <iPhoneOS10.3.sdk> -marm -O2 \
  -fno-objc-arc -dynamiclib -I<v0rtex>/src -o v0rtex.dylib \
  <v0rtex>/src/v0rtex.m <v0rtex>/src/offsets.m v0_entry.m \
  -Wl,-undefined,dynamic_lookup
```

Deploy `v0rtex.dylib` into Safari's container tmp (the path is printed by
`exploit/tmp2.html`), chmod 755, then open `exploit/v0run.html` from the
served repo. The page runs the JSC chain, writes the loader shellcode into the
JIT pool, `dlopen`s the dylib, and calls `run_v0rtex()`.

The exploit is nondeterministic, like the original v0rtex: a run may return
`KERN_FAILURE` early; retrying with a fresh WebContent process succeeds.

## Caveats

- This is a **private research record**. It targets an obsolete iOS version
  and is not a maintained jailbreak distribution.
- It does **not** package persistence, a bootstrap, rootfs remount, or
  AMFI/sandbox disarm. On this device those already exist via h3lix/procyon.
- The kernel bug (CVE-2017-13861) and the WebKit bug (CVE-2017-7117) are
  public. Credits: lokihardt (WebKit), Ian Beer (IOSurface), Siguza (v0rtex).
- v0rtex is MIT licensed; see `v0rtex/LICENSE`. The v0rtex source is not
  vendored here, only the patch and the entry point.

## License

The original code in this repository is provided for private security
research. v0rtex-derived material retains its MIT license.
