# JIT mapper (stock-safe first stage)

Stock WebContent has `dynamic-codesigning` but **not**
`com.apple.private.amfi.can-load-unsigned-code`, and stock `amfid` is running.
A file-backed `dlopen()` of our unsigned dylib is therefore rejected before
v0rtex ever runs. The mapper removes `dlopen` from the chain entirely.

## How it works

1. The page fetches the installer dylib as bytes (no file is executed).
2. It computes the shared-cache slide from the exploit (a UClass method
   pointer), then patches every external bind in the image bytes with
   `symbol + slide`. The bind/rebase lists come from
   `llvm-objdump --macho --bind/--rebase`, resolved offline against the armv7s
   dyld shared cache (`mapgen.py`).
3. It copies the image-relative rebase offsets past the image
   (`align(size, 0x1000)`; see `V0MAP.tab`).  Do not put them at `0x10000`:
   that is `__DATA` now and the loader would rebase the table over the real
   pointers.
4. The proven JSC code-exec chain writes a small ARM loader into the JIT code
   page and jumps to it. The loader:
   - `mmap`s a fresh RW image (plain `MAP_PRIVATE|MAP_ANON`; `MAP_JIT` is
     refused for WebContent on this kernel),
   - copies the image, adds the load base to every rebase slot,
   - `mprotect`s `__TEXT` RX and `__DATA` RW,
   - flushes with `sys_cache_control(2, base, len)`,
   - `mmap`s a 1 MB stack (256 KB and 64 KB are tried next, then
     `malloc(0x20000)`), and sets `sp` before logging because `syslog` does
     not preserve `r9`,
   - calls `base + entry` with the payload buffer.
5. No `dlopen`, no file-backed code, no AMFI validation of our image.

`entry` is `run_v0rtex_payload` in production and `tessera_map_test` for the
mapping self-test (logs uid/euid and writes a marker file).

## Verified on device (iPhone5,1 / 10.3.3)

- `TM ok <base> 0` — mmap + mprotect, then `TESSERA-MAP-ENTRY ok uid=501`.
- `V0RTEX-START` → `TESSERA-CB tfp0=… kbase=0x97001000 uid=0 euid=0`.
- `TESSERA-DONE dpkg=0 apt=0 breakfast=0`, `V0RTEX-DONE kr=0` — the full
  install with **no dlopen**.

## Build

    SDK=… DSC=… SRC=… ./build.sh

Inputs: iPhoneOS 10.3 SDK, armv7s dyld shared cache, v0rtex sources.
Outputs: `out/v0rtex.dylib`, `out/v0map.js`, `run.html`.

## Debug build

`verify_payload.m` is a copy of `v0_payload.m` with two extra entries used
while chasing the stock path:

- `tessera_probe()` — prints `P1..P9`, calls `get_offsets()`,
  `mach_task_self()`, `mach_host_self()`, `host_page_size()` and finally
  `v0rtex()` with a logging callback.
- `tessera_remount_test()` and `tessera_map_test()`.

Build it exactly like the payload but from `verify_payload.m`, then point the
page at `V0MAP.probe` (probe) or `V0MAP.entry` (real). Both are exported in
`v0map.js` by `genjs.py`.

**Never log with `vsnprintf` in this process** — any such call kills
WebContent (section 116 of `docs/report.md`). Use `NSLog` only.
