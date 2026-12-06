# Tessera

Tessera is a web page that jailbreaks an iPhone 5 (`iPhone5,1`, A6, armv7s) on
iOS 10.3.3 (14G60). You open it in Safari on a stock phone, hold one button,
and the phone comes back up jailbroken, with a package manager and a boot
untether that survive reboots.

It installs no Cydia and no SSH.

The target is exact: `iPhone5,1` on iOS 10.3.3 build 14G60, kernel
`xnu-3789.70.16~4`. The payload reads `hw.machine` before its first write and
refuses anything else.

## What you get

- A persistent untethered jailbreak, using procyon's racoon-based boot chain.
- A stage0 bootstrap: dpkg 1.18.10, bash, coreutils, tar.
- APT 0.7.25.3 with gnupg and Berkeley DB, plus uikittools.
- Breakfast 1.1.0, our package manager app, installed through dpkg and APT
  instead of Cydia.
- A root filesystem that is writable while the untether is running, with
  writes committed through the normal HFS journal.
- Unsigned third-party binaries run once the untether has patched the kernel.

## Status

Experimental, on one device. It was developed and tested on one phone and is
not a jailbreak distribution or a public service: the installer runs from a
private host against hardware we own. The Safari landing is nondeterministic,
so a run can fail and need a reload. iOS 10.3.3 is end of life, so treat this
as a research tool for hardware you own.

## How it works

1. **WebContent entry.** A JavaScriptCore type confusion, CVE-2017-7117, gives
   `addrof` and `fakeobj` inside Safari's WebContent process. The page builds
   the objects needed to control execution and pivots `sp`/`lr` through
   `__longjmp` into a small ROP chain.
2. **Native code.** A write through the writable alias of JavaScriptCore's JIT
   memory, followed by `sys_cache_control`, starts native code in WebContent
   without a signature.
3. **Kernel access.** That code loads a small dylib, which runs sock_port to
   get a kernel task port (`tfp0`) and kernel read and write. The dylib then
   takes root credentials.
4. **Writable root filesystem.** Four pieces of in-memory state are changed
   for the current boot: the Lightweight Volume Manager write-protect byte for
   the System partition, the kernel configuration permission bit checked by
   the storage path, the HFS read-only flag, and the mount read-only flag.
   `mount(2)` is deliberately not called afterwards, because it did not return
   inside the exploit's teardown window on this phone. Normal writes still
   commit through the HFS journal.
5. **Bootstrap and untether.** The page supplies a stage0 tar, seven debs and
   the procyon untether tar. The dylib verifies every SHA-256, extracts
   stage0, installs the debs with dpkg, refreshes the application database
   with `uicache`, installs the untether layout, syncs and reboots.
6. **Boot.** launchd starts `/usr/libexec/wifiFirmwareLoaderLegacy`, which is
   a symlink to the stock `racoon` binary. racoon reads a crafted
   configuration, which starts a ROP stage, loads a second stage, and opens
   JavaScriptCore. A JavaScript payload then runs its own kernel exploit,
   patches the sandbox and code-signing checks, restores the stock loader and
   the stock launchd disabled list, runs the original firmware loader, and
   lets SpringBoard start.

## The two bugs that cost the most time

**A correct exploit failed on one missing file.** The procyon archive placed
its second-stage blob at `/var/root/procyon/stage2`, but the first-stage chain
opened `/etc/racoon/stage2`. The open failed, JavaScriptCore never loaded, and
launchd restarted the loader about every ten seconds. The phone sat at the
Apple logo while everything before that step was already correct. Copying the
verified blob to the path the first stage expects fixed the boot.

**The installer assumed tools that stock iOS does not have.** procyon's
installer replaces launchd's disabled list with one that disables SpringBoard,
backboardd, assertiond and others, then re-enables them at boot with
`launchctl` and `killall`. A clean 10.3.3 image has neither binary, so a
successful exploit could still leave a headless phone. Tessera keeps the stock
disabled list instead, and lets launchd start the interface as usual.

## Using it

1. Serve the page and its files. `bootstrap/worker/` is a Cloudflare Worker
   with KV storage that does this, including the small status endpoints the
   console uses. Any host that serves the files from the same origin works.
2. On the phone, open the console in Safari and hold the button. The console
   first checks the device: it refuses to run on anything but an iPhone on
   exactly iOS 10.3.3, and the payload refuses anything but `iPhone5,1`.
3. The page downloads stage0, the debs and the untether archive, verifies
   them, and hands them to the dylib. The screen can look frozen while the
   exploit runs.
4. The phone reboots on success. After it comes back, the console can verify
   the result (dpkg present, stage2 in place, kernel patches applied) and
   reports `Jailbroken`. Breakfast appears on the home screen.

If the page reports that the landing failed, reload it. That is the
nondeterministic part, not a device problem.

## What runs at boot

The untether patches the kernel on every boot, so the jailbreak does not
depend on the web page after installation. The stage files live on `/var` and
survive reboots. The stock loader is restored and run, and SpringBoard starts
normally.

`/bin/launchctl` is a 17-byte stub. dpkg's iOS build checks for it on `PATH`,
so the stub satisfies that check, but `launchctl enable` and `launchctl load`
do nothing. As a result, daemons installed into `/Library/LaunchDaemons` are
not started by procyon's boot payload. Keep that in mind before installing a
package that expects a daemon.

Two rules keep the boot reliable:

- keep the stock launchd disabled list, and do not install procyon's
  replacement;
- do not install procyon's deb, because its post-install script re-runs the
  installer and rewrites the layout that works.

## Repository layout

```
bootstrap/v0_payload.m        the installer and verifier that runs in WebContent
bootstrap/untar.c             in-process ustar extractor
bootstrap/mapper/             builds the page, the loader and the dylib
bootstrap/sockport/           sock_port kernel exploit (Jake James)
bootstrap/procyon/            the untether file set and its install notes
bootstrap/stage0/             stage0 bootstrap build notes
bootstrap/worker/             Cloudflare Worker that serves the page and files
bootstrap/run/                generated pages and the current dylib
bootstrap/debs/               debs installed on the device (not tracked)
exploit/                      the individual WebKit primitives and pages
site/                         the console and landing page
v0rtex/                       v0rtex sources and the WebContent patch
artifacts/                    built dylibs for this device
docs/report.md                Tessera engineering log, sections 56 to 182
docs/ios-8.4.1-notes.md       earlier iOS 8.4.1 notes, not part of Tessera
```

## Building

The page and dylib build with `bootstrap/mapper/build.sh`. It needs an
iPhoneOS 10.3 SDK, the armv7s dyld shared cache, and the payload sources. The
main inputs are environment variables:

```sh
SDK=/path/to/iPhoneOS10.3.sdk
DSC=/path/to/dyld_shared_cache_armv7s
PAYLOAD=../v0_payload.m
ENTRY=V0MAP.run
OUT=/tmp/out
./bootstrap/mapper/build.sh
```

`mkpage.py` turns the template into the page, and it accepts `TESSERA_NAMES`
to set the list of files the page fetches. The payload has compile-time modes
(`TESSERA_SITE` installs everything in one run, `TESSERA_PROBE` only checks
state); only one should be enabled at a time.

## Verifying a boot

With the page running after a reboot, the probe reports the state it can
check, for example:

```
probe: dpkg=1 launchctl=1 stage2=1 breakfast=1 pe=0
```

`pe=0` is `proc_enforce`, and the same probe reads the mapForIO and AMFI patch
sites. A device that reports `dpkg=0` or `stage2=0` was not installed.

## Recovery

The recovery path used during development was an erase restore with
`idevicerestore -e -y` and the matching 10.3.3 IPSW, followed by one more run
of the web installer. An update restore (no `-e`) keeps `/var`, but it also
kept the old untether files and did not boot. After any restore the system
volume is stock again, so the web installer has to be run once more.

## Caveats

- One phone, one build. Do not expect it to work elsewhere.
- The exploit path is old and depends on public bugs that Apple fixed years
  ago.
- The kernel patches last for the current boot only; the untether reapplies
  them each time.
- This repository contains the full implementation. The Labs write-up at
  labs.nnx.fyi describes how it works without code.

## Credits

- CVE-2017-7117, the WebKit bug used for the entry: lokihardt.
- v0rtex: Siguza, MIT licensed. The source is in `v0rtex/`.
- sock_port: Jake James. The source is in `bootstrap/sockport/`.
- procyon, the boot untether: staturnzz.
- idevicerestore: the libimobiledevice project.
- dpkg and APT packages: saurik and the Debian project.

## License

Original code in this repository is MIT licensed, see `LICENSE`.

Third-party components keep their own licenses. v0rtex and procyon are MIT
(`v0rtex/LICENSE`, `bootstrap/procyon/LICENSE`). sock_port is credited in
`NOTICE.md` and is not relicensed here. Apple binaries and the package debs are
not included in this repository.
