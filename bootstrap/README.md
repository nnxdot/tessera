# bootstrap

The post-exploitation side of Tessera: the payload that runs inside Safari's
WebContent process, the build tooling for the page and dylib, and the Worker
that serves them.

## How a run works

1. The page fetches `__stage0.tar`, the seven debs and `__procyon.tar` from the
   same origin, then packs them into one buffer:
   `u32 nameLen, name, u32 dataLen, data` for each file.
2. It lands the WebKit chain and hands that buffer to the dylib.
3. `v0_payload.m` verifies each file's SHA-256, writes it to `TMPDIR/tessera`,
   extracts stage0, installs the debs with `dpkg`, refreshes the application
   database with `uicache`, installs the untether layout, syncs and reboots.

Files already present in `/var/mobile/Media` win over the buffer, which is
handy when testing over USB.

## Payload modes

`v0_payload.m` is compiled with one mode at a time. Each mode ends in a
`while (1) sleep(1)`, so the compiler drops everything after it; enabling two
modes silently removes code.

| define | what it does |
|---|---|
| `TESSERA_SITE` | one-run install: stage0, debs, uicache, untether, reboot |
| `TESSERA_UNTETHER` | only re-install and verify the untether layout |
| `TESSERA_PROBE` | read-only state check (`dpkg`, `launchctl`, stage2, patches) |
| `TESSERA_BOOTSTRAP*` | development variants of the deb install |
| `TESSERA_STATECHECK`, `TESSERA_PREFLIGHT`, `TESSERA_POSTCHECK` | development checks |

Every payload refuses to run unless `hw.machine` is `iPhone5,1`.

## Build

`mapper/build.sh` builds the loader, the dylib and the page. Inputs are
environment variables:

```sh
SDK=/path/to/iPhoneOS10.3.sdk
DSC=/path/to/dyld_shared_cache_armv7s
PAYLOAD=../v0_payload.m
ENTRY=V0MAP.run
OUT=/tmp/out
./mapper/build.sh
```

`mapper/mkpage.py` turns the page template into the served page and accepts
`TESSERA_NAMES` to set the file list the page fetches. The stamps on
`v0map.js` and `v0rtex.dylib` come from the build output.

## Serving

`worker/` is a Cloudflare Worker over KV. `worker/deploy-kv-api.sh` uploads the
files with the API (token in `bootstrap/.token` or `CLOUDFLARE_API_TOKEN`). The
Worker serves root-level files without the access key, so treat the file names,
not the token, as public; the console at `/b/<token>/` is the gated part.

## Untether rules

- Do not install procyon's deb. Its post-install script re-runs the installer
  and rewrites the layout that works.
- Keep the stock launchd disabled list. procyon's replacement disables
  SpringBoard and expects `launchctl` and `killall` to bring it back; stock
  iOS 10 has neither.
- `bootstrap/procyon/__procyon.tar` is the installed file set without procyon's
  `backup/` directory, because those files are Apple binaries. The installer
  creates its own `_orig` files from the device first.
