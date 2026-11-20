# Private bootstrap host + payload (no Cydia)

The bootstrap is served from `https://tessera.nnx.fyi/b/<token>/...`. The path
token is a secret generated with `openssl rand -hex 16`; everything else 404s.
Plain HTTP works too, which matters before APT exists.

## Flow

1. The page (`run_payload.html`) is opened on the device. Before the exploit it
   downloads the five debs with synchronous XHR (`charset=x-user-defined`; iOS 10
   cannot use `responseType=arraybuffer` on sync XHR).
2. It packs them into one buffer: `u32 nameLen, name, u32 dataLen, data`.
3. A second `G.addrofSetup([payload, g], ...)` gives the payload object's
   address, and its `m_vector` (offset 16) is the data pointer. (The first
   addrof state is invalidated by `G.readSetup`, so the address is captured in
   its own setup.)
4. The loader shellcode calls `run_v0rtex_payload(data, len)`.
5. After v0rtex (`uid 0`, unsandboxed) the payload is written to
   `$TMPDIR/tessera/payload.bin`, split, checked against pinned SHA-256 hashes,
   written out, and installed with `dpkg -i` (3 attempts).

Device-verified result:

    TESSERA-CB tfp0=0x304207 kbase=0x9de01000 kr=0 magic=0xfeedface uid=0 euid=0 payload=1866169
    TESSERA-PAYLOAD write 1866169 r=0
    TESSERA-DEB apt7-lib_0.7.25.3-14_iphoneos-arm.deb n=465760 r=0
    TESSERA-DEB apt7-key_0.7.25.3-3_iphoneos-arm.deb n=2962 r=0
    TESSERA-DEB berkeleydb_4.6.21-5_iphoneos-arm.deb n=483432 r=0
    TESSERA-DEB apt7_0.7.25.3-9_iphoneos-arm.deb n=268210 r=0
    TESSERA-DEB com.breakfast.app_1.1.0_iphoneos-arm.deb n=645584 r=0
    TESSERA-DPKG attempt 1 status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0
    V0RTEX-DONE kr=0

## Retry

- `retry.sh` reopens the page until `/usr/bin/apt-get` and Breakfast exist.
  It waits for the device after a panic/reboot and refuses to poke a locked
  phone. Set `TESSERA_URL` (the token path) and `TESSERA_PORT` (default 2232;
  the device sshd is on 2222).
- The page retries nothing itself: v0rtex blocks the WebContent process, so
  the retry loop lives outside it.
- Downloads happen in JS before the exploit; a failed fetch returns early.
- `dpkg` is retried three times inside the payload.

## Hosting

`worker/` is a Cloudflare Worker with a KV namespace (`TESSERA`) and the custom
domain `tessera.nnx.fyi`. `worker/deploy-worker.sh` uploads the debs, the page,
`cve7117.js`, and `v0rtex.dylib`, sets the token secret, and deploys. Put the
token in `bootstrap/.token` (gitignored).

## Caveats

- The loader path is hardcoded to this device's Safari/WebContent container
  (`9E483CC1-...`). For another device, regenerate the page with its container
  path or discover it first (e.g. `exploit/tmp2.html`).
- The dylib is hosted, but it still has to be placed in Safari's container
  before the page runs: the page cannot write files until after code execution.
  A future loader can write the dylib from a JS buffer first.
- iOS 10 rejects a dylib with the debs embedded (`segment outside of code
  signature`); keep the dylib small and carry data in JS.
- v0rtex is nondeterministic: expect `KERN_FAILURE` and occasional panics.
  The phone is untethered, so it reboots and re-jailbreaks.
