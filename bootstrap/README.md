# Private bootstrap host + payload (no Cydia)

Host: `https://tessera.nnx.fyi/b/<token>/...` (Cloudflare Worker + KV; plain
HTTP also works). The token path is a secret; everything else 404s.

## Flow (self-contained)

1. `run_payload.html` fetches the installer dylib **and** the debs with
   synchronous XHR (`charset=x-user-defined`; iOS 10 cannot use
   `responseType=arraybuffer` on sync XHR).
2. It packs the debs as `u32 nameLen, name, u32 dataLen, data`.
3. `G.addrofSetup([payload, dylibBuf], ...)` captures both object addresses;
   their `m_vector` (offset 16) values are the data pointers.
4. The loader shellcode (`loader_self.s`, 268 bytes) calls
   `getenv("TMPDIR")`, appends `v0rtex.dylib`, writes the dylib from the JS
   buffer with `open/write/close` syscalls, then `dlopen`s it and calls
   `run_v0rtex_payload(data, len)`.
5. After v0rtex (`uid 0`, unsandboxed) the payload writes the debs, checks
   pinned SHA-256, and runs `dpkg -i` (3 attempts).

No hardcoded Safari container UUID and no SSH staging of the dylib.

Device-verified (last successful run):

    V0RTEX-START ... payload=1866169
    TESSERA-CB tfp0=0x304207 ... uid=0 euid=0
    TESSERA-PAYLOAD write 1866169 r=0
    TESSERA-DEB apt7-lib... r=0
    TESSERA-DEB apt7-key... r=0
    TESSERA-DEB berkeleydb... r=0
    TESSERA-DEB apt7... r=0
    TESSERA-DEB com.breakfast.app... r=0
    TESSERA-DPKG status=0
    TESSERA-DONE dpkg=0 apt=0 breakfast=0

The dylib is also written to `$TMPDIR/v0rtex.dylib` by the loader; the
pre-staged file is no longer needed.

## Untether

The payload now includes the **original** `com.staturnz.procyon_1.0` deb. Its
`postinst` runs `/usr/bin/procyon install`, which writes the untether stages
(`/var/root/procyon/{backup,stage1,stage3.bin}`). On a fresh device this is the
step that makes the reboot persistent. It requires `bash` (the postinst is
`#!/bin/bash`); procyon's own bootstrap provides it.

## Retry

`retry.sh` reopens the page until APT + Breakfast exist. It handles the device's
sshd moving between **2222** and **22** across reboots, waits out panics, and
refuses to poke a locked phone. The page cannot retry v0rtex itself because the
native call blocks WebContent; downloads and `dpkg` have their own retries.

## What is still outside this

- A **stock-device stage0** (installing dpkg/bash/base tools from nothing) is
  not included. The payload uses `/usr/bin/dpkg`, which on this phone came from
  the procyon/h3lix bootstrap. A stock bootstrap image (dpkg + bash + deps)
  and a tar/deb extractor are the next project; it cannot be verified here
  without a stock iPhone 5.
- Offsets are iPhone5,1 / 10.3.3. The container path is now dynamic, but other
  SoCs/iOS builds need their own offset tables.
- v0rtex is nondeterministic; panics reboot into the existing untether.
