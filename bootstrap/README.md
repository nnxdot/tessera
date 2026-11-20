# Bootstrap: exploit -> APT + Breakfast (no Cydia)

`v0_install.m` is the payload run by v0rtex after it gives the WebContent
process the kernel's credentials. v0rtex replaces `proc->p_ucred` with
`kern_ucred` and calls `setuid(0)`, so the callback is **uid 0 and
unsandboxed**: it can write `/usr`, run `dpkg`, and read any path.

Verified on iPhone5,1 / 10.3.3 (14G60):

    TESSERA-CB tfp0=0x304107 kbase=0x9da01000 kr=0 magic=0xfeedface uid=0 euid=0
    TESSERA-WROTE n=13 errno=0
    TESSERA-READBACK n=13 'TESSERA-ROOT'
    TESSERA-DEB apt7-lib_... ok
    TESSERA-DEB apt7-key_... ok
    TESSERA-DEB berkeleydb_... ok
    TESSERA-DEB apt7_... ok
    TESSERA-DPKG status=0
    TESSERA-SOURCE fd=4

The installer reads five debs from WebContent's own `TMPDIR/tessera/` and runs
`dpkg -i --force-confdef --force-confold --force-depends` on them:

  apt7-lib, apt7-key, berkeleydb, apt7, com.breakfast.app

`stage-debs.sh` downloads the Saurik packages and copies them, plus Breakfast,
into the Safari/WebContent container's `tmp/tessera/`.

## Why the debs are not embedded

A dylib with the 1.8 MB of debs in `__DATA` fails `dlopen` on iOS 10 with:

    no suitable image found ... (segment outside of code signature)

A control build with the same code and a small payload loads fine, so keep the
dylib small. Data belongs on disk (container tmp, or downloaded after v0rtex).

## Notes

- `uicache` is deliberately not called in the callback: it stops SpringBoard
  and can kill the WebContent process before the callback returns. Respring
  afterwards (or run `uicache`) to register the Breakfast icon.
- v0rtex is nondeterministic. A run can return `KERN_FAILURE` or panic.
  Retry with a fresh WebContent process; the device is untethered, so a panic
  reboots and re-jailbreaks.
- The device's sshd listens on **2222**, not 22. Use `iproxy <host> 2222`.
