# procyon untether, staged without executing anything

On stock, `execve()` of procyon's `install` (or of bash) is blocked by AMFI.
So stage 1 does not run the installer: it reproduces its on-disk result.

`__procyon.tar` is the exact file-set `procyon install` produced on a
jailbroken iPhone5,1 / 10.3.3:

    /usr/bin/procyon
    /var/root/procyon/stage1/part1.conf          (racoon config payload)
    /var/root/procyon/stage3.bin                 (JS kernel patches)
    /etc/racoon/stage2
    /etc/racoon/racoon.conf -> /var/root/procyon/stage1/part1.conf
    /usr/libexec/wifiFirmwareLoaderLegacy        -> /usr/sbin/racoon
    /usr/libexec/wifiFirmwareLoaderLegacy_orig   (stock binary)
    /var/db/com.apple.xpc.launchd/disabled.plist (procyon's __disabled blob)
    /var/root/procyon/backup/*                   (stock copies)

At boot launchd starts the Wi-Fi firmware loader job, now a symlink to
`racoon`; racoon reads the crafted config, runs stage2 → stage3, which applies
the kernel patches (AMFI, csops, mount, sandbox), restores the vnode and runs
the real loader. After that boot the device is jailbroken and unsigned
exec works, so stage 2 can run `dpkg`.

Regenerate the tar from a device that already runs procyon:

    ./make-stage1.sh <ssh-port>
