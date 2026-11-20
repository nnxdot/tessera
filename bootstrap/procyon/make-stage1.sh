#!/bin/bash
# Capture procyon's installed file-set from a device that already runs it.
set -e
PORT=${1:-2237}
KEY=${KEY:-$HOME/.t3/scratch/lab/lab/keys/labkey}
T=$(mktemp -d)
SSH="ssh -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p $PORT root@127.0.0.1"
SCP="scp -q -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P $PORT"
mkdir -p "$T"/{usr/bin,usr/libexec,etc/racoon,var/root/procyon/stage1,var/root/procyon/backup,var/db/com.apple.xpc.launchd}
$SCP root@127.0.0.1:/usr/bin/procyon "$T/usr/bin/procyon"
$SCP root@127.0.0.1:/var/root/procyon/stage1/part1.conf "$T/var/root/procyon/stage1/part1.conf"
$SCP root@127.0.0.1:/var/root/procyon/stage3.bin "$T/var/root/procyon/stage3.bin"
$SCP root@127.0.0.1:/etc/racoon/stage2 "$T/etc/racoon/stage2"
$SCP root@127.0.0.1:/var/db/com.apple.xpc.launchd/disabled.plist "$T/var/db/com.apple.xpc.launchd/disabled.plist"
$SCP root@127.0.0.1:/var/root/procyon/backup/. "$T/var/root/procyon/backup/"
ln -sfn /var/root/procyon/stage1/part1.conf "$T/etc/racoon/racoon.conf"
ln -sfn /usr/sbin/racoon "$T/usr/libexec/wifiFirmwareLoaderLegacy"
cp "$T/usr/libexec/wifiFirmwareLoaderLegacy_orig" /dev/null 2>/dev/null || true
$SCP root@127.0.0.1:/usr/libexec/wifiFirmwareLoaderLegacy_orig "$T/usr/libexec/wifiFirmwareLoaderLegacy_orig"
chmod 755 "$T/usr/bin/procyon" "$T/etc/racoon/stage2" "$T/var/root/procyon/stage3.bin" \
          "$T/usr/libexec/wifiFirmwareLoaderLegacy_orig" 2>/dev/null
chmod 777 "$T/var/root/procyon/stage1/part1.conf"
tar --format ustar -cf ./__procyon.tar -C "$T" ./usr ./etc ./var
shasum -a 256 ./__procyon.tar
rm -rf "$T"
