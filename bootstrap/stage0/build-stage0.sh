#!/bin/sh
# build-stage0.sh <device-ssh-port> [key]
# Builds the 11.5 MB stage0.tar: dpkg + bash + base tools + a status DB.
# Run from the Mac. Needs the device (for /var/lib/dpkg/status and .list files),
# curl, dpkg-deb and tar.
set -e
PORT=${1:?device ssh port (e.g. 2237, forwarded to device 22/2222)}
KEY=${2:-$HOME/.ssh/id_rsa}
WORK=$(mktemp -d)
ROOT="$WORK/root"
mkdir -p "$ROOT" "$WORK/debs"
BASE="dpkg_1.18.10-12 bash_4.0.44-16 bzip2_1.0.5-8 coreutils-bin_8.12-9 diffutils_2.8.1-6 findutils_4.2.33-7 gzip_1.6-7 lzma_4.32.7-5 ncurses_5.7-15 tar_1.29-10 readline_6.0-8 grep_2.5.4-3 sed_4.1.5-8"
for spec in $BASE; do
  f="${spec}_iphoneos-arm.deb"
  curl -fsSL -o "$WORK/debs/$f" "https://apt.saurik.com/debs/$f"
  dpkg-deb -x "$WORK/debs/$f" "$ROOT"
done
SCP="scp -q -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -P $PORT"
SSH="ssh -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -p $PORT root@127.0.0.1"
$SCP root@127.0.0.1:/var/lib/dpkg/status "$WORK/status.full"
python3 - "$WORK/status.full" "$ROOT/var/lib/dpkg/status" <<'PY'
import re,sys
src,dst=sys.argv[1],sys.argv[2]
pkgs=set("dpkg bash bzip2 coreutils-bin diffutils findutils gzip lzma ncurses tar readline grep sed firmware".split())
txt=open(src,errors='replace').read()
keep=[]
for st in txt.split('\n\n'):
    m=re.search(r'^Package: (\S+)',st,re.M)
    if m and m.group(1) in pkgs: keep.append(st)
open(dst,'w').write('\n\n'.join(keep)+'\n')
PY
mkdir -p "$ROOT/var/lib/dpkg/info" "$ROOT/var/lib/dpkg/updates" "$ROOT/var/lib/dpkg/triggers" \
         "$ROOT/var/cache/apt/archives" "$ROOT/etc/apt/sources.list.d"
for p in dpkg bash bzip2 coreutils-bin diffutils findutils gzip lzma ncurses tar readline grep sed; do
  for e in list md5sums; do
    $SCP "root@127.0.0.1:/var/lib/dpkg/info/$p.$e" "$ROOT/var/lib/dpkg/info/" 2>/dev/null || true
  done
done
tar --format ustar -cf "$WORK/stage0.tar" -C "$ROOT" .
cp "$WORK/stage0.tar" ./stage0.tar
echo "wrote $(pwd)/stage0.tar ($(du -h stage0.tar | cut -f1))"
rm -rf "$WORK"
