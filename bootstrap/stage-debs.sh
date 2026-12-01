#!/bin/sh
# stage-debs.sh <device-container-tmp> [host] [port] [key]
# Downloads the APT/bootstrap debs and copies them into <container-tmp>/tessera.
set -e
DIR=${1:?device container tmp, e.g. /private/var/mobile/Containers/Data/Application/<UUID>/tmp}
HOST=${2:-127.0.0.1}
PORT=${3:-2222}
KEY=${4:-$HOME/.ssh/id_rsa}
WORK=$(mktemp -d)
BASE=https://apt.saurik.com/debs
for f in \
  apt7-lib_0.7.25.3-14_iphoneos-arm.deb \
  apt7-key_0.7.25.3-3_iphoneos-arm.deb \
  berkeleydb_4.6.21-5_iphoneos-arm.deb \
  apt7_0.7.25.3-9_iphoneos-arm.deb \
  gnupg_1.4.8-4_iphoneos-arm.deb \
  uikittools_1.1.12_iphoneos-arm.deb
do
  curl -fsSL -o "$WORK/$f" "$BASE/$f"
done
curl -fsSL -o "$WORK/com.breakfast.app_1.1.0_iphoneos-arm.deb" \
  https://apps.nnx.fyi/repo/debs/com.breakfast.app_1.1.0_iphoneos-arm.deb
scp -q -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -P "$PORT" \
  "$WORK"/*.deb "root@$HOST:$DIR/tessera/"
ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -p "$PORT" \
  "root@$HOST" "chmod 644 '$DIR'/tessera/*.deb; chown mobile:mobile '$DIR'/tessera/*.deb"
rm -rf "$WORK"
echo "staged into $DIR/tessera"
