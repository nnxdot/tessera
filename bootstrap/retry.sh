#!/bin/sh
# retry.sh [max-attempts]
# Reopens the private bootstrap page until APT + Breakfast exist.
# Handles the device's sshd moving between 2222 and 22 across reboots.
# Usage: TESSERA_URL='http://tessera.nnx.fyi/b/<token>/run.html' ./retry.sh 8
set -u
MAX=${1:-8}
URL=${TESSERA_URL:?set TESSERA_URL}
KEY=${TESSERA_KEY:-$HOME/.ssh/id_rsa}
PORTS=${TESSERA_PORTS:-"2222 22"}
BASE_PORT=2240
SSHOPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 -o LogLevel=ERROR -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa"
dev() { for lp in $LPORTS; do ssh -i "$KEY" $SSHOPTS -p "$lp" root@127.0.0.1 "$@" 2>/dev/null && return 0; done; return 1; }
wait_dev() { for i in $(seq 1 30); do idevice_id -l 2>/dev/null | grep -q . && return 0; sleep 2; done; return 1; }
LPORTS=""
n=0
for dp in $PORTS; do
  n=$((n+1)); lp=$((BASE_PORT+n))
  pkill -f "iproxy $lp $dp" 2>/dev/null
  (iproxy "$lp" "$dp" >/dev/null 2>&1 &)
  LPORTS="$LPORTS $lp"
done
sleep 2
for n in $(seq 1 $MAX); do
  wait_dev || { echo "no device"; exit 1; }
  dev 'echo ok' | grep -q ok || { echo "ssh not ready"; sleep 5; continue; }
  if dev 'test -x /usr/bin/apt-get && test -x /Applications/Breakfast.app/Breakfast'; then
    echo "done: APT + Breakfast are installed"; exit 0
  fi
  if dev '/usr/bin/lockstate' | grep -q 'LOCKSTATE 1'; then
    echo "phone is locked - unlock it to continue"; sleep 5; continue
  fi
  echo "attempt $n: opening $URL"
  dev "/usr/bin/uiopen '$URL?t=$n'" >/dev/null 2>&1
  sleep 32
  idevice_id -l 2>/dev/null | grep -q . || { echo "panic/reboot; waiting"; sleep 20; }
done
echo "giving up after $MAX attempts"
exit 1
