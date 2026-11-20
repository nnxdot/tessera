#!/bin/sh
# retry.sh [max-attempts]
# Reopens the private bootstrap page until APT + Breakfast exist.
# Usage: TESSERA_URL='http://tessera.nnx.fyi/b/<token>/run.html' ./retry.sh 8
set -u
MAX=${1:-8}
URL=${TESSERA_URL:?set TESSERA_URL}
KEY=${TESSERA_KEY:-$HOME/.ssh/id_rsa}
PORT=${TESSERA_PORT:-2232}
SSH="ssh -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -o LogLevel=ERROR -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -p $PORT root@127.0.0.1"
dev() { $SSH "$@" 2>/dev/null; }
wait_dev() { for i in $(seq 1 30); do idevice_id -l 2>/dev/null | grep -q . && return 0; sleep 2; done; return 1; }
pgrep -f "iproxy $PORT 2222" >/dev/null 2>&1 || (iproxy "$PORT" 2222 >/dev/null 2>&1 &)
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
