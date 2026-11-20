#!/bin/sh
# Deploy the private bootstrap host at tessera.nnx.fyi.
# Requires: wrangler logged in, bootstrap/.token with a random token.
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
TOKEN=$(cat "$DIR/../.token")
[ -n "$TOKEN" ] || { echo "put a random token in bootstrap/.token"; exit 1; }
cd "$DIR"
NS=$(npx wrangler kv namespace list | python3 -c 'import json,sys; a=json.load(sys.stdin); print(next(x["id"] for x in a if x["title"]=="TESSERA"))')
[ -n "$NS" ] || { echo "create the TESSERA KV namespace first"; exit 1; }
sed -i.bak "s/PLACEHOLDER_KV_ID/$NS/" wrangler.jsonc 2>/dev/null || true
npx wrangler deploy
echo "$TOKEN" | npx wrangler secret put TESSERA_TOKEN
for f in "$DIR"/../../bootstrap/debs/*.deb; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  case "$base" in com.breakfast.app.deb) base=com.breakfast.app_1.1.0_iphoneos-arm.deb;; esac
  npx wrangler kv key put "deb:$base" --path "$f" --namespace-id "$NS" --remote
done
npx wrangler kv key put "file:cve7117.js" --path "$DIR/../cve7117.js" --namespace-id "$NS" --remote 2>/dev/null || true
for f in landing.html index.html style.css app.js logo.svg; do
  npx wrangler kv key put "file:$f" --path "$DIR/../../site/$f" --namespace-id "$NS" --remote
done
npx wrangler kv key put "file:v0rtex.dylib" --path "$DIR/../../artifacts/v0rtex-map.dylib" --namespace-id "$NS" --remote
npx wrangler kv key put "file:v0map.js" --path "$DIR/../run/v0map.js" --namespace-id "$NS" --remote
npx wrangler kv key put "file:run.html" --path "$DIR/../run/run.html" --namespace-id "$NS" --remote
npx wrangler kv key put "file:__procyon.tar" --path "$DIR/../procyon/__procyon.tar" --namespace-id "$NS" --remote
npx wrangler kv key put "file:__stage0.tar" --path "$DIR/../stage0/stage0.tar" --namespace-id "$NS" --remote
echo "deployed: https://tessera.nnx.fyi/b/$TOKEN/run.html"
