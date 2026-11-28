#!/bin/sh
# Upload the working jailbreak artifacts to the tessera.nnx.fyi KV namespace
# with the Cloudflare API only (no wrangler, no interactive login).
#
# Token: $CLOUDFLARE_API_TOKEN, else bootstrap/.token
# Optional: $TESSERA_KV_ID, $TESSERA_ACCOUNT_ID, $STAGE0
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/.." && pwd)
TOK=${CLOUDFLARE_API_TOKEN:-}
[ -n "$TOK" ] || TOK=$(cat "$ROOT/.token" 2>/dev/null || true)
[ -n "$TOK" ] || { echo "missing API token: put it in bootstrap/.token or set CLOUDFLARE_API_TOKEN" >&2; exit 1; }
NS=${TESSERA_KV_ID:-3dd08a1dff5a4d0685ffefd34e868121}
ACC=${TESSERA_ACCOUNT_ID:-18e66a7b4c9d97a38b3948d89ab0ab6f}
OUT=${TESSERA_BUILD:-/tmp/stage0/outsite3}
STAGE0=${STAGE0:-$ROOT/stage0/stage0.tar}
[ -f "$STAGE0" ] || STAGE0=/Volumes/Expansion/tessera-work/stage0/stage0.tar

need() { [ -f "$2" ] || { echo "missing $1: $2" >&2; exit 1; }; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

need site.html       "$OUT/site.html"
need v0map.js        "$OUT/v0map.js"
need v0rtex.dylib    "$OUT/v0rtex.dylib"
need __stage0.tar    "$STAGE0"
need __procyon.tar   "$ROOT/procyon/__procyon.tar"
[ "$(sha "$STAGE0")" = 77c94f1b56ddfa19b5f575dce196e2b83fc3aff10e9f697b8ffd3740c02f46ca ] || { echo "stage0 sha mismatch" >&2; exit 1; }
[ "$(sha "$ROOT/procyon/__procyon.tar")" = ba35eafc2b3c1dc128b92362f58e4e2d82402f640add880efcc98027948312f4 ] || { echo "procyon tar sha mismatch" >&2; exit 1; }

put() {
    key="$1"; file="$2"
    enc=$(python3 - "$key" <<'PY'
import sys, urllib.parse
print(urllib.parse.quote(sys.argv[1], safe=''))
PY
)
    code=$(curl -s -o /tmp/kvput.json -w '%{http_code}' \
        -X PUT "https://api.cloudflare.com/client/v4/accounts/$ACC/storage/kv/namespaces/$NS/values/$enc" \
        -H "Authorization: Bearer $TOK" \
        -H "Content-Type: application/octet-stream" \
        --data-binary "@$file")
    ok=$(python3 -c 'import json;print(json.load(open("/tmp/kvput.json")).get("success"))' 2>/dev/null || echo false)
    printf '%-44s %s %s (%s bytes)\n' "$key" "$code" "$ok" "$(wc -c <"$file" | tr -d ' ')"
    [ "$code" = 200 ] && [ "$ok" = True ] || { cat /tmp/kvput.json; exit 1; }
}

put file:run.html      "$OUT/site.html"
put file:index.html    "$ROOT/../site/index.html"
if [ -f "$OUT/probe.html" ]; then
    put file:probe.html   "$OUT/probe.html"
    put file:probe.dylib  "$OUT/probe.dylib"
    put file:probe.js     "$OUT/probe.js"
fi
put file:v0map.js      "$OUT/v0map.js"
put file:v0rtex.dylib  "$OUT/v0rtex.dylib"
put file:__stage0.tar  "$STAGE0"
put file:__procyon.tar "$ROOT/procyon/__procyon.tar"
for d in apt7-lib_0.7.25.3-14 apt7-key_0.7.25.3-3 berkeleydb_4.6.21-5 apt7_0.7.25.3-9 \
         com.breakfast.app_1.1.0 gnupg_1.4.8-4 uikittools_1.1.12; do
    f="$ROOT/debs/${d}_iphoneos-arm.deb"
    need "deb $d" "$f"
    put "deb:${d}_iphoneos-arm.deb" "$f"
done

echo "deployed: https://tessera.nnx.fyi/run.html  (console: https://tessera.nnx.fyi/)"
