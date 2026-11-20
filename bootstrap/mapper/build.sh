#!/bin/bash
# Rebuild the JIT mapper page from the device-proven template.
#
# Requires: clang with the iPhoneOS 10.3 SDK, llvm-objdump, otool, python3,
#           the armv7s dyld shared cache, and the payload dylib sources.
#
# Inputs (override with env):
#   SDK      iPhoneOS10.3.sdk
#   DSC      dyld_shared_cache_armv7s
#   SRC      v0rtex payload sources (v0rtex.m, offsets.m, v0_payload.m, untar.c, libc_stubs.s)
set -e
cd "$(dirname "$0")"
SDK=${SDK:-/tmp/sdks/iPhoneOS10.3.sdk}
DSC=${DSC:-/tmp/lab/dsc/dyld_shared_cache_armv7s}
SRC=${SRC:-/tmp/v0rtex/src}
OUT=${OUT:-./out}
mkdir -p "$OUT"

# 1. native loader blob
clang -target armv7-apple-ios10.3 -isysroot "$SDK" -marm -O2 -c loader.S -o "$OUT/loader.o"
python3 - "$OUT/loader.o" "$OUT/loader_words.json" <<'PY'
import subprocess, struct, re, sys
obj, out = sys.argv[1], sys.argv[2]
text = subprocess.run(["otool", "-s", "__TEXT", "__text", obj], capture_output=True, text=True).stdout
words = []
for line in text.splitlines():
    t = line.split()
    if not t or not re.fullmatch(r"[0-9a-f]{8}", t[0]):
        continue
    for x in t[1:]:
        if re.fullmatch(r"[0-9a-f]{8}", x):
            words.append(int(x, 16))
open(out, "w").write(repr(words))
print("loader", len(words) * 4, "bytes")
PY

# 2. payload dylib
clang -target armv7-apple-ios10.3 -isysroot "$SDK" -marm -O2 -fno-objc-arc \
  -fno-stack-protector -D_FORTIFY_SOURCE=0 -DNO_GZIP -dynamiclib -I"$SRC" \
  -o "$OUT/v0rtex.dylib" \
  "$SRC/v0rtex.m" "$SRC/offsets.m" ../v0_payload.m ../untar.c libc_stubs.s \
  -Wl,-undefined,dynamic_lookup

# 3. relocation plan + page constants
DYL="$OUT/v0rtex.dylib" CACHE="$DSC" python3 mapgen.py "$OUT/v0rtex.dylib"
python3 genjs.py
python3 mkpage.py "$OUT/loader_words.json" ./run.html loader V0MAP.entry
echo "built ./run.html and ./v0map.js"
