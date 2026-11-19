#!/bin/sh
# Build the WebContent v0rtex dylib for armv7 iOS 10.3.3.
# Usage: ./build.sh <path-to-v0rtex-checkout> <path-to-iPhoneOS10.3.sdk>
set -e
V0=${1:?v0rtex source dir}
SDK=${2:?iPhoneOS10.3.sdk}
DIR=$(cd "$(dirname "$0")" && pwd)
clang -target armv7-apple-ios10.3 -isysroot "$SDK" -marm -O2 -fno-objc-arc \
  -dynamiclib -I"$V0/src" -o "$DIR/v0rtex.dylib" \
  "$V0/src/v0rtex.m" "$V0/src/offsets.m" "$DIR/v0_entry.m" \
  -Wl,-undefined,dynamic_lookup
codesign -f -s - "$DIR/v0rtex.dylib" 2>/dev/null || true
echo "built $DIR/v0rtex.dylib"
