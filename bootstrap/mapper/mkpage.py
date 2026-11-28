#!/usr/bin/env python3
"""Build a mapper test page from the device-proven dlopen page.

Usage: mkload.py <words.json> <out.html> [mode]
mode: loader (default) | pwn | log
"""
import json
import os
import re
import sys
from pathlib import Path

words_file = sys.argv[1] if len(sys.argv) > 1 else "/tmp/stage0/loader_words.json"
out_file = sys.argv[2] if len(sys.argv) > 2 else "/tmp/maptest/run_load.html"
mode = sys.argv[3] if len(sys.argv) > 3 else "loader"
entry_name = sys.argv[4] if len(sys.argv) > 4 else "V0MAP.test"

words = json.load(open(words_file))
slen = len(words) * 4
assert slen <= 0x400, slen

template = Path(os.environ.get(
    "TEMPLATE",
    Path(__file__).resolve().parent.parent / "run" / "run_go.html",
))
src = template.read_text()

# The production page carries only the 64 KB pad.  All large artifacts are
# pre-staged over AFC and verified natively by the payload.
i = src.index("    var names=[")
j = src.index("];", i) + 2
_names = os.environ.get("TESSERA_NAMES")
if _names:
    src = src[:i] + "    var names=" + _names + ";" + src[j:]
else:
    src = src[:i] + "    var names=['pad.bin'];" + src[j:]

src = src.replace('if(!payloadData||!dylibData){ mark(\'RESULT noaddr\'); return; }',
                  'if(!dylibData){ mark(\'RESULT noaddr\'); return; }')

src = src.replace("window.__tessera_dylib=dylibBuf;",
                  "window.__tessera_dylib=dylibBuf;\n    dylibBuf=(function(b){var n=V0MAP.size+0x2000;if(b.length>=n)return b;var x=new Uint8Array(n);x.set(b);return x;})(dylibBuf);")
if '<script src="v0map.js?' not in src:
    src = src.replace('<script src="cve7117.js?v=9"></script>',
                      '<script src="cve7117.js?v=9"></script>\n<script src="v0map.js?v=1"></script>')

anchor = "    mark('A3 p='+G.H(p)+' slide='+G.H(slide));\n"
assert anchor in src
fix = anchor + """
    // ---- relocate the image: binds now, rebases in the loader ----
    var u32w = function(o, v) { dylibBuf[o] = v & 255; dylibBuf[o+1] = (v>>8) & 255;
                               dylibBuf[o+2] = (v>>16) & 255; dylibBuf[o+3] = (v>>24) & 255; };
    for (var bi = 0; bi < V0MAP.binds.length; bi++) {
      var bb = V0MAP.binds[bi];
      u32w(bb[0], (bb[1] + slide) >>> 0);
    }
    for (var ri = 0; ri < V0MAP.rebases.length; ri++) {
      u32w(V0MAP.tab + ri * 4, V0MAP.rebases[ri]);
    }
    mark('RELOC binds=' + V0MAP.binds.length + ' rebases=' + V0MAP.rebases.length);
"""
if "mark('RELOC binds='" not in src:
    src = src.replace(anchor, fix)

start = "    var getenv=((0x1a52c961+slide)|1)>>>0;"
i = src.find(start)
if i < 0:
    # Current checked-in templates already contain a generated loader.  Replace
    # that block directly instead of requiring a historical pre-mapper page.
    i = src.index("    var scw=[", src.index(anchor))
j = src.index("    for (var i=0;i<scw.length;i++) probe[(0x800/4)+i]=scw[i];", i)
j = src.index("\n", j) + 1

sent = {w & 0xff: i for i, w in enumerate(words) if 0x11111100 <= w <= 0x111111ff}

if mode == "loader":
    expr = {
        1: "(V0MAP.extra.mmap+slide)>>>0",
        2: "(V0MAP.extra.mprotect+slide)>>>0",
        3: "(V0MAP.extra.sysc+slide)>>>0",
        4: "(V0MAP.extra.syslog+slide)>>>0",
        5: "dylibData>>>0",
        6: "V0MAP.size",
        7: "0x1002",
        8: entry_name,
        9: "payloadData>>>0",
        10: "payload.length",
        11: "V0MAP.rebases.length",
        12: "(V0MAP.extra.error+slide)>>>0",
        14: "(dylibData + V0MAP.tab)>>>0",
        15: "(V0MAP.extra.malloc+slide)>>>0",
        16: "V0MAP.textend",
        17: "V0MAP.datasize",
        # mmap flags word (L_imgflags in the loader, sentinel 18): private
        # committed MAP_PRIVATE|MAP_ANON, no MAP_JIT (report 156).
        18: "0x1002",
        # Trampoline destination: plain poolStart.  A 16 MB displacement puts
        # it outside the mapped JIT pool and the loader never runs (report 154).
        19: "(poolStart>>>0)",
        # gCode: the loader's pool-walk fallback must not copy over the code
        # it is itself running from (report 156).
        20: "(gCode & ~1)>>>0",
    }
else:
    # ad-hoc blobs patch their own syslog literal (sentinel 1)
    expr = {1: "(V0MAP.extra.syslog+slide)>>>0"}

patch = [(sent[k], expr[k]) for k in sorted(sent) if k in expr]
assert len(patch) == len(sent), (sent, expr)

blob_js = "    var scw=%s;\n" % json.dumps(words)
for idx, e in patch:
    blob_js += "    scw[%d]=%s;\n" % (idx, e)
blob_js += "    for (var i=0;i<scw.length;i++) probe[(0x800/4)+i]=scw[i];\n"
src = src[:i] + blob_js + src[j:]

src = src.replace("probe[C+k+3]=0x10c;", "probe[C+k+3]=%d;" % slen)
src = src.replace("probe[C+k+2]=0x10c;", "probe[C+k+2]=%d;" % slen)

stamp_path = Path(out_file).resolve().parent / "v0rtex.dylib"
stamp = int(os.path.getmtime(stamp_path))
src = re.sub(r'v0map\.js\?v=\d+', 'v0map.js?v=' + str(stamp), src)
src = re.sub(r"v0rtex\.dylib(?:\?v=\d+)?", 'v0rtex.dylib?v=' + str(stamp), src)

open(out_file, "w").write(src)
print("wrote %s; blob %d bytes, patch %s" % (out_file, slen, patch))
