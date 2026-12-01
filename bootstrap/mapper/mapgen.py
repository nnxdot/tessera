#!/usr/bin/env python3
"""Build the offline relocation plan for the JIT-mapped installer dylib.

Source of truth is `llvm-objdump --macho --rebase/--bind`, which is what dyld
would do.  Symbols are resolved against the armv7s dyld shared cache, at
link-time addresses; the page adds the cache slide at runtime.
"""
import json
import re
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("TESSERA_TOOLS", os.path.join(HERE, "..", "..", "tools")))
from dsc import Cache

DYL = sys.argv[1] if len(sys.argv) > 1 else "/tmp/v0rtex_map.dylib"
CACHE = os.environ.get("TESSERA_DSC", "")
if not CACHE or not os.path.exists(CACHE):
    raise SystemExit("set TESSERA_DSC to the armv7s dyld_shared_cache")
TC = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"

data = open(DYL, "rb").read()


def u32(off):
    return struct.unpack_from("<I", data, off)[0]


def dump(args):
    out = subprocess.run([TC + "/llvm-objdump", "--macho"] + args + [DYL],
                         capture_output=True, text=True)
    return out.stdout


# ---- headers -------------------------------------------------------------
ncmds = u32(16)
p = 28
segs = []
symtab = None
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, p)
    if cmd == 1:
        name = data[p + 8:p + 24].split(b"\0")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<IIII", data, p + 24)
        initprot = struct.unpack_from("<I", data, p + 24 + 16 + 8)[0]
        segs.append({"name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                     "fileoff": fileoff, "filesize": filesize, "prot": initprot})
    elif cmd == 2:
        symtab = struct.unpack_from("<IIII", data, p + 8)
    p += cmdsize

entry = None
syms = {}
symoff, nsyms, stroff, strsize = symtab
for i in range(nsyms):
    o = symoff + i * 12
    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBhI", data, o)
    s = data[stroff + n_strx:].split(b"\0")[0].decode("latin1")
    if n_type & 0x0e in (0x0e,) or (n_type & 1 and s):
        syms[s] = n_value
    if s == "_run_v0rtex_payload" and entry is None:
        entry = n_value
    if s == "_tessera_run":
        entry = n_value

# ---- rebases -------------------------------------------------------------
rebases = []
for line in dump(["--rebase"]).splitlines():
    m = re.match(r"^__\w+\s+\S+\s+0x([0-9A-Fa-f]{8})\s+pointer", line)
    if m:
        rebases.append(int(m.group(1), 16))

# ---- binds ---------------------------------------------------------------
binds = []
for line in dump(["--bind"]).splitlines():
    m = re.match(r"^__\w+\s+\S+\s+0x([0-9A-Fa-f]{8})\s+pointer\s+(-?\d+)\s+(\S+)\s+(\S+)", line)
    if m:
        binds.append({"off": int(m.group(1), 16), "addend": int(m.group(2)),
                      "lib": m.group(3), "sym": m.group(4)})

# ---- resolve -------------------------------------------------------------
cache = Cache(CACHE)
images = []
for addr, pathoff in cache.images:
    images.append((addr, cache.string_at(pathoff)))

exports = {}
for addr, path in images:
    try:
        for name, val in cache.export_trie(addr).items():
            if val and name not in exports:
                exports[name] = addr + val
    except Exception:
        pass


def resolve(sym):
    # everything here is flat-namespace or libSystem; the export tries are
    # authoritative for the link-time address in this exact cache.
    return exports.get(sym)


missing = []
for b in binds:
    a = resolve(b["sym"])
    if not a:
        missing.append(b["sym"])
    b["addr"] = a or 0

extra_syms = ["_mmap", "_mprotect", "_sys_cache_control", "_syslog", "_exit",
              "_write", "_open", "_close", "_getenv", "_strlen", "_unlink", "___error",
              "_memset", "_memcpy", "_bzero", "_malloc"]

def seg(name):
    for s in segs:
        if s["name"] == name:
            return s
    return None

text = seg("__TEXT")
data = seg("__DATA")
plan = {
    "dylib": DYL,
    "size": max(s["vmaddr"] + s["vmsize"] for s in segs if s["name"] != "__LINKEDIT"),
    "copy": max(s["fileoff"] + s["filesize"] for s in segs if s["name"] != "__LINKEDIT"),
    # the loader's mprotect split and the rebase table offset both come from
    # the real segment layout; 0x10000/0xc000 were hard-coded when the image
    # was smaller and silently aliased __DATA once it grew.
    "textend": data["vmaddr"] if data else 0x10000,
    "datasize": data["vmsize"] if data else 0x4000,
    "tab": (max(s["vmaddr"] + s["vmsize"] for s in segs if s["name"] != "__LINKEDIT") + 0xfff) & ~0xfff,
    "entry": entry,
    "syms": {k: v for k, v in syms.items() if not k.startswith("ltmp")},
    "segs": segs,
    "rebases": rebases,
    "binds": binds,
    "extra": {s: resolve(s) for s in extra_syms},
}

overlap = set(rebases) & set(b["off"] for b in binds)
print("segments:", [(s["name"], hex(s["vmaddr"]), hex(s["vmsize"]), hex(s["filesize"])) for s in segs])
print("entry 0x%x  size 0x%x  copy 0x%x" % (plan["entry"], plan["size"], plan["copy"]))
print("rebases", len(rebases), "binds", len(binds), "missing", missing)
print("overlap", len(overlap), sorted(hex(x) for x in overlap)[:8])
print("extras", {k: (hex(v) if v else None) for k, v in plan["extra"].items()})
print("check dlopen", hex(exports.get("_dlopen", 0)), "expect 0x1a5083d5-ish")
print("check dlsym ", hex(exports.get("_dlsym", 0)), "expect 0x1a508445-ish")
print("check syscc ", hex(exports.get("_sys_cache_control", 0)), "expect 0x1a68d481-ish")

if missing or overlap:
    sys.exit(2)

open("/tmp/stage0/map.json", "w").write(json.dumps(plan, indent=1))
print("wrote /tmp/stage0/map.json")
