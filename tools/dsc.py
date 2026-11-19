#!/usr/bin/env python3
"""Minimal dyld_shared_cache (iOS 10, 32-bit armv7s) reader.

ipsw refuses pre-iOS-13 caches ("not MH_FILESET"/bad magic), so this parses the
classic layout directly:

  header: magic[16], mappingOffset, mappingCount, imagesOffset, imagesCount
  mappings:  u64 addr, u64 size, u64 fileOffset, u32 maxProt, u32 initProt
  images:    32-bit era struct (address, modTime, inode, pathOffset, pad)

Commands:
  list [substr]            list images (path + vmaddr)
  info <substr>            segments of the first matching image
  exports <substr>         export trie symbols of the first matching image
  dump <substr> <out.bin>  write the image's mapped bytes (for capstone/objdump)
  dis <substr> <symbol>    disassemble a symbol (capstone)
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB


class Cache:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        if d[:7] != b"dyld_v1":
            raise SystemExit("not a dyld shared cache")
        self.mapping_off, self.mapping_cnt, self.images_off, self.images_cnt = \
            struct.unpack_from("<IIII", d, 0x10)
        self.mappings = []
        for i in range(self.mapping_cnt):
            p = self.mapping_off + i * 32
            addr, size, foff, maxp, initp = struct.unpack_from("<QQQII", d, p)
            self.mappings.append((addr, size, foff, initp))
        self.images = []
        for i in range(self.images_cnt):
            p = self.images_off + i * 32
            addr, mtime, inode, pathoff, pad = struct.unpack_from("<QQQII", d, p)
            self.images.append((addr, pathoff))

    def string_at(self, off, maxlen=512):
        end = self.data.find(b"\0", off, off + maxlen)
        return self.data[off:end].decode("latin1")

    def vm_to_file(self, addr):
        for va, size, foff, _ in self.mappings:
            if va <= addr < va + size:
                return foff + (addr - va)
        return None

    def find(self, substr):
        for addr, pathoff in self.images:
            p = self.string_at(pathoff)
            if substr in p:
                return addr, p
        return None, None

    def segments(self, addr):
        off = self.vm_to_file(addr)
        if off is None:
            return []
        magic, = struct.unpack_from("<I", self.data, off)
        if magic not in (0xFEEDFACE, 0xFEEDFACF):
            return []
        is64 = magic == 0xFEEDFACF
        ncmds, = struct.unpack_from("<I", self.data, off + (16 if not is64 else 16))
        p = off + (28 if not is64 else 32)
        segs = []
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, p)
            if cmd == 1 and not is64:
                name = self.data[p + 8:p + 24].split(b"\0")[0].decode("latin1")
                va, vs, fo, fs = struct.unpack_from("<IIII", self.data, p + 24)
                segs.append((name, va, vs, fo, fs))
            elif cmd == 0x19 and is64:
                name = self.data[p + 8:p + 24].split(b"\0")[0].decode("latin1")
                va, vs, fo, fs = struct.unpack_from("<QQQQ", self.data, p + 24)
                segs.append((name, va, vs, fo, fs))
            p += cmdsize
        return segs

    def blob(self, addr):
        segs = self.segments(addr)
        if not segs:
            return b"", segs
        lo = min(s[1] for s in segs)
        hi = max(s[1] + s[2] for s in segs)
        out = bytearray(hi - lo)
        for name, va, vs, fo, fs in segs:
            src = self.data[fo:fo + fs]
            out[va - lo:va - lo + len(src)] = src
        return bytes(out), segs



    # ---- export trie -------------------------------------------------
    def _macho(self, addr):
        off = self.vm_to_file(addr)
        magic, = struct.unpack_from("<I", self.data, off)
        is64 = magic == 0xFEEDFACF
        ncmds, = struct.unpack_from("<I", self.data, off + 16)
        p = off + (32 if is64 else 28)
        cmds = []
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, p)
            cmds.append((cmd, p, cmdsize))
            p += cmdsize
        return off, is64, cmds

    def export_trie(self, addr):
        off, is64, cmds = self._macho(addr)
        exp_off = exp_size = None
        for cmd, p, cmdsize in cmds:
            if cmd in (0x22, 0x80000022):  # LC_DYLD_INFO_ONLY
                exp_off, exp_size = struct.unpack_from("<II", self.data, p + 40)
        if not exp_off:
            return {}
        base = exp_off
        out = {}

        def uleb(pos):
            r = 0; sh = 0
            while True:
                b = self.data[pos]; pos += 1
                r |= (b & 0x7f) << sh
                if not (b & 0x80):
                    return r, pos
                sh += 7

        def walk(pos, prefix):
            term_size, pos = uleb(pos)
            if term_size:
                end = pos + term_size
                flags, pos = uleb(pos)
                value, pos = uleb(pos)
                if not (flags & 0x08):
                    out[prefix] = value
                pos = end
            nchild = self.data[pos]; pos += 1
            for _ in range(nchild):
                end = self.data.find(b"\0", pos)
                edge = self.data[pos:end].decode("latin1")
                pos = end + 1
                child, pos = uleb(pos)
                walk(base + child, prefix + edge)

        walk(base, "")
        return out

    def dis(self, addr, count=24, thumb_bit=True):
        off = self.vm_to_file(addr)
        if off is None:
            return []
        code = self.data[off:off + count * 4]
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb_bit else CS_MODE_ARM)
        return list(md.disasm(code, addr))


    # ---- bind opcodes (imports) --------------------------------------
    def binds(self, addr):
        off, is64, cmds = self._macho(addr)
        bind_off = bind_size = 0
        segs = []
        for cmd, p, cmdsize in cmds:
            if cmd == 1 and not is64:
                va, vs, fo, fs = struct.unpack_from("<IIII", self.data, p + 24)
                segs.append(va)
            elif cmd == 0x19 and is64:
                va, vs, fo, fs = struct.unpack_from("<QQQQ", self.data, p + 24)
                segs.append(va)
            elif cmd in (0x22, 0x80000022):
                bo, bs = struct.unpack_from("<II", self.data, p + 16)
                bind_off, bind_size = bo, bs
        out = []
        if not bind_off:
            return out
        pos = bind_off
        end = bind_off + bind_size
        seg = 0
        seg_off = 0
        sym = None
        while pos < end:
            b = self.data[pos]; pos += 1
            op = b & 0xF0; imm = b & 0x0F
            if op == 0x00:
                continue
            elif op == 0x40:
                e = self.data.find(b"\0", pos)
                sym = self.data[pos:e].decode("latin1"); pos = e + 1
            elif op == 0x20:
                while self.data[pos] & 0x80: pos += 1
                pos += 1
            elif op == 0x30:
                pass
            elif op == 0x50 or op == 0x60:
                if op == 0x60:
                    while self.data[pos] & 0x80: pos += 1
                    pos += 1
            elif op == 0x70:
                seg = imm
                v = 0; sh = 0
                while True:
                    x = self.data[pos]; pos += 1
                    v |= (x & 0x7f) << sh
                    if not (x & 0x80): break
                    sh += 7
                seg_off = v
            elif op == 0x80:
                v = 0; sh = 0
                while True:
                    x = self.data[pos]; pos += 1
                    v |= (x & 0x7f) << sh
                    if not (x & 0x80): break
                    sh += 7
                seg_off += v
            elif op == 0x90 or op == 0xA0 or op == 0xB0:
                target = (segs[seg] if seg < len(segs) else 0) + seg_off
                out.append((target, sym))
                if op == 0xA0:
                    v = 0; sh = 0
                    while True:
                        x = self.data[pos]; pos += 1
                        v |= (x & 0x7f) << sh
                        if not (x & 0x80): break
                        sh += 7
                    seg_off += v + (8 if is64 else 4)
                elif op == 0xB0:
                    seg_off += imm * (8 if is64 else 4)
                else:
                    seg_off += (8 if is64 else 4)
            elif op == 0xC0:
                pass
            else:
                break
        return out

def main():
    path = sys.argv[1]
    cmd = sys.argv[2]
    c = Cache(path)
    if cmd == "list":
        sub = sys.argv[3] if len(sys.argv) > 3 else ""
        for addr, pathoff in c.images:
            p = c.string_at(pathoff)
            if sub in p:
                print(f"{addr:#010x}  {p}")
    elif cmd == "dumpseg":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        want = sys.argv[4]
        for name, va, vs, fo, fs in c.segments(addr):
            if name == want:
                open(sys.argv[5], "wb").write(c.data[fo:fo+fs])
                print(f"{p} {name}: vm {va:#x} size {fs} -> {sys.argv[5]}")
                break
    elif cmd == "dump":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        blob, segs = c.blob(addr)
        open(sys.argv[4], "wb").write(blob)
        print(f"{p} -> {sys.argv[4]} ({len(blob)} bytes, {len(segs)} segments)")
    elif cmd == "binds":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        sub = sys.argv[4] if len(sys.argv) > 4 else ""
        bl = c.binds(addr)
        print(f"{p}: {len(bl)} binds")
        for target, sym in bl:
            if sub in (sym or ""):
                print(f"  {target:#010x} <- {sym}")
    elif cmd == "exports":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        sub = sys.argv[4] if len(sys.argv) > 4 else ""
        ex = c.export_trie(addr)
        print(f"{p}: {len(ex)} exports")
        for name, val in sorted(ex.items()):
            if sub in name:
                print(f"  {name}  -> {addr + val:#x} (off {val:#x})")
    elif cmd == "dis":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        sym = sys.argv[4]
        ex = c.export_trie(addr)
        if sym not in ex:
            raise SystemExit("symbol not found")
        target = addr + ex[sym]
        print(f"{p}: {sym} @ {target:#x}")
        for insn in c.dis(target & ~1, 40, bool(target & 1)):
            print(f"  {insn.address:#010x}: {insn.mnemonic:<8} {insn.op_str}")
    elif cmd == "info":
        addr, p = c.find(sys.argv[3])
        if not addr:
            raise SystemExit("not found")
        print(f"{p} @ {addr:#x}")
        for name, va, vs, fo, fs in c.segments(addr):
            print(f"  {name:<14} vm {va:#010x}+{vs:#08x} file {fo:#08x}+{fs:#08x}")
    else:
        raise SystemExit("unknown command")


if __name__ == "__main__":
    main()
