#!/usr/bin/env python3
"""
callerscan.py — find BL call sites for target function addresses in libAsphalt9.so.

Usage: callerscan.py <so> <outdir> <target-hex> [more targets...]

Uses .eh_frame_hdr to map call sites to enclosing function bounds.
Writes callers.txt and ranges.txt (name, site, target, func_start, func_end)
so the workflow can objdump around each call site.
"""
import struct, sys, os, bisect, mmap

SO = sys.argv[1]
OUT = sys.argv[2]
TARGETS = [int(x, 16) for x in sys.argv[3:]]
os.makedirs(OUT, exist_ok=True)

f = open(SO, "rb")
data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
ehdr = data[:64]
e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]
e_phentsize = struct.unpack_from("<H", ehdr, 0x36)[0]
segs = []
for i in range(e_phnum):
    ph = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = ph
    if p_type == 1:
        segs.append(dict(offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, flags=p_flags))

# Find .eh_frame_hdr without section headers (parse via PT_GNU_EH_FRAME = 0x6474e550)
func_starts = []
for i in range(e_phnum):
    ph = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
    p_type, p_flags, p_offset, p_vaddr = ph[0], ph[1], ph[2], ph[3]
    if p_type == 0x6474e550:  # PT_GNU_EH_FRAME
        off = p_offset
        base = p_vaddr
        enc_ptr, enc_cnt, enc_tbl = data[off+1], data[off+2], data[off+3]
        p = off + 4
        # eh_frame_ptr
        if enc_ptr == 0x1b or enc_ptr == 0x03:
            p += 4
        elif enc_ptr == 0x00:
            p += 8
        if enc_cnt == 0x03:
            fde_count = struct.unpack_from("<I", data, p)[0]; p += 4
        elif enc_cnt == 0x0b:
            fde_count = struct.unpack_from("<I", data, p)[0]; p += 4
        else:
            fde_count = 0
        if enc_tbl == 0x3b and fde_count:
            for j in range(fde_count):
                loc_rel, fde_rel = struct.unpack_from("<ii", data, p + j * 8)
                func_starts.append(base + loc_rel)
        print("EH frame off=0x%x base=0x%x enc=%x/%x/%x fde_count=%d" % (off, base, enc_ptr, enc_cnt, enc_tbl, fde_count))
        break

func_starts = sorted(set(func_starts))

def enclosing(addr):
    i = bisect.bisect_right(func_starts, addr) - 1
    if i < 0:
        return None, None
    fs = func_starts[i]
    fe = func_starts[i+1] if i + 1 < len(func_starts) else fs + 0x1000
    return fs, fe

target_set = set(TARGETS)
hits = []
for s in segs:
    if not (s["flags"] & 1):
        continue
    blob = data[s["offset"]: s["offset"] + s["filesz"]]
    base_va = s["vaddr"]
    n = len(blob) // 4
    words = struct.unpack_from("<%dI" % n, blob, 0)
    for idx, w in enumerate(words):
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm26 = w & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        va = base_va + idx * 4
        tgt = va + imm26 * 4
        if tgt in target_set:
            fs, fe = enclosing(va)
            hits.append((va, tgt, fs, fe))

with open(os.path.join(OUT, "callers.txt"), "w") as out:
    out.write("Targets: %s\n" % ", ".join("0x%x" % t for t in TARGETS))
    out.write("Call sites: %d\n\n" % len(hits))
    for va, tgt, fs, fe in hits:
        out.write("call@0x%x -> 0x%x   in_func=0x%x..0x%x (size 0x%x)\n" % (
            va, tgt, fs or 0, fe or 0, (fe - fs) if fs else 0))

with open(os.path.join(OUT, "ranges.txt"), "w") as out:
    # one range per enclosing function: start .. min(end, start+0x2000)
    seen = set()
    for va, tgt, fs, fe in hits:
        if not fs or fs in seen:
            continue
        seen.add(fs)
        s1 = min(fe if fe else fs + 0x1000, fs + 0x2000)
        out.write("0x%x 0x%x 0x%x\n" % (fs, s1, va))

print("hits:", len(hits))
for h in hits:
    print("call@0x%x -> 0x%x in 0x%x..0x%x" % (h[0], h[1], h[2] or 0, h[3] or 0))
