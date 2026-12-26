#!/usr/bin/env python3
"""
quickxref.py — fast ARM64 (AArch64) ADRP+ADD xref scanner for libAsphalt9.so.

Given a list of target strings, finds their file offsets -> ELF vaddrs and scans
the executable LOAD segment for ADRP+ADD instruction pairs that materialize those
addresses. Also scans data segments for raw 8-byte pointers to the string.

Pure stdlib + 1 short objdump pass handled by the workflow.
Outputs:
  hits.tsv  : string_name  site_vaddr  target_vaddr  kind
  scan.txt  : human-readable summary
"""
import struct, sys, mmap, os, json

SO_PATH = sys.argv[1]
OUT_DIR = sys.argv[2]

TARGETS = [
    "jweb.payload.data",
    "jweb.response",
    "jweb.url",
    "jweb.method",
    "jweb.req-headers",
    "jweb.status",
    "jweb.query",
    "jweb.payload.size",
    "jweb.response-size",
    "foxy.{}",
    "foxy.request",
    "foxy.request-mocked",
    "foxy.init",
    "foxy.service",
    "ServiceRequestOperation.cpp",
    "JWebResultAdapter.cpp",
    "RequestAdapter.cpp",
    "MockManager.cpp",
    "JWebTransport.cpp",
    "Successfully loaded user state",
    "Unable to read cached offline user state and game db.",
]

with open(SO_PATH, "rb") as f:
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    f.seek(0)
    ehdr = f.read(64)
    e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", ehdr, 0x36)[0]
    e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        f.seek(e_phoff + i * e_phentsize)
        ph = f.read(56)
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack("<IIQQQQQQ", ph)
        if p_type == 1:  # PT_LOAD
            segs.append(dict(offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz, flags=p_flags))

    print("LOAD segments:")
    for s in segs:
        print("  off=0x%x vaddr=0x%x filesz=0x%x flags=%d" % (s["offset"], s["vaddr"], s["filesz"], s["flags"]))

    def off_to_vaddr(off):
        for s in segs:
            if s["offset"] <= off < s["offset"] + s["filesz"]:
                return s["vaddr"] + (off - s["offset"])
        return None

    data = mm  # bytes-like

    # locate target strings
    taddrs = {}   # name -> list of vaddrs
    for name in TARGETS:
        needle = name.encode() + b"\x00"
        addrs = []
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            v = off_to_vaddr(i)
            if v is not None:
                addrs.append((i, v))
            start = i + 1
        taddrs[name] = addrs
        print("TARGET %-55s occurrences=%d %s" % (name, len(addrs), [hex(v) for _, v in addrs[:4]]))

    # build page -> {addr: name}
    page_targets = {}
    for name, occ in taddrs.items():
        for off, v in occ:
            page_targets.setdefault(v & ~0xfff, set()).add(v)

    # raw pointer scan over data segments (non-exec) for 8-byte values equal to target vaddr
    target_set = set()
    for name, occ in taddrs.items():
        for _, v in occ:
            target_set.add(v)
    data_hits = []
    for s in segs:
        if s["flags"] & 1:  # PF_X -> text, skip
            continue
        blob = data[s["offset"]: s["offset"] + s["filesz"]]
        # scan 8-byte aligned positions for exact vaddr hits
        for v in target_set:
            needle = struct.pack("<Q", v)
            st = 0
            while True:
                i = blob.find(needle, st)
                if i < 0:
                    break
                data_hits.append((s["vaddr"] + i, v))
                st = i + 1
    print("data pointer hits: %d" % len(data_hits))

    # scan exec segment(s)
    hits = []  # (name, site_vaddr, target_vaddr, kind)
    for s in segs:
        if not (s["flags"] & 1):
            continue
        base_off = s["offset"]
        base_va = s["vaddr"]
        blob = data[base_off: base_off + s["filesz"]]
        # iterate instructions
        n = len(blob) // 4
        # cache recent ADRP instructions (page -> list of (site_va, rd))
        adrp_pending = []
        for idx in range(n):
            w = struct.unpack_from("<I", blob, idx * 4)[0]
            va = base_va + idx * 4
            # check ADRP: bits 31=1, 30-29=immlo, 28-24=10000
            if (w & 0x9F000000) == 0x90000000:
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= (1 << 21)
                page = (va & ~0xfff) + (imm << 12)
                if page in page_targets:
                    adrp_pending.append((idx, va, rd, page))
                # expire old pending (keep last 4 instructions)
                adrp_pending = [p for p in adrp_pending if idx - p[0] <= 4]
                continue
            # not ADRP: expire
            adrp_pending = [p for p in adrp_pending if idx - p[0] <= 4]
            if not adrp_pending:
                continue
            # ADD (immediate) 64-bit: sf=1 op=0 S=0: 0x91000000; bit22 = sh
            if (w & 0xFF800000) == 0x91000000:
                rn = (w >> 5) & 0x1F
                rd = w & 0x1F
                imm12 = (w >> 10) & 0xFFF
                sh = (w >> 22) & 1
                if sh:
                    imm12 <<= 12
                for (pidx, pva, prd, page) in adrp_pending:
                    if prd == rn:
                        target = (page + imm12) & 0xFFFFFFFFFFFFFFFF
                        if target in target_set:
                            # map back name(s)
                            for nm, occ in taddrs.items():
                                if any(v == target for _, v in occ):
                                    hits.append((nm, va, target, "adrp+add"))
            # also handle LDR Xt, [Xn, #imm] style where Xn==ADRP reg and the page
            # is a target page (string table indirect) - only report page-level if direct
        print("scanned executable segment off=0x%x size=0x%x instrs=%d" % (base_off, s["filesz"], n))

    # write hits
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "hits.tsv"), "w") as f:
        for nm, site, tgt, kind in hits:
            f.write("%s\t0x%x\t0x%x\t%s\n" % (nm, site, tgt, kind))

    with open(os.path.join(OUT_DIR, "scan.txt"), "w") as f:
        f.write("libAsphalt9.so quick xref scan\n")
        f.write("LOAD segments:\n")
        for s in segs:
            f.write("  off=0x%x vaddr=0x%x filesz=0x%x flags=%d\n" % (s["offset"], s["vaddr"], s["filesz"], s["flags"]))
        f.write("\nTARGET STRING ADDRESSES (ELF vaddr; ghidra=+0x100000):\n")
        for nm in TARGETS:
            occ = taddrs[nm]
            f.write("  %-55s n=%d  %s\n" % (nm, len(occ), ", ".join("0x%x(g=0x%x)" % (v, v + 0x100000) for _, v in occ[:6])))
        f.write("\nCODE XREFS (ADRP+ADD):\n")
        for nm, site, tgt, kind in hits:
            f.write("  %-45s site=0x%x (ghidra 0x%x) -> 0x%x [%s]\n" % (nm, site, site + 0x100000, tgt, kind))
        if not hits:
            f.write("  (none)\n")
        f.write("\nDATA POINTER HITS (raw 8-byte value in non-exec segments):\n")
        for loc, v in data_hits:
            names = [nm for nm, occ in taddrs.items() if any(vv == v for _, vv in occ)]
            f.write("  at vaddr 0x%x -> 0x%x %s\n" % (loc, v, names))
        if not data_hits:
            f.write("  (none)\n")

    # emit disasm ranges: for each hit, from 64 bytes before candidate function start heuristics -> site+0x40
    ranges = []
    for nm, site, tgt, kind in hits:
        ranges.append((nm, site, tgt))
    seen = set()
    with open(os.path.join(OUT_DIR, "ranges.txt"), "w") as f:
        for nm, site, tgt in ranges:
            # look back up to 0xC00 for a RET (0xD65F03C0) then take next non-zero word
            start = max(0x6b5dd00, site - 0x400)
            win = data[start - (0x6b5dd00 - 0x6b59d00): site - (0x6b5dd00 - 0x6b59d00)]
            # find last RET + 4, skipping padding zero words
            idx = len(win) - 4
            found = None
            while idx >= 0:
                w = struct.unpack_from("<I", win, idx)[0]
                if (w & 0xFFFFFC1F) == 0xD65F0000:  # ret (any reg? family)
                    p = idx + 4
                    while p + 4 <= len(win) and struct.unpack_from("<I", win, p)[0] == 0:
                        p += 4
                    if p + 4 <= len(win):
                        found = start + p
                    break
                idx -= 4
            if found:
                s0 = found
            else:
                s0 = max(0x6b5dd00, site - 0x80)
            # disasm from s0 to site + 0x60, cap 0x180 bytes
            s0 = max(s0, site - 0x180)
            key = (s0, site)
            if key in seen:
                continue
            seen.add(key)
            f.write("%s\t0x%x\t0x%x\t0x%x\t0x%x\n" % (nm, site, tgt, s0, site + 0x60))
    print("DONE")
