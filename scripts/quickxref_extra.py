#!/usr/bin/env python3
"""
quickxref2.py — fast AArch64 ADRP+ADD xref scanner + EH-frame function lookup.

Reads libAsphalt9.so, finds target string addresses, scans code for ADRP+ADD
references, resolves the enclosing function via .eh_frame_hdr, and emits ranges
for llvm-objdump.

Outputs: scan.txt, hits.tsv, ranges.txt
"""
import struct, sys, os, bisect, mmap

SO = sys.argv[1]
OUT = sys.argv[2]
os.makedirs(OUT, exist_ok=True)

TARGETS = [
    "JWebTransport.cpp", "RequestAdapter.cpp", "ServiceRequestOperation.cpp",
    "EasyOperation.cpp", "EasyContext.cpp", "MockManager.cpp",
    "jweb.try-count", "jweb.effective-url", "jweb.form-payload.count",
    "jweb.form-payload.approx-size", "jweb.curl.error", "jweb.perf.start",
    "jweb.perf.total", "jweb.perf.transfer", "jweb.perf.connect",
    "jweb.handles-cache.enabled", "jweb.handles-cache.alive-count",
    "connection send_http_request", "handle_send_http_request invoked after connection was closed",
    "Failed sending HTTP request", "Failed sending POST request",
    "Failed sending HTTP POST request", "request sent",
    "Invalid request adapter, expecting SendMessageRequestAdapter type",
]

f = open(SO, "rb")
data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

# ---- ELF ----
ehdr = data[:64]
e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
e_shoff = struct.unpack_from("<Q", ehdr, 0x28)[0]
e_phentsize = struct.unpack_from("<H", ehdr, 0x36)[0]
e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]
e_shentsize = struct.unpack_from("<H", ehdr, 0x3A)[0]
e_shnum = struct.unpack_from("<H", ehdr, 0x3C)[0]
e_shstrndx = struct.unpack_from("<H", ehdr, 0x3E)[0]

segs = []
for i in range(e_phnum):
    ph = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = ph
    if p_type == 1:
        segs.append(dict(offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, flags=p_flags))

sections = {}
if e_shoff and e_shnum:
    shstr = None
    sh0 = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + e_shstrndx * e_shentsize)
    shstr_off = sh0[4]
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        name_off = sh[0]
        end = data.find(b"\x00", shstr_off + name_off)
        name = data[shstr_off + name_off:end].decode("utf-8", "replace")
        sections[name] = dict(addr=sh[3], offset=sh[4], size=sh[5])

def off_to_vaddr(off):
    for s in segs:
        if s["offset"] <= off < s["offset"] + s["filesz"]:
            return s["vaddr"] + (off - s["offset"])
    return None

# ---- parse .eh_frame_hdr for function starts ----
func_starts = []
eh = sections.get(".eh_frame_hdr")
if eh:
    base = eh["addr"]
    off = eh["offset"]
    ver = data[off]
    eh_frame_ptr_enc, fde_count_enc, table_enc = data[off+1], data[off+2], data[off+3]
    p = off + 4
    # skip eh_frame_ptr
    if eh_frame_ptr_enc == 0x1b: p += 4
    elif eh_frame_ptr_enc == 0x03: p += 4
    if fde_count_enc == 0x03:
        fde_count = struct.unpack_from("<I", data, p)[0]; p += 4
    else:
        fde_count = 0
    if table_enc == 0x3b and fde_count:
        for i in range(fde_count):
            loc_rel, fde_rel = struct.unpack_from("<ii", data, p + i * 8)
            func_starts.append(base + loc_rel)
    func_starts.sort()
    # dedupe
    func_starts = sorted(set(func_starts))
    print("eh_frame_hdr: version=%d enc=%x/%x/%x fde_count=%d parsed=%d" % (ver, eh_frame_ptr_enc, fde_count_enc, table_enc, fde_count, len(func_starts)))
else:
    print("WARNING: no .eh_frame_hdr section")

def enclosing_func(addr):
    if not func_starts:
        return None, None
    i = bisect.bisect_right(func_starts, addr) - 1
    if i < 0:
        return None, None
    start = func_starts[i]
    end = func_starts[i+1] if i + 1 < len(func_starts) else start
    return start, end

# ---- locate strings ----
taddrs = {}
for name in TARGETS:
    needle = name.encode() + b"\x00"
    occ = []
    st = 0
    while True:
        i = data.find(needle, st)
        if i < 0: break
        v = off_to_vaddr(i)
        if v is not None: occ.append((i, v))
        st = i + 1
    taddrs[name] = occ

target_to_name = {}
for nm, occ in taddrs.items():
    for _, v in occ:
        target_to_name.setdefault(v, nm)
target_set = set(target_to_name)

# ---- scan exec segment for ADRP+ADD ----
page_targets = {}
for v in target_set:
    page_targets.setdefault(v & ~0xfff, set()).add(v)

hits = []
for s in segs:
    if not (s["flags"] & 1): continue
    base_off, base_va = s["offset"], s["vaddr"]
    blob = data[base_off: base_off + s["filesz"]]
    n = len(blob) // 4
    adrp_pending = []
    for idx in range(n):
        w = struct.unpack_from("<I", blob, idx * 4)[0]
        va = base_va + idx * 4
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20): imm -= (1 << 21)
            page = (va & ~0xfff) + (imm << 12)
            if page in page_targets:
                adrp_pending.append((idx, va, rd, page))
            adrp_pending = [p for p in adrp_pending if idx - p[0] <= 4]
            continue
        adrp_pending = [p for p in adrp_pending if idx - p[0] <= 4]
        if not adrp_pending: continue
        if (w & 0xFF800000) == 0x91000000:
            rn = (w >> 5) & 0x1F
            imm12 = (w >> 10) & 0xFFF
            sh = (w >> 22) & 1
            if sh: imm12 <<= 12
            for (pidx, pva, prd, page) in adrp_pending:
                if prd == rn:
                    tgt = page + imm12
                    if tgt in target_set:
                        hits.append((target_to_name[tgt], va, tgt))
    print("scanned exec off=0x%x size=0x%x" % (base_off, s["filesz"]))

# ---- also: raw pointer values in data (relocations applied) ----
data_hits = []
for s in segs:
    if s["flags"] & 1: continue
    blob = data[s["offset"]: s["offset"] + s["filesz"]]
    for v in target_set:
        needle = struct.pack("<Q", v)
        st = 0
        while True:
            i = blob.find(needle, st)
            if i < 0: break
            data_hits.append((s["vaddr"] + i, v))
            st = i + 1

# ---- write hits ----
with open(os.path.join(OUT, "hits.tsv"), "w") as out:
    for nm, site, tgt in hits:
        fs, fe = enclosing_func(site)
        out.write("%s\t0x%x\t0x%x\t%s\t%s\n" % (nm, site, tgt,
                  "0x%x" % fs if fs else "?", "0x%x" % fe if fe else "?"))

with open(os.path.join(OUT, "scan.txt"), "w") as out:
    out.write("EH frame func count: %d\n\n" % len(func_starts))
    out.write("TARGET STRINGS:\n")
    for nm in TARGETS:
        occ = taddrs[nm]
        if not occ:
            out.write("  %-50s MISSING\n" % nm)
        else:
            out.write("  %-50s %s\n" % (nm, ", ".join("0x%x" % v for _, v in occ)))
    out.write("\nCODE XREFS with enclosing function:\n")
    for nm, site, tgt in hits:
        fs, fe = enclosing_func(site)
        out.write("  %-38s site=0x%x  func=%s..%s  size=0x%x\n" % (
            nm, site,
            ("0x%x" % fs) if fs else "?",
            ("0x%x" % fe) if fe else "?",
            (fe - fs) if (fs and fe) else 0))
    out.write("\nDATA POINTER HITS: %d\n" % len(data_hits))
    for loc, v in data_hits[:30]:
        out.write("  0x%x -> 0x%x %s\n" % (loc, v, target_to_name.get(v)))

# ---- ranges for objdump ----
# 1) each hit site: from func start (or site-0x100) to site+0x40 (capped)
# 2) for the "interesting" logger functions (jweb.payload.data / jweb.response),
#    emit the full function body from function start -> end (cap 0x4000 bytes)
interesting = {}
for nm, site, tgt in hits:
    fs, fe = enclosing_func(site)
    if not fs: continue
    key = (nm, fs)
    if key not in interesting:
        interesting[key] = (site, fe)

seen_ranges = set()
with open(os.path.join(OUT, "ranges.txt"), "w") as out:
    # hits: function start .. site+0x30 (cap 0x300 bytes before site)
    for nm, site, tgt in hits:
        fs, fe = enclosing_func(site)
        if not fs: fs = max(0x6b5dd00, site - 0x80)
        s0 = max(fs, site - 0x300) if site - fs > 0x300 else fs
        s1 = site + 0x30
        key = (s0, s1)
        if key in seen_ranges: continue
        seen_ranges.add(key)
        out.write("%s\t0x%x\t0x%x\t0x%x\t0x%x\n" % (nm, site, tgt, s0, s1))
    # interesting logger functions: full body from start (cap 0x6000 bytes)
    for (nm, fs), (site, fe) in interesting.items():
        if nm.startswith("jweb.") or nm.startswith("foxy."):
            s0 = fs
            s1 = min(fe if fe and fe > fs else fs + 0x1000, fs + 0x6000)
            key = ("FULL", s0, s1)
            if key in seen_ranges: continue
            seen_ranges.add(key)
            out.write("FULL_%s\t0x%x\t0x%x\t0x%x\t0x%x\n" % (nm, site, site, s0, s1))

print("hits:", len(hits), "data_hits:", len(data_hits), "ranges written")
