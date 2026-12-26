#!/usr/bin/env python3
"""Rebuild an APK from a source archive with replaced / added entries.

Untouched entries are raw-copied: local header bytes verbatim + the exact
compressed payload from the source, so no recompression happens. The central
directory is rebuilt with updated entry offsets and the old APK Signing Block
is dropped (re-signing happens afterwards with apksigner).

Source constraints (validated):
  * plain ZIP (no ZIP64 records; all offsets/sizes fit 32 bits)
  * no data descriptors (general-purpose flag bit 3 clear)
  * no comments in central directory headers

Local header extra fields are preserved byte-for-byte on raw copies. Stored
entries are re-aligned after the (possibly shifted) layout: 4-byte alignment
for normal stored entries, 4096 for native `.so` files / originally
page-aligned stored entries, padding via an appended alignment extra field.
"""

import argparse
import json
import struct
import zlib
import zipfile

LOCAL_SIG = 0x04034B50
CENTRAL_SIG = 0x02014B50
EOCD_SIG = 0x06054B50
UTF8_FLAG = 0x800
DEFAULT_TIME = 0x0820  # 01:01:00
DEFAULT_DATE = 0x0221  # 1981-01-01
DEFAULT_EXT_ATTR = 0o100644 << 16
BUFFER = 8 << 20


def read_eocd(f, size):
    f.seek(max(0, size - 65557))
    tail = f.read()
    pos = tail.rfind(struct.pack("<I", EOCD_SIG))
    if pos < 0:
        raise SystemExit("EOCD not found")
    fields = struct.unpack_from("<IHHHHIIH", tail, pos)
    (_, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len) = fields
    if comment_len != len(tail) - pos - 22:
        raise SystemExit("EOCD comment length mismatch (trailing data?)")
    if disk or cd_disk:
        raise SystemExit("multi-disk archive not supported")
    if (0xFFFF in (n_disk, n_total) or cd_size == 0xFFFFFFFF
            or cd_offset == 0xFFFFFFFF):
        raise SystemExit("ZIP64 archive not supported by repack script")
    return n_total, cd_size, cd_offset


def parse_central(cd_data):
    records = []
    pos = 0
    while pos < len(cd_data):
        if len(cd_data) - pos < 46:
            raise SystemExit("truncated central directory at %d" % pos)
        (sig, ver_made, ver_need, flags, method, mtime, mdate, crc,
         csize, usize, fnlen, exlen, comlen, disk, iattr, eattr,
         offset) = struct.unpack_from("<IHHHHHHIIIHHHHHII", cd_data, pos)
        if sig != CENTRAL_SIG:
            raise SystemExit("bad central record signature at %d" % pos)
        end = pos + 46 + fnlen + exlen + comlen
        if end > len(cd_data):
            raise SystemExit("truncated central record at %d" % pos)
        records.append({
            "raw": cd_data[pos:end],
            "name": cd_data[pos + 46:pos + 46 + fnlen].decode("utf-8"),
            "name_len": fnlen, "extra_len": exlen, "comment_len": comlen,
            "ver_made": ver_made, "ver_need": ver_need, "flags": flags,
            "method": method, "mtime": mtime, "mdate": mdate, "crc": crc,
            "csize": csize, "usize": usize, "iattr": iattr, "eattr": eattr,
            "offset": offset,
        })
        pos = end
    return records


def compress_payload(data, method):
    if method == 0:
        return data
    if method == 8:
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        return co.compress(data) + co.flush()
    raise SystemExit("unsupported compression method %d" % method)


def alignment_extra(header_offset, name_len, align):
    """Extra bytes so that data offset (header_offset+30+name_len+len(extra)) is aligned.

    Uses the Android ZIP alignment extra field id 0xD935 (same layout as zipalign).
    """
    base = header_offset + 30 + name_len
    for extra_len in range(8, 8 + align):
        if (base + extra_len) % align == 0:
            body = struct.pack("<H", align & 0xFFFF) + b"\x00" * (extra_len - 6)
            return struct.pack("<HH", 0xD935, extra_len - 4) + body
    raise SystemExit("could not compute alignment extra")


def align_pad(base_offset, align):
    """Return appended extra-field bytes (possibly empty) aligning base_offset+len."""
    rem = (-base_offset) % align
    if rem == 0:
        return b""
    length = rem
    if length < 6:
        length += align * ((6 - length + align - 1) // align)
    body = struct.pack("<H", align & 0xFFFF) + b"\x00" * (length - 6)
    return struct.pack("<HH", 0xD935, length - 4) + body


def build_local_header(ver_need, flags, method, mtime, mdate, crc, csize,
                       usize, name_len, extra_len):
    return struct.pack("<IHHHHHIIIHH", LOCAL_SIG, ver_need, flags, method,
                       mtime, mdate, crc, csize, usize, name_len, extra_len)


def run(args):
    src_path = args.input
    out_path = args.output

    replace_files = {}
    for item in args.replace or []:
        path, sep, file_path = item.partition("=")
        if not sep or not file_path:
            raise SystemExit("--replace expects PATH=FILE")
        replace_files[path] = open(file_path, "rb").read()

    add_files = []
    for item in args.add or []:
        path, sep, spec = item.partition("=")
        if not sep or not spec:
            raise SystemExit("--add expects PATH=FILE[:stored|deflate][:align=N]")
        parts = spec.split(":")
        file_path = parts[0]
        method = 8
        align = 0
        for p in parts[1:]:
            if p == "stored":
                method = 0
            elif p == "deflate":
                method = 8
            elif p.startswith("align="):
                align = int(p.split("=", 1)[1])
            else:
                raise SystemExit("unknown add option: " + p)
        add_files.append({
            "path": path, "data": open(file_path, "rb").read(),
            "method": method, "align": align,
        })

    with open(src_path, "rb") as f:
        size = f.seek(0, 2)
        n_total, cd_size, cd_offset = read_eocd(f, size)
        if size > 0xFFFFFFFF:
            raise SystemExit("input >= 4GiB not supported")
        f.seek(cd_offset)
        cd_data = f.read(cd_size)
        records = parse_central(cd_data)
        if len(records) != n_total:
            raise SystemExit("central directory count mismatch")
        names = [r["name"] for r in records]
        if len(set(names)) != len(names):
            raise SystemExit("duplicate entries in source archive")
        for r in records:
            if r["flags"] & 0x08:
                raise SystemExit("data descriptor entry unsupported: " + r["name"])
            if r["usize"] >= 0xFFFFFFFF or r["csize"] >= 0xFFFFFFFF:
                raise SystemExit("entry >= 4GiB unsupported: " + r["name"])
            if r["offset"] >= 0xFFFFFFFF:
                raise SystemExit("entry offset >= 4GiB unsupported: " + r["name"])
            if r["method"] not in (0, 8):
                raise SystemExit("unsupported method %d: %s" % (r["method"], r["name"]))
        missing = sorted(set(replace_files) - set(names))
        if missing:
            raise SystemExit("replace targets missing from source: %s" % missing)
        clobber = sorted({a["path"] for a in add_files} & set(names))
        if clobber:
            raise SystemExit("add targets already exist: %s" % clobber)
        add_names = [a["path"] for a in add_files]
        if len(set(add_names)) != len(add_names):
            raise SystemExit("duplicate add targets")

        report = {"input": src_path, "output": out_path, "replaced": [],
                  "added": [], "entries_in": len(records)}

        # written entry descriptors for CD emission
        cd_plan = []  # dicts: kind=raw (has raw bytes + offset field pos) or new(meta)

        with open(out_path, "wb") as out:
            for r in records:
                name = r["name"]
                if name in replace_files:
                    data = replace_files[name]
                    name_b = name.encode("utf-8")
                    crc = zlib.crc32(data) & 0xFFFFFFFF
                    payload = compress_payload(data, r["method"])
                    offset = out.tell()
                    lh = build_local_header(r["ver_need"], UTF8_FLAG, r["method"],
                                            r["mtime"], r["mdate"], crc,
                                            len(payload), len(data),
                                            len(name_b), 0)
                    out.write(lh)
                    out.write(name_b)
                    out.write(payload)
                    cd_plan.append({
                        "kind": "new",
                        "name_b": name_b, "extra": b"", "offset": offset,
                        "flags": UTF8_FLAG, "method": r["method"],
                        "mtime": r["mtime"], "mdate": r["mdate"],
                        "crc": crc, "csize": len(payload),
                        "usize": len(data), "eattr": r["eattr"],
                    })
                    report["replaced"].append({
                        "path": name, "offset": offset, "usize": len(data),
                        "csize": len(payload), "method": r["method"],
                        "crc32": "%08x" % crc,
                    })
                    continue

                # untouched: raw copy local header + name + compressed payload
                f.seek(r["offset"])
                lh = f.read(30)
                if len(lh) != 30:
                    raise SystemExit("short local header: " + name)
                (lsig, lver, lflags, lmethod, lmtime, lmdate, lcrc, lcsize,
                 lusize, lfnlen, lexlen) = struct.unpack("<IHHHHHIIIHH", lh)
                if lsig != LOCAL_SIG:
                    raise SystemExit("bad local header sig: " + name)
                fname = f.read(lfnlen)
                if fname != name.encode("utf-8"):
                    raise SystemExit("local name mismatch for " + name)
                local_extra = f.read(lexlen)
                offset = out.tell()
                if r["method"] == 0:
                    orig_data_off = r["offset"] + 30 + lfnlen + lexlen
                    if name.endswith(".so"):
                        # libAsphalt9.so ELF p_align=0x4000; 16384 is a strict
                        # superset of the device's 4096 pages and matches the
                        # ShadowHook max-page-size=16384 build.
                        align = 16384
                    elif orig_data_off % 4096 == 0:
                        align = 4096
                    else:
                        align = 4
                    pad = align_pad(offset + 30 + lfnlen + len(local_extra), align)
                    if pad:
                        local_extra = local_extra + pad
                        lexlen = len(local_extra)
                        lh = build_local_header(lver, lflags, lmethod, lmtime,
                                                lmdate, lcrc, lcsize, lusize,
                                                lfnlen, lexlen)
                out.write(lh)
                out.write(fname)
                out.write(local_extra)
                remaining = r["csize"]
                while remaining > 0:
                    chunk = f.read(min(BUFFER, remaining))
                    if not chunk:
                        raise SystemExit("unexpected EOF copying " + name)
                    out.write(chunk)
                    remaining -= len(chunk)
                cd_plan.append({
                    "kind": "raw", "raw": r["raw"], "offset": offset,
                })

            for spec in add_files:
                name = spec["path"]
                data = spec["data"]
                name_b = name.encode("utf-8")
                crc = zlib.crc32(data) & 0xFFFFFFFF
                payload = compress_payload(data, spec["method"])
                offset = out.tell()
                extra = b""
                if spec["align"]:
                    extra = alignment_extra(offset, len(name_b), spec["align"])
                flags = UTF8_FLAG
                lh = build_local_header(20, flags, spec["method"], DEFAULT_TIME,
                                        DEFAULT_DATE, crc, len(payload),
                                        len(data), len(name_b), len(extra))
                out.write(lh)
                out.write(name_b)
                out.write(extra)
                if spec["align"] and out.tell() % spec["align"] != 0:
                    raise SystemExit("alignment calculation failed for " + name)
                out.write(payload)
                cd_plan.append({
                    "kind": "new",
                    "name_b": name_b, "extra": extra, "offset": offset,
                    "flags": flags, "method": spec["method"],
                    "mtime": DEFAULT_TIME, "mdate": DEFAULT_DATE,
                    "crc": crc, "csize": len(payload), "usize": len(data),
                    "eattr": DEFAULT_EXT_ATTR,
                })
                report["added"].append({
                    "path": name, "offset": offset, "usize": len(data),
                    "csize": len(payload), "method": spec["method"],
                    "align": spec["align"], "crc32": "%08x" % crc,
                    "data_offset": offset + 30 + len(name_b) + len(extra),
                })

            cd_start = out.tell()
            for item in cd_plan:
                if item["kind"] == "raw":
                    raw = bytearray(item["raw"])
                    struct.pack_into("<I", raw, 42, item["offset"])
                    out.write(raw)
                else:
                    rec = struct.pack(
                        "<IHHHHHHIIIHHHHHII", CENTRAL_SIG, 0x031E, 20,
                        item["flags"], item["method"], item["mtime"],
                        item["mdate"], item["crc"], item["csize"],
                        item["usize"], len(item["name_b"]),
                        len(item["extra"]), 0, 0, 0, item["eattr"],
                        item["offset"])
                    out.write(rec)
                    out.write(item["name_b"])
                    out.write(item["extra"])
            cd_size_out = out.tell() - cd_start
            if cd_start >= 0xFFFFFFFF or cd_size_out >= 0xFFFFFFFF:
                raise SystemExit("output requires ZIP64 - aborting")
            out.write(struct.pack("<IHHHHIIH", EOCD_SIG, 0, 0,
                                  len(cd_plan), len(cd_plan),
                                  cd_size_out, cd_start, 0))
            report["output_size"] = out.tell()
            report["central_directory_offset"] = cd_start
            report["entries_out"] = len(cd_plan)

    # verify with Python zipfile
    with open(out_path, "rb") as f:
        zf = zipfile.ZipFile(f)
        infos = zf.infolist()
        if len(infos) != report["entries_out"]:
            raise SystemExit("output entry count mismatch")
        for path, data in replace_files.items():
            if zf.read(path) != data:
                raise SystemExit("verification failed for replaced " + path)
        for spec in add_files:
            if zf.read(spec["path"]) != spec["data"]:
                raise SystemExit("verification failed for added " + spec["path"])
        if args.testzip:
            bad = zf.testzip()
            if bad:
                raise SystemExit("testzip found corrupt entry: " + bad)
        report["verification"] = ("replaced/added entries byte-identical"
                                  + ("; full testzip OK" if args.testzip else ""))
    if args.report:
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    print(json.dumps(report, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="input", required=True)
    ap.add_argument("--out", dest="output", required=True)
    ap.add_argument("--replace", action="append", default=[],
                    help="PATH=FILE")
    ap.add_argument("--add", action="append", default=[],
                    help="PATH=FILE[:stored|deflate][:align=N]")
    ap.add_argument("--report", default=None)
    ap.add_argument("--testzip", action="store_true")
    run(ap.parse_args())


if __name__ == "__main__":
    main()
