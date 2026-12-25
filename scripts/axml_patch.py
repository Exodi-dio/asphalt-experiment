#!/usr/bin/env python3
"""Binary AndroidManifest.xml (AXML) patcher for the ALU Alpha-04 capture build.

Only touches the compiled AndroidManifest.xml entry; high-level op list:
  * append new strings to the string pool (existing string indices unchanged)
  * set android:appComponentFactory value on <application> to a class name
    (the attribute already exists -> name index maps to 0x0101057a in resmap)
  * insert <uses-permission android:name="..."/> elements cloned from an
    existing uses-permission element (before <application>)

No external dependencies. Includes a verification re-parse of the output.
"""

import argparse
import json
import struct
import sys

CHUNK_STRING_POOL = 0x0001
CHUNK_XML = 0x0003
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_START_NS = 0x0100
CHUNK_END_NS = 0x0101
CHUNK_START_ELEMENT = 0x0102
CHUNK_END_ELEMENT = 0x0103
CHUNK_CDATA = 0x0104

TYPE_STRING = 0x03
NO_INDEX = 0xFFFFFFFF
ATTR_APP_COMPONENT_FACTORY_RES_ID = 0x0101057A
ATTR_NAME_RES_ID = 0x01010003


class StringPool:
    def __init__(self, buf):
        self.buf = buf
        (ctype, hsz, csize, string_count, style_count, flags,
         strings_start, styles_start) = struct.unpack_from("<HHIIIIII", buf, 0)
        if ctype != CHUNK_STRING_POOL or hsz != 28:
            raise ValueError("not a RES_STRING_POOL_TYPE chunk header")
        self.header_size = hsz
        self.chunk_size = csize
        self.string_count = string_count
        self.style_count = style_count
        self.flags = flags
        self.strings_start = strings_start
        self.styles_start = styles_start
        self.utf8 = bool(flags & 0x100)
        self.offsets = list(struct.unpack_from("<%dI" % string_count, buf, 28))
        self.strings = [self._read_string(o) for o in self.offsets]

    def _read_string(self, rel):
        data = self.buf
        pos = self.strings_start + rel
        if self.utf8:
            # utf16 length (1-2 bytes) then utf8 length (1-2 bytes) then bytes
            l16 = data[pos]
            pos += 1
            if l16 & 0x80:
                pos += 1
            l8 = data[pos]
            pos += 1
            if l8 & 0x80:
                l8 = ((l8 & 0x7F) << 8) | data[pos]
                pos += 1
            raw = data[pos:pos + l8]
            return raw.decode("utf-8")
        length = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        if length & 0x8000:
            length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
            pos += 2
        raw = data[pos:pos + length * 2]
        return raw.decode("utf-16le")

    def find(self, text):
        for i, s in enumerate(self.strings):
            if s == text:
                return i
        return -1

    def append(self, text):
        idx = self.find(text)
        if idx >= 0:
            return idx
        self.strings.append(text)
        return len(self.strings) - 1

    def serialize(self):
        if self.utf8:
            raise ValueError("UTF-8 string pools are not supported by this patcher")
        offsets = []
        body = bytearray()
        for s in self.strings:
            offsets.append(len(body))
            raw = s.encode("utf-16le")
            units = len(raw) // 2
            if units >= 0x8000:
                body += struct.pack("<HH", (units >> 16) | 0x8000, units & 0xFFFF)
            else:
                body += struct.pack("<H", units)
            body += raw + b"\x00\x00"
        while len(body) % 4:
            body += b"\x00"
        count = len(self.strings)
        strings_start = 28 + 4 * count + 4 * self.style_count
        styles = b""
        if self.style_count:
            # preserve existing style offsets + style data verbatim
            style_offsets = self.buf[28 + 4 * count:28 + 4 * count + 4 * self.style_count]
            styles = self.buf[self.styles_start:self.chunk_size]
            # style offsets are relative to stylesStart; keep intact
            new_style_start = strings_start + len(body)
            total = new_style_start + len(styles)
            chunk = bytearray()
            chunk += struct.pack("<HHIIIIII", 0x0001, 28, total, count,
                                 self.style_count, self.flags, strings_start,
                                 new_style_start)
            chunk += struct.pack("<%dI" % count, *offsets)
            chunk += style_offsets
            chunk += body + styles
            return bytes(chunk), strings_start
        total = strings_start + len(body)
        chunk = bytearray()
        chunk += struct.pack("<HHIIIIII", 0x0001, 28, total, count,
                             self.style_count, self.flags, strings_start,
                             self.styles_start if self.style_count else 0)
        chunk += struct.pack("<%dI" % count, *offsets)
        chunk += body
        assert len(chunk) == total
        return bytes(chunk), strings_start


def parse_axml(buf):
    """Return (header_size, pool, resmap_ids, chunks) with chunk offsets relative to file."""
    (ctype, hsz, total) = struct.unpack_from("<HHI", buf, 0)
    if ctype != CHUNK_XML:
        raise ValueError("not an AXML file (type=%#x)" % ctype)
    if total != len(buf):
        raise ValueError("AXML header size %d != file length %d" % (total, len(buf)))
    chunks = []
    off = hsz
    pool = None
    resmap = None
    while off < len(buf):
        (ct, chs, cs) = struct.unpack_from("<HHI", buf, off)
        if cs < 8 or off + cs > len(buf):
            raise ValueError("bad chunk @%#x type=%#x size=%d" % (off, ct, cs))
        if ct == CHUNK_STRING_POOL:
            pool = StringPool(buf[off:off + cs])
        elif ct == CHUNK_RESOURCE_MAP:
            n = (cs - chs) // 4
            resmap = list(struct.unpack_from("<%dI" % n, buf, off + chs))
        chunks.append((ct, chs, cs, off))
        off += cs
    if pool is None:
        raise ValueError("no string pool chunk")
    return hsz, pool, resmap, chunks


def chunk_slice(buf, chunks, ct, kind=None):
    out = []
    for (ctype, chs, cs, off) in chunks:
        if ctype == ct:
            out.append((off, cs))
    return out


def element_info(buf, pool, off):
    """Parse a start-element chunk at off. Returns dict."""
    (ctype, chs, cs) = struct.unpack_from("<HHI", buf, off)
    if ctype != CHUNK_START_ELEMENT:
        raise ValueError("not a start element at %#x" % off)
    line, comment, ns, name = struct.unpack_from("<IIII", buf, off + 8)
    (astart, asize, acount, ididx, clidx, stidx) = struct.unpack_from(
        "<HHHHHH", buf, off + 24)
    attrs = []
    base = off + 16 + astart
    for a in range(acount):
        ao = base + a * asize
        ans, aname, araw = struct.unpack_from("<III", buf, ao)
        vsize, vres0, vtype, vdata = struct.unpack_from("<HBBI", buf, ao + 12)
        attrs.append({
            "off": ao, "ns": ans, "name": aname, "raw": araw,
            "typed_size": vsize, "res0": vres0, "type": vtype, "data": vdata,
        })
    return {
        "off": off, "size": cs, "ns": ns, "name": name,
        "name_str": pool.strings[name], "line": line,
        "astart": astart, "asize": asize, "acount": acount,
        "attrs": attrs,
    }


def tree_walk(buf, pool, chunks):
    """Yield (depth, element_info_dict) for start elements."""
    depth = 0
    for (ct, chs, cs, off) in chunks:
        if ct == CHUNK_START_ELEMENT:
            info = element_info(buf, pool, off)
            yield depth, info
            depth += 1
        elif ct == CHUNK_END_ELEMENT:
            depth -= 1


def find_uses_permission_template(buf, pool, chunks):
    """Return bytes of one complete <uses-permission> start+end pair."""
    for i, (ct, chs, cs, off) in enumerate(chunks):
        if ct != CHUNK_START_ELEMENT:
            continue
        info = element_info(buf, pool, off)
        if info["name_str"] != "uses-permission":
            continue
        # expect an end element chunk at off+cs (empty element pair)
        nxt_off = off + cs
        (nct, nchs, ncs) = struct.unpack_from("<HHI", buf, nxt_off)
        if nct != CHUNK_END_ELEMENT:
            raise ValueError("uses-permission template is not empty")
        return buf[off:nxt_off + ncs]
    raise ValueError("no uses-permission template element found")


def build_uses_permission(template, pool, perm_idx, name_attr_idx, android_ns_idx,
                          name_res_id):
    """Clone template bytes, swap its android:name value to perm_idx."""
    out = bytearray(template)
    (ctype, chs, cs) = struct.unpack_from("<HHI", out, 0)
    line, comment, ns, name = struct.unpack_from("<IIII", out, 8)
    (astart, asize, acount) = struct.unpack_from("<HHH", out, 24)
    base = 16 + astart  # relative to chunk start
    patched = False
    for a in range(acount):
        ao = base + a * asize
        ans, aname, araw = struct.unpack_from("<III", out, ao)
        if aname == name_attr_idx or aname == name_res_id:
            struct.pack_into("<I", out, ao + 8, perm_idx)      # rawValue
            struct.pack_into("<I", out, ao + 12 + 4, perm_idx)  # typed value data
            # dataType stays TYPE_STRING
            patched = True
    if not patched:
        raise ValueError("template uses-permission has no android:name attribute")
    return bytes(out)


def patch_manifest(buf, factory_class=None, permissions=(), report=None):
    hsz, pool, resmap, chunks = parse_axml(buf)
    rep = {"input_size": len(buf), "operations": []}

    new_factory_idx = None
    if factory_class:
        new_factory_idx = pool.append(factory_class)
        rep["operations"].append({
            "op": "append_string", "text": factory_class,
            "index": new_factory_idx,
        })

    perm_indices = []
    for p in permissions:
        idx = pool.append(p)
        perm_indices.append((p, idx))
        rep["operations"].append({
            "op": "append_string", "text": p, "index": idx,
        })

    # Locate android namespace URI index (from start-namespace chunk or attrs)
    android_ns_idx = pool.find("http://schemas.android.com/apk/res/android")
    name_attr_idx = pool.find("name")
    if android_ns_idx < 0 or name_attr_idx < 0:
        raise ValueError("android namespace or name attr missing from string pool")

    # locate <application> and check its appComponentFactory attr
    app_off = None
    app_parent_depth = None
    app_chunk_end = None
    for depth, info in tree_walk(buf, pool, chunks):
        if info["name_str"] == "application":
            app_off = info["off"]
            app_parent_depth = depth
            app_chunk_end = info["off"] + info["size"]
            app_info = info
            break
    if app_off is None:
        raise ValueError("<application> element not found")

    # sanity: resmap maps attribute names; ensure appComponentFactory name index resolves
    if factory_class:
        target = None
        for attr in app_info["attrs"]:
            idx = attr["name"]
            rid = resmap[idx] if idx < len(resmap) else 0
            if rid == ATTR_APP_COMPONENT_FACTORY_RES_ID or pool.strings[idx] == "appComponentFactory":
                target = attr
                break
        if target is None:
            raise ValueError("appComponentFactory attribute not present on <application>")
        # patch in-place copy of the element chunk
        el = bytearray(buf[app_off:app_off + app_info["size"]])
        rel = target["off"] - app_off
        struct.pack_into("<I", el, rel + 8, new_factory_idx)       # raw
        struct.pack_into("<B", el, rel + 12 + 3, TYPE_STRING)
        struct.pack_into("<I", el, rel + 12 + 4, new_factory_idx)  # typed data
        old_raw = struct.unpack_from("<I", buf, target["off"] + 8)[0]
        rep["operations"].append({
            "op": "set_app_component_factory",
            "attr_offset": target["off"],
            "old_string_index": old_raw,
            "old_value": pool.strings[old_raw] if old_raw < len(pool.strings) else None,
            "new_string_index": new_factory_idx,
            "new_value": factory_class,
            "attr_name_index": target["name"],
            "attr_res_id": hex(resmap[target["name"]] if target["name"] < len(resmap) else 0),
        })
        app_replacement = bytes(el)
    else:
        app_replacement = buf[app_off:app_off + app_info["size"]]

    # Build inserted uses-permission chunks
    inserted = bytearray()
    if permissions:
        template = find_uses_permission_template(buf, pool, chunks)
        name_rid = 0x01010003
        if name_attr_idx < len(resmap):
            name_rid = resmap[name_attr_idx]
        for p, idx in perm_indices:
            clone = build_uses_permission(template, pool, idx, name_attr_idx,
                                          android_ns_idx, name_rid)
            inserted += clone
            rep["operations"].append({
                "op": "add_uses_permission", "permission": p,
                "string_index": idx, "inserted_bytes": len(clone),
            })

    # Reassemble file
    out = bytearray()
    out += struct.pack("<HHI", CHUNK_XML, 8, 0)  # placeholder size
    # iterate original chunks in order; rebuild string pool; insert before application;
    # replace application chunk.
    for (ct, chs, cs, off) in chunks:
        if ct == CHUNK_STRING_POOL:
            sp_bytes, _ = pool.serialize()
            out += sp_bytes
            rep["operations"].append({
                "op": "rewrite_string_pool", "old_size": cs,
                "new_size": len(sp_bytes), "strings": len(pool.strings),
            })
            continue
        if off == app_off:
            if inserted:
                out += inserted
            out += app_replacement
            continue
        out += buf[off:off + cs]
    struct.pack_into("<I", out, 4, len(out))
    rep["output_size"] = len(out)

    # Verify by re-parsing
    vhsz, vpool, vresmap, vchunks = parse_axml(bytes(out))
    assert len(vresmap) == len(resmap) and vresmap == resmap, "resource map changed"
    asserted = {"app_component_factory": None, "permissions": []}
    app_count = 0
    for depth, info in tree_walk(bytes(out), vpool, vchunks):
        if info["name_str"] == "application":
            app_count += 1
            for attr in info["attrs"]:
                idx = attr["name"]
                rid = vresmap[idx] if idx < len(vresmap) else 0
                if rid == ATTR_APP_COMPONENT_FACTORY_RES_ID:
                    val_idx = attr["data"]
                    asserted["app_component_factory"] = vpool.strings[val_idx]
        if info["name_str"] == "uses-permission":
            for attr in info["attrs"]:
                rid = vresmap[attr["name"]] if attr["name"] < len(vresmap) else 0
                if rid == ATTR_NAME_RES_ID:
                    asserted["permissions"].append(vpool.strings[attr["data"]])
    if factory_class:
        assert asserted["app_component_factory"] == factory_class, (
            "verify failed: appComponentFactory=%r" % asserted["app_component_factory"])
    for p in permissions:
        assert p in asserted["permissions"], "verify failed: permission missing %r" % p
    rep["verified"] = asserted
    rep["element_count"] = len(vchunks)
    if report is not None:
        report.append(rep)
    return bytes(out), rep


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", dest="out", required=False)
    ap.add_argument("--set-app-component-factory", default=None)
    ap.add_argument("--add-uses-permission", action="append", default=[])
    ap.add_argument("--report", default=None)
    ap.add_argument("--dump", action="store_true",
                    help="only dump top-level elements (no patch)")
    args = ap.parse_args()
    if not args.dump and not args.out:
        ap.error("--out is required unless --dump is used")
    buf = open(args.inp, "rb").read()
    if args.dump:
        hsz, pool, resmap, chunks = parse_axml(buf)
        print("strings=%d resmap=%d chunks=%d size=%d" % (
            len(pool.strings), len(resmap), len(chunks), len(buf)))
        for depth, info in tree_walk(buf, pool, chunks):
            if depth <= 1:
                print("  " * depth + "<%s> @%#x size=%d attrs=%d" % (
                    info["name_str"], info["off"], info["size"], info["acount"]))
        return
    out, rep = patch_manifest(buf, args.set_app_component_factory,
                              args.add_uses_permission)
    open(args.out, "wb").write(out)
    text = json.dumps(rep, indent=2)
    if args.report:
        open(args.report, "w").write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
