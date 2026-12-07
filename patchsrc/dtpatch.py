#!/usr/bin/env python3
"""dtpatch -- align the N69u (Samsung S8000) apcie device-tree properties
with the N69 (TSMC S8003) tree, to stabilise Wi-Fi reset recovery.

Usage: dtpatch.py <input.im4p> <output.im4p>

Background
----------
The stock iOS 15.8.8 device trees for iPhone SE 1 (N69AP / N69uAP) are
identical in structure (199 nodes) and the wlan nodes are byte-identical.
The only Wi-Fi-relevant differences are on the parent PCIe controller
node (device-tree/arm-io/apcie), through which the BCM4345 hangs:

  property                   N69 (TSMC)        N69u (Samsung)
  -------------------------  ----------------  -------------------------
  perst-to-refclk-delay-us   60                <absent>
  no-phy-power-gating        present (empty)   <absent>
  link-state-power           0, 0, 0, 0        0xef10, 0x9e34, ...

On Samsung units running the custom iOS 16 build, the Wi-Fi driver
crashes and the kernel panics in the PCIe reset-recovery path:

  panic: "WiFi Dext Crash Recovery during Reset - SF 2"
         @AppleOLYHALPortInterfacePCIe-Embedded.cpp:126

reproducibly within minutes of boot, and never with Wi-Fi disabled
(see issue #13). PERST is the PCIe reset signal; the missing delay
property and the enabled link-state power values are the only
device-tree inputs to exactly that reset/power path that differ
between a working (TSMC) and a crashing (Samsung) unit.

This tool makes exactly ONE edit to the apcie node of the N69u
tree, in place:

  * zeroes link-state-power (16 bytes, as in N69)

Nothing else. Hardware bisection on 2026-12-07 established what
the restore environment tolerates, and it is less than earlier
versions of this tool assumed:

  * Adding or removing a property -- perst-to-refclk-delay-us,
    no-phy-power-gating, even an inert filler property, or a
    remove-to-compensate pair that keeps the raw size at or below
    stock -- makes the restore environment fail to boot at the
    PongoOS stage already ("Failed to place device in restore
    mode" / get-shcblock fails). The rule is structural, not
    about content or raw size.
  * Renaming function-debug_gpio to perst-to-refclk-delay-us in
    place (v5: same property count, same entry sizes, same raw
    size of 142,236 bytes) passes get-shcblock, but the FULL
    restore then dies after SEP boot, when the device re-enters
    restore mode ("image personalization failed"), with two
    different shcblocks. A stock-DT control restore succeeded in
    the same session, so the renamed tree itself breaks the real
    (non-PongoOS) restore boot. get-shcblock passing is NOT
    sufficient validation for a device-tree edit.
  * Zeroing link-state-power alone passes the full restore
    (2026-12-07) and the tethered boot, and the Wi-Fi panic did
    not recur in ~40 minutes of uptime (USB unplugged for 21 of
    them) where it previously fired within 5-12 minutes.
    Occasional Wi-Fi drops remain, so perst may still matter for
    full stability -- but no restore-safe way to add it is known,
    and neither structural edits nor the rename may be
    reintroduced without a new full-restore bisection.

An input tree that already carries perst-to-refclk-delay-us or
no-phy-power-gating was touched by a broken earlier version of
this tool and is rejected -- start from a stock tree.

Everything else -- including the SoC-specific `reg` ranges and the
`compatible` string -- is preserved byte for byte. The tool refuses
to run on a tree that is not an N69u tree, fails without writing
output if the apcie properties do not have the expected shape, and
re-parses its own output to verify that nothing else changed.

IM4P handling: the payload is an LZFSE stream (magic bvx*) wrapping
the Apple device tree (ADT). All non-payload IM4P elements are kept
byte-identical; only the payload element and the DER lengths are
rebuilt. LZFSE decode/encode uses, in order: the `lzfse` command
line tool (built by build-ipsw.sh into bin/, or found in PATH or
$DTPATCH_LZFSE), or the `lzfse` Python module if importable.
Re-signing is not required: the restore flow used by this project
(turdus merula) does not validate the device-tree IM4P signature,
same as the already-replaced kernelcache.

Block boundaries (v2): the stock stream is NOT one LZFSE block.
Apple's encoder splits the 142,236-byte tree into two bvx2 blocks
(raw 72,575 + 69,661) plus a trailing bvx$ end-of-stream marker.
The v1 tool re-encoded the whole tree in one call, producing a
single 142,312-byte block; the device then hung at the Apple logo
when the restore ramdisk tried to boot (the reference decoder
accepts the single-block stream, so the failure only showed up on
hardware). This version therefore preserves the stock block
structure: blocks whose raw bytes are unchanged are copied
byte-for-byte from the stock stream, and only the block(s) touched
by the patch are re-encoded, from exactly their own raw range.
The trailing marker is preserved once, at the end.
"""

import os
import struct
import subprocess
import sys
import tempfile

TARGET_PATH = ("device-tree", "arm-io", "apcie")


def die(msg):
    sys.stderr.write("dtpatch: %s\n" % msg)
    sys.exit(1)


# ---------------------------------------------------------------- LZFSE

def _lzfse_cli():
    candidates = []
    if os.environ.get("DTPATCH_LZFSE"):
        candidates.append(os.environ["DTPATCH_LZFSE"])
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "..", "bin", "lzfse"))
    candidates.append("lzfse")
    for cand in candidates:
        path = cand if cand == "lzfse" else os.path.normpath(cand)
        if path == "lzfse" or os.path.isfile(path):
            try:
                subprocess.run([path], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            except OSError:
                continue
            return path
    return None


def lzfse_decompress(data):
    try:
        import lzfse
        return lzfse.decompress(data)
    except ImportError:
        pass
    cli = _lzfse_cli()
    if cli is None:
        die("no LZFSE backend: build bin/lzfse (build-ipsw.sh does) "
            "or install the lzfse tool / python module")
    with tempfile.TemporaryDirectory() as td:
        src, dst = os.path.join(td, "in"), os.path.join(td, "out")
        with open(src, "wb") as f:
            f.write(data)
        subprocess.run([cli, "-i", src, "-o", dst, "-decode"], check=True)
        with open(dst, "rb") as f:
            return f.read()


def lzfse_compress(data):
    try:
        import lzfse
        return lzfse.compress(data)
    except ImportError:
        pass
    cli = _lzfse_cli()
    if cli is None:
        die("no LZFSE backend: build bin/lzfse (build-ipsw.sh does) "
            "or install the lzfse tool / python module")
    with tempfile.TemporaryDirectory() as td:
        src, dst = os.path.join(td, "in"), os.path.join(td, "out")
        with open(src, "wb") as f:
            f.write(data)
        subprocess.run([cli, "-i", src, "-o", dst, "-encode"], check=True)
        with open(dst, "rb") as f:
            return f.read()


# ------------------------------------------------- LZFSE stream blocks

EOS_MARKER = b"bvx$"


def _strip_eos(data):
    """Drop a trailing end-of-stream marker, if the encoder wrote one."""
    if data.endswith(EOS_MARKER):
        return data[:-len(EOS_MARKER)]
    return data


def _v2_block_size(payload, off):
    """Total stream bytes of the bvx2 block starting at off."""
    p0, p1, p2 = struct.unpack_from("<QQQ", payload, off + 8)
    n_lit_pay = (p0 >> 20) & ((1 << 20) - 1)
    n_lmd_pay = (p1 >> 40) & ((1 << 20) - 1)
    header_size = p2 & 0xFFFFFFFF
    total = header_size + n_lit_pay + n_lmd_pay
    if total <= 0 or off + total > len(payload):
        die("implausible bvx2 block size %d at offset %d" % (total, off))
    return total


def _block_size(payload, off):
    """Total stream bytes of the block starting at off."""
    magic = payload[off:off + 4]
    if magic == b"bvx2":
        return _v2_block_size(payload, off)
    if magic == b"bvxn":  # LZVN: magic, n_raw(4), n_payload(4)
        n_pay = struct.unpack_from("<I", payload, off + 8)[0]
        return 12 + n_pay
    if magic == b"bvx-":  # uncompressed: magic, n_raw(4), then raw bytes
        n_raw = struct.unpack_from("<I", payload, off + 4)[0]
        return 8 + n_raw
    die("unsupported LZFSE block magic %r at offset %d" % (magic, off))


def _block_n_raw(payload, off):
    """Raw (decompressed) byte count of the block starting at off."""
    magic = payload[off:off + 4]
    if magic in (b"bvx2", b"bvxn", b"bvx-"):
        return struct.unpack_from("<I", payload, off + 4)[0]
    die("unsupported LZFSE block magic %r at offset %d" % (magic, off))


def lzfse_split(payload):
    """Split an LZFSE stream into (blocks, trailing).

    blocks: list of (raw_start, raw_len, compressed_bytes).
    trailing: bytes after the last block (e.g. the bvx$ marker).
    """
    blocks = []
    off = 0
    raw_off = 0
    while off < len(payload):
        if payload[off:off + 4] == EOS_MARKER:
            return blocks, payload[off:]
        size = _block_size(payload, off)
        n_raw = _block_n_raw(payload, off)
        blocks.append((raw_off, n_raw, payload[off:off + size]))
        off += size
        raw_off += n_raw
    return blocks, b""


def _first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def _common_suffix_len(a, b):
    n = 0
    while (n < len(a) and n < len(b)
           and a[len(a) - 1 - n] == b[len(b) - 1 - n]):
        n += 1
    return n


def rebuild_payload(payload, adt, patched):
    """Rebuild the LZFSE payload for the patched ADT, preserving the
    stock stream's block boundaries. Blocks whose raw bytes are
    unchanged (and unshifted) are copied byte-for-byte; only blocks
    touched by the patch are re-encoded, from exactly their own raw
    range. Returns the new payload bytes."""
    if patched == adt:
        return payload
    blocks, trailing = lzfse_split(payload)
    if not blocks:
        die("no LZFSE blocks found in payload")
    total_raw = sum(n for _, n, _ in blocks)
    if total_raw != len(adt):
        die("block raw total %d != ADT size %d" % (total_raw, len(adt)))

    first_diff = _first_diff(adt, patched)
    # Insertion point in old coordinates: everything after it is the
    # unchanged tail, shifted by the length delta.
    delta = len(patched) - len(adt)
    ins = len(adt) - _common_suffix_len(adt, patched)

    # Which block holds the insertion (the last block, if it is at the
    # very end of the tree).
    ins_idx = None
    for i, (raw_start, raw_len, _) in enumerate(blocks):
        if raw_start <= ins < raw_start + raw_len:
            ins_idx = i
            break
    if ins_idx is None:
        ins_idx = len(blocks) - 1

    out = bytearray()
    shift = 0
    for i, (raw_start, raw_len, comp) in enumerate(blocks):
        new_start = raw_start + shift
        new_len = raw_len + (delta if i == ins_idx else 0)
        new_raw = patched[new_start:new_start + new_len]
        if len(new_raw) != new_len:
            die("patched ADT truncated inside block at raw %d" % raw_start)
        if raw_start + raw_len <= first_diff:
            # Entirely before the first changed byte: identical and
            # unshifted, keep Apple's exact compressed bytes.
            out += comp
        else:
            enc = _strip_eos(lzfse_compress(new_raw))
            out += enc
        if i == ins_idx:
            shift = delta
    out += trailing
    return bytes(out)


# ---------------------------------------------------------------- IM4P (DER)

def _der_length(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _read_tlv(buf, off):
    """Return (tag, content_start, content_len, total_len) for a DER TLV."""
    if off + 2 > len(buf):
        die("truncated IM4P")
    tag = buf[off]
    first = buf[off + 1]
    pos = off + 2
    if first & 0x80:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            die("unsupported IM4P length form")
        length = int.from_bytes(buf[pos:pos + nbytes], "big")
        pos += nbytes
    else:
        length = first
    if pos + length > len(buf):
        die("IM4P element overruns file")
    return tag, pos, length, (pos - off) + length


def im4p_unwrap(data):
    """Split an IM4P into (list_of_raw_elements, payload_bytes).

    Elements are kept as raw TLV bytes; the payload is the OCTET STRING
    whose content is an LZFSE stream.
    """
    tag, content_off, content_len, total = _read_tlv(data, 0)
    if tag != 0x30 or total != len(data):
        die("not an IM4P SEQUENCE")
    elements = []
    payload = None
    pos = content_off
    end = content_off + content_len
    while pos < end:
        etag, coff, clen, tlen = _read_tlv(data, pos)
        raw = data[pos:pos + tlen]
        if etag == 0x04 and data[coff:coff + 3] == b"bvx":
            if payload is not None:
                die("multiple LZFSE payloads in IM4P")
            payload = data[coff:coff + clen]
            elements.append(None)  # placeholder for the payload element
        else:
            elements.append(raw)
        pos += tlen
    if payload is None:
        die("no LZFSE payload found in IM4P")
    return elements, payload


def im4p_wrap(elements, payload):
    body = bytearray()
    for el in elements:
        if el is None:
            body += b"\x04" + _der_length(len(payload)) + payload
        else:
            body += el
    return b"\x30" + _der_length(len(body)) + bytes(body)


# ---------------------------------------------------------------- ADT

def _align4(n):
    return (n + 3) & ~3


class Prop:
    __slots__ = ("name", "size_field", "value", "raw", "dirty")

    def __init__(self, name, size_field, value, raw=None):
        self.name = name
        self.size_field = size_field
        self.value = value
        self.raw = raw          # original full entry bytes, if unmodified
        self.dirty = raw is None

    @property
    def size(self):
        return self.size_field & 0x7FFFFFFF

    def entry(self):
        if not self.dirty and self.raw is not None:
            return self.raw
        name = self.name.encode()
        if len(name) > 31:
            die("property name too long: %s" % self.name)
        out = bytearray(name.ljust(32, b"\x00"))
        out += struct.pack("<I", self.size_field)
        out += self.value
        out += b"\x00" * (_align4(len(self.value)) - len(self.value))
        return bytes(out)


class Node:
    __slots__ = ("props", "children")

    def __init__(self):
        self.props = []
        self.children = []

    @property
    def name(self):
        for p in self.props:
            if p.name == "name":
                return p.value.rstrip(b"\x00").decode("utf-8", "replace")
        return None

    def find_prop(self, name):
        for p in self.props:
            if p.name == name:
                return p
        return None

    def serialize(self):
        out = bytearray(struct.pack("<II", len(self.props), len(self.children)))
        for p in self.props:
            out += p.entry()
        for c in self.children:
            out += c.serialize()
        return bytes(out)


class _Reader:
    def __init__(self, data):
        self.d = data
        self.o = 0

    def u32(self):
        if self.o + 4 > len(self.d):
            die("truncated ADT")
        v = struct.unpack_from("<I", self.d, self.o)[0]
        self.o += 4
        return v


def adt_parse(data):
    r = _Reader(data)

    def parse_node():
        node = Node()
        nprops = r.u32()
        nchild = r.u32()
        if nprops > 4096 or nchild > 4096:
            die("implausible ADT node header")
        for _ in range(nprops):
            start = r.o
            if r.o + 36 > len(data):
                die("truncated ADT property")
            raw_name = data[r.o:r.o + 32]
            r.o += 32
            name = raw_name.split(b"\x00")[0].decode("utf-8", "replace")
            size_field = r.u32()
            size = size_field & 0x7FFFFFFF
            if r.o + _align4(size) > len(data):
                die("truncated ADT property value")
            value = data[r.o:r.o + size]
            r.o += _align4(size)
            node.props.append(Prop(name, size_field, value, data[start:r.o]))
        for _ in range(nchild):
            node.children.append(parse_node())
        return node

    root = parse_node()
    if r.o != len(data):
        die("ADT has %d trailing bytes" % (len(data) - r.o))
    return root


def adt_map(root):
    """path -> {prop_name: (size_field, value)} for verification diffs."""
    out = {}

    def walk(node, path):
        mypath = path + "/" + (node.name or "?")
        out[mypath] = {p.name: (p.size_field, p.value) for p in node.props}
        for c in node.children:
            walk(c, mypath)

    walk(root, "")
    return out


def find_node(root, path):
    node = root
    if node.name != path[0]:
        die("unexpected root node %r (wanted %r)" % (node.name, path[0]))
    for seg in path[1:]:
        nxt = None
        for c in node.children:
            if c.name == seg:
                nxt = c
                break
        if nxt is None:
            die("node %s not found in device tree" % "/".join(path))
        node = nxt
    return node


# ---------------------------------------------------------------- patch

def patch_adt(adt_bytes):
    root = adt_parse(adt_bytes)

    # Safety: only ever patch the Samsung (N69u) tree.
    target_type = root.find_prop("target-type")
    compatible = root.find_prop("compatible")
    is_n69u = (
        (target_type is not None and target_type.value.rstrip(b"\x00") == b"N69u")
        or (compatible is not None and b"N69uAP" in compatible.value)
    )
    if not is_n69u:
        die("refusing to patch: this is not an N69u (Samsung) device tree")

    before = adt_map(root)
    apcie = find_node(root, TARGET_PATH)
    changed = []

    lsp = apcie.find_prop("link-state-power")
    if lsp is None or lsp.size != 16:
        die("apcie link-state-power missing or unexpected size")
    if lsp.value != b"\x00" * 16:
        old = " ".join("0x%08x" % v for v in struct.unpack("<4I", lsp.value))
        lsp.value = b"\x00" * 16
        lsp.dirty = True
        changed.append("link-state-power zeroed (was %s)" % old)

    # Trees touched by broken earlier versions of this tool (which
    # added properties, or renamed one) cannot be trusted to boot
    # the restore environment; refuse them instead of trying to
    # clean them up with yet another structural edit.
    if apcie.find_prop("perst-to-refclk-delay-us") is not None:
        die("apcie already carries perst-to-refclk-delay-us (added or "
            "renamed in by a broken earlier version); start from a "
            "stock tree")
    if apcie.find_prop("no-phy-power-gating") is not None:
        die("apcie already carries no-phy-power-gating (added by a "
            "broken earlier version); start from a stock tree")

    if not changed:
        print("dtpatch: apcie properties already in the intended state; "
              "writing an unchanged copy")
        return adt_bytes

    out = root.serialize()

    if len(out) != len(adt_bytes):
        die("verification failed: raw size changed (%d -> %d); only "
            "in-place edits are allowed" % (len(adt_bytes), len(out)))

    # Verify: re-parse and confirm the diff is exactly the intended one.
    after = adt_map(adt_parse(out))
    if set(after) != set(before):
        die("verification failed: node set changed")
    allowed = {"/" + "/".join(TARGET_PATH): {"link-state-power"}}
    for path, props in before.items():
        for name, val in props.items():
            if after[path].get(name) != val and name not in allowed.get(path, set()):
                die("verification failed: unexpected change at %s :: %s"
                    % (path, name))
    for name in after["/" + "/".join(TARGET_PATH)]:
        if name not in before["/" + "/".join(TARGET_PATH)] \
                and name not in allowed["/" + "/".join(TARGET_PATH)]:
            die("verification failed: unexpected new property %s" % name)

    for line in changed:
        print("dtpatch: apcie: %s" % line)
    print("dtpatch: ADT raw size %d -> %d (%+d bytes)"
          % (len(adt_bytes), len(out), len(out) - len(adt_bytes)))
    return out


def main(argv):
    # --lsp-only is accepted for compatibility; zeroing
    # link-state-power is the only edit this tool makes now.
    args = [a for a in argv[1:] if a != "--lsp-only"]
    if len(args) != 2:
        sys.stderr.write("Usage: %s [--lsp-only] <input.im4p> <output.im4p>\n"
                         % argv[0])
        return 2
    with open(args[0], "rb") as f:
        im4p = f.read()
    elements, payload = im4p_unwrap(im4p)
    adt = lzfse_decompress(payload)
    patched = patch_adt(adt)
    if patched == adt:
        # Already patched (or nothing to do): write an unchanged copy.
        with open(args[1], "wb") as f:
            f.write(im4p)
        print("dtpatch: wrote %s (%d bytes, unchanged)" % (args[1], len(im4p)))
        return 0
    new_payload = rebuild_payload(payload, adt, patched)
    # Round-trip check of the compression backend before writing anything.
    if lzfse_decompress(new_payload) != patched:
        die("LZFSE round-trip check failed; output not written")
    # Block-structure check: unchanged blocks must survive byte-for-byte.
    old_blocks, _ = lzfse_split(payload)
    new_blocks, new_trailing = lzfse_split(new_payload)
    if len(new_blocks) != len(old_blocks):
        die("block count changed: %d -> %d"
            % (len(old_blocks), len(new_blocks)))
    if sum(n for _, n, _ in new_blocks) != len(patched):
        die("new block raw total != patched ADT size")
    for (os_, ol, oc), (ns, nl, nc) in zip(old_blocks, new_blocks):
        if os_ + ol <= _first_diff(adt, patched) and oc != nc:
            die("unchanged block at raw %d was re-encoded" % os_)
    out = im4p_wrap(elements, new_payload)
    with open(args[1], "wb") as f:
        f.write(out)
    print("dtpatch: wrote %s (%d bytes, was %d; %d LZFSE blocks)"
          % (args[1], len(out), len(im4p), len(new_blocks)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
