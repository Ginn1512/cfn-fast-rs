"""Build data/providers.bin, the resource schemas cfnrs embeds, from an installed cfn-lint.

    python3 scripts/pack_schemas.py [<cfnlint package dir>]

Reads <dir>/data/schemas/providers/*.json (resource type -> schema hash, one file per region, plus sam.json that cfn-lint
merges into every region) and <dir>/data/schemas/resources/<hash>.json, and writes one file (all integers little-endian):

    b"CFNRSPK2", u32 region count R, u32 data block count D,
    u32 total schema count N, u16 first schema id of each data block (D of them),
    then per block, in order [names, region 0 .. region R-1, data 0 .. data D-1]: u32 compressed size, u32 raw size,
    then the blocks, each a raw LZMA1 stream (lc=3 lp=0 pb=0; the decoder stops at the raw size).

    names:  u32 type count T, (u16 length, name) per type (sorted), (u8 length, name) per region (sorted)
    region: u16 schema id per type (0xFFFF: the type does not exist there)
    data:   u32 length per schema of the block, then the minified schemas back to back

Schema ids run in pack order (type name, then hash). A data block holds whole services' schemas (about 32 KB raw, at
most 48 KB) so a template decompresses only the few blocks of the types it uses; each region table is its own block so
only the regions a run asks about (normally us-east-1) are decoded.

Minifying keeps every key, value and order. Documentation strings are dropped (see `strip`): the keywords `description`,
`documentationUrl`, `sourceUrl` and `$comment` with a string value, at keyword position only (never a property or
definition NAME, never inside default/const/enum/examples). No cfn-lint rule reads them (they are 35% of the raw bytes,
and the biggest part of the decompress and parse time); `--full` keeps them. The output is deterministic, so the file
changes only when the schemas do.
"""
import glob
import json
import lzma
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCK = 32 * 1024  # a data block ends at the first service boundary at or after this many raw bytes ...
BLOCK_MAX = 48 * 1024  # ... or before the schema that would pass this many
FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME, "lc": 3, "lp": 0, "pb": 0}]


NAME_MAPS = ("properties", "definitions", "patternProperties", "dependencies", "dependentSchemas", "dependentRequired")
OPAQUE = ("default", "const", "enum", "examples")
DROP = ("description", "documentationUrl", "sourceUrl", "$comment")


def strip(o, parent=None):
    """The schema without documentation strings at keyword position."""
    if isinstance(o, dict):
        if parent in NAME_MAPS:  # keys are names, whatever they are called
            return {k: strip(v) for k, v in o.items()}
        return {k: v if k in OPAQUE else strip(v, k) for k, v in o.items() if not (k in DROP and isinstance(v, str))}
    if isinstance(o, list):
        return [strip(v, parent) for v in o]
    return o


def default_dir():
    import cfnlint

    return os.path.dirname(cfnlint.__file__)


def pack(raw):
    return lzma.compress(raw, format=lzma.FORMAT_RAW, filters=FILTERS)


def main():
    args = [a for a in sys.argv[1:] if a != "--full"]
    full = "--full" in sys.argv[1:]
    pkg = args[0] if args else default_dir()
    base = os.path.join(pkg, "data", "schemas")
    version = re.search(r'__version__ = "([^"]+)"', open(os.path.join(pkg, "version.py"), encoding="utf-8").read()).group(1)
    schema_date = json.load(open(os.path.join(base, "version.json"), encoding="utf-8"))["schema_date"]
    sam = json.load(open(os.path.join(base, "providers", "sam.json"), encoding="utf-8"))
    regions = {}
    for f in sorted(glob.glob(os.path.join(base, "providers", "*.json"))):
        name = os.path.basename(f)[:-5]
        if name == "sam":
            continue
        m = json.load(open(f, encoding="utf-8"))
        m.update(sam)  # cfn-lint's _load_provider_module
        regions[name] = m
    hashes = sorted({h for m in regions.values() for h in m.values()})
    texts = {}
    for h in hashes:
        raw = open(os.path.join(base, "resources", h + ".json"), "rb").read()
        doc = json.loads(raw)
        kept = doc if full else strip(doc)
        text = json.dumps(kept, separators=(",", ":"), ensure_ascii=False).encode()
        assert json.loads(text) == kept
        texts[h] = (doc.get("typeName", ""), text)
    order = sorted(hashes, key=lambda h: (texts[h][0], h))
    hid = {h: i for i, h in enumerate(order)}
    service = lambda h: "::".join(texts[h][0].split("::")[:2])
    # data blocks: runs of whole schemas, closed at a service boundary once BLOCK bytes are reached
    runs, cur, size = [], [], 0
    for i, h in enumerate(order):
        n = len(texts[h][1])
        if cur and size + n > BLOCK_MAX:
            runs.append(cur)
            cur, size = [], 0
        cur.append(h)
        size += n
        if i + 1 == len(order) or (size >= BLOCK and service(order[i + 1]) != service(h)):
            runs.append(cur)
            cur, size = [], 0
    types = sorted({t for m in regions.values() for t in m})
    names = bytearray(struct.pack("<I", len(types)))
    for t in types:
        names += struct.pack("<H", len(t.encode())) + t.encode()
    for r in regions:
        names += struct.pack("<B", len(r.encode())) + r.encode()
    raws = [bytes(names)]
    for m in regions.values():
        raws.append(b"".join(struct.pack("<H", hid[m[t]] if t in m else 0xFFFF) for t in types))
    first, at = [], 0
    for run in runs:
        first.append(at)
        at += len(run)
        raws.append(b"".join(struct.pack("<I", len(texts[h][1])) for h in run) + b"".join(texts[h][1] for h in run))
    packed = [pack(r) for r in raws]
    out = bytearray(b"CFNRSPK2" + struct.pack("<III", len(regions), len(runs), len(order)))
    for f in first:
        out += struct.pack("<H", f)
    for p, r in zip(packed, raws):
        out += struct.pack("<II", len(p), len(r))
    for p in packed:
        out += p
    dest = os.path.join(HERE, "data", "providers.bin")
    with open(dest, "wb") as fh:
        fh.write(out)
    with open(os.path.join(HERE, "data", "providers.version"), "w", encoding="utf-8") as fh:
        fh.write(f"cfn-lint {version}, schema_date {schema_date}, {len(regions)} regions, {len(types)} types, {len(hashes)} schemas\n")
    raw = sum(len(t) for _, t in texts.values())
    print(f"{dest}: {len(out)} bytes ({len(runs)} data blocks, {raw} bytes of minified schema, names {len(raws[0])} raw)")


if __name__ == "__main__":
    main()
