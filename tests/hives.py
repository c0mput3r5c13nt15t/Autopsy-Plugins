"""Builds small registry hives. A key is (name, {value: (type, bytes)}, [subkeys])."""
import struct

NOTHING = 0xFFFFFFFF


def text(value):
    return 1, (value + u"\0").encode("utf-16-le")


def number(value):
    return 4, struct.pack("<I", value)


def time(unix):
    return 0xFFFF0010, struct.pack("<Q", unix * 10000000 + 116444736000000000)


def key(name, values=None, subkeys=(), modified=1000000000):
    return name, values or {}, list(subkeys), modified


def nested(path, *subkeys):
    """Keys that only lead to the given subkeys."""
    result = list(subkeys)
    for name in reversed(path.split("\\")):
        result = [key(name, subkeys=result)]
    return result[0]


def hive(*top_keys, **options):
    cells = [b""]

    def cell(data):
        data += b"\0" * (-(len(data) + 4) % 8)
        offset = 32 + len(cells[0])
        cells[0] += struct.pack("<i", -(len(data) + 4)) + data
        return offset

    def store(entry):
        name, values, subkeys, modified = entry
        children = [store(k) for k in subkeys]
        listing = NOTHING
        if children and options.get("indirect"):
            parts = [cell(b"li" + struct.pack("<HI", 1, c)) for c in children]
            listing = cell(b"ri" + struct.pack("<H%dI" % len(parts), len(parts), *parts))
        elif children:
            listing = cell(b"lh" + struct.pack("<H", len(children))
                           + b"".join(struct.pack("<II", c, 0) for c in children))
        pointers = []
        for value_name, (kind, data) in values.items():
            if len(data) <= 4:
                size, where = len(data) | 0x80000000, data.ljust(4, b"\0")
            else:
                size, where = len(data), struct.pack("<I", cell(data))
            raw = value_name.encode("latin-1")
            pointers.append(cell(b"vk" + struct.pack("<HI", len(raw), size) + where
                                 + struct.pack("<IHH", kind, 1, 0) + raw))
        table = cell(struct.pack("<%dI" % len(pointers), *pointers)) if pointers else NOTHING
        raw = name.encode("latin-1")
        filetime = modified * 10000000 + 116444736000000000
        return cell(b"nk" + struct.pack("<HQIIIIII", 0x20, filetime, 0, 0, len(children), 0, listing, NOTHING)
                    + struct.pack("<II", len(pointers), table) + b"\0" * 28
                    + struct.pack("<HH", len(raw), 0) + raw)

    root = store(key("ROOT", subkeys=top_keys))
    header = b"regf" + struct.pack("<II", 5, 4 if options.get("dirty") else 5) + b"\0" * 24
    header += struct.pack("<I", root)
    return header.ljust(4096, b"\0") + b"hbin".ljust(32, b"\0") + cells[0]
