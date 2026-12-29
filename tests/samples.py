"""Builds small sample files byte by byte from the documented formats."""
import struct

JPEG = b"\xff\xd8\xff\xe0" + b"jpeg-picture" * 4 + b"\xff\xd9"
PNG = b"\x89PNG\r\n\x1a\n" + b"png-picture" * 4
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def thumbcache(version, entries):
    """entries: list of (cache id, picture bytes)."""
    result = b"CMMM" + struct.pack("<II", version, 4)
    result += b"\0" * (16 if version == 0x1C else 12)
    for cache_id, data in entries:
        name = cache_id.encode("utf-16-le")
        sizes = struct.pack("<III", len(name), 2, len(data))
        body = struct.pack("<Q", int(cache_id, 16))
        if version == 0x14:
            body += u"jpg\0".encode("utf-16-le") + sizes + b"\0" * 20
        elif version == 0x15:
            body += sizes + b"\0" * 20
        else:
            body += sizes + struct.pack("<III", 96, 64, 0) + b"\0" * 16
        body += name + b"\0\0" + data
        result += b"CMMM" + struct.pack("<I", len(body) + 8) + body
    return result


def catalog(entries):
    """entries: list of (index, file name, Unix time)."""
    result = struct.pack("<HHIII", 16, 7, len(entries), 96, 96)
    for index, name, modified in entries:
        text = name.encode("utf-16-le") + b"\0\0\0\0"
        filetime = modified * 10000000 + 116444736000000000
        result += struct.pack("<IIQ", len(text) + 16, index, filetime) + text
    return result


def thumbs_stream(picture):
    return struct.pack("<III", 12, 1, len(picture)) + picture


def _pad(data, size):
    return data + b"\0" * (-len(data) % size)


def ole(streams):
    """An OLE file. Streams below 4096 bytes go to the mini stream."""
    fat, sectors, mini, mini_fat, listing = [], [], b"", [], []

    def store(data):
        data = _pad(data, 512)
        first, count = len(sectors), len(data) // 512
        for i in range(count):
            sectors.append(data[i * 512:i * 512 + 512])
            fat.append(first + i + 1 if i < count - 1 else END)
        return first if count else END

    for name, data in streams:
        if len(data) >= 4096:
            listing.append((name, 2, store(data), len(data)))
            continue
        first, count = len(mini_fat), (len(data) + 63) // 64
        mini += _pad(data, 64)
        mini_fat += [first + i + 1 for i in range(count - 1)] + [END]
        listing.append((name, 2, first, len(data)))
    mini_start = store(mini)
    listing.insert(0, ("Root Entry", 5, mini_start, len(mini)))
    directory = b""
    for name, kind, start, size in listing:
        text = name.encode("utf-16-le") + b"\0\0"
        directory += (text.ljust(64, b"\0") + struct.pack("<HBB", len(text), kind, 1)
                      + b"\xff" * 12 + b"\0" * 36 + struct.pack("<IQ", start, size))
    directory_start = store(directory)
    mini_fat_start = store(struct.pack("<%dI" % len(mini_fat), *mini_fat))
    fat_start = len(sectors)
    fat.append(FATSECT)
    fat += [FREE] * (128 - len(fat))
    assert len(fat) == 128, "sample too large for one FAT sector"
    sectors.append(struct.pack("<128I", *fat))
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16
              + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 10
              + struct.pack("<IIIIIIII", 1, directory_start, 0, 4096,
                            mini_fat_start, 1, END, 0)
              + struct.pack("<I", fat_start) + b"\xff" * 432)
    assert len(header) == 512
    return header + b"".join(sectors)
