"""Finds files inside other files, in the manner of binwalk.

Works like binwalk: search for known signatures, check the header behind each
one, and go on after the end of what was found, so that the contents of a found
archive are not listed again. Written in pure Python because binwalk itself has
no official Windows program that a plugin could call.
"""
import struct
import zlib

CHUNK = 1024 * 1024
MAX_WALK = 100000       # parts of one file, against endless loops in damaged data


class Found(object):
    def __init__(self, offset, kind, extension, size, note=None):
        self.offset = offset
        self.kind = kind
        self.extension = extension
        self.size = size            # None if the format does not tell
        self.note = note


class Source(object):
    """Random access with a small cache. Reads past the end return less."""

    def __init__(self, handle, size):
        self.handle = handle
        self.size = size
        self.start, self.cache = 0, b""

    def read(self, offset, count):
        if offset < self.start or offset + count > self.start + len(self.cache):
            self.handle.seek(offset)
            self.start, self.cache = offset, self.handle.read(max(count, 65536))
        return self.cache[offset - self.start:offset - self.start + count]

    def find(self, needle, offset, limit=None):
        limit = self.size if limit is None else min(limit, self.size)
        while offset < limit:
            data = self.read(offset, min(CHUNK, limit - offset))
            position = data.find(needle)
            if position >= 0:
                return offset + position
            if len(data) < CHUNK:
                return -1
            offset += len(data) - len(needle) + 1
        return -1

    def number(self, form, offset):
        data = self.read(offset, struct.calcsize(form))
        return struct.unpack(form, data)[0] if len(data) == struct.calcsize(form) else -1


# Each check gets the source and the offset of the file, and returns
# (size or None, note or None), or None if this is not such a file.

def _jpeg(source, offset):
    position = offset + 2
    frame = False       # the size of the picture has to come before its data
    for _ in range(MAX_WALK):
        head = source.read(position, 4)
        if len(head) < 4 or head[:1] != b"\xff":
            return None
        marker, size = struct.unpack(">BH", head[1:4])
        if marker == 0xFF:
            position += 1
        elif marker == 0xDA:
            return _jpeg_data(source, offset, position + 2 + size) if frame else None
        elif marker == 0xD9 or marker < 0xC0 or size < 2:
            return None
        else:
            frame = frame or 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC)
            position += 2 + size
    return None


def _jpeg_data(source, offset, position):
    while True:
        position = source.find(b"\xff", position)
        if position < 0 or position + 1 >= source.size:
            return None, "End of picture not found"
        marker = source.number("<B", position + 1)
        if marker == 0xD9:
            return position + 2 - offset, None
        if marker == 0 or 0xD0 <= marker <= 0xD7 or marker == 0xFF:
            position += 1 if marker == 0xFF else 2
        elif marker >= 0xC0:       # tables between the scans of a progressive picture
            position += 2 + max(2, source.number(">H", position + 2))
        else:
            return None, "Damaged picture data"


def _png(source, offset):
    if source.read(offset + 12, 4) != b"IHDR":
        return None
    note = "%d x %d" % (source.number(">I", offset + 16), source.number(">I", offset + 20))
    position = offset + 8
    for _ in range(MAX_WALK):
        size = source.number(">I", position)
        if size < 0 or position + 12 + size > source.size:
            return None, note + ", incomplete"
        if source.read(position + 4, 4) == b"IEND":
            return position + 12 - offset, note
        position += 12 + size
    return None, note


def _gif(source, offset):
    if source.read(offset + 3, 3) not in (b"87a", b"89a"):
        return None
    width, height, flags = [source.number(f, offset + o) for f, o in (("<H", 6), ("<H", 8), ("<B", 10))]
    if flags < 0 or not width or not height:
        return None
    note = "%d x %d" % (width, height)
    position = offset + 13 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
    for _ in range(MAX_WALK):
        kind = source.number("<B", position)
        if kind == 0x3B:
            return position + 1 - offset, note
        if kind == 0x2C:
            flags = source.number("<B", position + 9)
            position += 11 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
        elif kind == 0x21:
            position += 2
        else:
            return None, note + ", incomplete"
        for _ in range(MAX_WALK):
            size = source.number("<B", position)
            position += 1 + max(size, 0)
            if size <= 0:
                break
    return None, note


def _bmp(source, offset):
    header = source.read(offset, 30)
    if len(header) < 30:
        return None
    size, reserved, pixels, info, width, height, planes, bits = struct.unpack("<IIIIiiHH", header[2:30])
    if (reserved or info not in (40, 52, 56, 108, 124) or planes != 1 or bits not in (1, 4, 8, 16, 24, 32)
            or not 14 + info <= pixels < size or not 0 < width < 65536 or not 0 < abs(height) < 65536):
        return None
    return size, "%d x %d" % (width, abs(height))


def _zip(source, offset):
    version, size = source.number("<H", offset + 4), source.number("<H", offset + 26)
    if not 0 <= version & 0xFF <= 63 or not 0 < size < 1024:
        return None
    name = source.read(offset + 30, size)
    if b"\0" in name:
        return None
    note = "First file: " + name.decode("utf-8", "replace")
    if source.number("<H", offset + 6) & 1:
        note += ", encrypted"
    position = offset
    while True:
        position = source.find(b"PK\x05\x06", position)
        if position < 0:
            return None, note + ", incomplete"
        directory, start = source.number("<I", position + 12), source.number("<I", position + 16)
        # The directory sits right before this record and counts from the start.
        if start + directory == position - offset:
            return position + 22 + max(0, source.number("<H", position + 20)) - offset, note
        position += 4


def _7z(source, offset):
    head = source.read(offset, 32)
    if len(head) < 32 or zlib.crc32(head[12:32]) & 0xFFFFFFFF != struct.unpack("<I", head[8:12])[0]:
        return None
    start, size = struct.unpack("<QQ", head[12:28])
    return 32 + start + size, None


def _rar(source, offset):
    return (None, "Version 5" if source.read(offset + 6, 2) == b"\x01\x00" else "Version 4") \
        if source.read(offset + 6, 1) in (b"\x00", b"\x01") else None


def _gzip(source, offset):
    flags = source.number("<B", offset + 3)
    if flags < 0 or flags & 0xE0:
        return None
    position = offset + 10
    if flags & 4:
        position += 2 + max(0, source.number("<H", position))
    note = None
    for bit in (8, 16):
        if flags & bit:
            end = source.find(b"\0", position, position + 1024)
            if end < 0:
                return None
            if bit == 8:
                note = "Original name: " + source.read(position, end - position).decode("latin-1")
            position = end + 1
    if flags & 2:
        position += 2
    size = _deflate_size(source, position, -zlib.MAX_WBITS)
    return (position + size + 8 - offset, note) if size else None


def _deflate_size(source, offset, window):
    """Number of compressed bytes, or None if they do not unpack."""
    engine = zlib.decompressobj(window)
    position = offset
    while position < source.size:
        data = source.read(position, 65536)
        try:
            pending = engine.decompress(data, CHUNK)
            while engine.unconsumed_tail and not engine.unused_data:
                pending = engine.decompress(engine.unconsumed_tail, CHUNK)
                if not pending:
                    break
        except zlib.error:
            return None
        position += len(data)
        if engine.unused_data:
            return position - len(engine.unused_data) - offset
    return None


def _bzip2(source, offset):
    level = source.read(offset + 3, 1)
    return (None, None) if b"1" <= level <= b"9" and source.read(offset + 4, 6) == b"1AY&SY" else None


def _xz(source, offset):
    flags = source.read(offset + 6, 6)
    if len(flags) < 6 or zlib.crc32(flags[:2]) & 0xFFFFFFFF != struct.unpack("<I", flags[2:])[0]:
        return None
    position = offset
    while True:     # the footer repeats the flags and holds a checksum of itself
        position = source.find(flags[:2] + b"YZ", position + 1)
        if position < 0:
            return None, "Incomplete"
        footer = source.read(position - 8, 10)
        if zlib.crc32(footer[4:]) & 0xFFFFFFFF == struct.unpack("<I", footer[:4])[0]:
            return position + 4 - offset, None


def _pdf(source, offset):
    if source.read(offset + 6, 1) != b"." or not source.read(offset + 5, 1).isdigit():
        return None
    end = offset
    following = source.find(b"%PDF-", offset + 5)
    while True:     # an edited PDF has several end marks
        position = source.find(b"%%EOF", end + 1, following if following > 0 else None)
        if position < 0:
            break
        end = position
    note = "Version " + source.read(offset + 5, 3).decode("latin-1")
    if end == offset:
        return None, note + ", incomplete"
    end += 5
    for ending in (b"\r\n", b"\n", b"\r"):
        if source.read(end, len(ending)) == ending:
            end += len(ending)
            break
    return end - offset, note


def _exe(source, offset):
    header = source.number("<I", offset + 60)
    if not 64 <= header < 4096 or source.read(offset + header, 4) != b"PE\0\0":
        return None
    machine, sections = source.number("<H", offset + header + 4), source.number("<H", offset + header + 6)
    names = {0x14C: "32 bit", 0x8664: "64 bit", 0xAA64: "ARM64"}
    if machine not in names or not 0 < sections <= 96:
        return None
    optional = source.number("<H", offset + header + 20)
    table = offset + header + 24 + optional
    size = 0
    for i in range(sections):
        length, start = source.number("<I", table + i * 40 + 16), source.number("<I", table + i * 40 + 20)
        size = max(size, start + length if length > 0 else 0)
    # The signature of a signed program follows the sections.
    wide = source.number("<H", offset + header + 24) == 0x20B
    entry = offset + header + 24 + (144 if wide else 128)
    if optional >= (152 if wide else 136):
        start, length = source.number("<I", entry), source.number("<I", entry + 4)
        if start >= size and length > 0:
            size = start + length
    return size or None, names[machine]


def _elf(source, offset):
    bits, order = source.number("<B", offset + 4), source.number("<B", offset + 5)
    if bits not in (1, 2) or order not in (1, 2) or source.number("<B", offset + 6) != 1:
        return None
    sign = "<" if order == 1 else ">"
    table = source.number(sign + ("I" if bits == 1 else "Q"), offset + (32 if bits == 1 else 40))
    entry = source.number(sign + "H", offset + (46 if bits == 1 else 58))
    count = source.number(sign + "H", offset + (48 if bits == 1 else 60))
    size = table + entry * count if table > 0 and count > 0 else None
    return size, "%d bit" % (bits * 32)


def _sqlite(source, offset):
    page, pages = source.number(">H", offset + 16), source.number(">I", offset + 28)
    page = 65536 if page == 1 else page
    if page < 512 or page & page - 1:
        return None
    return (page * pages if pages > 0 else None), None


def _riff(source, offset):
    kind = source.read(offset + 8, 4)
    names = {b"WAVE": "WAV sound", b"AVI ": "AVI video", b"WEBP": "WebP picture"}
    size = source.number("<I", offset + 4)
    return (8 + size + size % 2, names[kind]) if kind in names and size > 4 else None


def _mp4(source, offset):
    position = offset
    known = (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof", b"mfra", b"sidx", b"styp",
             b"meta", b"pdin", b"udta")
    for _ in range(MAX_WALK):
        size, kind = source.number(">I", position), source.read(position + 4, 4)
        if kind not in known:
            break
        if size == 1:
            size = source.number(">Q", position + 8)
        if size == 0:       # reaches to the end of the file
            return source.size - offset, None
        if size < 8:
            break
        position += size
    size = source.number(">I", offset)
    if not 12 <= size <= 256 or position <= offset + size:
        return None
    return position - offset, "Brand " + source.read(offset + 8, 4).decode("latin-1").strip()


def _squashfs(source, offset):
    if source.number("<H", offset + 28) != 4:
        return None
    size = source.number("<Q", offset + 40)
    return (size, "%d files and folders" % source.number("<I", offset + 4)) if size > 96 else None


def _cramfs(source, offset):
    size = source.number("<I", offset + 4)
    return (size, None) if source.read(offset + 16, 16) == b"Compressed ROMFS" and size > 0 else None


def _uimage(source, offset):
    head = source.read(offset, 64)
    if len(head) < 64:
        return None
    blank = head[:4] + b"\0\0\0\0" + head[8:]
    if zlib.crc32(blank) & 0xFFFFFFFF != struct.unpack(">I", head[4:8])[0]:
        return None
    name = head[32:].split(b"\0")[0].decode("latin-1")
    return 64 + struct.unpack(">I", head[12:16])[0], "Name: " + name


def _ole(source, offset):
    ok = source.read(offset + 28, 2) == b"\xfe\xff" and source.number("<H", offset + 30) in (9, 12)
    return (None, None) if ok else None


def _pem(source, offset):
    label_end = source.find(b"-----", offset + 11, offset + 80)
    if label_end < 0:
        return None
    label = source.read(offset + 11, label_end - offset - 11)
    if not label or not label.replace(b" ", b"").isalnum() or label != label.upper():
        return None
    mark = b"-----END " + label + b"-----"
    end = source.find(mark, label_end, label_end + 65536)
    return (end + len(mark) - offset, label.decode("latin-1").capitalize()) if end > 0 else None


# (signature, distance of the signature from the start of the file, kind, extension, check)
FORMATS = [
    (b"\xff\xd8\xff", 0, "JPEG picture", "jpg", _jpeg),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG picture", "png", _png),
    (b"GIF8", 0, "GIF picture", "gif", _gif),
    (b"BM", 0, "BMP picture", "bmp", _bmp),
    (b"PK\x03\x04", 0, "ZIP archive", "zip", _zip),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z archive", "7z", _7z),
    (b"Rar!\x1a\x07", 0, "RAR archive", "rar", _rar),
    (b"\x1f\x8b\x08", 0, "gzip data", "gz", _gzip),
    (b"BZh", 0, "bzip2 data", "bz2", _bzip2),
    (b"\xfd7zXZ\0", 0, "xz data", "xz", _xz),
    (b"%PDF-", 0, "PDF document", "pdf", _pdf),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Office or other OLE file", "ole", _ole),
    (b"SQLite format 3\0", 0, "SQLite database", "sqlite", _sqlite),
    (b"MZ", 0, "Windows program", "exe", _exe),
    (b"\x7fELF", 0, "Linux program (ELF)", "elf", _elf),
    (b"RIFF", 0, "RIFF media", "riff", _riff),
    (b"ftyp", 4, "MP4 or MOV media", "mp4", _mp4),
    (b"hsqs", 0, "SquashFS file system", "squashfs", _squashfs),
    (b"\x45\x3d\xcd\x28", 0, "CramFS file system", "cramfs", _cramfs),
    (b"\x27\x05\x19\x56", 0, "U-Boot image", "uimage", _uimage),
    (b"-----BEGIN ", 0, "Key or certificate (PEM)", "pem", _pem),
]
LONGEST = max(len(f[0]) for f in FORMATS)


def _candidates(source):
    """Yields (offset of the file, format), sorted by offset within each chunk."""
    for start in range(0, source.size, CHUNK):
        source.handle.seek(start)
        data = source.handle.read(CHUNK + LONGEST - 1)
        hits = []
        for entry in FORMATS:
            position = data.find(entry[0])
            while 0 <= position < CHUNK:
                if start + position >= entry[1]:
                    hits.append((start + position - entry[1], entry))
                position = data.find(entry[0], position + 1)
        for hit in sorted(hits, key=lambda h: h[0]):
            yield hit


def scan(handle, size, cancelled=lambda: False):
    """Returns the found files. One at offset 0 is the scanned file itself."""
    source = Source(handle, size)
    result = []
    resume = 0
    for offset, (_, _, kind, extension, check) in _candidates(source):
        if offset < resume:
            continue
        if cancelled():
            break
        answer = check(source, offset)
        if answer is None:
            continue
        length, note = answer
        if length is not None and offset + length > size:
            length, note = None, ", ".join(n for n in (note, "incomplete") if n)
        result.append(Found(offset, kind, extension, length, note))
        resume = offset + (length or 1)
    return result


def trailing_data(handle, size, found):
    """(offset, size) of unknown data behind the end of the file itself, or None.

    Only if nothing known was found there and it is not just empty filler.
    """
    if len(found) != 1 or found[0].offset or not found[0].size or found[0].size >= size:
        return None
    start = position = found[0].size
    handle.seek(start)
    while position < size:
        data = handle.read(CHUNK)
        if not data:
            break
        if data.strip(b"\0\xff\r\n\t "):
            return start, size - start
        position += len(data)
    return None
