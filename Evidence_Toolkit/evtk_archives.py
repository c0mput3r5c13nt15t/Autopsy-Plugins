"""Lists the contents of encrypted ZIP and 7z archives without the password.

Both formats normally leave names, sizes and CRC32 checksums readable, so equal
files can be recognised in archives that cannot be opened.
"""
import struct
import zipfile
import zlib

import evtk_lzma
from evtk_registry import filetime_to_unix

MAX_HEADER = 8 * 1024 * 1024
AES, LZMA, COPY = b"\x06\xf1\x07\x01", b"\x03\x01\x01", b"\x00"


class ArchiveError(Exception):
    pass


class HiddenNames(Exception):
    """Even the list of files is encrypted."""


class Entry(object):
    def __init__(self, name, size, crc, encrypted, modified=None, local_time=None):
        self.name = name
        self.size = size
        self.crc = crc                  # None if the archive does not store it
        self.encrypted = encrypted
        self.modified = modified        # Unix time (7z)
        self.local_time = local_time    # text without time zone (ZIP)


def read_zip(handle):
    entries = []
    for info in zipfile.ZipFile(handle).infolist():
        name = info.filename
        if isinstance(name, bytes):
            name = name.decode("cp437")
        if name.endswith("/"):
            continue
        encrypted = bool(info.flag_bits & 1)
        # AES format version 2 stores 0 instead of the checksum.
        crc = None if encrypted and not info.CRC and info.file_size else info.CRC
        entries.append(Entry(name, info.file_size, crc, encrypted,
                             local_time="%04d-%02d-%02d %02d:%02d:%02d" % info.date_time))
    return entries


class _Reader(object):
    def __init__(self, data):
        self.data = data
        self.position = 0

    def take(self, count):
        if count < 0 or self.position + count > len(self.data):
            raise ArchiveError("damaged 7z header")
        self.position += count
        return self.data[self.position - count:self.position]

    def byte(self):
        return struct.unpack("<B", self.take(1))[0]

    def number(self):
        first = self.byte()
        value = 0
        for i in range(8):
            mask = 0x80 >> i
            if not first & mask:
                return value | (first & mask - 1) << 8 * i
            value |= self.byte() << 8 * i
        return value

    def count(self):
        value = self.number()
        if value > len(self.data) * 8:
            raise ArchiveError("damaged 7z header")
        return value

    def bits(self, count):
        result, value = [], 0
        for i in range(count):
            if i % 8 == 0:
                value = self.byte()
            result.append(bool(value & 0x80 >> i % 8))
        return result

    def optional_bits(self, count):
        return [True] * count if self.byte() else self.bits(count)

    def checksums(self, count):
        return [struct.unpack("<I", self.take(4))[0] if known else None
                for known in self.optional_bits(count)]


class _Folder(object):
    crc = None

    def __init__(self, reader):
        self.coders = []
        inputs = outputs = 0
        for _ in range(reader.count()):
            flags = reader.byte()
            method = reader.take(flags & 15)
            ins = outs = 1
            if flags & 0x10:
                ins, outs = reader.count(), reader.count()
            self.coders.append((method, reader.take(reader.count()) if flags & 0x20 else b""))
            inputs += ins
            outputs += outs
        self.outputs = outputs
        bound = set()
        for _ in range(outputs - 1):
            reader.number()
            bound.add(reader.number())
        packed = inputs - (outputs - 1)
        if packed > 1:
            for _ in range(packed):
                reader.number()
        free = [i for i in range(outputs) if i not in bound]
        if not free:
            raise ArchiveError("damaged 7z header")
        self.main = free[0]
        self.encrypted = any(method == AES for method, _ in self.coders)


class _Streams(object):
    """The part of a header that describes the packed data."""

    def __init__(self, reader):
        self.position = 0
        self.packed_sizes, self.folders = [], []
        kind = reader.byte()
        if kind == 6:
            self.position = reader.number()
            count = reader.count()
            kind = reader.byte()
            while kind:
                if kind == 9:
                    self.packed_sizes = [reader.number() for _ in range(count)]
                elif kind == 10:
                    reader.checksums(count)
                else:
                    raise ArchiveError("damaged 7z header")
                kind = reader.byte()
            kind = reader.byte()
        if kind == 7:
            self._folders(reader)
            kind = reader.byte()
        self.files = [(f.size, f.crc, f.encrypted) for f in self.folders]
        if kind == 8:
            self._files(reader)
            kind = reader.byte()
        if kind:
            raise ArchiveError("damaged 7z header")

    def _folders(self, reader):
        if reader.byte() != 11:
            raise ArchiveError("damaged 7z header")
        count = reader.count()
        if reader.byte():
            raise ArchiveError("unsupported 7z header")
        self.folders = [_Folder(reader) for _ in range(count)]
        if reader.byte() != 12:
            raise ArchiveError("damaged 7z header")
        for folder in self.folders:
            folder.size = [reader.number() for _ in range(folder.outputs)][folder.main]
        kind = reader.byte()
        if kind == 10:
            for folder, crc in zip(self.folders, reader.checksums(count)):
                folder.crc = crc
            kind = reader.byte()
        if kind:
            raise ArchiveError("damaged 7z header")

    def _files(self, reader):
        counts = [1] * len(self.folders)
        kind = reader.byte()
        if kind == 13:
            counts = [reader.count() for _ in self.folders]
            kind = reader.byte()
        sizes = []
        for folder, count in zip(self.folders, counts):
            known = [reader.number() for _ in range(count - 1)] if kind == 9 else []
            sizes.append(known + [folder.size - sum(known)] if count else [])
        if kind == 9:
            kind = reader.byte()
        missing = sum(c for f, c in zip(self.folders, counts) if c != 1 or f.crc is None)
        checksums = [None] * missing
        while kind:
            if kind != 10:
                raise ArchiveError("unsupported 7z header")
            checksums = reader.checksums(missing)
            kind = reader.byte()
        checksums = iter(checksums)
        self.files = []
        for folder, count, folder_sizes in zip(self.folders, counts, sizes):
            for size in folder_sizes:
                crc = folder.crc if count == 1 and folder.crc is not None else next(checksums)
                self.files.append((size, crc, folder.encrypted))


def _part(handle, offset, size):
    if size > MAX_HEADER:
        raise ArchiveError("7z header is too large")
    handle.seek(32 + offset)
    return handle.read(size)


def read_7z(handle):
    handle.seek(0)
    start = handle.read(32)
    if len(start) < 32 or start[:6] != b"7z\xbc\xaf\x27\x1c":
        raise ArchiveError("not a 7z archive")
    offset, size, crc = struct.unpack("<QQI", start[12:32])
    if not size:
        return []
    data = _part(handle, offset, size)
    for _ in range(4):      # a header can be packed more than once
        if len(data) != size or crc not in (None, zlib.crc32(data) & 0xFFFFFFFF):
            raise ArchiveError("7z archive is incomplete or damaged")
        reader = _Reader(data)
        kind = reader.byte()
        if kind == 1:
            return _entries(reader)
        if kind != 23:
            break
        streams = _Streams(reader)
        if not streams.folders or not streams.packed_sizes:
            break
        folder = streams.folders[0]
        if folder.encrypted:
            raise HiddenNames()
        if folder.size > MAX_HEADER:
            raise ArchiveError("7z header is too large")
        packed = _part(handle, streams.position, streams.packed_sizes[0])
        method, properties = folder.coders[0]
        if len(folder.coders) != 1 or method not in (LZMA, COPY):
            raise ArchiveError("unsupported compression of the 7z header")
        data = evtk_lzma.decompress(packed, properties, folder.size) if method == LZMA else packed
        size, crc = folder.size, folder.crc
    raise ArchiveError("damaged 7z header")


def _entries(reader):
    files = []
    kind = reader.byte()
    if kind == 2:       # archive properties
        while reader.byte():
            reader.take(reader.number())
        kind = reader.byte()
    if kind == 3:
        raise ArchiveError("unsupported 7z header")
    if kind == 4:
        files = _Streams(reader).files
        kind = reader.byte()
    if kind != 5:
        return []
    count = reader.count()
    names, times = [u""] * count, [None] * count
    empty = [False] * count
    empty_files = []
    kind = reader.byte()
    while kind:
        part = _Reader(reader.take(reader.number()))
        if kind == 14:
            empty = part.bits(count)
        elif kind == 15:
            empty_files = part.bits(sum(empty))
        elif kind == 17:
            part.byte()
            names = part.data[1:].decode("utf-16-le", "replace").split(u"\0")
        elif kind == 20:
            known = part.optional_bits(count)
            part.byte()
            times = [filetime_to_unix(struct.unpack("<Q", part.take(8))[0]) if k else None for k in known]
        kind = reader.byte()
    streams, empties = iter(files), iter(empty_files)
    entries = []
    for name, time, is_empty in zip(names, times, empty):
        if not is_empty:
            size, crc, encrypted = next(streams, (None, None, False))
            entries.append(Entry(name, size, crc, encrypted, modified=time))
        elif next(empties, False):      # otherwise it is a folder
            entries.append(Entry(name, 0, None, False, modified=time))
    return entries
