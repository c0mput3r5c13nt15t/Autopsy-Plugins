"""Reader for Windows Vista to 11 thumbcache_*.db files.

Format reference: libyal/libwtcdb "Windows Explorer Thumbnail Cache database
file format". This file has no Autopsy imports so it can be tested alone.
"""
import os
import struct

SIGNATURE = b"CMMM"
VISTA, WIN7, WIN8_V2 = 0x14, 0x15, 0x1C
VERSIONS = {
    0x14: "Windows Vista", 0x15: "Windows 7",
    0x1A: "Windows 8", 0x1C: "Windows 8", 0x1E: "Windows 8",
    0x1F: "Windows 8.1", 0x20: "Windows 10/11",
}
SCAN_CHUNK = 1024 * 1024


class ThumbcacheError(Exception):
    pass


class ThumbcacheEntry(object):
    def __init__(self, offset, cache_id, data, width, height):
        self.offset = offset
        self.cache_id = cache_id
        self.data = data
        self.width = width
        self.height = height


def image_extension(data):
    if data[:2] == b"\xff\xd8":
        return "jpg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:2] == b"BM":
        return "bmp"
    return "bin"


class ThumbcacheFile(object):
    """Iterates over the entries of a thumbcache file that hold image data."""

    def __init__(self, path):
        self.path = path
        self.size = os.path.getsize(path)
        self.empty_entries = 0
        self.damaged_entries = 0
        with open(path, "rb") as handle:
            header = handle.read(12)
        if len(header) < 12 or header[:4] != SIGNATURE:
            raise ThumbcacheError("not a thumbcache file (signature missing)")
        self.version = struct.unpack("<I", header[4:8])[0]
        if self.version not in VERSIONS:
            raise ThumbcacheError("unsupported thumbcache version %d" % self.version)
        self.version_name = VERSIONS[self.version]

    def entries(self):
        with open(self.path, "rb") as handle:
            position = 28 if self.version == WIN8_V2 else 24
            while True:
                position = self._next_signature(handle, position)
                if position is None:
                    return
                entry, size = self._read_entry(handle, position)
                if entry is not None:
                    yield entry
                position += size

    def _next_signature(self, handle, position):
        """Finds the next entry, so that a damaged one does not end the scan."""
        while position < self.size:
            handle.seek(position)
            chunk = handle.read(SCAN_CHUNK)
            found = chunk.find(SIGNATURE)
            if found >= 0:
                return position + found
            if len(chunk) < SCAN_CHUNK:
                return None
            position += len(chunk) - 3
        return None

    def _read_entry(self, handle, position):
        """Returns (entry or None, number of bytes to move on)."""
        header_size = 48 if self.version == WIN7 else 56
        handle.seek(position)
        header = handle.read(header_size)
        if len(header) < header_size:
            self.damaged_entries += 1
            return None, 4
        size, entry_hash = struct.unpack("<IQ", header[4:16])
        fields = 24 if self.version == VISTA else 16
        name_size, padding, data_size = struct.unpack("<III", header[fields:fields + 12])
        width = height = None
        if self.version not in (VISTA, WIN7):
            width, height = struct.unpack("<II", header[28:36])
        used = header_size + name_size + padding + data_size
        if size < header_size or used > size or position + used > self.size:
            self.damaged_entries += 1
            return None, 4
        if position + size > self.size:
            size = used     # damaged entry size, but the picture is complete
        if data_size == 0:
            self.empty_entries += 1
            return None, size
        name = handle.read(name_size).decode("utf-16-le", "replace").rstrip(u"\x00")
        handle.seek(padding, 1)
        data = handle.read(data_size)
        return ThumbcacheEntry(position, name or u"%x" % entry_hash, data, width, height), size
