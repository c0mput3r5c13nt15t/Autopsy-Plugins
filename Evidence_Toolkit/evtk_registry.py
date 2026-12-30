"""Read-only reader for Windows registry hive files, without Autopsy imports.

Changes that Windows had only written to the .LOG files are not applied.
Hive.clean tells whether that can matter.
"""
import struct

SZ, EXPAND_SZ, BINARY, DWORD = 1, 2, 3, 4
NOTHING = 0xFFFFFFFF
FILETIME_EPOCH = 116444736000000000


class RegistryError(Exception):
    pass


def filetime_to_unix(value):
    seconds = (value - FILETIME_EPOCH) // 10000000
    return int(seconds) if seconds > 0 else None


class Hive(object):
    def __init__(self, handle):
        self.handle = handle
        handle.seek(0)
        header = handle.read(48)
        if len(header) < 48 or header[:4] != b"regf":
            raise RegistryError("not a registry hive")
        first, second = struct.unpack("<II", header[4:12])
        self.clean = first == second
        self.root = Key(self, struct.unpack("<I", header[36:40])[0])

    def cell(self, offset):
        self.handle.seek(4096 + offset)
        head = self.handle.read(4)
        if len(head) < 4:
            raise RegistryError("damaged hive: cell outside the file")
        size = abs(struct.unpack("<i", head)[0])
        if size > 16 * 1024 * 1024:
            raise RegistryError("damaged hive: impossible cell size")
        return self.handle.read(size - 4)

    def key(self, path):
        """The key at a path with backslashes, or None."""
        key = self.root
        for name in path.split("\\"):
            key = key.subkey(name)
            if key is None:
                return None
        return key


class Key(object):
    def __init__(self, hive, offset):
        self.hive = hive
        data = hive.cell(offset)
        if data[:2] != b"nk" or len(data) < 76:
            raise RegistryError("damaged hive: key expected")
        self.modified = filetime_to_unix(struct.unpack("<Q", data[4:12])[0])
        self._subkeys, = struct.unpack("<I", data[28:32])
        self._count, self._values = struct.unpack("<II", data[36:44])
        size, = struct.unpack("<H", data[72:74])
        compressed = struct.unpack("<H", data[2:4])[0] & 0x20
        self.name = data[76:76 + size].decode("latin-1" if compressed else "utf-16-le", "replace")

    def subkeys(self):
        if self._subkeys == NOTHING:
            return
        for offset in self._offsets(self._subkeys, 0):
            yield Key(self.hive, offset)

    def _offsets(self, offset, depth):
        data = self.hive.cell(offset)
        kind = data[:2]
        count, = struct.unpack("<H", data[2:4])
        step = 8 if kind in (b"lf", b"lh") else 4
        if kind not in (b"lf", b"lh", b"li", b"ri") or depth > 2:
            raise RegistryError("damaged hive: key list expected")
        for position in range(4, min(4 + count * step, len(data) - 3), step):
            entry, = struct.unpack("<I", data[position:position + 4])
            if kind == b"ri":
                for inner in self._offsets(entry, depth + 1):
                    yield inner
            else:
                yield entry

    def subkey(self, name):
        for key in self.subkeys():
            if key.name.lower() == name.lower():
                return key
        return None

    def values(self):
        """Yields (name, type, raw bytes). The default value has an empty name."""
        if self._values == NOTHING or not self._count:
            return
        table = self.hive.cell(self._values)
        for position in range(0, min(self._count * 4, len(table) - 3), 4):
            data = self.hive.cell(struct.unpack("<I", table[position:position + 4])[0])
            if data[:2] != b"vk":
                continue
            name_size, size, offset, kind, flags = struct.unpack("<HIIIH", data[2:18])
            name = data[20:20 + name_size].decode("latin-1" if flags & 1 else "utf-16-le", "replace")
            if size & 0x80000000:
                content = data[8:8 + (size & 0x7FFFFFFF)]
            else:
                content = self._content(offset, size)
            yield name, kind, content

    def _content(self, offset, size):
        data = self.hive.cell(offset)
        if size > 16344 and data[:2] == b"db":
            count, table = struct.unpack("<HI", data[2:8])
            offsets = struct.unpack("<%dI" % count, self.hive.cell(table)[:count * 4])
            data = b"".join([self.hive.cell(o)[:16344] for o in offsets])
        return data[:size]

    def value(self, name):
        for found, _, content in self.values():
            if found.lower() == name.lower():
                return content
        return None

    def text(self, name):
        content = self.value(name)
        return None if content is None else to_text(content)


def to_text(content):
    return content[:len(content) // 2 * 2].decode("utf-16-le", "replace").split(u"\x00")[0]
