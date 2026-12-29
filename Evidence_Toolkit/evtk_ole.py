"""Minimal read-only OLE compound file reader, enough for Thumbs.db.

Pure Python, because it must not depend on which libraries Autopsy exposes to
plugins. Broken sector chains end the stream instead of looping forever.
"""
import struct

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_REGULAR_SECTOR = 0xFFFFFFFA
STREAM, ROOT = 2, 5


class OleError(Exception):
    pass


class OleFile(object):
    def __init__(self, data):
        if len(data) < 512 or data[:8] != MAGIC:
            raise OleError("not an OLE compound file")
        self.data = data
        shift, mini_shift = struct.unpack("<HH", data[30:34])
        if shift not in (9, 12) or mini_shift != 6:
            raise OleError("unsupported sector size")
        self.sector_size = 1 << shift
        directory, _, self.mini_cutoff, mini_fat, _, difat = struct.unpack("<IIIIII", data[48:72])
        self.fat = self._read_fat(difat)
        self.mini_fat = self._numbers(self._chain(mini_fat))
        self.streams = {}
        self.mini_stream = b""
        self._read_directory(self._chain(directory))

    def _sector(self, number):
        start = (number + 1) * self.sector_size
        return self.data[start:start + self.sector_size]

    @staticmethod
    def _numbers(data):
        count = len(data) // 4
        return struct.unpack("<%dI" % count, data[:count * 4])

    def _read_fat(self, difat):
        sectors = list(self._numbers(self.data[76:512]))
        seen = set()
        while difat < MAX_REGULAR_SECTOR and difat not in seen:
            seen.add(difat)
            numbers = self._numbers(self._sector(difat))
            if not numbers:
                break
            sectors.extend(numbers[:-1])
            difat = numbers[-1]
        parts = [self._sector(s) for s in sectors if s < MAX_REGULAR_SECTOR]
        return self._numbers(b"".join(parts))

    @staticmethod
    def _follow(table, start):
        seen = set()
        while start < len(table) and start not in seen:
            seen.add(start)
            yield start
            start = table[start]

    def _chain(self, start):
        return b"".join([self._sector(s) for s in self._follow(self.fat, start)])

    def _read_directory(self, directory):
        found = []
        for offset in range(0, len(directory) - 127, 128):
            entry = directory[offset:offset + 128]
            name_size = struct.unpack("<H", entry[64:66])[0]
            kind = struct.unpack("<B", entry[66:67])[0]
            start, size = struct.unpack("<II", entry[116:124])
            name = entry[:max(0, min(name_size, 64) - 2)].decode("utf-16-le", "replace")
            if kind == ROOT:
                self.mini_stream = self._chain(start)[:size]
            elif kind == STREAM:
                found.append((name, start, size))
        for name, start, size in found:
            self.streams[name] = (start, size)

    def read(self, name):
        start, size = self.streams[name]
        if size >= self.mini_cutoff:
            return self._chain(start)[:size]
        parts = [self.mini_stream[s * 64:s * 64 + 64] for s in self._follow(self.mini_fat, start)]
        return b"".join(parts)[:size]
