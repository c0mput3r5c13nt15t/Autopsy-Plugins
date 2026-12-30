"""Reads all records of LevelDB files, also old and deleted ones.

LevelDB never changes a record in place. It adds a newer one, or a mark that the
key was deleted, and drops the old one some time later. So the files often still
hold earlier values. Format: https://github.com/google/leveldb/tree/main/doc
"""
import re
import struct

from java.util.zip import CRC32C

FILE_NAME = re.compile(r"^\d{6,}\.(ldb|sst|log)$", re.I)
TABLE_MAGIC = b"\x57\xfb\x80\x8b\x24\x75\x47\xdb"
LOG_BLOCK = 32768
MAX_BLOCK = 64 * 1024 * 1024

LATEST, OLDER, DELETED = "Latest", "Overwritten", "Deleted"


class Damaged(Exception):
    pass


class Record(object):
    def __init__(self, key, sequence, value, origin=None):
        self.key = key
        self.sequence = sequence
        self.value = value      # None: mark that the key was deleted
        self.origin = origin    # the file that holds it
        self.state = None


def varint(data, position):
    result = shift = 0
    while True:
        if position >= len(data) or shift > 63:
            raise Damaged("number is cut off")
        byte = ord(data[position:position + 1])
        position += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, position
        shift += 7


def _slice(data, position, size):
    if position + size > len(data):
        raise Damaged("data is cut off")
    return data[position:position + size], position + size


def _checksum_fits(data, stored):
    engine = CRC32C()
    engine.update(data)
    value = engine.getValue()
    return ((value >> 15 | value << 17) + 0xA282EAD8) & 0xFFFFFFFF == stored


def unsnappy(data):
    """Unpacks Google's Snappy format."""
    size, position = varint(data, 0)
    if size > MAX_BLOCK:
        raise Damaged("block is too large")
    result = bytearray()
    while position < len(data):
        tag = ord(data[position:position + 1])
        position += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                raw, position = _slice(data, position, length - 59)
                length = struct.unpack("<I", raw + b"\0" * (4 - len(raw)))[0]
            literal, position = _slice(data, position, length + 1)
            result.extend(literal)
        else:
            raw, position = _slice(data, position, (0, 1, 2, 4)[kind])
            offset = struct.unpack("<I", raw + b"\0" * (4 - len(raw)))[0]
            length = (tag >> 2) + 1
            if kind == 1:
                length = (tag >> 2 & 7) + 4
                offset |= (tag >> 5) << 8
            if not 0 < offset <= len(result):
                raise Damaged("bad reference in packed data")
            start = len(result) - offset
            while length > 0:       # the copy may overlap its own output
                part = result[start:start + length]
                result.extend(part)
                start += len(part)
                length -= len(part)
        if len(result) > size:
            break
    if len(result) != size:
        raise Damaged("packed data has the wrong size")
    return bytes(result)


def _block(handle, offset, size):
    if size > MAX_BLOCK:
        raise Damaged("block is too large")
    handle.seek(offset)
    raw = handle.read(size + 5)
    if len(raw) != size + 5:
        raise Damaged("block is cut off")
    if not _checksum_fits(raw[:-4], struct.unpack("<I", raw[-4:])[0]):
        raise Damaged("checksum of a block is wrong")
    kind = raw[size:size + 1]
    if kind == b"\0":
        return raw[:size]
    if kind == b"\1":
        return unsnappy(raw[:size])
    raise Damaged("unknown compression %d" % ord(kind))


def _entries(block):
    if len(block) < 4:
        raise Damaged("block is too short")
    end = len(block) - 4 - 4 * struct.unpack("<I", block[-4:])[0]
    position, key = 0, b""
    while position < end:
        shared, position = varint(block, position)
        added, position = varint(block, position)
        size, position = varint(block, position)
        if shared > len(key):
            raise Damaged("bad key")
        more, position = _slice(block, position, added)
        key = key[:shared] + more
        value, position = _slice(block, position, size)
        yield key, value


def read_table(handle, size, problem):
    """Yields the records of an .ldb or .sst file. problem(text) hears of damaged parts."""
    if size < 48:
        raise Damaged("file is too short")
    handle.seek(size - 48)
    footer = handle.read(48)
    if footer[-8:] != TABLE_MAGIC:
        raise Damaged("not a LevelDB table")
    position = varint(footer, varint(footer, 0)[1])[1]
    start, position = varint(footer, position)
    length, position = varint(footer, position)
    for _, pointer in _entries(_block(handle, start, length)):
        try:
            offset, position = varint(pointer, 0)
            for key, value in _entries(_block(handle, offset, varint(pointer, position)[0])):
                if len(key) < 8:
                    raise Damaged("bad key")
                number = struct.unpack("<Q", key[-8:])[0]
                yield Record(key[:-8], number >> 8, value if number & 0xFF else None)
        except Damaged as error:
            problem(error)


def _log_messages(handle, size, problem):
    pending = b""
    for offset in range(0, size, LOG_BLOCK):
        handle.seek(offset)
        block = handle.read(LOG_BLOCK)
        position = 0
        while position + 7 <= len(block):
            stored, length, kind = struct.unpack("<IHB", block[position:position + 7])
            if kind == 0 and length == 0:
                break       # empty rest of the block
            data = block[position + 7:position + 7 + length]
            if len(data) < length or not _checksum_fits(block[position + 6:position + 7] + data, stored):
                problem("damaged entry at offset %d" % (offset + position))
                pending = b""
                break
            position += 7 + length
            pending = data if kind in (1, 2) else pending + data
            if kind in (1, 4):
                yield pending
                pending = b""


def read_log(handle, size, problem):
    """Yields the records of a .log file, which holds the newest changes."""
    for message in _log_messages(handle, size, problem):
        try:
            if len(message) < 12:
                raise Damaged("entry is too short")
            sequence, count = struct.unpack("<QI", message[:12])
            position = 12
            for index in range(count):
                kind, position = _slice(message, position, 1)
                length, position = varint(message, position)
                key, position = _slice(message, position, length)
                value = None
                if kind == b"\1":
                    length, position = varint(message, position)
                    value, position = _slice(message, position, length)
                elif kind != b"\0":
                    raise Damaged("unknown kind of entry")
                yield Record(key, sequence + index, value)
        except Damaged as error:
            problem(error)


def with_states(records):
    """Sorts by age, removes copies and marks which values still counted."""
    newest = {}
    unique = {}
    for record in records:
        unique.setdefault((record.key, record.sequence), record)
        if record.key not in newest or record.sequence > newest[record.key].sequence:
            newest[record.key] = record
    for record in unique.values():
        last = newest[record.key]
        record.state = LATEST if record is unique[(last.key, last.sequence)] else OLDER
        if last.value is None:
            record.state = DELETED
    return sorted(unique.values(), key=lambda r: r.sequence)
