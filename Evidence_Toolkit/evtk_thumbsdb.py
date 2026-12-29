"""Reader for Thumbs.db files (Windows XP/2003 folders, later network folders)."""
import struct

from evtk_ole import OleFile

FILETIME_EPOCH = 116444736000000000


class ThumbsDbEntry(object):
    def __init__(self, stream, name, modified, data):
        self.stream = stream
        self.name = name            # original file name, or None
        self.modified = modified    # Unix time of the original file, or None
        self.data = data            # image bytes, or None if not readable


def filetime_to_unix(value):
    seconds = (value - FILETIME_EPOCH) // 10000000
    return int(seconds) if seconds > 0 else None


def parse_catalog(data):
    """Maps the stream name to (original file name, modified time)."""
    result = {}
    if len(data) < 4:
        return result
    offset = struct.unpack("<H", data[:2])[0]
    while offset + 16 <= len(data):
        size, index, modified = struct.unpack("<IIQ", data[offset:offset + 16])
        if size < 18 or offset + size > len(data):
            break
        name = data[offset + 16:offset + size]
        name = name[:len(name) // 2 * 2].decode("utf-16-le", "replace").split(u"\x00")[0]
        result[str(index)[::-1]] = (name, filetime_to_unix(modified))
        offset += size
    return result


def image_from_stream(data):
    """Removes the stream header. Returns None for the old headerless JPEGs."""
    if len(data) < 4:
        return None
    header = struct.unpack("<I", data[:4])[0]
    body = data[header:] if header <= len(data) else data
    if body[:2] == b"\xff\xd8" or body[:8] == b"\x89PNG\r\n\x1a\n":
        return body
    return None


def read_thumbs_db(data):
    ole = OleFile(data)
    catalog = parse_catalog(ole.read("Catalog")) if "Catalog" in ole.streams else {}
    entries = []
    for stream in sorted(ole.streams):
        if stream == "Catalog":
            continue
        name, modified = catalog.get(stream, (None, None))
        entries.append(ThumbsDbEntry(stream, name, modified, image_from_stream(ole.read(stream))))
    return entries
