"""Reads Windows event logs (.evtx).

Format: https://github.com/libyal/libevtx/blob/main/documentation/
"""
import struct
import zlib

CHUNK = 65536
EPOCH = 11644473600     # seconds from 1601 to 1970
MAX_DEPTH = 40


class Damaged(Exception):
    pass


class Node(object):
    """An XML element. Attribute values and children are text, or places to fill in."""
    __slots__ = ("name", "attributes", "children")

    def __init__(self, name):
        self.name = name
        self.attributes = []
        self.children = []


class Place(object):
    """A spot in a template that gets one of the event's values."""
    __slots__ = ("index", "optional")

    def __init__(self, index, optional):
        self.index = index
        self.optional = optional


class Event(object):
    def __init__(self, record, root):
        self.record = record
        self.root = root
        system = find(root, "System")
        if system is None:
            raise Damaged("event %d has no System part" % record)
        provider = find(system, "Provider")
        self.provider = dict(provider.attributes).get("Name", "") if provider is not None else ""
        number = text(find(system, "EventID"))
        self.id = int(number) if number.isdigit() else None
        self.channel = text(find(system, "Channel"))
        self.computer = text(find(system, "Computer"))
        security = find(system, "Security")
        self.user = dict(security.attributes).get("UserID") if security is not None else None
        created = find(system, "TimeCreated")
        self.time = dict(created.attributes).get("SystemTime") if created is not None else None

    def seconds(self):
        """Unix time, or None."""
        return self.time.seconds if isinstance(self.time, Time) else None

    def data(self):
        """(name, value) pairs of everything the program logged with the event."""
        result = []
        for part in self.root.children:
            if isinstance(part, Node) and part.name != "System":
                _collect(part, result, True)
        return result


class Time(object):
    def __init__(self, ticks):
        self.ticks = ticks
        self.seconds = ticks // 10000000 - EPOCH

    def __unicode__(self):
        return clock(self.ticks)

    __str__ = __unicode__


def clock(ticks):
    """Windows time as UTC text."""
    seconds = ticks // 10000000 - EPOCH
    days, rest = divmod(seconds, 86400)
    # Civil date from days, see http://howardhinnant.github.io/date_algorithms.html
    days += 719468
    era, day = divmod(days, 146097)
    year = (day - day // 1460 + day // 36524 - day // 146096) // 365
    day -= 365 * year + year // 4 - year // 100
    month = (5 * day + 2) // 153
    day -= (153 * month + 2) // 5 - 1
    month += 3 if month < 10 else -9
    return u"%04d-%02d-%02d %02d:%02d:%02d UTC" % (
        year + era * 400 + (month <= 2), month, day, rest // 3600, rest // 60 % 60, rest % 60)


def find(node, name):
    for child in node.children:
        if isinstance(child, Node) and child.name == name:
            return child
    return None


def text(node):
    if node is None:
        return u""
    return u"".join([u"%s" % (c,) for c in node.children if not isinstance(c, Node)])


def _collect(node, result, top):
    value = text(node).strip()
    name = dict(node.attributes).get("Name") if node.name in ("Data", "ComplexData") else None
    if value:
        result.append((u"%s" % (name or (u"" if node.name == "Data" else node.name)), value))
    for child in node.children:
        if isinstance(child, Node):
            _collect(child, result, False)


# Values

def _sid(data):
    if len(data) < 8:
        return u""
    count = ord(data[1:2])
    parts = struct.unpack("<%dI" % count, data[8:8 + 4 * count]) if len(data) >= 8 + 4 * count else ()
    return u"-".join([u"S-%d" % ord(data[:1]), u"%d" % struct.unpack(">Q", b"\0\0" + data[2:8])[0]]
                     + [u"%d" % p for p in parts])


def _guid(data):
    if len(data) != 16:
        return u""
    first = struct.unpack("<IHH", data[:8])
    rest = data[8:].encode("hex").upper()
    return u"%08X-%04X-%04X-%s-%s" % (first + (rest[:4], rest[4:]))


NUMBERS = {3: "b", 4: "B", 5: "h", 6: "H", 7: "i", 8: "I", 9: "q", 10: "Q", 11: "f", 12: "d"}
SIZES = {3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8}


def value(kind, data):
    """A logged value as text. Times stay objects, so that their number is not lost."""
    if kind & 0x80:
        kind &= 0x7F
        if kind == 1:
            parts = data.decode("utf-16-le", "replace").split(u"\0")
            return u", ".join([p for p in parts if p])
        size = SIZES.get(kind)
        if not size:
            return data.encode("hex").decode("ascii")
        return u", ".join([u"%s" % (value(kind, data[i:i + size]),) for i in range(0, len(data) - size + 1, size)])
    if kind == 0 or not data:
        return u""
    if kind == 1:
        return data.decode("utf-16-le", "replace").rstrip(u"\0")
    if kind == 2:
        return data.decode("cp1252", "replace").rstrip(u"\0")
    if kind in NUMBERS and len(data) == SIZES[kind]:
        return u"%s" % struct.unpack("<" + NUMBERS[kind], data)[0]
    if kind == 13:
        return u"true" if data.strip(b"\0") else u"false"
    if kind == 15:
        return _guid(data)
    if kind == 17 and len(data) == 8:
        return Time(struct.unpack("<Q", data)[0])
    if kind == 18 and len(data) == 16:
        parts = struct.unpack("<8H", data)
        return u"%04d-%02d-%02d %02d:%02d:%02d" % (parts[0], parts[1], parts[3], parts[4], parts[5], parts[6])
    if kind == 19:
        return _sid(data)
    if kind in (16, 20, 21) and len(data) in (4, 8):
        return u"0x%x" % struct.unpack("<I" if len(data) == 4 else "<Q", data)[0]
    return data.encode("hex").upper().decode("ascii")


class Chunk(object):
    """64 KB of a log. Names and templates are shared by the events of a chunk."""

    def __init__(self, data):
        self.data = data
        self.names = {}
        self.templates = {}

    def number(self, form, offset):
        try:
            return struct.unpack_from(form, self.data, offset)[0]
        except (struct.error, TypeError, OverflowError):      # Jython has no numbers of this size here
            raise Damaged("data is cut off")

    def name(self, offset, position):
        """Name at an offset. Returns it and the position after it if it is stored right here."""
        if offset not in self.names:
            length = self.number("<H", offset + 6)
            self.names[offset] = (self.data[offset + 8:offset + 8 + 2 * length].decode("utf-16-le", "replace"),
                                  offset + 10 + 2 * length)
        name, end = self.names[offset]
        return name, end if offset == position else position

    def fragment(self, position, end, in_template, depth=0):
        """Reads binary XML up to its end mark. Returns the nodes and the position after them."""
        if depth > MAX_DEPTH:
            raise Damaged("elements are nested too deeply")
        top = Node(None)
        stack = [top]
        attribute = None        # list that collects the value of an open attribute
        while position < end:
            mark = self.number("<B", position)
            token = mark & 0x0F if mark < 0x50 else mark
            more = mark & 0x40
            target = attribute if attribute is not None else stack[-1].children
            if token == 0x00:
                position += 1
                break
            if token == 0x0F:
                position += 4
            elif token == 0x01:
                attribute = None
                position += 7 if in_template else 5
                name, position = self.name(self.number("<I", position), position + 4)
                node = Node(name)
                stack[-1].children.append(node)
                stack.append(node)
                if len(stack) > MAX_DEPTH:
                    raise Damaged("elements are nested too deeply")
                position += 4 if more else 0
            elif token == 0x06:
                name, position = self.name(self.number("<I", position + 1), position + 5)
                attribute = []
                stack[-1].attributes.append((name, attribute))
            elif token == 0x02:
                attribute = None
                position += 1
            elif token in (0x03, 0x04):
                attribute = None
                if len(stack) < 2:
                    raise Damaged("end of an element that was never opened")
                stack.pop()
                position += 1
            elif token == 0x05:
                kind = self.number("<B", position + 1)
                if kind != 1:
                    raise Damaged("unknown text")
                length = self.number("<H", position + 2)
                target.append(self.data[position + 4:position + 4 + 2 * length].decode("utf-16-le", "replace"))
                position += 4 + 2 * length
            elif token in (0x07, 0x0B):
                length = self.number("<H", position + 1)
                if token == 0x07:
                    target.append(self.data[position + 3:position + 3 + 2 * length].decode("utf-16-le", "replace"))
                position += 3 + 2 * length
            elif token == 0x08:
                target.append(unichr(self.number("<H", position + 1)))
                position += 3
            elif token == 0x09:
                name, position = self.name(self.number("<I", position + 1), position + 5)
                target.append({"amp": u"&", "lt": u"<", "gt": u">", "quot": u'"', "apos": u"'"}.get(name, u"?"))
            elif token == 0x0A:
                _, position = self.name(self.number("<I", position + 1), position + 5)
            elif token in (0x0D, 0x0E):
                target.append(Place(self.number("<H", position + 1), token == 0x0E))
                position += 4
            elif token == 0x0C:
                nodes, position = self.instance(position, end, depth)
                target.extend(nodes)
            else:
                raise Damaged("unknown mark 0x%02x" % mark)
        return top.children, position

    def instance(self, position, end, depth):
        """A template filled with the values that follow it."""
        offset = self.number("<I", position + 6)
        position += 10
        if offset not in self.templates:
            size = self.number("<I", offset + 20)
            self.templates[offset] = (self.fragment(offset + 24, min(offset + 24 + size, CHUNK), True, depth + 1)[0],
                                      offset + 24 + size)
        nodes, after = self.templates[offset]
        if offset == position:
            position = after
        count = self.number("<I", position)
        position += 4
        start = position + 4 * count
        if start > end:
            raise Damaged("list of values is too long")
        values = []
        for index in range(count):
            size, kind = self.number("<H", position + 4 * index), self.number("<B", position + 4 * index + 2)
            if start + size > end:
                raise Damaged("value is cut off")
            if kind == 0x21:
                values.append(self.fragment(start, start + size, False, depth + 1)[0] if size else u"")
            else:
                values.append(value(kind, self.data[start:start + size]))
            start += size
        return self.fill(nodes, values), start

    def fill(self, nodes, values):
        result = []
        for node in nodes:
            if isinstance(node, Place):
                content = values[node.index] if node.index < len(values) else u""
                if isinstance(content, list):
                    result.extend(content)
                elif content != u"":
                    result.append(content)
            elif isinstance(node, Node):
                copy = Node(node.name)
                for name, parts in node.attributes:
                    parts = self.fill(parts, values)
                    if parts:
                        copy.attributes.append((name, parts[0] if len(parts) == 1 else u"".join(
                            [u"%s" % (p,) for p in parts])))
                copy.children = self.fill(node.children, values)
                result.append(copy)
            else:
                result.append(node)
        return result


def read(handle, size, problem, wanted=None):
    """Yields the events of a log. problem(text) hears of damaged parts.

    wanted: a set of event IDs, or None for all.
    """
    handle.seek(0)
    if handle.read(8) != b"ElfFile\0":
        raise Damaged("not an event log")
    # The header is often out of date after a crash, so every chunk is looked at.
    for start in range(4096, size, CHUNK):
        handle.seek(start)
        data = handle.read(CHUNK)
        if data[:8] != b"ElfChnk\0":
            continue        # never used
        if len(data) < CHUNK:
            problem("last part of the log is cut off")
            data += b"\0" * (CHUNK - len(data))
        chunk = Chunk(data)
        free = chunk.number("<I", 48)
        if not 512 <= free <= CHUNK or zlib.crc32(data[512:free]) & 0xFFFFFFFF != chunk.number("<I", 52):
            problem("checksum of the part at offset %d is wrong, its events may be damaged" % start)
        position = 512
        while position + 28 <= min(free, CHUNK) or not 512 <= free <= CHUNK and position + 28 <= CHUNK:
            if data[position:position + 4] != b"**\0\0":
                if position < free <= CHUNK:
                    problem("no event at offset %d" % (start + position))
                break
            length, record = struct.unpack_from("<IQ", data, position + 4)
            if length < 28 or position + length > CHUNK:
                problem("bad length of event %d" % record)
                break
            try:
                nodes, _ = chunk.fragment(position + 24, position + length - 4, False)
                root = [n for n in nodes if isinstance(n, Node)]
                if not root:
                    raise Damaged("event %d is empty" % record)
                event = Event(record, root[0])
                if wanted is None or event.id in wanted:
                    yield event
            except (Damaged, IndexError, ValueError) as error:
                problem("event %d: %s" % (record, error))
            position += length
