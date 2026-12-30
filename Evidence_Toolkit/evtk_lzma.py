"""LZMA decoder after the public domain LZMA specification by Igor Pavlov.

Only used for the small headers of 7z files. Too slow for file contents.
"""
import struct


class LzmaError(Exception):
    pass


class _Range(object):
    def __init__(self, data):
        self.data = bytearray(data)
        self.position = 5
        self.range = 0xFFFFFFFF
        self.code = struct.unpack(">I", data[1:5])[0]

    def _normalize(self):
        if self.range < 0x1000000:
            if self.position >= len(self.data):
                raise LzmaError("compressed header ends too early")
            self.range = self.range << 8 & 0xFFFFFFFF
            self.code = (self.code << 8 | self.data[self.position]) & 0xFFFFFFFF
            self.position += 1

    def bit(self, table, index):
        value = table[index]
        bound = (self.range >> 11) * value
        if self.code < bound:
            table[index] = value + (2048 - value >> 5)
            self.range = bound
            result = 0
        else:
            table[index] = value - (value >> 5)
            self.code -= bound
            self.range -= bound
            result = 1
        self._normalize()
        return result

    def direct(self, count):
        result = 0
        for _ in range(count):
            self.range >>= 1
            result <<= 1
            if self.code >= self.range:
                self.code -= self.range
                result |= 1
            self._normalize()
        return result

    def tree(self, table, bits):
        node = 1
        for _ in range(bits):
            node = node << 1 | self.bit(table, node)
        return node - (1 << bits)

    def reverse_tree(self, table, bits, start=0):
        node, result = 1, 0
        for shift in range(bits):
            bit = self.bit(table, start + node)
            node = node << 1 | bit
            result |= bit << shift
        return result


class _Length(object):
    def __init__(self):
        self.choice = [1024, 1024]
        self.low = [[1024] * 8 for _ in range(16)]
        self.middle = [[1024] * 8 for _ in range(16)]
        self.high = [1024] * 256

    def decode(self, coder, state):
        if not coder.bit(self.choice, 0):
            return coder.tree(self.low[state], 3)
        if not coder.bit(self.choice, 1):
            return 8 + coder.tree(self.middle[state], 3)
        return 16 + coder.tree(self.high, 8)


def decompress(data, properties, size):
    """Decodes size bytes of a raw LZMA stream."""
    if len(properties) < 5 or len(data) < 5 or data[:1] != b"\0":
        raise LzmaError("damaged compressed header")
    value = struct.unpack("<B", properties[:1])[0]
    if value >= 225:
        raise LzmaError("damaged compressed header")
    lc, value = value % 9, value // 9
    lp, pb = value % 5, value // 5
    coder = _Range(data)
    out = bytearray()
    literal = [1024] * (0x300 << lc + lp)
    is_match, rep0_long = [1024] * 192, [1024] * 192
    is_rep, is_rep0, is_rep1, is_rep2 = [[1024] * 12 for _ in range(4)]
    slots = [[1024] * 64 for _ in range(4)]
    special = [1024] * 128
    align = [1024] * 16
    match_length, rep_length = _Length(), _Length()
    distances = [0, 0, 0, 0]
    state = 0
    while len(out) < size:
        pos_state = len(out) & (1 << pb) - 1
        if not coder.bit(is_match, (state << 4) + pos_state):
            previous = out[-1] if out else 0
            context = ((len(out) & (1 << lp) - 1) << lc) + (previous >> 8 - lc)
            base = 0x300 * context
            symbol = 1
            if state >= 7:
                match = out[-distances[0] - 1]
                while symbol < 0x100:
                    match_bit = match >> 7 & 1
                    match = match << 1 & 0xFF
                    bit = coder.bit(literal, base + (1 + match_bit << 8) + symbol)
                    symbol = symbol << 1 | bit
                    if match_bit != bit:
                        break
            while symbol < 0x100:
                symbol = symbol << 1 | coder.bit(literal, base + symbol)
            out.append(symbol & 0xFF)
            state = 0 if state < 4 else state - 3 if state < 10 else state - 6
            continue
        length = None
        if coder.bit(is_rep, state):
            if coder.bit(is_rep0, state):
                index = 1
                if coder.bit(is_rep1, state):
                    index = 2 + coder.bit(is_rep2, state)
                distances.insert(0, distances.pop(index))
            elif not coder.bit(rep0_long, (state << 4) + pos_state):
                length = 1
                state = 9 if state < 7 else 11
            if length is None:
                length = 2 + rep_length.decode(coder, pos_state)
                state = 8 if state < 7 else 11
        else:
            length = match_length.decode(coder, pos_state)
            state = 7 if state < 7 else 10
            slot = coder.tree(slots[min(length, 3)], 6)
            distance = slot
            if slot >= 4:
                bits = (slot >> 1) - 1
                distance = (2 | slot & 1) << bits
                if slot < 14:
                    distance += coder.reverse_tree(special, bits, distance - slot)
                else:
                    distance += coder.direct(bits - 4) << 4
                    distance += coder.reverse_tree(align, 4)
            distances = [distance] + distances[:3]
            length += 2
        if distances[0] >= len(out):    # also true for the end marker
            raise LzmaError("damaged compressed header")
        for _ in range(min(length, size - len(out))):
            out.append(out[-distances[0] - 1])
    return b"".join([struct.pack("<B", value) for value in out])
