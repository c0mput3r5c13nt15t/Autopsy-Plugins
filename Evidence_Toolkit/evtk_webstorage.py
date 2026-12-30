"""Explains the LevelDB records in which Chromium browsers and apps keep website data."""
import re
import struct

import evtk_leveldb
from evtk_leveldb import Damaged, varint

MAX_TEXT = 10000
EPOCH = 11644473600     # seconds from 1601 to 1970
LOCAL, SESSION, INDEXED, OTHER = "Local Storage", "Session Storage", "IndexedDB", "Other LevelDB"


class Item(object):
    def __init__(self, record, site, name, value, store=None, changed=None):
        self.record = record
        self.site = site
        self.name = name
        self.value = value
        self.store = store
        self.changed = changed


def kind_of_folder(path):
    path = path.lower().rstrip("/")
    if path.endswith("/local storage/leveldb"):
        return LOCAL
    if path.endswith("/session storage"):
        return SESSION
    if path.endswith(".indexeddb.leveldb"):
        return INDEXED
    return OTHER


def shorten(text):
    if text is not None and len(text) > MAX_TEXT:
        return text[:MAX_TEXT] + u" [shortened, %d characters in total]" % len(text)
    return text


def readable(data):
    """Text if it is text, otherwise hexadecimal numbers."""
    try:
        text = data.decode("utf-8")
        if not re.search(u"[\x00-\x08\x0e-\x1f]", text):
            return text
    except UnicodeDecodeError:
        pass
    return u"0x" + data[:MAX_TEXT].encode("hex").decode("ascii")


def _marked_text(data):
    """Text whose first byte tells the encoding."""
    if data[:1] == b"\0":
        return data[1:].decode("utf-16-le", "replace")
    if data[:1] == b"\1":
        return data[1:].decode("latin-1")
    return readable(data)


def _meta_time(data):
    """Unix time from the note that Chromium keeps for each site."""
    try:
        tag, position = varint(data, 0)
        time = varint(data, position)[0] // 1000000 - EPOCH
        return time if tag == 8 and 0 < time < 1 << 32 else None
    except Damaged:
        return None


def local_storage(records):
    changed = {}
    for record in records:      # oldest first, so the newest time stays
        if record.key.startswith(b"META:") and record.value is not None:
            changed[record.key[5:]] = _meta_time(record.value)
    for record in records:
        if record.key.startswith(b"_") and b"\0" in record.key:
            site, name = record.key[1:].split(b"\0", 1)
            if record.value is not None:
                yield Item(record, site.decode("utf-8", "replace"), _marked_text(name),
                           _marked_text(record.value), changed=changed.get(site))


def session_storage(records):
    sites = {}
    for record in records:
        found = re.match(br"^namespace-[0-9a-fA-F_]{36}-(.+)$", record.key, re.S)
        if found and record.value:
            sites.setdefault(record.value, set()).add(found.group(1).decode("utf-8", "replace"))
    for record in records:
        found = re.match(br"^map-(\d+)-(.+)$", record.key, re.S)
        if found and record.value is not None:      # without a name it is only a counter
            yield Item(record, u", ".join(sorted(sites.get(found.group(1), []))) or None,
                       found.group(2).decode("utf-8", "replace"), record.value.decode("utf-16-le", "replace"))


# IndexedDB. Format: content/browser/indexed_db/docs/leveldb_coding_scheme.md in Chromium

def _prefix(key):
    """(database, object store, index) and the rest of the key."""
    first = ord(key[:1]) if key else 0
    position, numbers = 1, []
    for size in ((first >> 5 & 7) + 1, (first >> 2 & 7) + 1, (first & 3) + 1):
        raw = key[position:position + size]
        if len(raw) < size:
            raise Damaged("bad key")
        numbers.append(struct.unpack("<Q", raw + b"\0" * (8 - size))[0])
        position += size
    return numbers, key[position:]


def _big_text(data, position):
    length, position = varint(data, position)
    return data[position:position + 2 * length].decode("utf-16-be", "replace"), position + 2 * length


def _index_key(data, position=0):
    """A key that a website chose: text, number, date, list or bytes."""
    kind = ord(data[position:position + 1] or b"\0")
    position += 1
    if kind == 1:
        return _big_text(data, position)
    if kind in (2, 3) and len(data) >= position + 8:
        number = struct.unpack("<d", data[position:position + 8])[0]
        return u"%.15g" % number, position + 8
    if kind == 4:
        count, position = varint(data, position)
        parts = []
        for _ in range(min(count, 1000)):
            part, position = _index_key(data, position)
            parts.append(part)
        return u"[%s]" % u", ".join(parts), position
    if kind == 6:
        length, position = varint(data, position)
        return u"0x" + data[position:position + length].encode("hex").decode("ascii"), position + length
    return u"", position


def texts(data):
    """The texts inside a stored JavaScript object, in order. Numbers and structure are left out."""
    if data[:3] == b"\xff\x11\x02":     # newer versions pack large objects
        data = evtk_leveldb.unsnappy(data[3:])
    result = []
    position = 0
    while position < len(data):
        mark = data[position:position + 1]
        if mark in (b'"', b"c"):
            try:
                length, start = varint(data, position + 1)
            except Damaged:
                break
            raw = data[start:start + length]
            if 0 < length == len(raw) and (mark == b'"' or length % 2 == 0):
                text = raw.decode("latin-1" if mark == b'"' else "utf-16-le", "replace")
                if not re.search(u"[\x00-\x08\x0e-\x1f\x7f-\x9f\ufffd]", text):
                    result.append(text)
                    position = start + length
                    continue
        position += 1
    return result


def indexed_db(records, site):
    databases, stores = {}, {}
    rows = []
    for record in records:
        if record.value is None:
            continue
        try:
            (database, store, index), rest = _prefix(record.key)
            if database == 0:
                if rest[:1] == b"\xc9":     # name of a database
                    name = _big_text(rest, _big_text(rest, 1)[1])[0]
                    databases[varint(record.value, 0)[0]] = name
            elif store == 0 and index == 0:
                if rest[:1] == b"\x32":     # facts about an object store, 0 is its name
                    number, position = varint(rest, 1)
                    if rest[position:position + 1] == b"\0":
                        stores[(database, number)] = record.value.decode("utf-16-be", "replace")
            elif index == 1:
                rows.append((record, database, store, _index_key(rest)[0],
                             u" | ".join(texts(record.value[varint(record.value, 0)[1]:]))))
        except Damaged:
            continue
    for record, database, store, name, value in rows:
        place = u"%s / %s" % (databases.get(database, database), stores.get((database, store), store))
        yield Item(record, site, name, value or None, store=place)


def site_of_folder(path):
    """https_mail.example.org_0.indexeddb.leveldb is https://mail.example.org"""
    name = path.rstrip("/").split("/")[-1]
    found = re.match(r"^(.+?)_(.*)_(\d+)(@\d+)?\.indexeddb\.leveldb$", name, re.I)
    if not found:
        return name
    scheme, host, port = found.group(1), found.group(2), found.group(3)
    return u"%s://%s%s" % (scheme, host, "" if port == "0" else ":" + port)


def read(kind, records, path):
    if kind == LOCAL:
        return local_storage(records)
    if kind == SESSION:
        return session_storage(records)
    if kind == INDEXED:
        return indexed_db(records, site_of_folder(path))
    return (Item(r, None, readable(r.key), readable(r.value)) for r in records if r.value is not None)
