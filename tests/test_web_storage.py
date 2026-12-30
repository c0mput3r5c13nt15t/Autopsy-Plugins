# -*- coding: utf-8 -*-
import io
import os
import struct
import unittest

import Web_Storage_Module
import evtk_leveldb
import evtk_webstorage
from autopsy_case import Context, Progress, TestCase
from java.util.zip import CRC32C

# Written by Google's own LevelDB library.
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "leveldb")
LOCAL = "/Users/x/AppData/Local/Google/Chrome/User Data/Default/Local Storage/leveldb"
NUMBER = "0f1e2d3c_1111_2222_3333_444455556666"


def number(value):
    result = b""
    while value > 127:
        result += struct.pack("B", value & 127 | 128)
        value >>= 7
    return result + struct.pack("B", value)


def log(*changes):
    """A .log file. A change is (key, value), or (key, None) for a deletion."""
    body = struct.pack("<QI", 1, len(changes))
    for key, value in changes:
        body += (b"\0" if value is None else b"\1") + number(len(key)) + key
        body += b"" if value is None else number(len(value)) + value
    result, first = b"", True
    while True:
        room = evtk_leveldb.LOG_BLOCK - len(result) % evtk_leveldb.LOG_BLOCK - 7
        part, body = body[:room], body[room:]
        kind = {(True, True): 1, (True, False): 2, (False, False): 3, (False, True): 4}[(first, not body)]
        engine = CRC32C()
        engine.update(struct.pack("B", kind) + part)
        value = engine.getValue()
        result += struct.pack("<IHB", ((value >> 15 | value << 17) + 0xA282EAD8) & 0xFFFFFFFF, len(part), kind) + part
        first = False
        if not body:
            return result


def read(data, reader=evtk_leveldb.read_log):
    problems = []
    records = list(reader(io.BytesIO(data), len(data), lambda e: problems.append(str(e))))
    return evtk_leveldb.with_states(records), problems


def load(name):
    with open(os.path.join(DATA, name), "rb") as handle:
        return handle.read()


class LevelDbTest(unittest.TestCase):
    def test_unpacking(self):
        self.assertEqual(evtk_leveldb.unsnappy(b"\x0a\x04ab\x1e\x02\0"), b"ababababab")
        self.assertRaises(evtk_leveldb.Damaged, evtk_leveldb.unsnappy, b"\x0a\x04ab\x1e\x09\0")

    def test_long_entry_over_several_blocks(self):
        records, problems = read(log((b"key", b"v" * 100000)))
        self.assertEqual(([len(r.value) for r in records], problems), ([100000], []))

    def test_damage_is_reported_and_never_shown_as_data(self):
        good = load("000006.ldb")
        for reader, data in ((evtk_leveldb.read_log, log((b"key", b"value"))), (evtk_leveldb.read_table, good)):
            for position in range(8, len(data), 97):
                broken = data[:position] + struct.pack("B", ord(data[position:position + 1]) ^ 255) + data[position + 1:]
                try:
                    records, problems = read(broken, reader)
                except evtk_leveldb.Damaged:
                    continue
                known = set((r.key, r.value) for r in read(data, reader)[0])
                self.assertTrue(set((r.key, r.value) for r in records) <= known)
        self.assertEqual(len(read(good, evtk_leveldb.read_table)[1]), 0)


class ExplainTest(unittest.TestCase):
    def rows(self, kind, records, path=""):
        return [(i.site, i.store, i.name, i.value) for i in evtk_webstorage.read(kind, records, path)]

    def test_session_storage(self):
        records, _ = read(log((b"namespace-" + NUMBER + b"-https://a.example/", b"7"), (b"map-7-", b"1"),
                              (b"map-7-user", u"Zoë".encode("utf-16-le"))))
        self.assertEqual(self.rows(evtk_webstorage.SESSION, records), [("https://a.example/", None, "user", u"Zoë")])

    def test_indexed_db(self):
        def big(text):
            return number(len(text)) + text.encode("utf-16-be")
        records, _ = read(log(
            (b"\0\0\0\0\xc9" + big(u"origin") + big(u"chats"), b"\1"),
            (b"\0\1\0\0\x32\1\0", u"messages".encode("utf-16-be")),
            (b"\0\1\1\1\1" + big(u"m1"), b"\x05\xff\x11\xff\x0do\"\x04text\"\x05hello{\1"),
            (b"\0\1\1\1\3" + struct.pack("<d", 42), b"\x05\xff\x11\xff\x0dc\x04" + u"né".encode("utf-16-le"))))
        self.assertEqual(self.rows(evtk_webstorage.INDEXED, records, "/x/https_chat.example.org_0.indexeddb.leveldb/"), [
            ("https://chat.example.org", "chats / messages", "m1", "text | hello"),
            ("https://chat.example.org", "chats / messages", "42", u"né")])


class WebStorageModuleTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, others=False):
        panel = Web_Storage_Module.WebStorageIngestModuleFactory().getIngestJobSettingsPanel(None)
        panel.others.setSelected(others)
        self.module = Web_Storage_Module.WebStorageIngestModule(panel.getSettings())
        self.module.startUp(Context())
        self.module.finish = lambda files, total, problems: None
        self.module.process(self.case.source, Progress())
        return self.case.rows("EVTK_WEB_STORAGE")

    def test_latest_older_and_deleted_values(self):
        for name in sorted(os.listdir(DATA)):
            self.case.add(name, load(name), LOCAL)
        rows = [r for r in self.run_module() if not r["TSK_NAME"].startswith("filler")]
        self.assertEqual(self.module.problems, [])
        self.assertEqual(sorted((r["TSK_NAME"], r["TSK_VALUE"], r["EVTK_RECORD_STATE"]) for r in rows), [
            ("cart", "first", "Overwritten"), ("cart", "second", "Latest"), (u"größe", u"5 €", "Latest"),
            ("token", "secret", "Deleted")])
        self.assertEqual(set((r["TSK_URL"], r["EVTK_SITE_CHANGED"]) for r in rows),
                         set([("https://shop.example.org", 1609506000)]))
        self.assertEqual([r["source"] for r in rows if r["TSK_VALUE"] == "second"], ["000007.log"])
        self.assertEqual(len(self.run_module()), 404)       # nothing new on a second run

    def test_other_databases_only_when_wanted(self):
        self.case.add("000003.log", log((b"key", b"value")), "/app/data")
        self.case.add("MANIFEST-000001", b"x", "/app/data")
        self.case.add("000003.log", b"a log of another program", "/app/logs")
        self.assertEqual(self.run_module(), [])
        row, = self.run_module(others=True)
        self.assertEqual((row["TSK_NAME"], row["TSK_VALUE"]), ("key", "value"))
        self.assertEqual(self.module.problems, [])

    def test_damaged_file_is_reported(self):
        self.case.add("000005.ldb", load("000005.ldb")[:-1], LOCAL)
        self.assertEqual(self.run_module(), [])
        self.assertTrue("not a LevelDB table" in self.module.problems[0])


if __name__ == "__main__":
    unittest.main()
