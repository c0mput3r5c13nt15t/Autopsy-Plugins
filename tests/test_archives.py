# -*- coding: utf-8 -*-
"""tests/data holds archives made with 7-Zip 23.01 and zip, password 'secret'."""
import io
import os
import unittest
import zlib

import Archive_Module
import evtk_archives
import evtk_lzma
from autopsy_case import Context, Progress, TestCase

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load(name):
    with open(os.path.join(DATA, name), "rb") as handle:
        return handle.read()


def crc(data):
    return zlib.crc32(data) & 0xFFFFFFFF


class FormatTest(unittest.TestCase):
    def read(self, name):
        reader = evtk_archives.read_zip if name.endswith("zip") else evtk_archives.read_7z
        return dict((e.name, e) for e in reader(io.BytesIO(load(name))))

    def test_7z_with_packed_header(self):
        entries = self.read("aes.7z")
        self.assertEqual(len(entries), 63)      # the folder itself is not listed
        for number in range(1, 61):
            entry = entries["dir/pic_%d.jpg" % number]
            content = b"picture number %d\n" % number
            self.assertEqual((entry.size, entry.crc, entry.encrypted), (len(content), crc(content), True))
        self.assertEqual(entries[u"dir/über.txt"].crc, crc(b"zweite datei"))
        self.assertEqual((entries["leer.txt"].size, entries["leer.txt"].encrypted), (0, False))
        self.assertTrue(entries["a.txt"].modified > 1700000000)

    def test_7z_with_plain_header(self):
        entries = self.read("plain_header.7z")
        self.assertEqual((entries["a.txt"].crc, entries["a.txt"].encrypted), (crc(b"first file"), True))

    def test_7z_with_hidden_names(self):
        self.assertRaises(evtk_archives.HiddenNames, self.read, "hidden.7z")

    def test_zip(self):
        entries = self.read("zipcrypto.zip")
        self.assertEqual(sorted(entries), [u"a.txt", u"dir/über.txt"])
        self.assertEqual((entries["a.txt"].crc, entries["a.txt"].encrypted), (crc(b"first file"), True))

    def test_zip_with_aes_stores_no_checksum(self):
        entry = self.read("aes.zip")["a.txt"]
        self.assertEqual((entry.size, entry.crc, entry.encrypted), (10, None, True))

    def test_damaged_7z_fails_cleanly(self):
        data = load("aes.7z")
        errors = (evtk_archives.ArchiveError, evtk_archives.HiddenNames, evtk_lzma.LzmaError)
        for cut in range(0, len(data), 7):
            self.assertRaises(errors, evtk_archives.read_7z, io.BytesIO(data[:cut]))
            changed = data[:cut] + b"\xff\x00\xff" + data[cut + 3:]
            try:
                evtk_archives.read_7z(io.BytesIO(changed))
            except errors:
                pass


class ModuleTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, module):
        module.startUp(Context())
        module.finish = lambda files, total, problems: None
        module.process(self.case.source, Progress())
        return module.problems

    def test_only_protected_archives_are_listed(self):
        for name in ("aes.7z", "open.7z", "open.zip", "zipcrypto.zip", "hidden.7z"):
            self.case.add(name, load(name))
        self.case.add("broken.7z", b"7z\xbc\xaf\x27\x1cbroken")
        problems = self.run_module(Archive_Module.ArchiveIngestModule())
        self.assertEqual(len(problems), 1)
        self.assertTrue("broken.7z" in problems[0])
        rows = self.case.rows("EVTK_ARCHIVE_ENTRY")
        self.assertEqual(sorted(set(r["source"] for r in rows)), ["aes.7z", "hidden.7z", "zipcrypto.zip"])
        same = [r for r in rows if r.get("TSK_NAME") == "a.txt"]
        self.assertEqual([r["EVTK_CRC32"] for r in same], ["%08x" % crc(b"first file")] * 2)
        hidden, = [r for r in rows if r["source"] == "hidden.7z"]
        self.assertTrue("encrypted" in hidden["TSK_COMMENT"])

if __name__ == "__main__":
    unittest.main()
