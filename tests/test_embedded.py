# -*- coding: utf-8 -*-
import gzip
import io
import os
import random
import struct
import unittest
import zipfile
import zlib

import Embedded_Module
import evtk_embedded
import samples
from autopsy_case import Context, Progress, TestCase
from org.sleuthkit.datamodel import AbstractFile

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load(name):
    with open(os.path.join(DATA, name), "rb") as handle:
        return handle.read()


def png(width=3, height=2):
    def part(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + part(b"IDAT", zlib.compress(b"\0" * 8)) + part(b"IEND", b""))


FRAME = b"\xff\xc0\0\x0b\x08\0\1\0\1\1\1\x11\0"


def jpeg():
    # The preview inside the header must not end the picture or be reported.
    preview = b"\xff\xd8" + FRAME + b"\xff\xda\0\x04abdata\xff\xd9"
    return (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(preview) + 2) + preview
            + FRAME + b"\xff\xda\0\x04ab" + b"data\xff\0more\xff\xd0" + b"\xff\xd9")


def packed(name="notes.txt"):
    target = io.BytesIO()
    archive = zipfile.ZipFile(target, "w")
    archive.writestr(name, png())
    archive.close()
    return target.getvalue()


def gz():
    target = io.BytesIO()
    writer = gzip.GzipFile("x", "wb", fileobj=target)
    writer.write(b"text " * 5000)
    writer.close()
    return target.getvalue()


GIF = b"GIF89a\1\0\1\0\x80\0\0" + b"\0" * 6 + b"\x2c" + b"\0" * 8 + b"\0" + b"\x02\x02\x44\x01\0" + b"\x3b"
BMP = b"BM" + struct.pack("<IIIIiiHH", 58, 0, 54, 40, 1, 1, 1, 24) + b"\0" * 24 + b"\1\2\3\0"
PDF = b"%PDF-1.4\nfirst\n%%EOF\nchanged\n%%EOF\n"
MP4 = b"\0\0\0\x10ftypisom\0\0\0\0" + b"\0\0\0\x0cmdat1234" + b"\0\0\0\x08moov"
WAV = b"RIFF" + struct.pack("<I", 8) + b"WAVEdata"
PEM = b"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
KNOWN = [("jpg", jpeg()), ("png", png()), ("gif", GIF), ("bmp", BMP), ("zip", packed()), ("7z", load("aes.7z")),
         ("gz", gz()), ("pdf", PDF), ("mp4", MP4), ("riff", WAV), ("pem", PEM)]


def scan(data):
    return evtk_embedded.scan(io.BytesIO(data), len(data))


class ScanTest(unittest.TestCase):
    def test_offsets_and_sizes(self):
        for extension, data in KNOWN:
            found = scan(b"some text " + data + b" and more text")
            self.assertEqual([(f.extension, f.offset, f.size) for f in found], [(extension, 10, len(data))])

    def test_all_formats_in_one_file(self):
        data, expected = b"", []
        for extension, content in KNOWN:
            data += b"--filler--"
            expected.append((extension, len(data), len(content)))
            data += content
        self.assertEqual([(f.extension, f.offset, f.size) for f in scan(data)], expected)

    def test_signature_across_a_chunk_border(self):
        for shift in range(-9, 2):
            offset = evtk_embedded.CHUNK + shift
            self.assertEqual([f.offset for f in scan(b"." * offset + png() + b".")], [offset])

    def test_random_data_gives_no_results(self):
        generator = random.Random(7)
        data = b"".join([struct.pack("<I", generator.getrandbits(32)) for _ in range(500000)])
        self.assertEqual([(f.kind, f.offset) for f in scan(data)], [])

    def test_table_of_jpeg_markers_is_no_picture(self):
        # Seen in a real Windows file: 16-bit numbers counting up.
        table = b"".join([struct.pack(">H", n) for n in range(0xFFD8, 0xFFFF)])
        self.assertEqual(scan(b"x" + b"\xff\xd8" + table[4:] + b"\0" * 99), [])

    def test_every_truncated_file_is_handled(self):
        for _, data in KNOWN:
            for size in range(0, min(len(data), 400)):
                scan(b"x" + data[:size])

    def test_unknown_trailing_data(self):
        def trailing(data):
            handle = io.BytesIO(data)
            return evtk_embedded.trailing_data(handle, len(data), evtk_embedded.scan(handle, len(data)))
        self.assertEqual(trailing(png() + b"secret"), (len(png()), 6))
        self.assertEqual(trailing(png() + b"\0" * 50), None)
        self.assertEqual(trailing(png()), None)
        self.assertEqual(trailing(b"no known file at all"), None)


class EmbeddedModuleTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, settings=None):
        self.module = Embedded_Module.EmbeddedIngestModule(settings)
        self.context = Context()
        self.module.startUp(self.context)
        self.module.finish = lambda files, total, problems: None
        self.module.process(self.case.source, Progress())
        return self.case.rows("EVTK_EMBEDDED_FILE")

    def settings(self, **values):
        panel = Embedded_Module.EmbeddedIngestModuleFactory().getIngestJobSettingsPanel(None)
        if "names" in values:
            panel.names.setText(values["names"])
        if "megabytes" in values:
            panel.megabytes.setText(values["megabytes"])
        if "extract" in values:
            panel.extract.setSelected(values["extract"])
        return panel.getSettings()

    def test_archive_behind_a_picture(self):
        picture = self.case.add("holiday.jpg", jpeg() + packed("plan.txt"))
        self.case.add("normal.jpg", jpeg())
        row, = self.run_module()
        self.assertEqual((row["source"], row["EVTK_EMBEDDED_TYPE"]), ("holiday.jpg", "ZIP archive"))
        self.assertEqual(row["EVTK_OFFSET"], "%d (0x%X)" % (len(jpeg()), len(jpeg())))
        self.assertEqual(row["TSK_COMMENT"], "First file: plan.txt")
        extracted, = [c for c in picture.getChildren() if isinstance(c, AbstractFile)]
        self.assertEqual((extracted.getId(), extracted.getSize()), (row["TSK_PATH_ID"], len(packed("plan.txt"))))
        self.assertEqual([f.getId() for f in self.context.files], [extracted.getId()])
        self.assertEqual(self.module.problems, [])
        self.assertEqual(len(self.run_module()), 1)     # nothing new on a second run

    def test_settings(self):
        self.case.add("a.xyz", b"abc" + png())
        self.assertEqual(self.run_module(), [])
        row, = self.run_module(self.settings(names="*.nothing, *.xyz", extract=False))
        self.assertFalse("TSK_PATH" in row)

    def test_size_limit_is_reported(self):
        self.case.add("a.bin", b"abc" + png())
        self.assertEqual(self.run_module(self.settings(megabytes="0")), [])
        self.assertTrue("not scanned" in self.module.problems[0])
        self.assertEqual(len(self.run_module(self.settings(megabytes="lots"))), 1)
        self.assertTrue("not a number" in self.module.problems[0])


if __name__ == "__main__":
    unittest.main()
