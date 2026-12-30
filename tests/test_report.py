# -*- coding: utf-8 -*-
from __future__ import unicode_literals

import io
import os
import shutil
import tempfile
import unittest

import Report_Module
import evtk_common
import evtk_gutachten
import evtk_latex
from autopsy_case import TestCase
from java.lang import System
from java.util import ArrayList
from org.sleuthkit.autopsy.report import GeneralReportSettings
from org.sleuthkit.autopsy.report import ReportProgressPanel
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import TagName
from org.sleuthkit.datamodel import TskData

STATUS = ReportProgressPanel.ReportStatus
NOON = 1609502400      # 2021-01-01 12:00:00 UTC
LABELS = {"EVTK_USB_DEVICE": "USB Storage Devices", "EVTK_ARCHIVE_ENTRY": "Protected Archive Contents",
          "EVTK_DELETED_OBJECT": "Securely Deleted Files", "EVTK_FILEZILLA_LOG": "FileZilla Log"}
SAME = "a" * 32
OTHER = "b" * 32
NASTY = "a_b%&#${}~^\\input{x}\"-- \u4e2d\u202e.jpg"


class LatexTest(unittest.TestCase):
    def test_commands_in_names_are_harmless(self):
        self.assertEqual(evtk_latex.text("\\input{/etc}"), "\\textbackslash{}input\\{/etc\\}")
        self.assertEqual(evtk_latex.text("50% & a_b #1 $x$"), "50\\% \\& a\\_b \\#1 \\$x\\$")

    def test_no_character_is_dropped(self):
        self.assertTrue("U+4E2D" in evtk_latex.text("\u4e2d") and "U+202E" in evtk_latex.code("a\u202eb"))
        self.assertEqual(evtk_latex.text("Größe – ß"), "Größe – ß")

    def test_shortened_table_says_so(self):
        rows = [["x"]] * 5
        self.assertTrue("3 weitere" in evtk_latex.table("t", [("A", 1)], rows, 2))
        self.assertFalse("weitere" in evtk_latex.table("t", [("A", 1)], rows, None))

    def test_numbers(self):
        self.assertEqual(evtk_gutachten.number(1234567), "1.234.567")
        self.assertEqual([evtk_gutachten.size(n) for n in (0, 1024, 4026531840)], ["0 Byte", "1 KiB", "3,75 GiB"])


class Panel(object):
    """Records what the module tells the progress window."""

    def __init__(self, status=STATUS.RUNNING):
        self.status, self.message = status, None

    def getStatus(self):
        return self.status

    def complete(self, status, message=None):
        self.status, self.message = status, message

    def __getattr__(self, name):
        return lambda *args: None


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()
        self.db = self.case.db
        self.folder = tempfile.mkdtemp()
        self.results = evtk_common.Results("Test", "Test", None)

    def tearDown(self):
        self.case.close()
        shutil.rmtree(self.folder, True)

    def image(self):
        """A disk image with one NTFS partition, as Autopsy stores it."""
        transaction = self.db.beginTransaction()
        image = self.db.addImage(TskData.TSK_IMG_TYPE_ENUM.TSK_IMG_TYPE_EWF_EWF, 512, 4096 * 512, "laptop.E01",
                                 ArrayList(["/none/laptop.E01"]), "UTC", None, None, "c" * 64, "laptop", transaction)
        system = self.db.addVolumeSystem(image.getId(), TskData.TSK_VS_TYPE_ENUM.TSK_VS_TYPE_DOS, 0, 512, transaction)
        self.db.addVolume(system.getId(), 1, 0, 8, "Unallocated", 2, transaction)
        volume = self.db.addVolume(system.getId(), 3, 8, 2048, "NTFS", 1, transaction)
        root = self.db.addFileSystem(volume.getId(), 4096, TskData.TSK_FS_TYPE_ENUM.TSK_FS_TYPE_NTFS, 4096, 256,
                                     5, 0, 100, "", transaction)
        transaction.commit()
        return image, root

    def disk_file(self, image, parent, name, md5, mime, deleted=False, created=0):
        flag = TskData.TSK_FS_NAME_FLAG_ENUM
        self.address = getattr(self, "address", 10) + 1
        added = self.db.addFileSystemFile(
            image.getId(), parent.getId(), name, self.address, 0, TskData.TSK_FS_ATTR_TYPE_ENUM.TSK_FS_ATTR_TYPE_NTFS_DATA,
            0, flag.UNALLOC if deleted else flag.ALLOC, 2 if deleted else 1, 1000, 0, created, 0, 0, True, parent)
        return self.identify(added, md5, mime)

    def identify(self, added, md5, mime):
        if md5:
            added.setMd5Hash(md5)
        if mime:
            added.setMIMEType(mime)
        added.save()
        return self.db.getAbstractFileById(added.getId())

    def tag(self, name):
        return self.db.addOrUpdateTagName(name, "", TagName.HTML_COLOR.NONE, TskData.FileKnown.UNKNOWN)

    def mark(self, content, name):
        self.db.getTaggingManager().addContentTag(content, self.tag(name), "", 0, 0)

    def add(self, parent, type_name, **values):
        """Adds a result. Strings are texts, whole numbers are times or sizes."""
        kind = self.db.getArtifactType(type_name) or self.results.artifact_type(type_name, LABELS.get(type_name, type_name))
        pairs = []
        for name in values:
            number = not hasattr(values[name], "lower")
            attribute = self.db.getAttributeType(name) or self.results.attribute_type(
                name, evtk_common.LONG if number else evtk_common.STRING, name)
            pairs.append(BlackboardAttribute(attribute, "Test", values[name]))
        return parent.newDataArtifact(kind, pairs)

    def generate(self, zone="Europe/Berlin", panel=None):
        self.module = Report_Module.GutachtenReportModule()
        self.module.getConfigurationPanel()
        self.module.zones.setSelectedItem(zone)
        self.module.fields["client"].setText("Test & Co")
        settings = GeneralReportSettings()
        settings.setReportDirectoryPath(self.folder)
        self.panel = panel or Panel()
        self.module.generateReport(settings, self.panel)
        path = os.path.join(self.folder, self.module.getRelativeFilePath())
        if not os.path.exists(path):
            return None
        with io.open(path, encoding="utf-8") as handle:
            result = handle.read()
        keep = System.getenv("KEEP_REPORT")     # to look at it with LaTeX
        if keep:
            shutil.copy(path, os.path.join(keep, self.id().split(".")[-1] + ".tex"))
        return result

    def test_empty_case(self):
        report = self.generate()
        self.assertEqual((self.panel.status, self.panel.message), (STATUS.COMPLETE, None))
        self.assertTrue("Asservat 1" in report and "Test \\& Co" in report)
        self.assertTrue("nichts als relevant markiert" in report)
        self.assertEqual([r.getPath() for r in self.db.getAllReports()][0].endswith("Gutachten.tex"), True)

    def test_whole_case(self):
        stick = self.identify(self.case.add("copy.jpg", b"x" * 1000, "/pics"), SAME, "image/jpeg")
        archive = self.case.add("nice.7z", b"x" * 9)
        self.add(archive, "EVTK_ARCHIVE_ENTRY", TSK_NAME="one.jpg", EVTK_ORIGINAL_SIZE=640102, EVTK_CRC32="5bd5b83e")
        image, root = self.image()
        first = self.disk_file(image, root, "holiday.jpg", SAME, "image/jpeg", created=NOON)
        second = self.disk_file(image, root, "same.jpg", SAME, "image/jpeg")
        third = self.disk_file(image, root, NASTY, OTHER, "image/png", deleted=True)
        note = self.disk_file(image, root, "note.txt", None, "text/plain")
        self.disk_file(image, root, "strange.dat", None, None)
        for content in (first, second, third):
            self.mark(content, "Relevant")
        self.mark(first, "Notable")
        self.mark(note, "Notable")
        visit = self.add(note, "TSK_WEB_HISTORY", TSK_URL="http://example.org/a_b", TSK_DATETIME_ACCESSED=NOON + 60)
        self.add(note, "TSK_WEB_HISTORY", TSK_URL="http://example.org/not-marked", TSK_DATETIME_ACCESSED=NOON + 61)
        self.db.getTaggingManager().addArtifactTag(visit, self.tag("Notable"), "")
        self.add(note, "EVTK_USB_DEVICE", TSK_DEVICE_MAKE="Kingston", TSK_DEVICE_MODEL="Traveler", EVTK_SERIAL="S1",
                 EVTK_FIRST_CONNECTED=NOON + 120, EVTK_LAST_CONNECTED=NOON + 120)
        self.add(note, "TSK_DEVICE_ATTACHED", TSK_DEVICE_MODEL="Duplicate", TSK_DEVICE_ID="S1")
        self.add(note, "EVTK_ARCHIVE_ENTRY", TSK_NAME="two.jpg", EVTK_ORIGINAL_SIZE=640102, EVTK_CRC32="5bd5b83e")
        self.add(note, "EVTK_DELETED_OBJECT", TSK_PATH="C:\\del\\x.jpg", EVTK_LOCAL_TIME="2021-01-01 13:05:00",
                 EVTK_DELETION_RESULT="Deleted", TSK_PROG_NAME="Secure Eraser")
        self.add(note, "EVTK_FILEZILLA_LOG", EVTK_LOCAL_TIME="2021-01-01 13:06:00", TSK_DESCRIPTION="x")

        collector = Report_Module.Collector(self.case.case, "Europe/Berlin", Panel())
        data = collector.collect()
        phone, laptop = data.exhibits
        self.assertEqual([(f.path, f.tags, f.recovered) for f in laptop.files], [
            ("P3:/holiday.jpg", ["Notable", "Relevant"], False), ("P3:/same.jpg", ["Relevant"], False),
            ("P3:/" + NASTY, ["Relevant"], True), ("P3:/note.txt", ["Notable"], False)])
        self.assertEqual(laptop.volumes, [(3, 2048 * 512, "NTFS")])
        self.assertEqual(laptop.checksums, [("SHA-256", "c" * 64)])
        self.assertEqual((laptop.counts["image"].existing, laptop.counts["image"].recovered, laptop.untyped), (2, 1, 1))
        self.assertEqual([r.description for r in laptop.results], ["http://example.org/a_b"])
        self.assertEqual(len(laptop.findings["usb"]), 1)
        self.assertEqual(data.same_files, [(SAME, [(1, "/pics/copy.jpg"), (2, "P3:/holiday.jpg"), (2, "P3:/same.jpg")])])
        self.assertEqual([(c, s, [p[0] for p in places]) for c, s, places in data.same_entries],
                         [("5bd5b83e", 640102, [1, 2])])
        # Berlin is one hour ahead. Times from logs stay as they are and are marked.
        self.assertEqual([(e.time, e.local) for e in sorted(data.events, key=lambda e: e.time)], [
            ("2021-01-01 13:00:00", False), ("2021-01-01 13:01:00", False), ("2021-01-01 13:02:00", False),
            ("2021-01-01 13:05:00", True), ("2021-01-01 13:06:00", True)])

        report = self.generate()
        self.assertEqual((self.panel.status, self.panel.message), (STATUS.COMPLETE, None))
        self.assertTrue("2 Bild-, keine Video- und keine Audio-Dateien" in report)
        self.assertTrue("01.01.2021 & 13:00:00 & 2 & Datei angelegt" in report)
        # Three pictures, two without copies, one of them deleted.
        self.assertTrue("Relevant & 3 & 2 & 0 & 0 & 3 & 2 & 1" in report)
        self.assertTrue("\\input" not in report and "not-{}marked" not in report)
        self.assertTrue(stick.getName() == "copy.jpg" and "640.102" in report)

    def test_cancel_and_errors(self):
        self.assertEqual(self.generate(panel=Panel(STATUS.CANCELED)), None)
        self.assertEqual(self.panel.status, STATUS.CANCELED)
        self.folder = os.path.join(self.folder, "missing")
        self.generate()
        self.assertEqual(self.panel.status, STATUS.ERROR)


if __name__ == "__main__":
    unittest.main()
