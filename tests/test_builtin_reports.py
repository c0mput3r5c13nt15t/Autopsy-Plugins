# -*- coding: utf-8 -*-
"""Creates Autopsy's own HTML and Excel reports from the findings of all modules."""
import HTMLParser
import io
import os
import re
import shutil
import tempfile
import unittest

import Archive_Module
import BitLocker_Module
import Deletion_Module
import Embedded_Module
import Event_Log_Module
import FileZilla_VLC_Module
import Thumbnail_Module
import USB_Module
import Web_Storage_Module
import samples
import test_deletion
import test_event_logs
import test_web_storage
import test_windows_traces
from autopsy_case import Context, Progress, TestCase
from java.io import FileInputStream
from java.lang import Boolean, Class
from java.util import HashMap
from org.apache.poi.xssf.usermodel import XSSFWorkbook
from org.sleuthkit.autopsy.report import ReportProgressPanel

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
PACKAGE = "org.sleuthkit.autopsy.report."


def load(*names):
    with open(os.path.join(DATA, *names), "rb") as handle:
        return handle.read()


def call(target, name, *arguments):
    """Calls a method that only Autopsy's own classes may use."""
    kind = target.getClass()
    method, = [m for m in kind.getDeclaredMethods()
               if m.getName() == name and m.getParameterCount() == len(arguments) and not m.isBridge()]
    method.setAccessible(True)
    return method.invoke(target, list(arguments))


def construct(name, *arguments):
    constructor, = [c for c in Class.forName(name).getDeclaredConstructors()
                    if c.getParameterCount() == len(arguments)]
    constructor.setAccessible(True)
    return constructor.newInstance(list(arguments))


class BuiltinReportTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        self.case.close()
        shutil.rmtree(self.folder, True)

    def create(self, module):
        """What the report wizard does for 'All results'."""
        kinds = HashMap()
        for kind in self.case.db.getArtifactTypesInUse():
            kinds.put(kind, Boolean.TRUE)
        option = Class.forName(PACKAGE + "infrastructure.TableReportSettings$TableReportOption").getEnumConstants()[0]
        settings = construct(PACKAGE + "infrastructure.TableReportSettings", kinds, HashMap(), False, option)
        default = Class.forName(PACKAGE + module).getDeclaredMethod("getDefault", [])
        default.setAccessible(True)
        report = default.invoke(None, [])
        if module.startswith("modules.html"):
            call(report, "getConfigurationPanel")
        folder = os.path.join(self.folder, module) + "/"
        os.makedirs(folder)
        call(report, "startReport", folder)
        generator = construct(PACKAGE + "infrastructure.TableReportGenerator", settings, ReportProgressPanel(), report)
        call(generator, "execute")
        call(report, "endReport")
        self.assertEqual(list(call(generator, "getErrorList")), [])
        return folder

    def html_tables(self):
        """Section title -> rows of cells."""
        result = {}
        folder = os.path.join(self.create("modules.html.HTMLReport"), "content")
        for name in os.listdir(folder):
            if name.endswith(".html"):
                with io.open(os.path.join(folder, name), encoding="utf-8") as handle:
                    rows = re.findall(r"(?s)<tr>(.*?)</tr>", handle.read())
                result[name[:-5].replace("_", " ")] = [
                    [HTMLParser.HTMLParser().unescape(re.sub(r"<[^>]+>", "", cell)).strip()
                     for cell in re.findall(r"(?s)<t[hd][^>]*>(.*?)</t[hd]>", row)] for row in rows]
        return result

    def excel_tables(self):
        folder = self.create("modules.excel.ExcelReport")
        stream = FileInputStream(os.path.join(folder, "Excel.xlsx"))
        book = XSSFWorkbook(stream)
        result = dict((sheet.getSheetName(), [[cell.toString() for cell in row] for row in sheet]) for sheet in book)
        stream.close()
        return result

    def test_all_findings_are_in_both_reports(self):
        add = self.case.add
        for name in os.listdir(os.path.join(DATA, "leveldb")):
            add(name, load("leveldb", name), test_web_storage.LOCAL)
        add("aes.7z", load("aes.7z"))
        add("photo.bin", b"abc" + load("open.zip"))
        add("recentservers.xml", '<FileZilla3><RecentServers><Server><Host>ftp.example.org</Host><Port>21</Port>'
                                 '<User>anna</User></Server></RecentServers></FileZilla3>')
        add("vlc-qt-interface.ini", "[RecentsMRL]\nlist=file:///C:/holiday.mp4\ntimes=83000\n")
        add("key.txt", ("Key %s\r\n%s\r\n" % (test_windows_traces.KEY_ID, test_windows_traces.KEY)).encode("utf-16"))
        add("2021-02-03 04-05-06.html", test_deletion.report([("C:\\x\\secret.jpg", "File", "03.02.2021 04:05:06")]))
        add("thumbcache_96.db", samples.thumbcache(0x20, [("a1b2", samples.PNG)]))
        add("SYSTEM", test_windows_traces.UsbTest("run_module").system([]), "/Windows/System32/config")
        log = test_event_logs.Log("Security")
        log.add(*test_event_logs.logon("2"))
        add("Security.evtx", log.data(), test_event_logs.FOLDER)
        for module in (Web_Storage_Module.WebStorageIngestModule(), Archive_Module.ArchiveIngestModule(),
                       Embedded_Module.EmbeddedIngestModule(), FileZilla_VLC_Module.FileZillaVlcIngestModule(),
                       BitLocker_Module.BitLockerIngestModule(), Deletion_Module.DeletionIngestModule(),
                       Thumbnail_Module.ThumbnailIngestModule(), USB_Module.UsbIngestModule(),
                       Event_Log_Module.EventLogIngestModule()):
            module.startUp(Context())
            module.finish = lambda files, total, problems: None
            module.process(self.case.source, Progress())
        expected = {
            "Browser Web Storage": ("URL", "https://shop.example.org"),
            "Protected Archive Contents": ("CRC32", "00effe3a"),
            "Embedded Files": ("Offset", "3 (0x3)"),
            "FileZilla Servers": ("Server Name", "ftp.example.org"),
            "VLC Recent Media": ("Path", "C:\\holiday.mp4"),
            "BitLocker Recovery Keys": ("Recovery Key", test_windows_traces.KEY),
            "Secure Deletion Tools": ("Trace", "Deletion report"),
            "Securely Deleted Files": ("Path", "C:\\x\\secret.jpg"),
            "Thumbnails": ("Thumbnail ID", None),
            "Windows Events": ("Event", "Logon (at the computer)"),
            "USB Storage Devices": ("Serial Number", "SERIAL123"),
        }
        for tables in (self.html_tables(), self.excel_tables()):
            for section in expected:
                heading, value = expected[section]
                rows = [row for row in tables[section] if len(row) > 2]
                self.assertTrue(heading in rows[0], (section, rows[0]))
                column = [row[rows[0].index(heading)] for row in rows[1:]]
                self.assertTrue(len(column) and (value is None or value in column), (section, column[:3]))


if __name__ == "__main__":
    unittest.main()
