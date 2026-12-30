# -*- coding: utf-8 -*-
import unittest

import Deletion_Module
import evtk_secure_eraser
import hives
from autopsy_case import Context, Progress, TestCase


def report(deleted, failed=(), title="Secure Eraser", rows=10):
    """Same layout as a real report of version 5.312, with invented contents."""
    values = ["5.312", "TEST-PC", "anna", "Dateien & Ordner", "Hoch", "", "03.02.2021 04:05:06",
              "03.02.2021 04:05:07", "abgeschlossen", str(len(failed))][:rows]
    head = "".join('<TR VALIGN=TOP>\n<TD BGCOLOR="#e6e6e6">Name</TD>\n<TD><B>%s</B></TD>\n</TR>' % v for v in values)

    def table(entries):
        cells = [("Objekt", "Aktion", "Uhrzeit")] + list(entries)
        return "<TABLE WIDTH=100%>" + "".join(
            "<TR VALIGN=TOP><TD>%s</TD><TD>%s</TD><TD>%s</TD></TR>" % c for c in cells) + "</TABLE>"
    text = u"\ufeff<HTML><HEAD><TITLE>%s</TITLE></HEAD><BODY><TABLE>%s</TABLE>%s%s</BODY></HTML>" % (
        title, head, table(failed), table(deleted))
    return text.encode("utf-8")


class DeletionTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, module):
        module.startUp(Context())
        module.finish = lambda files, total, problems: None
        module.process(self.case.source, Progress())
        return module.problems

    def test_deletion_tools(self):
        config = "/Windows/System32/config/"
        self.case.add("SOFTWARE", hives.hive(hives.nested(
            "Microsoft\\Windows\\CurrentVersion\\Uninstall",
            hives.key("a", {"DisplayName": hives.text(u"Secure Eraser 5"), "InstallDate": hives.text(u"20210203")}),
            hives.key("b", {"DisplayName": hives.text(u"Some Whiteboard Eraser")}))), config)
        self.case.add("NTUSER.DAT", hives.hive(hives.nested("Software\\Sysinternals", hives.key("SDelete"))))
        self.case.add("CCLEANER64.EXE-12345678.pf", b"x")
        self.case.add("NOTEPAD.EXE-12345678.pf", b"x")
        self.case.add("Report.html", b"x", "/Users/a/Secure Eraser/")
        self.case.add("Report.html", b"x", "/Users/a/Other/")
        self.assertEqual(self.run_module(Deletion_Module.DeletionIngestModule()), [])
        rows = sorted((r["TSK_PROG_NAME"], r["EVTK_DELETION_TRACE"]) for r in self.case.rows("EVTK_DELETION_TOOL"))
        self.assertEqual(rows, [("CCleaner", "Program was started"), ("SDelete", "Licence accepted by this user"),
                                ("Secure Eraser", "Installed program"),
                                ("Secure Eraser", "Possible report file, please read")])

    def test_secure_eraser_report(self):
        path = u"C:\\Users\\anna\\A & B\\\xfcber.jpg"
        data = report([(path, u"gel\xf6scht [Hoch]", "03.02.2021 04:05:06")],
                      [("Datei", "C:\\in use.txt", "03.02.2021 04:05:07")])
        self.case.add("2021-02-03 04-05-06.html", data, "/Users/anna/Documents/")
        self.case.add("2021-02-03 04-05-07.html", report([], title="Holiday"), "/Users/anna/Documents/")
        self.assertEqual(self.run_module(Deletion_Module.DeletionIngestModule()), [])
        rows = dict((r["EVTK_DELETION_RESULT"], r) for r in self.case.rows("EVTK_DELETED_OBJECT"))
        self.assertEqual(sorted(rows), ["Deleted", "Error"])
        row = rows["Deleted"]
        self.assertEqual((row["TSK_PATH"], row["EVTK_LOCAL_TIME"]), (path, "2021-02-03 04:05:06"))
        self.assertEqual((row["TSK_USER_NAME"], row["EVTK_COMPUTER"]), ("anna", "TEST-PC"))
        self.assertEqual(rows["Error"]["TSK_PATH"], "C:\\in use.txt")
        trace, = self.case.rows("EVTK_DELETION_TOOL")
        self.assertEqual((trace["EVTK_DELETION_TRACE"], trace["TSK_VERSION"]), ("Deletion report", "5.312"))

    def test_report_with_other_layout_is_reported_not_guessed(self):
        self.assertRaises(ValueError, evtk_secure_eraser.read_report, report([], rows=9))
        self.case.add("2021-02-03_04-05-06.html", report([], rows=9))
        self.assertEqual(len(self.run_module(Deletion_Module.DeletionIngestModule())), 1)


if __name__ == "__main__":
    unittest.main()
