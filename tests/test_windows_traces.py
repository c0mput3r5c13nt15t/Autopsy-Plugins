# -*- coding: utf-8 -*-
import base64
import unittest

import BitLocker_Module
import FileZilla_VLC_Module
import USB_Module
import evtk_bitlocker
import evtk_filezilla
import evtk_vlc
import hives
from autopsy_case import Context, Progress, TestCase

KEY = "-".join("%06d" % (n * 11) for n in (1, 22, 333, 4444, 55555, 65535, 7, 0))
KEY_ID = "0F1E2D3C-1111-2222-3333-444455556666"
OTHER_ID = "AAAAAAAA-1111-2222-3333-444455556666"
STICK = "Disk&Ven_Kingston&Prod_Data_Traveler&Rev_1.0"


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


class UsbTest(ModuleTest):
    def system(self, properties, **options):
        return hives.hive(
            hives.key("Select", {"Current": hives.number(2)}),
            hives.nested("ControlSet001\\Enum\\USBSTOR", hives.key("Disk&Ven_Old&Prod_Set", subkeys=[hives.key("X&0")])),
            hives.nested("ControlSet002\\Enum\\USBSTOR", hives.key(STICK, subkeys=[
                hives.key("SERIAL123&0", {"FriendlyName": hives.text(u"Kingston")}, properties),
                hives.key("7&abc&0", {"ParentIdPrefix": hives.text(u"8&77&0")})])),
            hives.key("MountedDevices", {
                "\\DosDevices\\E:": hives.text(u"_??_USBSTOR#%s#SERIAL123&0#{guid}" % STICK),
                "\\DosDevices\\F:": hives.text(u"\\??\\STORAGE#RemovableMedia#8&77&0&RM#{guid}"),
                "\\DosDevices\\C:": (3, b"\1" * 12)}), **options)

    def software(self):
        return hives.hive(hives.nested("Microsoft\\Windows Portable Devices\\Devices", hives.key(
            "SWD#WPDBUSENUM#_??_USBSTOR#%s#SERIAL123&0#{GUID}" % STICK.upper(),
            {"FriendlyName": hives.text(u"MY_STICK")})))

    def check(self, properties, **options):
        folder = "/Windows/System32/config/"
        self.case.add("SYSTEM", self.system(properties, **options), folder)
        self.case.add("SOFTWARE", self.software(), folder)
        self.problems = self.run_module(USB_Module.UsbIngestModule())
        rows = self.case.rows("EVTK_USB_DEVICE")
        self.assertEqual(len(rows), 2)      # and not the device of the unused control set
        with_serial, = [r for r in rows if "EVTK_SERIAL" in r]
        without, = [r for r in rows if "EVTK_SERIAL" not in r]
        self.assertEqual(with_serial["EVTK_SERIAL"], "SERIAL123")
        self.assertEqual(with_serial["TSK_DEVICE_MODEL"], "Data Traveler")
        self.assertEqual(with_serial["EVTK_VOLUME_LABEL"], "MY_STICK")
        self.assertEqual(with_serial["EVTK_DRIVE_LETTER"], "E:")
        self.assertEqual(with_serial["EVTK_FIRST_CONNECTED"], 1600000000)
        self.assertEqual(with_serial["EVTK_LAST_CONNECTED"], 1700000000)
        self.assertEqual(without["EVTK_DRIVE_LETTER"], "F:")
        self.assertFalse("EVTK_FIRST_CONNECTED" in without)

    def test_windows_10(self):
        self.check([hives.nested("Properties\\{83da6326-97a6-4088-9453-a1923f573b29}",
                                 hives.key("0064", {"": hives.time(1600000000)}),
                                 hives.key("0066", {"": hives.time(1700000000)}))])
        self.assertEqual(self.problems, [])

    def test_windows_7_and_indirect_key_lists(self):
        def stamp(name, value):
            return hives.key(name, subkeys=[hives.key("00000000", {"Data": hives.time(value)})])
        self.check([hives.nested("Properties\\{83da6326-97a6-4088-9453-a1923f573b29}",
                                 stamp("00000064", 1600000000), stamp("00000066", 1700000000))], indirect=True)

    def test_unfinished_hive_is_reported(self):
        self.case.add("SYSTEM", self.system([], dirty=True), "/Windows/System32/config/")
        problems = self.run_module(USB_Module.UsbIngestModule())
        self.assertTrue([p for p in problems if ".LOG" in p])
        self.assertTrue([p for p in problems if "volume labels" in p])

    def test_backup_hives_are_ignored(self):
        self.case.add("SYSTEM", self.system([]), "/Windows/System32/config/RegBack/")
        self.run_module(USB_Module.UsbIngestModule())
        self.assertEqual(self.case.rows("EVTK_USB_DEVICE"), [])


class BitLockerTest(ModuleTest):
    def test_keys_need_valid_groups(self):
        self.assertEqual(evtk_bitlocker.find_keys("a " + KEY + " b"), [(None, KEY)])
        self.assertEqual(evtk_bitlocker.find_keys("-".join(["123456"] * 8)), [])
        self.assertEqual(evtk_bitlocker.find_keys("000011-" + KEY), [])

    def test_each_key_gets_its_own_id(self):
        text = "%s\n%s\n%s\n%s" % (KEY_ID, KEY, OTHER_ID, KEY)
        self.assertEqual(evtk_bitlocker.find_keys(text), [(KEY_ID, KEY), (OTHER_ID, KEY)])

    def test_key_files_shortcuts_and_recent_documents(self):
        content = u"BitLocker-Wiederherstellungsschl\xfcssel\r\nBezeichner:\r\n\t%s\r\n%s\r\n" % (KEY_ID, KEY)
        self.case.add("renamed.txt", b"\xff\xfe" + content.encode("utf-16-le"))
        self.case.add("notes.txt", b"nothing here")
        name = u"BitLocker-Wiederherstellungsschl\xfcssel %s.TXT" % OTHER_ID
        self.case.add(name + u".lnk", b"L")
        self.case.add("NTUSER.DAT", hives.hive(hives.nested(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
            hives.key(".TXT", {"0": (3, name.encode("utf-16-le") + b"\0\0binary")}))))
        self.assertEqual(self.run_module(BitLocker_Module.BitLockerIngestModule()), [])
        rows = dict((r["EVTK_BITLOCKER_TRACE"], r) for r in self.case.rows("EVTK_BITLOCKER_KEY"))
        self.assertEqual(len(rows), 3)
        found = rows["Recovery key in a file"]
        self.assertEqual((found["EVTK_BITLOCKER_KEY_ID"], found["EVTK_BITLOCKER_KEY_VALUE"]), (KEY_ID, KEY))
        for trace in ("Shortcut to a key file", "Recently opened key file"):
            self.assertEqual(rows[trace]["EVTK_BITLOCKER_KEY_ID"], OTHER_ID)
            self.assertEqual(rows[trace]["TSK_NAME"], name)


class FileZillaTest(ModuleTest):
    def test_paths(self):
        self.assertEqual(evtk_filezilla.readable_path("1 0 3 www 4 pics"), "/www/pics")
        self.assertEqual(evtk_filezilla.readable_path("1 0 9 two words"), "/two words")
        self.assertEqual(evtk_filezilla.readable_path("1 0"), "/")
        self.assertEqual(evtk_filezilla.readable_path("unknown form"), "unknown form")

    def test_servers(self):
        secret = base64.b64encode(u"pässword".encode("utf-8"))
        self.case.add("recentservers.xml", """<?xml version="1.0" encoding="UTF-8"?><FileZilla3><RecentServers>
            <Server><Host>ftp.example.org</Host><Port>21</Port><User>anna</User>
            <Pass encoding="base64">%s</Pass></Server>
            <Server><Host>two.example.org</Host><Pass encoding="crypt" pubkey="x">abc</Pass></Server>
            </RecentServers></FileZilla3>""" % secret)
        self.case.add("filezilla.xml", """<FileZilla3><Settings><Setting name="Tab data"><Tabs><Tab>
            <Host>ftp.example.org</Host><RemotePath>1 0 3 www</RemotePath><LocalPath>C:\\data\\</LocalPath>
            </Tab></Tabs></Setting></Settings></FileZilla3>""")
        self.assertEqual(self.run_module(FileZilla_VLC_Module.FileZillaVlcIngestModule()), [])
        rows = self.case.rows("EVTK_FILEZILLA_SERVER")
        self.assertEqual(len(rows), 3)
        first, = [r for r in rows if r.get("TSK_USER_NAME") == "anna"]
        self.assertEqual(first["TSK_PASSWORD"], u"pässword")
        self.assertEqual(first["EVTK_FILEZILLA_ORIGIN"], "Recent servers")
        second, = [r for r in rows if r["TSK_SERVER_NAME"] == "two.example.org"]
        self.assertFalse("TSK_PASSWORD" in second)
        self.assertTrue("master password" in second["TSK_COMMENT"])
        tab, = [r for r in rows if "TSK_REMOTE_PATH" in r]
        self.assertEqual((tab["TSK_REMOTE_PATH"], tab["TSK_LOCAL_PATH"]), ("/www", "C:\\data\\"))

    def test_xml_cannot_open_other_files(self):
        self.case.add("sitemanager.xml", '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>')
        self.assertEqual(len(self.run_module(FileZilla_VLC_Module.FileZillaVlcIngestModule())), 1)

    def test_log(self):
        self.case.add("filezilla.log",
                      "2021-01-02 03:04:05 77 1 Status: Connecting to 1.2.3.4:21...\r\n"
                      "2021-01-02 03:04:06 77 1 Trace: noise\r\n"
                      "2021-01-02 03:04:07 77 1 Befehl: RETR bild.jpg\r\n")
        self.run_module(FileZilla_VLC_Module.FileZillaVlcIngestModule())
        self.assertEqual(sorted((r["EVTK_LOCAL_TIME"], r["TSK_DESCRIPTION"]) for r in self.case.rows("EVTK_FILEZILLA_LOG")),
                         [("2021-01-02 03:04:05", "Connecting to 1.2.3.4:21..."), ("2021-01-02 03:04:07", "RETR bild.jpg")])


class VlcTest(ModuleTest):
    def test_several_files(self):
        text = ('[Other]\nlist=wrong\n[RecentsMRL]\n'
                'list=file:///C:/My%20Films/a.mp4, "file:///D:/b,c.mkv", file:///home/x/%C3%BC.avi, http://example.org/s\n'
                'times=83000, -1, 0, 5\n')
        self.assertEqual(evtk_vlc.read_recent(text), [
            (u"C:\\My Films\\a.mp4", 83000), (u"D:\\b,c.mkv", None), (u"/home/x/\xfc.avi", 0), ("http://example.org/s", 5)])

    def test_empty_list(self):
        self.assertEqual(evtk_vlc.read_recent("[RecentsMRL]\nlist=@Invalid()\ntimes=@Invalid()\n"), [])

    def test_escaped_letters(self):
        self.assertEqual(evtk_vlc.split_list(r'"a\xe4 b\"c", d'), [u'a\xe4 b"c', "d"])

    def test_result(self):
        self.case.add("vlc-qt-interface.ini", "[RecentsMRL]\nlist=file:///C:/a.mp4\ntimes=83000\n")
        self.run_module(FileZilla_VLC_Module.FileZillaVlcIngestModule())
        row, = self.case.rows("EVTK_VLC_RECENT")
        self.assertEqual((row["TSK_PATH"], row["EVTK_PLAY_POSITION"]), ("C:\\a.mp4", "0:01:23"))


if __name__ == "__main__":
    unittest.main()
