# -*- coding: utf-8 -*-
import io
import struct
import unittest
import zlib

import Event_Log_Module
import evtk_events
import evtk_evtx
from autopsy_case import Context, Progress, TestCase

T0 = 1600000000         # 2020-09-13 12:26:40 UTC
FOLDER = "/Windows/System32/winevt/Logs"
AUDIT, SECURITY = evtk_events.AUDIT, evtk_events.SECURITY


def filetime(seconds):
    return struct.pack("<Q", (seconds + 11644473600) * 10000000)


class Log(object):
    """Writes an event log with one template per kind of event, as Windows does."""

    def __init__(self, channel):
        self.channel = channel
        self.chunks = []
        self.records = 0
        self.start()

    def start(self):
        self.body, self.templates = b"", {}

    def name(self, text):
        """The offset of a name and the name itself, which follows right after."""
        offset = 512 + len(self.body) + len(self.part) + 4
        self.part += struct.pack("<IIHH", offset, 0, 0, len(text)) + text.encode("utf-16-le") + b"\0\0"

    def text(self, text):
        self.part += b"\x05\x01" + struct.pack("<H", len(text)) + text.encode("utf-16-le")

    def element(self, name, attributes=(), content=()):
        self.part += (b"\x41" if attributes else b"\x01") + b"\xff\xff\0\0\0\0"
        self.name(name)
        if attributes:
            self.part += b"\0\0\0\0"
        for key, value in attributes:
            self.part += b"\x06"
            self.name(key)
            self.content(value)
        self.part += b"\x02"
        for item in content:
            self.content(item)
        self.part += b"\x04"

    def content(self, item):
        if isinstance(item, tuple):
            self.element(*item)
        elif isinstance(item, int):     # number of a value
            self.part += b"\x0d" + struct.pack("<HB", item, 1)
        else:
            self.text(item)

    def add(self, provider, number, data=(), seconds=T0, user=None):
        if len(self.body) > 50000:
            self.finish()
        self.records += 1
        key = (provider, number, tuple(name for name, _ in data))
        self.part = b"\0" * 24 + b"\x0f\x01\x01\0" + b"\x0c\x01\0\0\0\0"
        if key in self.templates:
            self.part += struct.pack("<I", self.templates[key])
        else:
            start = 512 + len(self.body) + len(self.part) + 4
            self.templates[key] = start
            self.part += struct.pack("<I", start) + b"\0" * 24
            before = len(self.part)
            self.part += b"\x0f\x01\x01\0"
            self.element("Event", (), [
                ("System", (), [
                    ("Provider", [("Name", provider)]), ("EventID", (), [u"%d" % number]),
                    ("TimeCreated", [("SystemTime", 0)]), ("Channel", (), [self.channel]),
                    ("Computer", (), [u"PC-7"]), ("Security", [("UserID", 1)])]),
                ("EventData", (), [("Data", [("Name", name)], [2 + i]) if name else ("Data", (), [2 + i])
                                   for i, (name, _) in enumerate(data)])])
            self.part += b"\0"
            size = struct.pack("<I", len(self.part) - before)
            self.part = self.part[:before - 4] + size + self.part[before:]
        values = [(17, filetime(seconds)), (19, struct.pack("<BB6s5I", 1, 5, b"\0\0\0\0\0\5", 21, 1, 2, 3, user))
                  if user else (0, b"")]
        for _, value in data:
            values.append((17, filetime(value)) if isinstance(value, int) else (1, value.encode("utf-16-le")))
        self.part += struct.pack("<I", len(values)) + b"".join([struct.pack("<HBB", len(v), k, 0) for k, v in values])
        self.part += b"".join([v for _, v in values])
        length = len(self.part) + 4
        self.body += b"**\0\0" + struct.pack("<IQ", length, self.records) + filetime(seconds) + self.part[24:]
        self.body += struct.pack("<I", length)

    def finish(self):
        head = b"ElfChnk\0" + b"\0" * 40
        head += struct.pack("<II", 512 + len(self.body), zlib.crc32(self.body) & 0xFFFFFFFF)
        self.chunks.append((head.ljust(512, b"\0") + self.body).ljust(65536, b"\0"))
        self.start()

    def data(self):
        self.finish()
        return b"ElfFile\0".ljust(4096, b"\0") + b"".join(self.chunks)


def read(data, wanted=None):
    problems = []
    return list(evtk_evtx.read(io.BytesIO(data), len(data), problems.append, wanted)), problems


def logon(kind, account="anna", number=4624):
    return AUDIT, number, [("TargetUserName", account), ("LogonType", kind), ("IpAddress", "192.0.2.7")]


class ReaderTest(unittest.TestCase):
    def test_events_over_several_parts(self):
        log = Log(SECURITY)
        for i in range(400):
            log.add(AUDIT, 4624, [("TargetUserName", u"Zoë %d" % i), ("", u"free & <text>")], T0 + i, 1001)
        events, problems = read(log.data())
        self.assertEqual((len(events), problems, len(log.chunks) > 1), (400, [], True))
        last = events[-1]
        self.assertEqual((last.record, last.id, last.provider, last.channel, last.computer, last.seconds(), last.user),
                         (400, 4624, AUDIT, SECURITY, "PC-7", T0 + 399, "S-1-5-21-1-2-3-1001"))
        self.assertEqual(last.data(), [("TargetUserName", u"Zoë 399"), ("", "free & <text>")])
        self.assertEqual(u"%s" % last.time, "2020-09-13 12:33:19 UTC")

    def test_damage_is_reported(self):
        log = Log(SECURITY)
        for _ in range(3):
            log.add(*logon("2"))
        good = log.data()
        for position in range(4096 + 512, 4096 + 512 + len(good.rstrip(b"\0")) - 4608, 7):
            broken = good[:position] + struct.pack("B", ord(good[position:position + 1]) ^ 255) + good[position + 1:]
            self.assertTrue(read(broken)[1])
        self.assertTrue(read(good[:5000])[1])
        self.assertRaises(evtk_evtx.Damaged, read, b"something else")


class ExplainTest(unittest.TestCase):
    def explain(self, provider, number, data, extra=()):
        log = Log("X")
        log.add(provider, number, data)
        return evtk_events.explain(read(log.data())[0][0], extra)

    def label(self, *event):
        result = self.explain(*event)
        return result and result[0]

    def test_logons(self):
        self.assertEqual(self.explain(*logon("10")), ("Logon (remote desktop)", "Account: anna; From address: 192.0.2.7"))
        self.assertEqual(self.label(*logon("3", number=4625)), "Failed logon (over the network)")
        for kind, account in (("5", "anna"), ("2", "DWM-1"), ("3", "PC-7$"), ("2", "SYSTEM")):
            self.assertEqual(self.label(*logon(kind, account)), None)

    def test_clock_changes(self):
        for new, expected in ((T0 + 30, None), (T0 - 7325, "Clock set back by 2:02:05 hours"),
                              (T0 + 86400, "Clock set forward by 24:00:00 hours")):
            self.assertEqual(self.label(AUDIT, 4616, [("PreviousTime", T0), ("NewTime", new)]), expected)

    def test_disks_and_usb(self):
        def disk(bus, capacity):
            return self.label(evtk_events.PARTITION, 1006, [("BusType", bus), ("Capacity", capacity)])
        self.assertEqual([disk("7", "1000"), disk("7", "0"), disk("8", "1000")],
                         ["External disk connected", "External disk removed", None])
        for device, expected in (("USBSTOR\\DISK&VEN_X\\1", "USB device started"), ("PCI\\VEN_1", None)):
            self.assertEqual(self.label(evtk_events.PNP, 410, [("DeviceInstanceId", device)]), expected)

    def test_same_number_from_another_program(self):
        self.assertEqual(self.label("Some Program", 4624, [("TargetUserName", "anna")]), None)
        self.assertEqual(self.explain("Some Program", 77, [("a", "b"), ("", "c")], (77,)), ("Event 77", "a: b; c"))


class EventLogModuleTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, extra=""):
        panel = Event_Log_Module.EventLogIngestModuleFactory().getIngestJobSettingsPanel(None)
        panel.extra.setText(extra)
        self.module = Event_Log_Module.EventLogIngestModule(panel.getSettings())
        self.module.startUp(Context())
        self.module.finish = lambda files, total, problems: None
        self.module.process(self.case.source, Progress())
        return sorted(self.case.rows("EVTK_WINDOWS_EVENT"), key=lambda r: (r["source"], r["EVTK_EVENT_RECORD"]))

    def test_findings(self):
        log = Log(SECURITY)
        log.add(*logon("2") + (T0, 1001))
        log.add(*logon("5", "SYSTEM"))
        log.add(evtk_events.LOG, 1102, [("SubjectUserName", "anna")], T0 + 60)
        self.case.add("Security.evtx", log.data(), FOLDER)
        other = Log("Some Program/Operational")
        other.add("Some Program", 77, [("Text", "hello")])
        self.case.add("Program.evtx", other.data(), FOLDER)
        self.case.add("fake.evtx", b"no event log at all")
        rows = self.run_module()
        self.assertEqual([r["EVTK_EVENT"] for r in rows], ["Logon (at the computer)", "Security log was cleared"])
        self.assertEqual((rows[0]["TSK_DATETIME"], rows[0]["TSK_USER_ID"], rows[0]["EVTK_COMPUTER"],
                          rows[0]["EVTK_EVENT_ID"], rows[0]["EVTK_EVENT_SOURCE"], rows[0]["source"]),
                         (T0, "S-1-5-21-1-2-3-1001", "PC-7", 4624, AUDIT, "Security.evtx"))
        self.assertEqual(len(self.module.problems), 1)
        self.assertTrue("fake.evtx" in self.module.problems[0])
        # A second run adds only what is new.
        rows = self.run_module("77, abc")
        self.assertEqual([r["EVTK_EVENT"] for r in rows],
                         ["Event 77", "Logon (at the computer)", "Security log was cleared"])
        self.assertTrue(any("abc" in p for p in self.module.problems))

    def test_events_are_in_the_timeline(self):
        log = Log(SECURITY)
        log.add(evtk_events.LOG, 1102, [("SubjectUserName", "anna")], T0)
        self.case.add("Security.evtx", log.data(), FOLDER)
        self.run_module()
        timeline = self.case.db.getTimelineManager()
        self.assertEqual((timeline.getMinEventTime(), timeline.getMaxEventTime()), (T0, T0))


if __name__ == "__main__":
    unittest.main()
