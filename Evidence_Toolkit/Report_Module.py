# -*- coding: utf-8 -*-
"""Writes a draft of a German expert report (Gutachten) from the tags and results of a case."""
from __future__ import unicode_literals

import io
import os
import re

from java.awt import GridLayout
from java.lang import Exception as JavaException
from java.text import SimpleDateFormat
from java.util import Date
from java.util import TimeZone
from java.util.logging import Level
from javax.swing import JComboBox
from javax.swing import JLabel
from javax.swing import JPanel
from javax.swing import JTextField
from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.coreutils import Logger
from org.sleuthkit.autopsy.coreutils import Version
from org.sleuthkit.autopsy.report import GeneralReportModuleAdapter
from org.sleuthkit.autopsy.report import ReportProgressPanel
from org.sleuthkit.datamodel import AbstractFile
from org.sleuthkit.datamodel import Image

import evtk_gutachten
import evtk_latex

NAME = "Gutachten (LaTeX draft)"
FILE_NAME = "Gutachten.tex"
STATUS = ReportProgressPanel.ReportStatus
# In the table tsk_files: disk (0), carved (1), extracted (2), local (3) and layout files (9).
DERIVED = 2
RECOVERED = "(type IN (1, 9) OR (type = 0 AND dir_flags = 2))"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
TIMES = ["TSK_DATETIME_ACCESSED", "TSK_DATETIME_SENT", "TSK_DATETIME_RCVD", "TSK_DATETIME_CREATED", "TSK_DATETIME",
         "TSK_DATETIME_START", "TSK_DATETIME_MODIFIED"]
TEXTS = ["TSK_URL", "TSK_TEXT", "TSK_EMAIL_FROM", "TSK_EMAIL_TO", "TSK_SUBJECT", "TSK_TITLE", "TSK_NAME",
         "TSK_PROG_NAME", "TSK_PATH", "TSK_DEVICE_MAKE", "TSK_DEVICE_MODEL", "TSK_USER_NAME", "TSK_VALUE"]


class Cancelled(Exception):
    pass


class GutachtenReportModule(GeneralReportModuleAdapter):
    moduleName = NAME

    def __init__(self):
        self.fields = {}
        self.zones = None

    def getName(self):
        return self.moduleName

    def getDescription(self):
        return ("Draft of a German expert report for LaTeX: one section per data source with your tagged files and "
                "results, matching files and a timeline. Text to complete by hand is red.")

    def getRelativeFilePath(self):
        return FILE_NAME

    def getConfigurationPanel(self):
        case = Case.getCurrentCase()
        panel = JPanel(GridLayout(0, 2, 6, 6))
        self.fields = {}
        for name, label, value in (("reference", "Aktenzeichen:", case.getNumber()),
                                   ("order", "Auftragsnummer:", ""),
                                   ("client", "Auftraggeber:", ""),
                                   ("expert", "Sachverständige Person:", case.getExaminer()),
                                   ("contact", "Kontakt in der Fußzeile:", case.getExaminerEmail())):
            self.fields[name] = JTextField(value or "", 24)
            panel.add(JLabel(label))
            panel.add(self.fields[name])
        self.zones = JComboBox(sorted(TimeZone.getAvailableIDs()))
        self.zones.setSelectedItem(TimeZone.getDefault().getID())
        panel.add(JLabel("Zeitzone aller Uhrzeiten:"))
        panel.add(self.zones)
        outer = JPanel()
        outer.add(panel)
        return outer

    def generateReport(self, settings, progress):
        # Autopsy passes a settings object, older versions the folder itself.
        folder = settings if hasattr(settings, "lower") else settings.getReportDirectoryPath()
        progress.setIndeterminate(True)
        progress.start()
        try:
            report = Collector(Case.getCurrentCase(), self.zone(), progress).collect()
            for name in self.fields:
                setattr(report, name, self.fields[name].getText().strip())
            path = os.path.join(folder, FILE_NAME)
            with io.open(path, "w", encoding="utf-8") as handle:
                handle.write(evtk_gutachten.build(report))
            Case.getCurrentCase().addReport(path, self.moduleName, "Gutachten")
            progress.complete(STATUS.COMPLETE)
        except Cancelled:
            pass    # Autopsy already shows it
        except (Exception, JavaException) as error:
            Logger.getLogger(self.moduleName).log(Level.SEVERE, "Report failed: %s" % error)
            progress.complete(STATUS.ERROR, "%s" % error)

    def zone(self):
        return self.zones.getSelectedItem() if self.zones else TimeZone.getDefault().getID()


class Collector(object):
    """Reads everything the report needs from the case database."""

    def __init__(self, case, zone, progress):
        self.db = case.getSleuthkitCase()
        self.zone = zone
        self.progress = progress
        self.format = SimpleDateFormat("yyyy-MM-dd HH:mm:ss")
        self.format.setTimeZone(TimeZone.getTimeZone(zone))
        self.report = evtk_gutachten.Report()
        self.exhibits = {}      # data source ID -> exhibit
        self.prefixes = {}      # data source ID -> start of all paths in it
        self.entries = {}       # (CRC32, size) -> places

    def step(self, label):
        if self.progress.getStatus() == STATUS.CANCELED:
            raise Cancelled()
        self.progress.updateStatusLabel(label)

    def time(self, seconds):
        return self.format.format(Date(seconds * 1000)) if seconds and seconds > 0 else None

    def path(self, content):
        """Path without the image name, and with P3: for partition 3."""
        path = content.getUniquePath()
        prefix = self.prefixes.get(content.getDataSource().getId(), "")
        if prefix and path.startswith(prefix):
            path = path[len(prefix):]
        return re.sub(r"^/vol_vol(\d+)", r"P\1:", path) or "/"

    def collect(self):
        report = self.report
        report.zone = self.zone
        report.version = Version.getVersion()
        today = SimpleDateFormat("dd.MM.yyyy")
        today.setTimeZone(TimeZone.getTimeZone(self.zone))
        report.today = today.format(Date())
        sources = sorted(self.db.getDataSources(), key=lambda s: s.getId())
        for index, source in enumerate(sources):
            exhibit = evtk_gutachten.Exhibit(index + 1, source.getName())
            self.exhibits[source.getId()] = exhibit
            self.prefixes[source.getId()] = source.getUniquePath()
            report.exhibits.append(exhibit)
        self.read_tags()
        for source in sources:
            exhibit = self.exhibits[source.getId()]
            self.step("Asservat %d" % exhibit.number)
            self.read_source(source, exhibit)
            self.read_findings(source, exhibit)
        self.find_matches()
        return report

    # Tags

    def read_tags(self):
        self.step("Tags")
        files, results = {}, {}
        for tag in self.db.getAllContentTags():
            content = tag.getContent()
            if isinstance(content, AbstractFile) and not content.isDir():
                files.setdefault(content.getId(), (content, set()))[1].add(tag.getName().getDisplayName())
        for tag in self.db.getAllBlackboardArtifactTags():
            result = tag.getArtifact()
            results.setdefault(result.getArtifactID(), (result, set()))[1].add(tag.getName().getDisplayName())
        for key in sorted(files):
            self.add_file(files[key][0], sorted(files[key][1]))
        for key in sorted(results):
            self.add_result(results[key][0], sorted(results[key][1]))

    def add_file(self, content, tags):
        exhibit = self.exhibits[content.getDataSource().getId()]
        media = (content.getMIMEType() or "").split("/")[0]
        recovered = self.db.countFilesWhere("obj_id = %d AND %s" % (content.getId(), RECOVERED)) > 0
        found = evtk_gutachten.TaggedFile(
            tags, self.path(content), content.getSize(), content.getMd5Hash() or None,
            media if media in ("image", "video", "audio") else None, recovered, self.time(content.getCrtime()))
        exhibit.files.append(found)
        if found.created:
            self.event(found.created, exhibit, "Datei angelegt: " + evtk_latex.code(found.path))

    def add_result(self, result, tags):
        exhibit = self.exhibits[result.getDataSource().getId()]
        values = self.values(result)
        time = None
        for name in TIMES:
            time = time or self.time(values.get(name))
        parts = []
        for name in TEXTS:
            if values.get(name) and values[name] not in parts:
                parts.append(values[name])
        kind = result.getType().getDisplayName()
        source = self.path(result.getParent())
        description = " | ".join(parts) or source
        exhibit.results.append(evtk_gutachten.TaggedResult(tags, kind, description, time, source))
        if time:
            self.event(time, exhibit, evtk_latex.text(kind + ": ") + evtk_latex.code(description))

    def event(self, time, exhibit, description, local=False):
        if time:
            self.report.events.append(evtk_gutachten.Event(time, exhibit.number, description, local))

    @staticmethod
    def values(result):
        values = {}
        for attribute in result.getAttributes():
            number = str(attribute.getValueType()).upper() in ("DATETIME", "LONG", "INTEGER")
            if number:
                value = attribute.getValueLong() or attribute.getValueInt()
            else:
                value = attribute.getDisplayString()
            values.setdefault(attribute.getAttributeType().getTypeName(), value)
        return values

    # Data sources

    def read_source(self, source, exhibit):
        exhibit.size = source.getSize()
        if isinstance(source, Image):
            for method, value in (("MD5", source.getMd5()), ("SHA-1", source.getSha1()), ("SHA-256", source.getSha256())):
                if value:
                    exhibit.checksums.append((method, value))
            # Image.getVolumes() misses the volumes below a partition table.
            for volume in [v for system in source.getVolumeSystems() for v in system.getVolumes()]:
                if volume.getFlags() == 1:      # leaves out gaps and tables
                    kinds = [f.getFsType().getDisplayName() for f in volume.getFileSystems()]
                    exhibit.volumes.append((volume.getAddr(), volume.getLength() * source.getSsize(), ", ".join(kinds)))
        for values, _ in self.found(source, "TSK_OS_INFO"):
            name = values.get("TSK_PROG_NAME")
            if name and name not in exhibit.systems:
                exhibit.systems.append(name)
        for account in self.db.getOsAccountManager().getOsAccountsByDataSourceObjId(source.getId()):
            address = account.getAddr().orElse(None) or ""
            name = account.getLoginName().orElse(None) or account.getFullName().orElse(None)
            # Windows gives people S-1-5-21 or S-1-12-1, and system services other numbers.
            if name and (not address.startswith("S-1-") or address.startswith(("S-1-5-21-", "S-1-12-1-"))):
                exhibit.accounts.append(name + (" (%s)" % address if address else ""))
        base = "data_source_obj_id = %d AND meta_type = 1 AND size > 0 AND type IN (0, 1, 2, 3, 9)" % source.getId()
        exhibit.untyped = self.db.countFilesWhere(base + " AND mime_type IS NULL")
        for kind in ("image", "video", "audio"):
            files = base + " AND mime_type LIKE '%s/%%'" % kind
            derived = self.db.countFilesWhere(files + " AND type = %d" % DERIVED)
            recovered = self.db.countFilesWhere(files + " AND " + RECOVERED)
            total = self.db.countFilesWhere(files)
            exhibit.counts[kind] = evtk_gutachten.Count(total - derived - recovered, recovered, derived)

    def found(self, source, type_name):
        """(values, file) of all results of a type in a data source."""
        kind = self.db.getArtifactType(type_name)
        if kind is None:
            return []
        artifacts = self.db.getBlackboard().getArtifacts(kind.getTypeID(), source.getId())
        return [(self.values(a), a.getParent()) for a in sorted(artifacts, key=lambda a: a.getArtifactID())]

    def read_findings(self, source, exhibit):
        for name, type_name, reader in (
                ("usb", "EVTK_USB_DEVICE", self.usb), ("usb", "TSK_DEVICE_ATTACHED", self.attached),
                ("bitlocker", "EVTK_BITLOCKER_KEY", self.bitlocker), ("servers", "EVTK_FILEZILLA_SERVER", self.server),
                ("vlc", "EVTK_VLC_RECENT", self.media), ("archives", "EVTK_ARCHIVE_ENTRY", self.archive),
                ("tools", "EVTK_DELETION_TOOL", self.tool), ("deleted", "EVTK_DELETED_OBJECT", self.deleted),
                ("embedded", "EVTK_EMBEDDED_FILE", self.embedded)):
            if name in exhibit.findings:
                continue        # Autopsy's own USB list only stands in for the toolkit's
            rows = []
            for values, parent in self.found(source, type_name):
                row = reader(exhibit, values, parent)
                if row not in rows:
                    rows.append(row)
            if rows:
                exhibit.findings[name] = rows
                exhibit.sections[name] = self.db.getArtifactType(type_name).getDisplayName()
        self.read_log(source, exhibit)

    def usb(self, exhibit, values, parent):
        name = " ".join(values[k] for k in ("TSK_DEVICE_MAKE", "TSK_DEVICE_MODEL") if values.get(k))
        first, last = self.time(values.get("EVTK_FIRST_CONNECTED")), self.time(values.get("EVTK_LAST_CONNECTED"))
        shown = evtk_latex.text("Datenträger „%s“ " % name)
        self.event(first, exhibit, shown + "wird erstmals angesteckt")
        if last != first:
            self.event(last, exhibit, shown + "wird zuletzt angesteckt")
        return [name, values.get("EVTK_SERIAL"), values.get("EVTK_VOLUME_LABEL"), first, last]

    def attached(self, exhibit, values, parent):
        name = " ".join(values[k] for k in ("TSK_DEVICE_MAKE", "TSK_DEVICE_MODEL") if values.get(k))
        # Autopsy does not say whether this was the first or the last time.
        self.event(self.time(values.get("TSK_DATETIME")), exhibit,
                   evtk_latex.text("Datenträger „%s“ wird angesteckt (laut Autopsy)" % name))
        return [name, values.get("TSK_DEVICE_ID"), None, None, None]

    def bitlocker(self, exhibit, values, parent):
        return [values.get("EVTK_BITLOCKER_KEY_ID"), values.get("EVTK_BITLOCKER_KEY_VALUE"),
                values.get("EVTK_BITLOCKER_TRACE"), self.path(parent)]

    def server(self, exhibit, values, parent):
        host = values.get("TSK_SERVER_NAME") or ""
        if values.get("EVTK_PORT"):
            host += ":" + values["EVTK_PORT"]
        folders = [values[k] for k in ("TSK_REMOTE_PATH", "TSK_LOCAL_PATH") if values.get(k)]
        return [host, values.get("TSK_USER_NAME"), values.get("TSK_PASSWORD"), " / ".join(folders),
                self.time(values.get("EVTK_FILE_SAVED"))]

    def media(self, exhibit, values, parent):
        return [values.get("TSK_PATH"), values.get("EVTK_PLAY_POSITION"), self.time(values.get("EVTK_FILE_SAVED"))]

    def archive(self, exhibit, values, parent):
        name, size, crc = values.get("TSK_NAME"), values.get("EVTK_ORIGINAL_SIZE"), values.get("EVTK_CRC32")
        path = self.path(parent)
        if size and crc:
            places = self.entries.setdefault((crc, size), [])
            if (exhibit.number, path, name) not in places:
                places.append((exhibit.number, path, name))
        return [path, name or "Dateiliste ist verschlüsselt", evtk_gutachten.number(size), crc]

    def tool(self, exhibit, values, parent):
        return [values.get("TSK_PROG_NAME"), values.get("EVTK_DELETION_TRACE"), self.path(parent)]

    def deleted(self, exhibit, values, parent):
        time, path = values.get("EVTK_LOCAL_TIME"), values.get("TSK_PATH")
        outcome, tool = values.get("EVTK_DELETION_RESULT"), values.get("TSK_PROG_NAME") or ""
        if outcome == "Deleted" and time and re.match(r"\d{4}-\d\d-\d\d ", time):
            self.event(time, exhibit, evtk_latex.text("Löschung mit „%s“: " % tool) + evtk_latex.code(path or "?"), True)
        return [time, path, outcome, tool]

    def embedded(self, exhibit, values, parent):
        return [self.path(parent), values.get("EVTK_OFFSET"), values.get("EVTK_EMBEDDED_TYPE"),
                evtk_gutachten.number(values.get("EVTK_ORIGINAL_SIZE"))]

    def read_log(self, source, exhibit):
        """A log can hold thousands of lines, so the timeline gets one entry a day."""
        days = {}
        for values, _ in self.found(source, "EVTK_FILEZILLA_LOG"):
            time = values.get("EVTK_LOCAL_TIME")
            if time and re.match(r"\d{4}-\d\d-\d\d ", time):
                days.setdefault(time[:10], []).append(time)
        for times in days.values():
            self.event(min(times), exhibit, "FileZilla: %d protokollierte Ereignisse bis %s Uhr" % (
                len(times), max(times)[11:]), True)

    # Comparisons

    def find_matches(self):
        self.step("Hashwerte")
        sums = sorted(set(f.md5.lower() for e in self.report.exhibits for f in e.files if f.md5))
        for md5 in sums:
            if md5 == EMPTY_MD5 or not re.match("[0-9a-f]{32}$", md5):
                continue
            places = sorted(set((self.exhibits[f.getDataSource().getId()].number, self.path(f))
                                for f in self.db.findAllFilesWhere("md5 = '%s'" % md5)))
            if len(set(exhibit for exhibit, _ in places)) > 1:
                self.report.same_files.append((md5, places))
        for crc, size in sorted(self.entries):
            places = self.entries[(crc, size)]
            if len(set(place[:2] for place in places)) > 1:
                self.report.same_entries.append((crc, size, places))
