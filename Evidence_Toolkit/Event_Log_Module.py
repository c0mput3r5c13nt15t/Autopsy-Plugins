"""Lists the Windows events that matter in an investigation, with their meaning."""
import re

from java.awt import BorderLayout
from javax.swing import BoxLayout
from javax.swing import JLabel
from javax.swing import JPanel
from javax.swing import JTextField
from org.sleuthkit.autopsy.ingest import GenericIngestModuleJobSettings
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestModuleIngestJobSettingsPanel
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_events
import evtk_evtx
import evtk_module

MODULE_NAME = "Windows Event Logs"
KIND = BlackboardAttribute.Type


class EventLogIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return ("Logons, external disks, cleared logs, clock changes, new accounts and services, networks, malware and "
                "more from Windows event logs (.evtx), with an explanation.")

    def getModuleVersionNumber(self):
        return "1.0"

    def getDefaultIngestJobSettings(self):
        return GenericIngestModuleJobSettings()

    def hasIngestJobSettingsPanel(self):
        return True

    def getIngestJobSettingsPanel(self, settings):
        return EventLogSettingsPanel(settings)

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return EventLogIngestModule(ingestOptions)


def extra_numbers(settings):
    value = settings.getSetting("extra") if isinstance(settings, GenericIngestModuleJobSettings) else None
    return value or ""


class EventLogSettingsPanel(IngestModuleIngestJobSettingsPanel):
    def __init__(self, settings):
        self.extra = JTextField(extra_numbers(settings), 30)
        rows = JPanel()
        rows.setLayout(BoxLayout(rows, BoxLayout.Y_AXIS))
        for part in (JLabel("More event IDs to list, separated by spaces (searches all logs, slower):"), self.extra):
            part.setAlignmentX(0.0)
            rows.add(part)
        self.setLayout(BorderLayout())
        self.add(rows, BorderLayout.NORTH)

    def getSettings(self):
        settings = GenericIngestModuleJobSettings()
        settings.setSetting("extra", self.extra.getText())
        return settings


class EventLogIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "EventLogs"
    copies = False

    def __init__(self, settings=None):
        evtk_module.SourceModule.__init__(self)
        self.settings = settings

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_WINDOWS_EVENT", "Windows Events")
        self.types = [self.type]
        add = self.results.attribute_type
        self.event = add("EVTK_EVENT", evtk_common.STRING, "Event")
        self.details = add("EVTK_EVENT_DETAILS", evtk_common.STRING, "Details")
        self.number = add("EVTK_EVENT_ID", evtk_common.LONG, "Event ID")
        self.source = add("EVTK_EVENT_SOURCE", evtk_common.STRING, "Event Source")
        self.record = add("EVTK_EVENT_RECORD", evtk_common.LONG, "Event Record Number")
        self.computer = add("EVTK_COMPUTER", evtk_common.STRING, "Computer")

    def jobs(self, manager, dataSource):
        words = [w for w in re.split(r"[\s,;]+", extra_numbers(self.settings)) if w]
        self.extra = set(int(w) for w in words if w.isdigit())
        for word in words:
            if not word.isdigit():
                self.problem(dataSource, "\"%s\" is not an event ID and was left out" % word)
        return [(f, self.read) for f in manager.findFiles(dataSource, "%.evtx")]

    def done_before(self, source):
        return False        # a later run may ask for more events, so read() skips the known ones

    def read(self, source, path):
        handle = evtk_common.ContentFile(source)
        size = source.getSize()
        name = evtk_events.log_name(handle, size)
        if name is not None and name not in evtk_events.LOGS and not self.extra:
            return
        known = set(a.getAttribute(self.record).getValueLong() for a in self.results.existing(source, self.type))
        wanted = evtk_events.NUMBERS | self.extra
        for event in evtk_evtx.read(handle, size, lambda text: self.problem(source, text), wanted):
            if self.context.isJobCancelled():
                return
            meaning = None if event.record in known else evtk_events.explain(event, self.extra)
            if meaning:
                yield self.results.add(source, self.type, self.results.attributes([
                    (KIND.TSK_DATETIME, event.seconds()),
                    (self.event, meaning[0]),
                    (self.details, meaning[1]),
                    (KIND.TSK_USER_ID, event.user),
                    (self.computer, event.computer),
                    (self.number, event.id),
                    (self.source, event.provider),
                    (self.record, event.record),
                ]))
