"""Finds files hidden in or appended to other files, in the manner of binwalk."""
import re

from java.awt import BorderLayout
from javax.swing import BoxLayout
from javax.swing import JCheckBox
from javax.swing import JLabel
from javax.swing import JPanel
from javax.swing import JTextField
from org.sleuthkit.autopsy.ingest import GenericIngestModuleJobSettings
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestModuleIngestJobSettingsPanel
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_embedded
import evtk_module

MODULE_NAME = "Embedded Files (binwalk style)"
DEFAULTS = {
    "names": "*.jpg *.jpeg *.png *.gif *.bmp *.mp3 *.mp4 *.avi *.wav *.pdf *.bin *.img *.rom *.fw *.dat",
    "megabytes": "256",
    "extract": "true",
}
KIND = BlackboardAttribute.Type


def setting(settings, name):
    value = settings.getSetting(name) if isinstance(settings, GenericIngestModuleJobSettings) else None
    return DEFAULTS[name] if value is None else value


class EmbeddedIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Finds files hidden in or appended to other files, with offset, type and size, and extracts them."

    def getModuleVersionNumber(self):
        return "1.0"

    def getDefaultIngestJobSettings(self):
        return GenericIngestModuleJobSettings()

    def hasIngestJobSettingsPanel(self):
        return True

    def getIngestJobSettingsPanel(self, settings):
        if not isinstance(settings, GenericIngestModuleJobSettings):
            settings = GenericIngestModuleJobSettings()
        return EmbeddedSettingsPanel(settings)

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return EmbeddedIngestModule(ingestOptions)


class EmbeddedSettingsPanel(IngestModuleIngestJobSettingsPanel):
    def __init__(self, settings):
        self.names = JTextField(setting(settings, "names"), 30)
        self.megabytes = JTextField(setting(settings, "megabytes"), 6)
        self.extract = JCheckBox("Add the found files to the case", setting(settings, "extract") == "true")
        rows = JPanel()
        rows.setLayout(BoxLayout(rows, BoxLayout.Y_AXIS))
        for part in (JLabel("Files to scan, separated by spaces (* = any text):"), self.names,
                     JLabel("Skip files larger than (MB):"), self.megabytes, self.extract):
            part.setAlignmentX(0.0)
            rows.add(part)
        self.setLayout(BorderLayout())
        self.add(rows, BorderLayout.NORTH)

    def getSettings(self):
        settings = GenericIngestModuleJobSettings()
        settings.setSetting("names", self.names.getText())
        settings.setSetting("megabytes", self.megabytes.getText())
        settings.setSetting("extract", "true" if self.extract.isSelected() else "false")
        return settings


class EmbeddedIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "Embedded"
    copies = False

    def __init__(self, settings=None):
        evtk_module.SourceModule.__init__(self)
        self.settings = settings

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_EMBEDDED_FILE", "Embedded Files")
        self.types = [self.type]
        add = self.results.attribute_type
        self.offset = add("EVTK_OFFSET", evtk_common.STRING, "Offset")
        self.kind = add("EVTK_EMBEDDED_TYPE", evtk_common.STRING, "Type")
        self.size = add("EVTK_ORIGINAL_SIZE", evtk_common.LONG, "Original Size (Bytes)")
        self.extract = setting(self.settings, "extract") == "true"

    def jobs(self, manager, dataSource):
        text = setting(self.settings, "megabytes").strip()
        if not text.isdigit():
            self.problem(dataSource, "the size limit is not a number, 256 MB is used")
            text = DEFAULTS["megabytes"]
        limit = int(text) * 1024 * 1024
        jobs = {}
        skipped = 0
        for pattern in re.split(r"[\s,;]+", setting(self.settings, "names").strip()):
            if not pattern:
                continue
            for found in manager.findFiles(dataSource, pattern.replace("*", "%")):
                if found.getSize() > limit:
                    skipped += 1
                # Do not search the files that this module extracted itself.
                elif not found.getName().startswith("embedded_0x"):
                    jobs[found.getId()] = (found, self.read)
        if skipped:
            self.problem(dataSource, "%d files are larger than %s MB and were not scanned" % (skipped, text))
        return [jobs[key] for key in sorted(jobs)]

    def read(self, source, path):
        handle = evtk_common.ContentFile(source)
        found = evtk_embedded.scan(handle, handle.size, self.context.isJobCancelled)
        for item in found:
            # A file at offset 0 is the scanned file itself.
            if item.offset:
                yield self.add(source, handle, item.offset, item.kind, item.size, item.note, item.extension)
        rest = evtk_embedded.trailing_data(handle, handle.size, found)
        if rest:
            yield self.add(source, handle, rest[0], "Unknown data after the end of the file", rest[1], None, "bin")

    def add(self, source, handle, offset, kind, size, note, extension):
        path = file_id = None
        if self.extract:
            # Without a known size, everything up to the end is kept.
            extracted = self.results.add_file(
                source, "embedded_0x%X.%s" % (offset, extension),
                handle.parts(offset, size or handle.size - offset))
            path, file_id = extracted.getUniquePath(), extracted.getId()
        return self.results.add(source, self.type, self.results.attributes([
            (self.offset, "%d (0x%X)" % (offset, offset)),
            (self.kind, kind),
            (self.size, size),
            (KIND.TSK_COMMENT, note),
            (KIND.TSK_PATH, path),
            (KIND.TSK_PATH_ID, file_id),
        ]))
