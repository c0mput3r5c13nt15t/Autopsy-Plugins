"""Lists what websites and apps stored in Chromium's LevelDB files, also older and deleted values."""
from java.awt import BorderLayout
from javax.swing import JCheckBox
from org.sleuthkit.autopsy.ingest import GenericIngestModuleJobSettings
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestModuleIngestJobSettingsPanel
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import TskData

import evtk_common
import evtk_leveldb
import evtk_module
import evtk_webstorage

MODULE_NAME = "Browser Web Storage (LevelDB)"
KIND = BlackboardAttribute.Type


class WebStorageIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return ("Data that websites and apps stored in Chrome, Edge, Brave, Opera or Electron apps: Local Storage, "
                "Session Storage and IndexedDB, also overwritten and deleted values.")

    def getModuleVersionNumber(self):
        return "1.0"

    def getDefaultIngestJobSettings(self):
        return GenericIngestModuleJobSettings()

    def hasIngestJobSettingsPanel(self):
        return True

    def getIngestJobSettingsPanel(self, settings):
        return WebStorageSettingsPanel(settings)

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return WebStorageIngestModule(ingestOptions)


def wants_others(settings):
    return isinstance(settings, GenericIngestModuleJobSettings) and settings.getSetting("others") == "true"


class WebStorageSettingsPanel(IngestModuleIngestJobSettingsPanel):
    def __init__(self, settings):
        self.others = JCheckBox("Also list all other LevelDB databases, without interpretation", wants_others(settings))
        self.setLayout(BorderLayout())
        self.add(self.others, BorderLayout.NORTH)

    def getSettings(self):
        settings = GenericIngestModuleJobSettings()
        settings.setSetting("others", "true" if self.others.isSelected() else "false")
        return settings


class WebStorageIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "WebStorage"
    copies = False

    def __init__(self, settings=None):
        evtk_module.SourceModule.__init__(self)
        self.settings = settings

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_WEB_STORAGE", "Browser Web Storage")
        self.types = [self.type]
        add = self.results.attribute_type
        self.kind = add("EVTK_STORAGE_KIND", evtk_common.STRING, "Storage")
        self.place = add("EVTK_STORAGE_PLACE", evtk_common.STRING, "Database / Store")
        self.state = add("EVTK_RECORD_STATE", evtk_common.STRING, "State")
        self.number = add("EVTK_RECORD_NUMBER", evtk_common.LONG, "Change Number")
        self.changed = add("EVTK_SITE_CHANGED", evtk_common.DATETIME, "Site Data Last Changed")

    def jobs(self, manager, dataSource):
        self.folders = {}
        for pattern in ("%.ldb", "%.sst", "______.log"):        # _ stands for any character
            for found in manager.findFiles(dataSource, pattern):
                if evtk_leveldb.FILE_NAME.match(found.getName()) and found.getSize():
                    self.folders.setdefault((found.getParent().getId(), found.getParentPath()), []).append(found)
        others = wants_others(self.settings)
        databases = set()
        if others:      # other programs number their logs too, only LevelDB has a manifest
            databases = set(f.getParent().getId() for f in manager.findFiles(dataSource, "MANIFEST-%"))
        jobs = []
        for key in sorted(self.folders):
            if evtk_webstorage.kind_of_folder(key[1]) != evtk_webstorage.OTHER or key[0] in databases:
                # The first file stands for the whole folder.
                jobs.append((self.folders[key][0], self.read_folder))
        return jobs

    def files_beside(self, source):
        return self.folders[(source.getParent().getId(), source.getParentPath())]

    def done_before(self, source):
        return any(evtk_module.SourceModule.done_before(self, f) for f in self.files_beside(source))

    def read_folder(self, source, path):
        records = []
        for found in self.files_beside(source):
            deleted = found.isDirNameFlagSet(TskData.TSK_FS_NAME_FLAG_ENUM.UNALLOC)

            def problem(error, found=found, deleted=deleted):
                if not deleted:     # parts of a deleted file are often overwritten
                    self.problem(found, error)
            reader = evtk_leveldb.read_log if found.getName().lower().endswith(".log") else evtk_leveldb.read_table
            try:
                for record in reader(evtk_common.ContentFile(found), found.getSize(), problem):
                    record.origin = found
                    records.append(record)
            except evtk_leveldb.Damaged as error:
                problem(error)
        kind = evtk_webstorage.kind_of_folder(source.getParentPath())
        for item in evtk_webstorage.read(kind, evtk_leveldb.with_states(records), source.getParentPath()):
            yield self.results.add(item.record.origin, self.type, self.results.attributes([
                (self.kind, kind),
                (KIND.TSK_URL, item.site),
                (self.place, item.store),
                (KIND.TSK_NAME, evtk_webstorage.shorten(item.name)),
                (KIND.TSK_VALUE, evtk_webstorage.shorten(item.value)),
                (self.state, item.record.state),
                (self.number, item.record.sequence),
                (self.changed, item.changed),
            ]))
