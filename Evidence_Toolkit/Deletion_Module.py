"""Lists traces of programs that delete files beyond recovery."""
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_deletion
import evtk_module
import evtk_registry

MODULE_NAME = "Secure Deletion Tools"
KIND = BlackboardAttribute.Type


class DeletionIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists traces of installed or used programs for secure deletion, and report files in their folders."

    def getModuleVersionNumber(self):
        return "1.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return DeletionIngestModule()


class DeletionIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "Deletion"

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_DELETION_TOOL", "Secure Deletion Tools")
        self.types = [self.type]
        add = self.results.attribute_type
        self.trace = add("EVTK_DELETION_TRACE", evtk_common.STRING, "Trace")
        self.installed = add("EVTK_INSTALL_DATE", evtk_common.STRING, "Install Date")
        self.changed = add("EVTK_KEY_CHANGED", evtk_common.DATETIME, "Registry Key Changed")
        self.saved = add("EVTK_FILE_SAVED", evtk_common.DATETIME, "File Last Saved")

    def jobs(self, manager, dataSource):
        jobs = [(f, self.read_software) for f in manager.findFiles(dataSource, "SOFTWARE")
                if f.getParentPath().lower().endswith("/system32/config/")]
        jobs += [(f, self.read_user_hive) for f in manager.findFiles(dataSource, "NTUSER.DAT")]
        jobs += [(f, self.read_prefetch) for f in manager.findFiles(dataSource, "%.pf")
                 if evtk_deletion.tool_by_prefetch(f.getName())]
        jobs += [(f, self.read_eraser_tasks) for f in manager.findFiles(dataSource, "Task List.ersy")]
        for pattern in evtk_deletion.REPORT_TYPES:
            for found in manager.findFiles(dataSource, pattern):
                if self.tool_of_folder(found):
                    jobs.append((found, self.read_report))
        return jobs

    @staticmethod
    def tool_of_folder(source):
        for name in source.getParentPath().split("/"):
            tool = evtk_deletion.tool_by_title(name)
            if tool:
                return tool
        return None

    def add(self, source, tool, trace, *more):
        return self.results.add(source, self.type, self.results.attributes(
            [(KIND.TSK_PROG_NAME, tool), (self.trace, trace)] + list(more)))

    def read_software(self, source, path):
        with open(path, "rb") as handle:
            for tool, title, version, date, changed in evtk_deletion.installed(evtk_registry.Hive(handle)):
                yield self.add(source, tool, "Installed program", (KIND.TSK_NAME, title),
                               (KIND.TSK_VERSION, version), (self.installed, date), (self.changed, changed))

    def read_user_hive(self, source, path):
        with open(path, "rb") as handle:
            used = evtk_deletion.sdelete_use(evtk_registry.Hive(handle))
        if used:
            yield self.add(source, "SDelete", "Licence accepted by this user", (self.changed, used))

    def read_prefetch(self, source, path):
        yield self.add(source, evtk_deletion.tool_by_prefetch(source.getName()),
                       "Program was started", (self.saved, source.getMtime() or None))

    def read_eraser_tasks(self, source, path):
        yield self.add(source, "Eraser", "Saved task list", (self.saved, source.getMtime() or None))

    def read_report(self, source, path):
        yield self.add(source, self.tool_of_folder(source), "Possible report file, please read",
                       (KIND.TSK_NAME, source.getName()), (self.saved, source.getMtime() or None))
