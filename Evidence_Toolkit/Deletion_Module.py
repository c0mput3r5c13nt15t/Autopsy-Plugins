"""Lists traces of programs that delete files beyond recovery."""
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_deletion
import evtk_module
import evtk_registry
import evtk_secure_eraser

MODULE_NAME = "Secure Deletion Tools"
KIND = BlackboardAttribute.Type


class DeletionIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists traces of programs for secure deletion, and the files that Secure Eraser reports as deleted."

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
        self.object = self.results.artifact_type("EVTK_DELETED_OBJECT", "Securely Deleted Files")
        self.types = [self.type, self.object]
        add = self.results.attribute_type
        self.trace = add("EVTK_DELETION_TRACE", evtk_common.STRING, "Trace")
        self.installed = add("EVTK_INSTALL_DATE", evtk_common.STRING, "Install Date")
        self.changed = add("EVTK_KEY_CHANGED", evtk_common.DATETIME, "Registry Key Changed")
        self.saved = add("EVTK_FILE_SAVED", evtk_common.DATETIME, "File Last Saved")
        self.outcome = add("EVTK_DELETION_RESULT", evtk_common.STRING, "Result")
        self.action = add("EVTK_DELETION_ACTION", evtk_common.STRING, "Action")
        self.local_time = add("EVTK_LOCAL_TIME", evtk_common.STRING, "Local Time of the Computer")
        self.computer = add("EVTK_COMPUTER", evtk_common.STRING, "Computer")

    def jobs(self, manager, dataSource):
        jobs = [(f, self.read_software) for f in manager.findFiles(dataSource, "SOFTWARE")
                if f.getParentPath().lower().endswith("/system32/config/")]
        jobs += [(f, self.read_user_hive) for f in manager.findFiles(dataSource, "NTUSER.DAT")]
        jobs += [(f, self.read_prefetch) for f in manager.findFiles(dataSource, "%.pf")
                 if evtk_deletion.tool_by_prefetch(f.getName())]
        jobs += [(f, self.read_eraser_tasks) for f in manager.findFiles(dataSource, "Task List.ersy")]
        # Secure Eraser names its reports after the time, and they can be moved.
        # In this search, each _ stands for any one character.
        reports = dict((f.getId(), f) for f in manager.findFiles(dataSource, "____-__-_____-__-__.htm%")
                       if evtk_secure_eraser.FILE_NAME.match(f.getName()))
        for pattern in evtk_deletion.REPORT_TYPES:
            for found in manager.findFiles(dataSource, pattern):
                if self.tool_of_folder(found):
                    reports[found.getId()] = found
        return jobs + [(reports[key], self.read_report) for key in sorted(reports)]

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
        report = None
        if source.getSize() <= evtk_deletion.MAX_REPORT_SIZE:
            with open(path, "rb") as handle:
                report = evtk_secure_eraser.read_report(handle.read())
        if report:
            yield self.add(source, "Secure Eraser", "Deletion report", (KIND.TSK_NAME, source.getName()),
                           (KIND.TSK_VERSION, report.version), (self.saved, source.getMtime() or None))
            for path, action, time in report.deleted:
                yield self.add_object(source, report, "Deleted", path, action, time)
            for kind, description, time in report.failed:
                yield self.add_object(source, report, "Error", description, kind, time)
        elif self.tool_of_folder(source):
            yield self.add(source, self.tool_of_folder(source), "Possible report file, please read",
                           (KIND.TSK_NAME, source.getName()), (self.saved, source.getMtime() or None))

    def add_object(self, source, report, outcome, path, action, time):
        return self.results.add(source, self.object, self.results.attributes([
            (KIND.TSK_PATH, path),
            (self.outcome, outcome),
            (self.action, action),
            (self.local_time, time),
            (KIND.TSK_USER_NAME, report.user),
            (self.computer, report.computer),
            (KIND.TSK_PROG_NAME, "Secure Eraser"),
            (KIND.TSK_COMMENT, report.comment),
        ]))
