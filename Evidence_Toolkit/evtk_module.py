"""The part all toolkit modules share: go through files, collect, report."""
import cgi
import os

from java.lang import Exception as JavaException
from java.util.logging import Level
from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.coreutils import Logger
from org.sleuthkit.autopsy.ingest import DataSourceIngestModule
from org.sleuthkit.autopsy.ingest import IngestMessage
from org.sleuthkit.autopsy.ingest import IngestModule
from org.sleuthkit.autopsy.ingest import IngestServices
from org.sleuthkit.autopsy.ingest import ModuleContentEvent

import evtk_common


class SourceModule(DataSourceIngestModule):
    """Subclasses set name and folder, and implement prepare() and jobs().

    prepare() creates the result types and stores them in self.types.
    jobs() returns (file, reader) pairs. A reader gets the file and the path of
    a temporary copy, and yields the results it created. With copies = False
    there is no copy and the path is None.
    """
    copies = True
    name = None
    folder = None

    def __init__(self):
        self.context = None

    def startUp(self, context):
        self.context = context

    def process(self, dataSource, progressBar):
        self.results = evtk_common.Results(self.name, self.folder, self.context.getJobId())
        self.problems = []
        self.types = []
        self.prepare()
        manager = Case.getCurrentCase().getServices().getFileManager()
        jobs = self.jobs(manager, dataSource)
        progressBar.switchToDeterminate(max(len(jobs), 1))
        total = 0
        for done, (source, reader) in enumerate(jobs):
            if self.context.isJobCancelled():
                return IngestModule.ProcessResult.OK
            progressBar.progress(source.getName(), done)
            if source.getSize() == 0 or self.done_before(source):
                continue
            path = None
            found = []
            try:
                if self.copies:
                    path = self.results.copy_to_temp(source)
                for artifact in reader(source, path):
                    found.append(artifact)
            except (Exception, JavaException) as error:
                self.problem(source, error)
            finally:
                if path and os.path.exists(path):
                    os.remove(path)
            # Results read before an error are still evidence, so keep them.
            self.results.post(found)
            total += len(found)
            self.announce(self.results.new_files)
            self.results.new_files = []
        self.finish(len(jobs), total, self.problems)
        return IngestModule.ProcessResult.OK

    def announce(self, files):
        """Shows new files in the tree and lets the other modules analyse them."""
        for new in files:
            IngestServices.getInstance().fireModuleContentEvent(ModuleContentEvent(new))
        if files:
            self.context.addFilesToJob(files)

    def done_before(self, source):
        return any(self.results.existing(source, kind) for kind in self.types)

    def problem(self, source, error):
        text = u"%s: %s" % (source.getUniquePath(), error)
        self.problems.append(text)
        Logger.getLogger(self.name).log(Level.WARNING, text)

    def finish(self, files, total, problems):
        kind = IngestMessage.MessageType.WARNING if problems else IngestMessage.MessageType.DATA
        subject = "%d results" % total
        # Autopsy shows the details as HTML.
        details = u"%d results from %d files." % (total, files)
        if problems:
            subject += ", %d problems" % len(problems)
            details += u"<br>Problems:<br>" + u"<br>".join([cgi.escape(p) for p in problems])
        IngestServices.getInstance().postMessage(
            IngestMessage.createMessage(kind, self.name, subject, details))
