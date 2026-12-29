"""Lists the thumbnails stored in thumbcache_*.db and Thumbs.db files.

A thumbnail can prove that a picture was present after the original is gone.
Every thumbnail becomes one row under Data Artifacts > Thumbnails, and the
picture itself is added to the case below the database it came from.
"""
import cgi
import hashlib
import os
import re

from java.lang import Exception as JavaException
from java.util.logging import Level
from org.sleuthkit.autopsy.coreutils import Logger
from org.sleuthkit.autopsy.ingest import DataSourceIngestModule
from org.sleuthkit.autopsy.ingest import IngestMessage
from org.sleuthkit.autopsy.ingest import IngestModule
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestServices
from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.datamodel import AbstractFile
from org.sleuthkit.datamodel import BlackboardAttribute

# Autopsy takes this folder off the import path after loading the module, so
# the toolkit's own files have to be imported here and not inside functions.
import evtk_common
import evtk_thumbcache
import evtk_thumbsdb

MODULE_NAME = "Thumbnails (Thumbcache and Thumbs.db)"
KIND = BlackboardAttribute.Type


class ThumbnailIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists the thumbnails in thumbcache_*.db and Thumbs.db files and extracts the pictures."

    def getModuleVersionNumber(self):
        return "2.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return ThumbnailIngestModule()


class ThumbnailIngestModule(DataSourceIngestModule):
    _logger = Logger.getLogger(MODULE_NAME)

    def __init__(self):
        self.context = None
        self.children_of = None

    def startUp(self, context):
        self.context = context

    def process(self, dataSource, progressBar):
        self.results = evtk_common.Results(MODULE_NAME, "Thumbnails", self.context.getJobId())
        self.type = self.results.artifact_type("EVTK_THUMBNAIL", "Thumbnails")
        add = self.results.attribute_type
        self.cache_id = add("EVTK_CACHE_ID", evtk_common.STRING, "Thumbnail ID")
        self.dimensions = add("EVTK_DIMENSIONS", evtk_common.STRING, "Dimensions")
        self.origin = add("EVTK_CACHE_FORMAT", evtk_common.STRING, "Cache Format")

        manager = Case.getCurrentCase().getServices().getFileManager()
        # thumbcache_idx.db is only an index and holds no pictures.
        jobs = [(f, self.read_thumbcache) for f in manager.findFiles(dataSource, "thumbcache_%.db")
                if f.getName().lower() != "thumbcache_idx.db"]
        jobs += [(f, self.read_thumbs_db) for f in manager.findFiles(dataSource, "thumbs.db")]
        progressBar.switchToDeterminate(max(len(jobs), 1))

        total = 0
        problems = []
        for done, (source, reader) in enumerate(jobs):
            if self.context.isJobCancelled():
                return IngestModule.ProcessResult.OK
            progressBar.progress(source.getName(), done)
            if source.getSize() == 0 or self.results.existing(source, self.type):
                continue
            path = None
            found = []
            try:
                path = self.results.copy_to_temp(source)
                for artifact in reader(source, path, problems):
                    found.append(artifact)
            except (Exception, JavaException) as error:
                self.report_problem(problems, source, error)
            finally:
                if path and os.path.exists(path):
                    os.remove(path)
            # Entries read before an error are still evidence, so keep them.
            self.results.post(found)
            total += len(found)

        self.finish(len(jobs), total, problems)
        return IngestModule.ProcessResult.OK

    def read_thumbcache(self, source, path, problems):
        cache = evtk_thumbcache.ThumbcacheFile(path)
        for entry in cache.entries():
            size = None
            if entry.width and entry.height:
                size = "%d x %d" % (entry.width, entry.height)
            yield self.add_thumbnail(source, entry.cache_id, None, None, entry.data, size,
                                     "Thumbcache, " + cache.version_name)
        if cache.damaged_entries:
            self.report_problem(problems, source, "%d damaged entries skipped" % cache.damaged_entries)

    def read_thumbs_db(self, source, path, problems):
        with open(path, "rb") as handle:
            data = handle.read()
        for entry in evtk_thumbsdb.read_thumbs_db(data):
            if entry.data is None:
                self.report_problem(problems, source, "stream %s has no readable picture" % entry.stream)
            if entry.data is not None or entry.name:
                yield self.add_thumbnail(source, entry.stream, entry.name, entry.modified,
                                         entry.data, None, "Thumbs.db")

    def add_thumbnail(self, source, cache_id, name, modified, data, size, origin):
        digest = path = file_id = None
        if data is not None:
            digest = hashlib.md5(data).hexdigest()
            safe = re.sub(r"[^A-Za-z0-9_.{}-]", "_", cache_id)[:100]
            file_name = "%s.%s" % (safe, evtk_thumbcache.image_extension(data))
            picture = self.find_child(source, file_name)
            if picture is None:
                picture = self.results.add_file(source, file_name, data)
            path = picture.getUniquePath()
            file_id = picture.getId()
        return self.results.add(source, self.type, self.results.attributes([
            (KIND.TSK_NAME, name),
            (KIND.TSK_DATETIME_MODIFIED, modified),
            (self.cache_id, cache_id),
            (self.dimensions, size),
            (KIND.TSK_HASH_MD5, digest),
            (KIND.TSK_PATH, path),
            (KIND.TSK_PATH_ID, file_id),
            (self.origin, origin),
        ]))

    def find_child(self, source, name):
        """Autopsy 4.23 can extract the same pictures itself. Do not add them twice."""
        if self.children_of != source.getId():
            # getChildren() also returns the results of a file, not only its files.
            self.children = dict((c.getName(), c) for c in source.getChildren()
                                 if isinstance(c, AbstractFile))
            self.children_of = source.getId()
        return self.children.get(name)

    def report_problem(self, problems, source, error):
        text = "%s: %s" % (source.getUniquePath(), error)
        problems.append(text)
        self._logger.log(Level.WARNING, text)

    def finish(self, files, total, problems):
        kind = IngestMessage.MessageType.WARNING if problems else IngestMessage.MessageType.DATA
        # Autopsy shows the details as HTML.
        details = "%d thumbnails in %d database files." % (total, files)
        if problems:
            details += "<br>Problems:<br>" + "<br>".join([cgi.escape(p) for p in problems])
        IngestServices.getInstance().postMessage(IngestMessage.createMessage(
            kind, MODULE_NAME, "%d thumbnails found" % total
            + (", %d problems" % len(problems) if problems else ""), details))
