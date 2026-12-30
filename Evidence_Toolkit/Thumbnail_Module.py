"""Lists the thumbnails stored in thumbcache_*.db and Thumbs.db files.

A thumbnail can prove that a picture was present after the original is gone.
Every thumbnail becomes one row under Data Artifacts > Thumbnails, and the
picture itself is added to the case below the database it came from.
"""
import hashlib
import re

from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import AbstractFile
from org.sleuthkit.datamodel import BlackboardAttribute

# Autopsy takes this folder off the import path after loading the module, so
# the toolkit's own files have to be imported here and not inside functions.
import evtk_common
import evtk_module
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


class ThumbnailIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "Thumbnails"

    def prepare(self):
        self.children_of = None
        self.type = self.results.artifact_type("EVTK_THUMBNAIL", "Thumbnails")
        self.types = [self.type]
        add = self.results.attribute_type
        self.cache_id = add("EVTK_CACHE_ID", evtk_common.STRING, "Thumbnail ID")
        self.dimensions = add("EVTK_DIMENSIONS", evtk_common.STRING, "Dimensions")
        self.origin = add("EVTK_CACHE_FORMAT", evtk_common.STRING, "Cache Format")

    def jobs(self, manager, dataSource):
        # thumbcache_idx.db is only an index and holds no pictures.
        jobs = [(f, self.read_thumbcache) for f in manager.findFiles(dataSource, "thumbcache_%.db")
                if f.getName().lower() != "thumbcache_idx.db"]
        return jobs + [(f, self.read_thumbs_db) for f in manager.findFiles(dataSource, "thumbs.db")]

    def read_thumbcache(self, source, path):
        cache = evtk_thumbcache.ThumbcacheFile(path)
        for entry in cache.entries():
            size = None
            if entry.width and entry.height:
                size = "%d x %d" % (entry.width, entry.height)
            yield self.add_thumbnail(source, entry.cache_id, None, None, entry.data, size,
                                     "Thumbcache, " + cache.version_name)
        if cache.damaged_entries:
            self.problem(source, "%d damaged entries skipped" % cache.damaged_entries)

    def read_thumbs_db(self, source, path):
        with open(path, "rb") as handle:
            data = handle.read()
        for entry in evtk_thumbsdb.read_thumbs_db(data):
            if entry.data is None:
                self.problem(source, "stream %s has no readable picture" % entry.stream)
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
