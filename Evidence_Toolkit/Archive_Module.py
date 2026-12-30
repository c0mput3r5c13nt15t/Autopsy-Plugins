"""Lists the files inside password-protected ZIP and 7z archives."""
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_archives
import evtk_common
import evtk_module

MODULE_NAME = "Password-Protected Archives"
KIND = BlackboardAttribute.Type


class ArchiveIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists names, sizes and CRC32 checksums inside encrypted ZIP and 7z archives, without the password."

    def getModuleVersionNumber(self):
        return "1.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return ArchiveIngestModule()


class ArchiveIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "Archives"
    copies = False      # archives can be very large

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_ARCHIVE_ENTRY", "Protected Archive Contents")
        self.types = [self.type]
        add = self.results.attribute_type
        self.crc = add("EVTK_CRC32", evtk_common.STRING, "CRC32")
        self.size = add("EVTK_ORIGINAL_SIZE", evtk_common.LONG, "Original Size (Bytes)")
        self.local_time = add("EVTK_LOCAL_TIME", evtk_common.STRING, "Local Time of the Computer")
        self.encrypted = add("EVTK_ENCRYPTED", evtk_common.STRING, "Encrypted")

    def jobs(self, manager, dataSource):
        jobs = {}
        for reader, pattern, mime in ((self.read_zip, "%.zip", "application/zip"),
                                      (self.read_7z, "%.7z", "application/x-7z-compressed")):
            # The type finds renamed archives, if File Type Identification ran before.
            for found in (list(manager.findFiles(dataSource, pattern))
                          + list(manager.findFilesByMimeType(dataSource, [mime]))):
                jobs[found.getId()] = (found, reader)
        return [jobs[key] for key in sorted(jobs)]

    def read_zip(self, source, path):
        return self.report(source, evtk_archives.read_zip)

    def read_7z(self, source, path):
        return self.report(source, evtk_archives.read_7z)

    def report(self, source, reader):
        try:
            entries = reader(evtk_common.ContentFile(source))
        except evtk_archives.HiddenNames:
            yield self.results.add(source, self.type, self.results.attributes([
                (self.encrypted, "Yes"),
                (KIND.TSK_COMMENT, "The list of files is encrypted as well."),
            ]))
            return
        if not any(entry.encrypted for entry in entries):
            return
        for entry in entries:
            yield self.results.add(source, self.type, self.results.attributes([
                (KIND.TSK_NAME, entry.name),
                (self.size, entry.size),
                (self.crc, None if entry.crc is None else "%08x" % entry.crc),
                (KIND.TSK_DATETIME_MODIFIED, entry.modified),
                (self.local_time, entry.local_time),
                (self.encrypted, "Yes" if entry.encrypted else "No"),
            ]))
