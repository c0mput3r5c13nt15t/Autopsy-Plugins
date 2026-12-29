"""Lists FileZilla servers and transfers, and media recently played in VLC."""
import io

from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_filezilla
import evtk_module
import evtk_vlc

MODULE_NAME = "FileZilla and VLC"
KIND = BlackboardAttribute.Type


class FileZillaVlcIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists FileZilla servers, folders and logged transfers, and media recently played in VLC."

    def getModuleVersionNumber(self):
        return "1.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return FileZillaVlcIngestModule()


class FileZillaVlcIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "FileZilla_VLC"

    def prepare(self):
        kind = self.results.artifact_type
        self.server = kind("EVTK_FILEZILLA_SERVER", "FileZilla Servers")
        self.event = kind("EVTK_FILEZILLA_LOG", "FileZilla Log")
        self.media = kind("EVTK_VLC_RECENT", "VLC Recent Media")
        self.types = [self.server, self.event, self.media]
        add = self.results.attribute_type
        self.port = add("EVTK_PORT", evtk_common.STRING, "Port")
        self.origin = add("EVTK_FILEZILLA_ORIGIN", evtk_common.STRING, "Listed In")
        self.saved = add("EVTK_FILE_SAVED", evtk_common.DATETIME, "File Last Saved")
        self.local_time = add("EVTK_LOCAL_TIME", evtk_common.STRING, "Local Time of the Computer")
        self.position = add("EVTK_PLAY_POSITION", evtk_common.STRING, "Saved Play Position")

    def jobs(self, manager, dataSource):
        jobs = []
        for name, reader in (("recentservers.xml", self.read_servers),
                             ("sitemanager.xml", self.read_servers),
                             ("filezilla.xml", self.read_servers),
                             ("filezilla.log", self.read_log),
                             ("vlc-qt-interface.ini", self.read_vlc),
                             ("vlc-qt-interface.conf", self.read_vlc)):
            jobs += [(f, reader) for f in manager.findFiles(dataSource, name)]
        return jobs

    def read_servers(self, source, path):
        with open(path, "rb") as handle:
            servers = evtk_filezilla.read_servers(handle.read())
        for server in servers:
            yield self.results.add(source, self.server, self.results.attributes([
                (KIND.TSK_SERVER_NAME, server.host),
                (self.port, server.port),
                (KIND.TSK_USER_NAME, server.user),
                (KIND.TSK_PASSWORD, server.password),
                (KIND.TSK_NAME, server.name),
                (KIND.TSK_REMOTE_PATH, server.remote),
                (KIND.TSK_LOCAL_PATH, server.local),
                (self.origin, server.origin),
                (self.saved, source.getMtime() or None),
                (KIND.TSK_COMMENT, server.note),
            ]))

    def read_log(self, source, path):
        with io.open(path, encoding="utf-8", errors="replace") as handle:
            for time, event in evtk_filezilla.read_log(handle):
                yield self.results.add(source, self.event, self.results.attributes([
                    (self.local_time, time),
                    (KIND.TSK_DESCRIPTION, event),
                ]))

    def read_vlc(self, source, path):
        with io.open(path, encoding="utf-8", errors="replace") as handle:
            media = evtk_vlc.read_recent(handle.read())
        for location, position in media:
            yield self.results.add(source, self.media, self.results.attributes([
                (KIND.TSK_PATH, location),
                (self.position, evtk_vlc.readable_time(position) if position else None),
                (self.saved, source.getMtime() or None),
            ]))
