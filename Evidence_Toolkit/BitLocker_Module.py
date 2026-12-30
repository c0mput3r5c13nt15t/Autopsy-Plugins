"""Finds BitLocker recovery keys, and traces of key files that are gone.

Windows names key files after the key ID, and the same ID is shown when an
encrypted drive asks for its key. So an ID links a computer to a drive even if
the key file itself no longer exists.
"""
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_bitlocker
import evtk_common
import evtk_module
import evtk_registry

MODULE_NAME = "BitLocker Recovery Keys"
MAX_TEXT_SIZE = 64 * 1024
KIND = BlackboardAttribute.Type


class BitLockerIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Finds BitLocker recovery keys in text files, and recently used key files that may be gone."

    def getModuleVersionNumber(self):
        return "1.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return BitLockerIngestModule()


class BitLockerIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "BitLocker"

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_BITLOCKER_KEY", "BitLocker Recovery Keys")
        self.types = [self.type]
        add = self.results.attribute_type
        self.key_id = add("EVTK_BITLOCKER_KEY_ID", evtk_common.STRING, "Key ID")
        self.key = add("EVTK_BITLOCKER_KEY_VALUE", evtk_common.STRING, "Recovery Key")
        self.trace = add("EVTK_BITLOCKER_TRACE", evtk_common.STRING, "Found As")

    def jobs(self, manager, dataSource):
        # Every small text file, because key files can be renamed.
        texts = [f for f in manager.findFiles(dataSource, "%.txt") if f.getSize() <= MAX_TEXT_SIZE]
        links = [f for f in manager.findFiles(dataSource, "%bitlocker%.lnk")
                 if evtk_bitlocker.id_from_name(f.getName())]
        return ([(f, self.read_text) for f in texts]
                + [(f, self.read_link) for f in links]
                + [(f, self.read_user_hive) for f in manager.findFiles(dataSource, "NTUSER.DAT")])

    def add(self, source, key_id, key, trace, name=None):
        return self.results.add(source, self.type, self.results.attributes([
            (self.key_id, key_id),
            (self.key, key),
            (self.trace, trace),
            (KIND.TSK_NAME, name),
        ]))

    def read_text(self, source, path):
        with open(path, "rb") as handle:
            keys = evtk_bitlocker.find_keys(evtk_bitlocker.decode(handle.read()))
        for key_id, key in keys:
            key_id = key_id or evtk_bitlocker.id_from_name(source.getName())
            yield self.add(source, key_id, key, "Recovery key in a file")

    def read_link(self, source, path):
        yield self.add(source, evtk_bitlocker.id_from_name(source.getName()), None,
                       "Shortcut to a key file", source.getName()[:-4])

    def read_user_hive(self, source, path):
        with open(path, "rb") as handle:
            for key_id, name in evtk_bitlocker.ids_from_recent_docs(evtk_registry.Hive(handle)):
                yield self.add(source, key_id, None, "Recently opened key file", name)
