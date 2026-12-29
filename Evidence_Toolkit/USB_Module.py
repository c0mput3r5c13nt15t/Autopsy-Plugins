"""Lists USB storage devices with serial number, volume label and times."""
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.datamodel import BlackboardAttribute

import evtk_common
import evtk_module
import evtk_registry
import evtk_usb

MODULE_NAME = "USB Storage Devices"
KIND = BlackboardAttribute.Type


class UsbIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return "Lists USB storage devices with serial number, volume label, drive letter and connection times."

    def getModuleVersionNumber(self):
        return "1.0"

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return UsbIngestModule()


class UsbIngestModule(evtk_module.SourceModule):
    name = MODULE_NAME
    folder = "USB"

    def prepare(self):
        self.type = self.results.artifact_type("EVTK_USB_DEVICE", "USB Storage Devices")
        self.types = [self.type]
        add = self.results.attribute_type
        self.serial = add("EVTK_SERIAL", evtk_common.STRING, "Serial Number")
        self.label = add("EVTK_VOLUME_LABEL", evtk_common.STRING, "Last Volume Label")
        self.drive = add("EVTK_DRIVE_LETTER", evtk_common.STRING, "Last Drive Letter")
        self.first = add("EVTK_FIRST_CONNECTED", evtk_common.DATETIME, "First Connected")
        self.last = add("EVTK_LAST_CONNECTED", evtk_common.DATETIME, "Last Connected")
        self.removed = add("EVTK_LAST_REMOVED", evtk_common.DATETIME, "Last Removed")
        self.changed = add("EVTK_KEY_CHANGED", evtk_common.DATETIME, "Registry Key Changed")

    def jobs(self, manager, dataSource):
        def hives(name):
            return [f for f in manager.findFiles(dataSource, name)
                    if f.getParentPath().lower().endswith("/system32/config/")]
        self.software = dict((f.getParentPath(), f) for f in hives("SOFTWARE") if f.getSize())
        return [(f, self.read_hives) for f in hives("SYSTEM")]

    def read_hives(self, source, path):
        software = self.software.get(source.getParentPath())
        with open(path, "rb") as handle:
            system = self.open_hive(source, handle)
            if software is None:
                self.problem(source, "SOFTWARE hive not found, volume labels are missing")
                devices = evtk_usb.read_devices(system)
            else:
                with self.results.temporary(software) as other:
                    with open(other, "rb") as second:
                        devices = evtk_usb.read_devices(system, self.open_hive(software, second))
            for device in devices:
                yield self.results.add(source, self.type, self.results.attributes([
                    (KIND.TSK_DEVICE_MAKE, device.vendor),
                    (KIND.TSK_DEVICE_MODEL, device.product),
                    (self.serial, device.serial if device.has_serial else None),
                    (KIND.TSK_DEVICE_ID, None if device.has_serial else device.serial),
                    (self.label, device.label),
                    (self.drive, ", ".join(device.drives)),
                    (self.first, device.first),
                    (self.last, device.last),
                    (self.removed, device.removed),
                    (self.changed, device.changed),
                    (KIND.TSK_COMMENT, None if device.has_serial else
                     "No serial number. The device ID was made up by Windows."),
                ]))

    def open_hive(self, source, handle):
        hive = evtk_registry.Hive(handle)
        if not hive.clean:
            self.problem(source, "Windows had not finished writing this hive. The latest "
                                 "changes may only be in its .LOG files, which are not read.")
        return hive
