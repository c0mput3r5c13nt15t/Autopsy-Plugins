"""Collects USB storage devices from the SYSTEM and SOFTWARE hives."""
import struct

from evtk_registry import filetime_to_unix, to_text

DEVICE_TIMES = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
VOLUME_LABELS = "Microsoft\\Windows Portable Devices\\Devices"


class UsbDevice(object):
    first = last = removed = label = None
    drives = ()


def control_set(system):
    select = system.key("Select")
    current = select and select.value("Current")
    number = struct.unpack("<I", current[:4])[0] if current else 1
    return "ControlSet%03d" % number


def _descend(key, path):
    for name in path.split("\\"):
        key = key and key.subkey(name)
    return key


def _time(properties, number):
    """Windows 8 and newer store the time as default value of a subkey.
    Windows 7 stores it one level deeper, below 00000000, as value Data."""
    key = properties and (properties.subkey(number) or properties.subkey("0000" + number))
    if not key:
        return None
    raw = key.value("")
    if raw is None:
        deeper = key.subkey("00000000")
        raw = deeper and deeper.value("Data")
    return filetime_to_unix(struct.unpack("<Q", raw[:8])[0]) if raw and len(raw) >= 8 else None


def _drives(system, serial, prefix):
    """Drive letters whose last assignment points to this device."""
    result = []
    mounted = system.key("MountedDevices")
    for name, _, raw in (mounted.values() if mounted else ()):
        if name.lower().startswith("\\dosdevices\\") and len(raw) > 24:
            target = to_text(raw).lower()
            if ("#%s#" % serial.lower()) in target or (
                    prefix and ("#%s&rm#" % prefix.lower()) in target):
                result.append(name[12:])
    return sorted(result)


def read_devices(system, software=None):
    labels = {}
    portable = software and software.key(VOLUME_LABELS)
    for key in (portable.subkeys() if portable else ()):
        labels[key.name.lower()] = key.text("FriendlyName")

    devices = []
    root = system.key(control_set(system) + "\\Enum\\USBSTOR")
    for model in (root.subkeys() if root else ()):
        parts = dict(p.split("_", 1) for p in model.name.split("&") if "_" in p)
        for instance in model.subkeys():
            device = UsbDevice()
            device.vendor = parts.get("Ven", "").replace("_", " ").strip()
            device.product = parts.get("Prod", "").replace("_", " ").strip()
            device.name = instance.text("FriendlyName")
            # An & as second character means that Windows made the ID up,
            # because the device has no serial number of its own.
            device.has_serial = instance.name[1:2] != "&"
            device.serial = instance.name.rsplit("&", 1)[0] if device.has_serial else instance.name
            device.changed = instance.modified
            properties = _descend(instance, DEVICE_TIMES)
            device.first = _time(properties, "0064")
            device.last = _time(properties, "0066")
            device.removed = _time(properties, "0067")
            device.drives = _drives(system, instance.name, instance.text("ParentIdPrefix"))
            needle = ("#%s#%s#" % (model.name, instance.name)).lower()
            device.label = ", ".join(sorted(set(
                labels[k] for k in labels if needle in k and labels[k])))
            devices.append(device)
    return devices
