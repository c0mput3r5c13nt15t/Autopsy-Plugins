"""Picks the Windows events that matter in an investigation and says what they mean."""
import calendar
import re
import time

import evtk_evtx

LOGON_TYPES = {"2": "at the computer", "3": "over the network", "4": "batch job", "5": "service",
               "7": "unlocked", "8": "over the network, password not hashed", "9": "with other credentials",
               "10": "remote desktop", "11": "at the computer, cached password",
               "12": "remote desktop, cached password", "13": "unlocked, cached password"}
OWN_SESSIONS = re.compile(r"^(DWM|UMFD)-\d+$")         # accounts that Windows makes for its own sessions
STORAGE = re.compile(r"(?i)^(USBSTOR|SWD\\WPDBUSENUM|USB\\VID_)|^STORAGE\\VOLUME\\.*USBSTOR")
MIN_CLOCK_CHANGE = 60       # seconds. Windows corrects small differences all the time
MAX_DETAILS = 5000


def _seconds(text):
    try:
        return calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M:%S UTC"))
    except ValueError:
        return None


# A check gets the values of an event. It returns the text for the event, or None to leave it out.

def _person(name):
    """Leaves out accounts of Windows itself."""
    return bool(name) and name != "-" and not name.endswith("$") and not OWN_SESSIONS.match(name) \
        and name.upper() not in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON")


def _logon(label):
    def check(values):
        kind = values.get("LogonType", "")
        if not _person(values.get("TargetUserName")) or kind in ("0", "4", "5"):
            return None
        return "%s (%s)" % (label, LOGON_TYPES.get(kind, "type " + kind))
    return check


def _credentials(values):
    return "Logon with other credentials" if _person(values.get("TargetUserName")) else None


def _clock(old, new):
    def check(values):
        before, after = _seconds(values.get(old, "")), _seconds(values.get(new, ""))
        if before is None or after is None:
            return "Clock changed"
        if abs(after - before) < MIN_CLOCK_CHANGE:
            return None
        shift = abs(after - before)
        return "Clock set %s by %d:%02d:%02d hours" % (
            "forward" if after > before else "back", shift // 3600, shift // 60 % 60, shift % 60)
    return check


def _disk(values):
    if values.get("BusType") not in ("7", "12", "13"):      # USB, SD card, MMC
        return None
    return "External disk removed" if values.get("Capacity") == "0" else "External disk connected"


def _device(label):
    def check(values):
        device = values.get("DeviceInstanceId") or values.get("DeviceInstanceID") or ""
        return label if STORAGE.match(device) else None
    return check


SECURITY, SYSTEM, APPLICATION = "Security", "System", "Application"
AUDIT = "Microsoft-Windows-Security-Auditing"
LOG = "Microsoft-Windows-Eventlog"
KERNEL = "Microsoft-Windows-Kernel-General"
PNP = "Microsoft-Windows-Kernel-PnP"
SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"
DEFENDER = "Microsoft-Windows-Windows Defender"
NETWORK = "Microsoft-Windows-NetworkProfile"
WIFI = "Microsoft-Windows-WLAN-AutoConfig"
SHELL = "Microsoft-Windows-PowerShell"
PARTITION = "Microsoft-Windows-Partition"
REMOTE = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"

WHO = ["TargetUserName", "TargetDomainName", "WorkstationName", "IpAddress", "ProcessName"]
ACCOUNT = ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName"]
DEVICE = ["DeviceInstanceId", "DeviceInstanceID", "DriverDescription"]
THREAT = ["Threat Name", "Path", "Detection User", "Process Name", "Action Name"]

# (source, event ID): (log, text or check, names of the values to show; None shows all)
EVENTS = {
    (LOG, 1102): (SECURITY, "Security log was cleared", ["SubjectUserName", "SubjectDomainName"]),
    (LOG, 104): (SYSTEM, "Event log was cleared", ["Channel", "SubjectUserName", "SubjectDomainName", "BackupPath"]),
    (AUDIT, 4616): (SECURITY, _clock("PreviousTime", "NewTime"),
                    ["PreviousTime", "NewTime", "SubjectUserName", "ProcessName"]),
    (KERNEL, 1): (SYSTEM, _clock("OldTime", "NewTime"), ["OldTime", "NewTime", "ProcessName"]),
    (AUDIT, 4624): (SECURITY, _logon("Logon"), WHO),
    (AUDIT, 4625): (SECURITY, _logon("Failed logon"), WHO + ["Status", "SubStatus"]),
    (AUDIT, 4634): (SECURITY, _logon("Logoff"), WHO),
    (AUDIT, 4647): (SECURITY, "Logoff started by the user", WHO),
    (AUDIT, 4648): (SECURITY, _credentials, WHO + ["SubjectUserName", "TargetServerName"]),
    (AUDIT, 4800): (SECURITY, "Screen locked", WHO),
    (AUDIT, 4801): (SECURITY, "Screen unlocked", WHO),
    (AUDIT, 4720): (SECURITY, "User account created", ACCOUNT),
    (AUDIT, 4722): (SECURITY, "User account enabled", ACCOUNT),
    (AUDIT, 4723): (SECURITY, "Password change attempted", ACCOUNT),
    (AUDIT, 4724): (SECURITY, "Password reset attempted", ACCOUNT),
    (AUDIT, 4725): (SECURITY, "User account disabled", ACCOUNT),
    (AUDIT, 4726): (SECURITY, "User account deleted", ACCOUNT),
    (AUDIT, 4732): (SECURITY, "User added to a local group", ["MemberName", "MemberSid"] + ACCOUNT),
    (AUDIT, 4697): (SECURITY, "Service installed", ["ServiceName", "ServiceFileName", "SubjectUserName"]),
    (AUDIT, 4698): (SECURITY, "Scheduled task created", ["TaskName", "SubjectUserName", "TaskContent"]),
    ("Service Control Manager", 7045): (SYSTEM, "Service installed", ["ServiceName", "ImagePath", "AccountName"]),
    (KERNEL, 12): (SYSTEM, "Windows started", ["StartTime"]),
    (KERNEL, 13): (SYSTEM, "Windows shut down", ["StopTime"]),
    ("EventLog", 6008): (SYSTEM, "Previous shutdown was unexpected", None),
    ("User32", 1074): (SYSTEM, "Shutdown or restart requested", ["param1", "param3", "param5", "param7"]),
    ("Microsoft-Windows-Kernel-Power", 42): (SYSTEM, "Computer goes to sleep", []),
    ("Microsoft-Windows-Power-Troubleshooter", 1): (SYSTEM, "Computer woke up", ["SleepTime", "WakeTime"]),
    ("Microsoft-Windows-Winlogon", 7001): (SYSTEM, "User session started", ["UserSid"]),
    ("Microsoft-Windows-Winlogon", 7002): (SYSTEM, "User session ended", ["UserSid"]),
    ("Microsoft-Windows-UserPnp", 20001): (SYSTEM, _device("Driver installed for a USB device"), DEVICE),
    (PNP, 400): (PNP + "/Configuration", _device("USB device set up"), DEVICE),
    (PNP, 410): (PNP + "/Configuration", _device("USB device started"), DEVICE),
    (PARTITION, 1006): (PARTITION + "/Diagnostic", _disk, ["Manufacturer", "Model", "SerialNumber", "Capacity"]),
    (SESSIONS, 21): (SESSIONS + "/Operational", "Session logon", ["User", "SessionID", "Address"]),
    (SESSIONS, 23): (SESSIONS + "/Operational", "Session logoff", ["User", "SessionID"]),
    (SESSIONS, 24): (SESSIONS + "/Operational", "Session disconnected", ["User", "SessionID", "Address"]),
    (SESSIONS, 25): (SESSIONS + "/Operational", "Session reconnected", ["User", "SessionID", "Address"]),
    (REMOTE, 1149): (REMOTE + "/Operational", "Remote desktop connection attempt", None),
    (NETWORK, 10000): (NETWORK + "/Operational", "Network connected", ["Name", "Description"]),
    (NETWORK, 10001): (NETWORK + "/Operational", "Network disconnected", ["Name", "Description"]),
    (WIFI, 8001): (WIFI + "/Operational", "Wi-Fi connected", ["SSID", "ProfileName", "AuthenticationAlgorithm"]),
    (DEFENDER, 1116): (DEFENDER + "/Operational", "Malware found", THREAT),
    (DEFENDER, 1117): (DEFENDER + "/Operational", "Action against malware", THREAT),
    (DEFENDER, 5001): (DEFENDER + "/Operational", "Real-time virus protection turned off", None),
    (SHELL, 4104): (SHELL + "/Operational", "PowerShell script", ["Path", "ScriptBlockText"]),
    ("MsiInstaller", 1033): (APPLICATION, "Program installed", [""]),
    ("MsiInstaller", 1034): (APPLICATION, "Program removed", [""]),
}
LOGS = set(entry[0] for entry in EVENTS.values())
NUMBERS = set(number for _, number in EVENTS)


# Plainer names for the values shown
NAMES = {
    "TargetUserName": "Account", "TargetDomainName": "Domain", "TargetSid": "Account SID", "UserSid": "User SID",
    "SubjectUserName": "Done by", "SubjectDomainName": "Domain of that account", "WorkstationName": "From computer",
    "IpAddress": "From address", "ProcessName": "Program", "TargetServerName": "To server", "MemberName": "Member",
    "MemberSid": "Member SID", "PreviousTime": "Old time", "OldTime": "Old time", "NewTime": "New time",
    "ServiceName": "Service", "ServiceFileName": "File", "ImagePath": "File", "AccountName": "Runs as",
    "DeviceInstanceId": "Device", "DeviceInstanceID": "Device", "DriverDescription": "Description",
    "SerialNumber": "Serial number", "Capacity": "Capacity in bytes", "SessionID": "Session", "Address": "From address",
    "param1": "Program", "param3": "Reason", "param5": "Kind", "param7": "Done by", "ScriptBlockText": "Script",
}


def explain(event, extra=()):
    """(what happened, details) or None if the event does not matter."""
    data = event.data()
    entry = EVENTS.get((event.provider, event.id))
    if entry:
        values = {}
        for name, value in data:
            values.setdefault(name, value)
        label, shown = entry[1], entry[2]
        if callable(label):
            label = label(values)
        if label:
            if shown is None:
                return label, details(data)
            return label, details([(NAMES.get(n, n), values[n]) for n in shown if values.get(n) not in (None, "-", "NULL")])
    if event.id in extra:
        return u"Event %d" % event.id, details(data)
    return None


def details(pairs):
    text = u"; ".join([u"%s: %s" % pair if pair[0] else pair[1] for pair in pairs])
    return text[:MAX_DETAILS] + (u" [shortened]" if len(text) > MAX_DETAILS else u"")


def log_name(handle, size):
    """The log that a file belongs to, from its first event. File names can be changed."""
    try:
        for event in evtk_evtx.read(handle, size, lambda text: None):
            return event.channel
    except evtk_evtx.Damaged:
        pass        # reported when the file is read
    return None
