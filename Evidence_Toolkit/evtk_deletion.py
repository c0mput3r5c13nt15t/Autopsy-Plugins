"""Knows the names under which programs for secure deletion leave traces."""
import re

# (tool, pattern for the name in Windows' program list, start of the program file name)
TOOLS = [
    ("Secure Eraser", r"\bsecure eraser\b", None),
    ("Eraser", r"^eraser\b", "eraser.exe"),
    ("SDelete", r"\bsdelete\b", "sdelete"),
    ("CCleaner", r"\bccleaner\b", "ccleaner"),
    ("BleachBit", r"\bbleachbit\b", "bleachbit"),
    ("WipeFile", r"\bwipefile\b", "wipefile"),
    ("File Shredder", r"\bfile shredder\b", None),
    ("PrivaZer", r"\bprivazer\b", "privazer"),
]
UNINSTALL = ("Microsoft\\Windows\\CurrentVersion\\Uninstall",
             "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
# File types in which these programs could keep reports, searched in their folders.
REPORT_TYPES = ("%.htm", "%.html", "%.txt", "%.log", "%.pdf", "%.xml")
MAX_REPORT_SIZE = 32 * 1024 * 1024


def tool_by_title(title):
    for tool, pattern, _ in TOOLS:
        if re.search(pattern, title or "", re.I):
            return tool
    return None


def tool_by_prefetch(name):
    for tool, _, program in TOOLS:
        if program and name.lower().startswith(program):
            return tool
    return None


def installed(software):
    """Returns (tool, title, version, install date as text, key time)."""
    result = []
    for path in UNINSTALL:
        root = software.key(path)
        for key in (root.subkeys() if root else ()):
            title = key.text("DisplayName")
            tool = tool_by_title(title)
            if tool:
                date = key.text("InstallDate") or ""
                if re.match(r"^\d{8}$", date):
                    date = "%s-%s-%s" % (date[:4], date[4:6], date[6:])
                result.append((tool, title, key.text("DisplayVersion"), date, key.modified))
    return result


def sdelete_use(user_hive):
    """Time at which the user accepted SDelete's licence, or None.

    Sysinternals programs ask on their first start.
    """
    key = user_hive.key("Software\\Sysinternals\\SDelete")
    return key and key.modified
