"""Finds BitLocker recovery keys in text and key IDs in file names."""
import re

GUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
KEY = re.compile(r"(?<![0-9-])[0-9]{6}(?:-[0-9]{6}){7}(?![0-9-])")


def decode(data):
    if data[:2] == b"\xff\xfe":
        return data[2:].decode("utf-16-le", "replace")
    if data[:2] == b"\xfe\xff":
        return data[2:].decode("utf-16-be", "replace")
    if data[1:2] == b"\0":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def is_recovery_key(text):
    """Each group of a real key is a 16-bit number times 11."""
    return all(int(g) % 11 == 0 and int(g) // 11 < 65536 for g in text.split("-"))


def find_keys(text):
    """Returns (key ID or None, recovery key) pairs.

    A key belongs to the last ID before it. Windows writes the ID first.
    """
    result = []
    start = 0
    for match in KEY.finditer(text):
        if is_recovery_key(match.group()):
            ids = GUID.findall(text, start, match.start())
            result.append((ids[-1].upper() if ids else None, match.group()))
            start = match.end()
    return result


def id_from_name(name):
    """Key ID from a name such as 'BitLocker Recovery Key <ID>.TXT', in any language."""
    found = GUID.search(name)
    return found.group().upper() if found and "bitlocker" in name.lower() else None


def ids_from_recent_docs(hive):
    """Key IDs in the list of recently opened documents of an NTUSER.DAT hive."""
    from_name = {}
    key = hive.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")
    if key is None:
        return []
    for place in [key] + list(key.subkeys()):
        for _, _, raw in place.values():
            name = raw[:len(raw) // 2 * 2].decode("utf-16-le", "replace").split(u"\x00")[0]
            found = id_from_name(name)
            if found:
                from_name[found] = name
    return sorted(from_name.items())
