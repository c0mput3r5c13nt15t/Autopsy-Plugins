"""Reads FileZilla's configuration files and log."""
import base64
import re
import xml.etree.ElementTree as ElementTree

ORIGINS = {"tab": "Last session", "lastserver": "Last session",
           "recentservers": "Recent servers", "servers": "Site manager"}
LOG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \d+ \d+ [^:]+: ?(.*)$")
# FTP commands look the same in every language, FileZilla's own messages do not.
LOG_EVENT = re.compile(r"^(?:(?:USER|STOR|RETR|APPE|DELE|RNFR|RNTO|MKD|RMD) .+"
                       r"|Connecting to .+|Starting (?:up|down)load of .+|File transfer .+)$")


class FileZillaServer(object):
    pass


def readable_path(text):
    """Turns FileZilla's stored form '1 0 3 www 4 pics' into '/www/pics'."""
    match = re.match(r"^\d+ (\d+) ?", text or "")
    if not match:
        return text
    rest = text[match.end():]
    prefix = int(match.group(1))
    result = rest[:prefix]
    rest = rest[prefix:].lstrip(" ") if prefix else rest
    while rest:
        size = re.match(r"^(\d+) ", rest)
        if not size or len(rest) < size.end() + int(size.group(1)):
            return text
        end = size.end() + int(size.group(1))
        result += "/" + rest[size.end():end]
        rest = rest[end:].lstrip(" ")
    return result or "/"


def _text(element, *names):
    for name in names:
        found = element.find(name)
        if found is not None and found.text:
            return found.text.strip()
    return None


def _password(element):
    """Returns (password, note)."""
    found = element.find("Pass")
    if found is None or not found.text:
        return None, None
    encoding = found.get("encoding")
    if encoding == "base64":
        try:
            return base64.b64decode(found.text.encode("ascii")).decode("utf-8"), None
        except (TypeError, ValueError):
            return None, "Password is stored but not readable"
    if encoding:
        return None, "Password is stored, encrypted with a master password"
    return found.text, None


def read_servers(data):
    text = data.decode("utf-8", "replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        # FileZilla never writes these. They could make the parser open other files.
        raise ValueError("unexpected document type definition")
    root = ElementTree.fromstring(text.encode("utf-8"))
    servers = []

    def walk(element, origin):
        origin = ORIGINS.get(element.tag.lower(), origin)
        host = _text(element, "Host")
        if host:
            server = FileZillaServer()
            server.host = host
            server.port = _text(element, "Port")
            server.user = _text(element, "User")
            server.password, server.note = _password(element)
            server.name = _text(element, "Name")
            server.remote = readable_path(_text(element, "RemotePath", "RemoteDir"))
            server.local = _text(element, "LocalPath", "LocalDir")
            server.origin = origin
            servers.append(server)
        for child in element:
            walk(child, origin)

    walk(root, "Configuration")
    return servers


def read_log(lines):
    """Yields (local time as text, event)."""
    for line in lines:
        match = LOG_LINE.match(line.rstrip("\r\n"))
        if match and LOG_EVENT.match(match.group(2)):
            yield match.group(1), match.group(2)
