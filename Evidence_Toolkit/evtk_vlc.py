"""Reads the recently played media from VLC's interface settings."""
import re
import urllib

ESCAPE = re.compile(r'\\(x[0-9a-fA-F]{1,4}|.)')
SIMPLE = {"n": u"\n", "t": u"\t", "r": u"\r", "0": u"\0"}


def split_list(value):
    """Splits a list as written by Qt: comma separated, optionally quoted."""
    items = re.findall(r'"((?:\\.|[^"\\])*)"|([^,"]+)', value)

    def replace(match):
        code = match.group(1)
        if code[0] == "x" and len(code) > 1:
            return unichr(int(code[1:], 16))
        return SIMPLE.get(code, code)

    result = [ESCAPE.sub(replace, quoted or plain.strip()) for quoted, plain in items]
    return [item for item in result if item and item != "@Invalid()"]


def readable_location(url):
    if not url.lower().startswith("file:///"):
        return url
    path = urllib.unquote(url[7:].encode("utf-8")).decode("utf-8", "replace")
    return path[1:].replace("/", "\\") if re.match(r"^/[A-Za-z]:", path) else path


def read_recent(text):
    """Returns (location, position in milliseconds or None), newest first."""
    section = None
    values = {}
    for line in text.splitlines():
        if line.startswith("["):
            section = line.strip()
        elif section == "[RecentsMRL]" and "=" in line:
            name, value = line.split("=", 1)
            values[name.strip()] = value.strip()
    media = split_list(values.get("list", ""))
    times = split_list(values.get("times", ""))
    if len(times) != len(media):
        times = [None] * len(media)
    return [(readable_location(m), int(t) if t and t.isdigit() else None)
            for m, t in zip(media, times)]


def readable_time(milliseconds):
    seconds = milliseconds // 1000
    return "%d:%02d:%02d" % (seconds // 3600, seconds // 60 % 60, seconds % 60)
