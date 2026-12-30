"""Reads the HTML deletion reports of ASCOMP Secure Eraser.

The labels are translated, but the order of tables and rows is fixed: general
information, errors, deleted objects. So everything is read by position.
Based on a report of version 5.312.
"""
import re

TITLE = re.compile(r"<title>\s*Secure Eraser\s*</title>", re.I)
TABLE = re.compile(r"<table\b.*?</table>", re.I | re.S)
ROW = re.compile(r"<tr\b.*?</tr>", re.I | re.S)
CELL = re.compile(r"<td\b[^>]*>(.*?)</td>", re.I | re.S)
TAG = re.compile(r"<[^>]*>")
FILE_NAME = re.compile(r"^\d{4}-\d\d-\d\d[ _]\d\d-\d\d-\d\d\.html?$", re.I)
GERMAN_TIME = re.compile(r"^(\d\d)\.(\d\d)\.(\d{4}) (\d\d:\d\d:\d\d)$")
FIELDS = ("version", "computer", "user", "kind", "method", "comment", "started", "ended", "status", "errors")


class Report(object):
    def __init__(self):
        for name in FIELDS:
            setattr(self, name, None)
        self.failed = []    # (type, description, local time)
        self.deleted = []   # (path, action, local time)


def readable_time(text):
    match = GERMAN_TIME.match(text)
    return "%s-%s-%s %s" % (match.group(3), match.group(2), match.group(1), match.group(4)) if match else text


def read_report(data):
    """Returns a Report, or None if this is not a Secure Eraser report."""
    text = data.decode("utf-8-sig", "replace")
    if not TITLE.search(text):
        return None
    # The program writes & without escaping it, so entities are not replaced:
    # a name that contains "&amp;" really does.
    tables = [[[TAG.sub("", cell).strip() for cell in CELL.findall(row)] for row in ROW.findall(table)]
              for table in TABLE.findall(text)]
    if len(tables) != 3 or len(tables[0]) != len(FIELDS) or any(len(row) != 2 for row in tables[0]):
        raise ValueError("Secure Eraser report with an unknown layout, please read it yourself")
    report = Report()
    for name, (_, value) in zip(FIELDS, tables[0]):
        setattr(report, name, value)
    report.started, report.ended = readable_time(report.started), readable_time(report.ended)
    for target, table in ((report.failed, tables[1]), (report.deleted, tables[2])):
        for row in table[1:]:       # the first row holds the headings
            if len(row) == 3:
                target.append((row[0], row[1], readable_time(row[2])))
    return report
