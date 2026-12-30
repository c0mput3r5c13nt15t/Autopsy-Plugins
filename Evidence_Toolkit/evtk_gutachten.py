# -*- coding: utf-8 -*-
"""Turns collected case data into the German report draft. Knows nothing of Autopsy."""
from __future__ import unicode_literals

import re

import evtk_latex
from evtk_latex import code, items, table, text, todo


class Exhibit(object):
    """One data source of the case (Asservat)."""

    def __init__(self, number, name):
        self.number = number
        self.name = name
        self.size = 0
        self.checksums = []     # (method, value)
        self.volumes = []       # (number, bytes, file system)
        self.systems = []       # names of operating systems
        self.accounts = []
        self.counts = {}        # kind -> Count
        self.untyped = 0        # files whose type was never identified
        self.files = []         # tagged files
        self.results = []       # tagged results
        self.findings = {}      # table name -> rows of plain values
        self.sections = {}      # table name -> section title in Autopsy


class Count(object):
    def __init__(self, existing, recovered, derived):
        self.existing = existing
        self.recovered = recovered
        self.derived = derived


class TaggedFile(object):
    def __init__(self, tags, path, size, md5, media, recovered, created=None):
        self.tags = tags
        self.path = path
        self.size = size
        self.md5 = md5
        self.media = media      # "image", "video", "audio" or None
        self.recovered = recovered
        self.created = created


class TaggedResult(object):
    def __init__(self, tags, kind, description, time, path):
        self.tags = tags
        self.kind = kind
        self.description = description
        self.time = time
        self.path = path


class Event(object):
    """time is text such as 2021-12-23 10:15:00. local: from a clock without time zone."""

    def __init__(self, time, exhibit, description, local=False):
        self.time = time
        self.exhibit = exhibit
        self.description = description
        self.local = local


class Report(object):
    def __init__(self):
        self.reference = self.order = self.client = self.expert = self.contact = ""
        self.zone = "UTC"
        self.version = ""
        self.today = ""
        self.exhibits = []
        self.events = []
        self.same_files = []        # (MD5, [(exhibit, path)])
        self.same_entries = []      # (CRC32, size, [(exhibit, archive, name)])


def date(value):
    """2021-12-23 10:15:00 as 23.12.2021 10:15:00."""
    return re.sub(r"^(\d{4})-(\d\d)-(\d\d)", r"\3.\2.\1", value) if value else value


def dated(value):
    return text(date(value))


# name of the table: (section, caption, columns as (heading, width, format))
TABLES = [
    ("usb", "Externe Datenträger und BitLocker-Wiederherstellungsschlüssel", "Angesteckte USB-Datenträger",
     [("Datenträger", .26, text), ("Seriennummer", .24, code), ("Bezeichnung", .16, text),
      ("Erstmals angesteckt", .17, dated), ("Zuletzt angesteckt", .17, dated)]),
    ("bitlocker", "Externe Datenträger und BitLocker-Wiederherstellungsschlüssel", "BitLocker-Wiederherstellungsschlüssel",
     [("Kennung", .28, code), ("Schlüssel", .30, code), ("Art der Spur", .16, text), ("Fundstelle", .26, code)]),
    ("servers", "FTP-Verbindungen (FileZilla)", "Gespeicherte Server in FileZilla",
     [("Server", .22, code), ("Benutzer", .13, code), ("Passwort", .15, code),
      ("Zuletzt geöffnet (Server / lokal)", .30, code), ("Datei gespeichert", .20, dated)]),
    ("vlc", "Zuletzt abgespielte Medien (VLC)", "Zuletzt abgespielte Medien in VLC",
     [("Medium", .60, code), ("Wiedergabeposition", .20, text), ("Datei gespeichert", .20, dated)]),
    ("archives", "Passwortgeschützte Archive", "Inhalt passwortgeschützter Archive",
     [("Archiv", .34, code), ("Datei", .34, code), ("Größe (Byte)", .16, text), ("CRC32", .16, code)]),
    ("tools", "Antiforensische Maßnahmen", "Spuren von Programmen zur sicheren Löschung",
     [("Programm", .20, text), ("Art der Spur", .30, text), ("Fundstelle", .50, code)]),
    ("deleted", "Antiforensische Maßnahmen", "Protokollierte Löschungen",
     [("Ortszeit des Geräts", .20, dated), ("Gelöschtes Objekt", .45, code), ("Ergebnis", .15, text),
      ("Programm", .20, text)]),
    ("embedded", "Eingebettete Dateien", "In anderen Dateien eingebettete Dateien",
     [("Datei", .44, code), ("Position", .18, text), ("Typ", .22, text), ("Größe (Byte)", .16, text)]),
]
ENGLISH = {     # texts that the toolkit's modules store
    "Recovery key in a file": "Schlüssel in einer Datei",
    "Recently opened key file": "Zuletzt geöffnete Schlüsseldatei",
    "Installed program": "Installiertes Programm",
    "Program was started": "Programm wurde gestartet",
    "Licence accepted by this user": "Lizenz durch den Nutzer akzeptiert",
    "Saved task list": "Gespeicherte Aufgabenliste",
    "Deletion report": "Löschbericht",
    "Possible report file, please read": "Möglicher Löschbericht, bitte lesen",
    "Deleted": "Gelöscht", "Error": "Fehler",
}
MEDIA = [("image", "Bild"), ("video", "Video"), ("audio", "Audio")]


def number(value):
    return "" if value is None else "{0:,}".format(int(value)).replace(",", ".")


def size(value):
    for unit, factor in (("TiB", 1 << 40), ("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if value >= factor:
            return ("%.2f" % (value / float(factor))).rstrip("0").rstrip(".").replace(".", ",") + " " + unit
    return "%d Byte" % value


def counted(values):
    """3 Bild-, keine Video- und 1 Audio-Dateien"""
    parts = ["%s %s-" % (number(value) if value else "keine", name) for value, (_, name) in zip(values, MEDIA)]
    return ", ".join(parts[:2]) + " und " + parts[2] + "Dateien"


def files_phrase(count, one, many):
    return "1 " + one if count == 1 else number(count) + " " + many


def unique(files):
    """Files without binary copies. One without a checksum counts for itself."""
    return len(set(f.md5 for f in files if f.md5)) + len([f for f in files if not f.md5])


def quoted(values):
    return ", ".join("„%s“" % text(v) for v in values)


def tag_names(entries):
    return sorted(set(tag for entry in entries for tag in entry.tags))


def proof(exhibit, sections, tags=()):
    """The list of evidence references that closes a section."""
    line = "Autopsy HTML Report; Anlage %02d-0, %s %s" % (
        exhibit.number, "Abschnitt" if len(sections) == 1 else "Abschnitte", quoted(sections))
    if tags:
        line += " (%s %s)" % ("Tag" if len(tags) == 1 else "Tags", quoted(tags))
    return "\\textbf{Nachweise}\n" + items([line])


def media_section(exhibit):
    out = ["\\subsubsection{Relevante Medieninhalte}"]
    derived = sum(exhibit.counts[kind].derived for kind, _ in MEDIA)
    out.append("Auf dem Asservat konnten folgende existierende Dateien festgestellt werden: %s. "
               "Wiederhergestellt werden konnten: %s."
               % (counted([exhibit.counts[kind].existing for kind, _ in MEDIA]),
                  counted([exhibit.counts[kind].recovered for kind, _ in MEDIA])))
    if derived:
        out.append("Nicht mitgezählt: %s, die Autopsy aus anderen Dateien entnommen hat, "
                   "etwa aus Archiven, E-Mails oder Vorschaudatenbanken."
                   % files_phrase(derived, "Mediendatei", "Mediendateien"))
    if exhibit.untyped:
        out.append(todo("Dateien ohne bestimmten Dateityp: %s. Die Zahlen können daher zu niedrig sein. "
                        "Modul „File Type Identification“ ausführen." % number(exhibit.untyped)))
    media = [f for f in exhibit.files if f.media]
    if not media:
        out.append(todo("In Autopsy ist keine Mediendatei dieses Asservats markiert."))
        return out
    rows = []
    for tag in tag_names(media):
        marked = [f for f in media if tag in f.tags]
        row = [text(tag)]
        for group in ([f for f in marked if f.media == "image"], [f for f in marked if f.media == "video"], marked):
            row += [number(len(group)), number(unique(group))]
        rows.append(row + [number(len([f for f in marked if f.recovered]))])
    out.append(table("Asservat %d: Übersicht relevanter Medieninhalte" % exhibit.number, [
        ("Kategorie", .20), ("Bilder", .10), ("Bilder (einmalig)", .13), ("Videos", .10), ("Videos (einmalig)", .13),
        ("Gesamt", .11), ("Gesamt (einmalig)", .13), ("Davon gelöscht", .10)], rows, None))
    out.append("Kategorie: in Autopsy vergebene Markierung (Tag). Eine Datei mit mehreren Markierungen steht in "
               "mehreren Zeilen. Gesamt: einschließlich Audio-Dateien. Einmalig: Gesamtanzahl abzüglich binärer "
               "Kopien (Duplikate) anhand des MD5-Hashwerts.")
    missing = len([f for f in media if not f.md5])
    if missing:
        out.append(todo("Dateien ohne Hashwert: %d. Duplikate darunter sind nicht erkannt. "
                        "Modul „Hash Lookup“ ausführen." % missing))
    out.append(file_table("Asservat %d: Relevante Mediendateien" % exhibit.number, media))
    out.append(proof(exhibit, ["Tagged Files", "Tagged Images"], tag_names(media)))
    return out


def file_table(caption, files):
    return table(caption, [("Pfad", .42), ("Größe (Byte)", .13), ("MD5", .27), ("Markierung", .18)], [
        [code(f.path) + (" (gelöscht)" if f.recovered else ""), number(f.size), code(f.md5) if f.md5 else "–",
         text(", ".join(f.tags))] for f in files])


def exhibit_section(exhibit):
    out = ["\\subsection{Asservat %d}" % exhibit.number,
           "Bei dem zu untersuchenden Asservat handelt es sich um " + todo("Art des Asservats")
           + ". In Autopsy ist es als %s%s eingebunden." % (
               code(exhibit.name), " mit einer Größe von " + size(exhibit.size) if exhibit.size else "")]
    if exhibit.volumes:
        out.append(table("Partitionen Asservat %d" % exhibit.number,
                         [("Partition", .2), ("Größe", .3), ("Dateisystem", .5)],
                         [[text(n), text(size(length)), text(kind or "?")] for n, length, kind in exhibit.volumes]))
    if exhibit.systems:
        out.append("Der Auswertung von Autopsy zufolge wird verwendet: %s." % text(", ".join(exhibit.systems)))
        out.append(proof(exhibit, ["Operating System Information"]))
    if exhibit.accounts:
        out += ["Festgestellte Benutzerkonten:", items([text(name) for name in exhibit.accounts]),
                proof(exhibit, ["OS Accounts"])]
    out += media_section(exhibit)

    if exhibit.results:
        out.append("\\subsubsection{Relevante Internetartefakte, Kommunikation und weitere markierte Ergebnisse}")
        out.append(table("Asservat %d: Markierte Ergebnisse" % exhibit.number,
                         [("Zeitpunkt", .16), ("Art", .17), ("Inhalt", .49), ("Markierung", .18)],
                         [[dated(r.time or "–"), text(r.kind), code(r.description), text(", ".join(r.tags))]
                          for r in exhibit.results]))
        out.append(proof(exhibit, sorted(set(r.kind for r in exhibit.results)), tag_names(exhibit.results)))
    others = [f for f in exhibit.files if not f.media]
    if others:
        out += ["\\subsubsection{Relevante Dateien}",
                file_table("Asservat %d: Relevante Dateien" % exhibit.number, others),
                proof(exhibit, ["Tagged Files"], tag_names(others))]

    empty = []
    for title in sorted(set(entry[1] for entry in TABLES), key=lambda t: [e[1] for e in TABLES].index(t)):
        used = []
        for name, section, caption, columns in TABLES:
            if section != title:
                continue
            rows = exhibit.findings.get(name)
            if not rows:
                empty.append(caption)
                continue
            if not used:
                out.append("\\subsubsection{%s}" % text(title))
            used.append(name)
            out.append(table("Asservat %d: %s" % (exhibit.number, caption), [c[:2] for c in columns],
                             [[column[2](ENGLISH.get(value, value)) if value not in (None, "") else "–"
                               for column, value in zip(columns, row)] for row in rows]))
        if used:
            out.append(proof(exhibit, [exhibit.sections[name] for name in used]))
    if empty:
        out.append(todo("Ohne Ergebnis: %s. Entweder war nichts vorhanden oder das Modul wurde nicht ausgeführt. "
                        "Vor einer Aussage im Gutachten prüfen." % "; ".join(empty)))
    return out


def matches(report):
    out = []
    if report.same_files:
        out += ["Folgende markierte Dateien liegen auf mehreren Asservaten. Der MD5-Hashwert ist jeweils gleich.",
                table("Gleiche Dateien auf mehreren Asservaten", [("MD5", .30), ("Asservat", .13), ("Pfad", .57)],
                      [[code(md5) if i == 0 else "", text(exhibit), code(path)]
                       for md5, places in report.same_files for i, (exhibit, path) in enumerate(places)])]
    if report.same_entries:
        out += ["Folgende Dateien in passwortgeschützten Archiven stimmen in Größe und CRC32-Prüfsumme überein. "
                "Das spricht für denselben Inhalt, beweist ihn aber nicht.",
                table("Gleiche Dateien in passwortgeschützten Archiven",
                      [("CRC32", .13), ("Größe (Byte)", .15), ("Asservat", .13), ("Archiv", .32), ("Datei", .27)],
                      [[code(crc) if i == 0 else "", number(length) if i == 0 else "", text(exhibit), code(archive),
                        code(name)] for crc, length, places in report.same_entries
                       for i, (exhibit, archive, name) in enumerate(places)])]
    return ["\\subsection{Übereinstimmungen}"] + out if out else []


def timeline(report):
    out = ["\\subsection{Zeitleiste}"]
    events = sorted(report.events, key=lambda e: (e.time, e.exhibit))
    if not events:
        return out + [todo("Keine Ereignisse mit Zeitangabe gefunden.")]
    out.append("Die Tabelle setzt die Ereignisse auf allen Asservaten in einen zeitlichen Zusammenhang. Alle Uhrzeiten "
               "sind in der Zeitzone %s angegeben und beruhen auf den Systemuhren der jeweiligen Geräte."
               % text(report.zone))
    if any(e.local for e in events):
        out.append("Mit * markierte Zeiten hat das Gerät ohne Zeitzone protokolliert. Sie sind unverändert übernommen. "
                   + todo("Prüfen, ob die Geräte auf diese Zeitzone eingestellt waren."))
    rows, day = [], None
    for event in events:
        rows.append([dated(event.time[:10]) if event.time[:10] != day else "",
                     text(event.time[11:] + ("*" if event.local else "")), text(event.exhibit), event.description])
        day = event.time[:10]
    out.append(table("Zeitleiste", [("Datum", .13), ("Uhrzeit", .12), ("Asservat", .13), ("Ereignis", .62)], rows, None))
    return out


def summary(report):
    out = ["\\section{Zusammenfassung der Ergebnisse}"]
    for exhibit in report.exhibits:
        media = [f for f in exhibit.files if f.media]
        parts = []
        for kind, name in MEDIA:
            group = [f for f in media if f.media == kind]
            if group:
                parts.append(files_phrase(unique(group), "einmalige %s-Datei" % name, "einmalige %s-Dateien" % name))
        others = len(exhibit.files) - len(media)
        if others:
            parts.append(files_phrase(others, "weitere Datei", "weitere Dateien"))
        if exhibit.results:
            parts.append(files_phrase(len(exhibit.results), "weiteres Ergebnis", "weitere Ergebnisse"))
        out.append("Auf dem zu untersuchenden Asservat %d %s. %s" % (
            exhibit.number, "wurde als relevant markiert: " + ", ".join(parts) if parts
            else "wurde in Autopsy nichts als relevant markiert", todo("Bewertung ergänzen")))
    return out + matches(report) + timeline(report)


def build(report):
    """Returns the finished LaTeX document as text."""
    def field(value, hint):
        return text(value) if value else todo(hint)

    expert = field(report.expert, "Name")
    out = [evtk_latex.PREAMBLE,
           "\\pagestyle{fancy}\\fancyhf{}\\renewcommand{\\headrulewidth}{0pt}",
           "\\fancyfoot[L]{%s%s}" % (expert, " | " + text(report.contact) if report.contact else ""),
           "\\fancyfoot[R]{Seite \\thepage{} von \\pageref*{LastPage}}",
           "\\begin{document}",
           "\\begin{titlepage}\\centering\\vspace*{3cm}",
           "{\\Huge\\bfseries Gutachten\\par}\\vspace{2cm}",
           "Aktenzeichen %s\\par" % field(report.reference, "Aktenzeichen")]
    if report.order:
        out.append("Auftragsnummer %s\\par" % text(report.order))
    out += ["\\vspace{2cm}\\textbf{Auftraggeber}\\par %s\\par" % field(report.client, "Auftraggeber"),
            "\\vspace{2cm}\\textbf{Erstellt von}\\par %s\\par" % expert,
            "\\vspace{2cm}Am %s" % text(report.today),
            "\\end{titlepage}",
            "\\tableofcontents\\listoftables",
            "\\section*{Anlagen}",
            items(["Autopsy HTML Report; Anlage %02d-0" % e.number for e in report.exhibits] + [todo("Weitere Anlagen")]),
            "\\clearpage",
            "\\section{Auftragsbeschreibung}", todo("Auftrag, Sachverhalt und Fragestellung"),
            "\\section{Chain of Custody (Verwahrungskette)}", todo("Übergabe und Transport der Asservate")]
    sums = [[text(e.number), text(method), code(value)] for e in report.exhibits for method, value in e.checksums]
    if sums:
        out += ["In Autopsy sind folgende Prüfsummen der Datenträgerimages hinterlegt. "
                + todo("Mit den übergebenen Werten vergleichen."),
                table("Prüfsummen der Datenträgerimages", [("Asservat", .15), ("Verfahren", .15), ("Prüfsumme", .70)],
                      sums)]
    out += summary(report)
    out += ["\\section{Untersuchungsmethoden und Werkzeuge}", "\\subsection{Werkzeuge}",
            items([text("Sleuth Kit Labs Autopsy %s" % report.version), todo("Weitere Werkzeuge mit Version")]),
            "\\subsection{Untersuchungsmethoden}", todo("Vorgehen, Schreibschutz, Filterung"),
            "\\section{Untersuchung der Asservate}",
            table("Übersicht Asservate", [("Asservat", .15), ("Datenquelle in Autopsy", .45), ("Beschreibung", .40)],
                  [[text(e.number), code(e.name), todo("Beschreibung")] for e in report.exhibits]),
            "Pfade beginnen mit der Nummer der Partition, zum Beispiel P3:/Users."]
    for exhibit in report.exhibits:
        out += exhibit_section(exhibit)
    out += ["\\section{Schlussbemerkungen}",
            "Dieses Gutachten nimmt keine rechtliche Bewertung der festgestellten Inhalte vor. Die Auswahl der relevanten "
            "Inhalte beruht auf der Einschätzung des Sachverständigen.",
            todo("Aufbewahrung und Löschung der Daten, Zeitraum der Untersuchung"),
            "\\vspace{2cm}\\noindent\\begin{tabular}{@{}p{.4\\linewidth}@{\\hspace{.1\\linewidth}}p{.4\\linewidth}@{}}",
            "\\hrulefill & \\hrulefill \\\\ Ort, Datum & %s, Sachverständiger" % expert, "\\end{tabular}",
            "\\end{document}"]
    return "\n\n".join(out) + "\n"
