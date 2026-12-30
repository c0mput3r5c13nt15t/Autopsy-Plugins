# -*- coding: utf-8 -*-
"""Writes LaTeX. Names found in evidence can hold anything, so all text is escaped."""
from __future__ import unicode_literals

SPECIAL = {
    "\\": "\\textbackslash{}", "{": "\\{", "}": "\\}", "$": "\\$", "&": "\\&", "#": "\\#", "%": "\\%",
    "_": "\\_", "^": "\\textasciicircum{}", "~": "\\textasciitilde{}", '"': "\\textquotedbl{}",
    "'": "\\textquotesingle{}", "`": "\\textasciigrave{}", "-": "-{}", "<": "\\textless{}", ">": "\\textgreater{}",
    "\n": " ", "\r": " ", "\t": " ", "\u00a0": "~", "?": "?{}", "!": "!{}", ",": ",{}", "[": "{[}", "]": "{]}",
}
PRINTABLE = "„“”‚‘’–—…•€·×°§"
MAX_ROWS = 300

PREAMBLE = """% Übersetzen mit XeLaTeX oder LuaLaTeX, zweimal nacheinander.
\\documentclass[a4paper,11pt]{article}
\\usepackage{fontspec}
\\usepackage[ngerman]{babel}
\\usepackage[margin=25mm]{geometry}
\\usepackage{array,booktabs,longtable,xcolor,fancyhdr,lastpage}
\\usepackage{caption}
\\captionsetup[longtable]{position=bottom,skip=6pt}
\\usepackage[hidelinks]{hyperref}
\\setlength{\\parindent}{0pt}
\\setlength{\\parskip}{6pt}
\\setlength{\\emergencystretch}{3em}
\\setlength{\\headheight}{14pt}
% Rote Stellen sind von Hand zu ergänzen oder zu prüfen.
\\newcommand{\\pruefen}[1]{\\textcolor{red}{[#1]}}
"""


def text(value):
    """Escapes a value. Characters the font may lack are shown by number, not dropped."""
    result = []
    for char in "%s" % (value,):
        if char in SPECIAL:
            result.append(SPECIAL[char])
        elif " " <= char <= "~" or "\u00a1" <= char <= "\u017f" and char != "\u00ad" or char in PRINTABLE:
            result.append(char)
        else:
            result.append("{\\footnotesize\\textless{}U+%04X\\textgreater{}}" % ord(char))
    return "".join(result)


def code(value):
    """A path, checksum or key in typewriter letters that can break at line ends."""
    result = []
    run = 0
    for char in "%s" % (value,):
        run += 1
        if char == " ":
            result.append("\\ \\allowbreak{}")
            run = 0
            continue
        result.append(text(char))
        if char in "/\\._-:@" or run >= 8:
            result.append("\\allowbreak{}")
            run = 0
    return "\\texttt{%s}" % "".join(result)


def todo(value):
    return "\\pruefen{%s}" % text(value)


def items(entries):
    if not entries:
        return ""
    return "\\begin{itemize}\n%s\n\\end{itemize}\n" % "\n".join("\\item " + entry for entry in entries)


def table(caption, columns, rows, limit=MAX_ROWS):
    """columns: (heading, share of the page width). Cells are finished LaTeX."""
    widths = "".join(">{\\raggedright\\arraybackslash}p{\\dimexpr %.3f\\linewidth-2\\tabcolsep\\relax}" % share
                     for _, share in columns)
    head = " & ".join("\\textbf{%s}" % text(name) for name, _ in columns)
    lines = ["{\\footnotesize", "\\begin{longtable}{@{}%s@{}}" % widths,
             "\\toprule", head + " \\\\", "\\midrule", "\\endhead",
             "\\bottomrule", "\\endfoot",
             "\\bottomrule", "\\caption{%s}" % text(caption), "\\endlastfoot"]
    lines += [" & ".join(row) + " \\\\" for row in (rows if limit is None else rows[:limit])]
    lines += ["\\end{longtable}", "}"]
    if limit is not None and len(rows) > limit:
        lines.append(todo("Tabelle gekürzt: %d weitere Einträge stehen in Autopsy." % (len(rows) - limit)))
    return "\n".join(lines) + "\n"
