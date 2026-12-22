"""A table as a file: CSV for any tool, xlsx for Excel, Numbers and LibreOffice. Standard library only.

It knows rows of text and whole numbers, nothing about findings: the first row is the header.

Text in a row can come from the repository under review (a file name, a package name) or from a model, so:
- A CSV cell that starts like a formula (= + - @, a tab or a carriage return, or the fullwidth = + - @ that
  some spreadsheets read as the same) gets a leading apostrophe, so Excel and LibreOffice show it as text
  instead of running it (CSV injection, CWE-1236). So does each place in a cell where a spreadsheet can start
  a cell of its own: after a ";" (Excel reads a CSV by ";" where that is the list separator, as in much of
  Europe), after a tab (LibreOffice can be told to split by tabs) and after a line break (which ends a row once
  the cell is cut at one of those). That puts a ' before some lines of a cell, a "- " list item among them; the
  xlsx keeps the text as written.
- An xlsx cell is written as a string cell, which a spreadsheet never evaluates, so it keeps its text as is.
- Characters XML 1.0 forbids, and bidirectional controls that can make a file name read backwards, are dropped
  from both; a cell is cut to the 32,767 characters a spreadsheet cell holds.
"""
import csv
import io
import re
import zipfile

FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠")
# A ";", a tab or a line break, then (past spaces and quotes, which a reader drops) the start of a formula: the
# apostrophe goes right after it, where the new cell would begin.
SPLIT_FORMULA = re.compile("([;\t\n])(?=[ \"]*[=+\\-@＝＋－＠])")
# Not allowed in XML 1.0 (C0 controls but tab and line breaks, lone surrogates, U+FFFE, U+FFFF), and the
# bidirectional overrides and isolates.
DROP = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿‪-‮⁦-⁩]")
MAX_CELL = 32767
ZIP_TIME = (1980, 1, 1, 0, 0, 0)  # the same bytes for the same rows
BOM = "\ufeff"


def clean(value):
    """The text of a cell: '' for None, line breaks as \\n, forbidden characters dropped, cut to MAX_CELL."""
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return DROP.sub("", text)[:MAX_CELL]


def csv_cell(value):
    """A CSV cell that no spreadsheet reads as a formula. Whole numbers stay numbers."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    raw = "" if value is None else str(value)
    text = SPLIT_FORMULA.sub(r"\1'", clean(raw))
    # the raw first character, for a tab or a carriage return; after spaces and dropped characters, for the rest
    if raw[:1] in FORMULA_START or text.lstrip()[:1] in FORMULA_START:
        return "'" + text
    return text


def csv_bytes(rows):
    """UTF-8 with a byte order mark, so Excel reads Korean as Korean, and CRLF line ends."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    for row in rows:
        writer.writerow([csv_cell(v) for v in row])
    return (BOM + buf.getvalue()).encode("utf-8")


def header_of(path):
    """The first row of a CSV or xlsx file this module wrote, or None for any other file: what a caller checks
    before it writes over one. It reads 64 KB of the file at most, as text, and no XML parser sees it."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(65536)
        if head.startswith(BOM.encode("utf-8")):
            return next(csv.reader([head[3:].split(b"\r\n", 1)[0].decode("utf-8")]), None)
        if head.startswith(b"PK"):
            with zipfile.ZipFile(path) as z:
                ws = _read(z, "xl/worksheets/sheet1.xml")
                strings = [_unescape(t) for t in re.findall(r"<si><t[^>]*>([^<]*)</t></si>", _read(z, "xl/sharedStrings.xml"))]
            row = re.search(r'<row r="1">(.*?)</row>', ws)
            return [strings[int(i)] for i in re.findall(r'<c [^>]*t="s"[^>]*><v>(\d+)</v></c>', row.group(1))] if row else None
    except (OSError, ValueError, KeyError, IndexError, csv.Error, zipfile.BadZipFile):
        return None
    return None


def _read(z, name):
    """The first 64 KB of a part, so a part that unpacks to gigabytes costs nothing; a character cut at the end
    is replaced."""
    with z.open(name) as fh:
        return fh.read(65536).decode("utf-8", "replace")


def _unescape(text):
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


# ------------------------------------------------------------------ xlsx

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
CT = "application/vnd.openxmlformats-officedocument.spreadsheetml."

CONTENT_TYPES = (HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                 '<Default Extension="xml" ContentType="application/xml"/>'
                 f'<Override PartName="/xl/workbook.xml" ContentType="{CT}sheet.main+xml"/>'
                 f'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="{CT}worksheet+xml"/>'
                 f'<Override PartName="/xl/styles.xml" ContentType="{CT}styles+xml"/>'
                 f'<Override PartName="/xl/sharedStrings.xml" ContentType="{CT}sharedStrings+xml"/>'
                 '</Types>')
ROOT_RELS = (HEAD + f'<Relationships xmlns="{PKG_REL}">'
             f'<Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
WORKBOOK_RELS = (HEAD + f'<Relationships xmlns="{PKG_REL}">'
                 f'<Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/>'
                 f'<Relationship Id="rId2" Type="{REL}/styles" Target="styles.xml"/>'
                 f'<Relationship Id="rId3" Type="{REL}/sharedStrings" Target="sharedStrings.xml"/></Relationships>')
# Style 0 is the default, 1 the header (bold), 2 the body; both wrap long text and keep it at the top of the row.
STYLES = (HEAD + f'<styleSheet xmlns="{NS}">'
          '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
          '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
          '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
          '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
          '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
          '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
          '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1">'
          '<alignment vertical="top" wrapText="1"/></xf>'
          '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">'
          '<alignment vertical="top" wrapText="1"/></xf></cellXfs>'
          '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
HEADER_STYLE, BODY_STYLE = 1, 2


def xml_text(value):
    """Text for an XML element: & < > escaped, after clean()."""
    return clean(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def column(n):
    """A1-style column letters for a column number from 1: 1 -> A, 27 -> AA."""
    out = ""
    while n:
        n, r = divmod(n - 1, 26)
        out = chr(65 + r) + out
    return out


def sheet_name(name):
    """A sheet name Excel accepts: no []:*?/\\, no apostrophe at either end, at most 31 characters, not empty."""
    name = re.sub(r"[\[\]:*?/\\]", " ", clean(name)).strip().strip("'")[:31].strip()
    return name or "Sheet1"


def _cells(rows):
    """(sheetData XML, shared strings): text goes into the shared table, which every reader supports."""
    strings, index, out = [], {}, []
    for r, row in enumerate(rows, 1):
        style = HEADER_STYLE if r == 1 else BODY_STYLE
        cells = []
        for c, value in enumerate(row, 1):
            ref = f"{column(c)}{r}"
            if isinstance(value, int) and not isinstance(value, bool):
                cells.append(f'<c r="{ref}" s="{style}"><v>{value}</v></c>')
                continue
            text = clean(value)
            if not text:
                continue
            if text not in index:
                index[text] = len(strings)
                strings.append(text)
            cells.append(f'<c r="{ref}" t="s" s="{style}"><v>{index[text]}</v></c>')
        out.append(f'<row r="{r}">{"".join(cells)}</row>')
    return "".join(out), strings


def _worksheet(rows, widths):
    data, strings = _cells(rows)
    last = f"{column(max(len(r) for r in rows) if rows else 1)}{max(len(rows), 1)}"
    cols = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
    sheet = (HEAD + f'<worksheet xmlns="{NS}"><dimension ref="A1:{last}"/>'
             '<sheetViews><sheetView workbookViewId="0">'
             '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
             '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>'
             '<sheetFormatPr defaultRowHeight="15"/>'
             + (f"<cols>{cols}</cols>" if cols else "") + f"<sheetData>{data}</sheetData></worksheet>")
    shared = (HEAD + f'<sst xmlns="{NS}" count="{len(strings)}" uniqueCount="{len(strings)}">'
              + "".join(f'<si><t xml:space="preserve">{xml_text(s)}</t></si>' for s in strings) + "</sst>")
    return sheet, shared


def xlsx_bytes(rows, widths=(), name="Sheet1"):
    """One sheet: the first row bold and frozen, long text wrapped, column widths in characters."""
    sheet, shared = _worksheet(rows, widths)
    workbook = (HEAD + f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets>'
                f'<sheet name="{xml_text(sheet_name(name)).replace(chr(34), "&quot;")}" sheetId="1" r:id="rId1"/>'
                '</sheets></workbook>')
    parts = [("[Content_Types].xml", CONTENT_TYPES), ("_rels/.rels", ROOT_RELS), ("xl/workbook.xml", workbook),
             ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS), ("xl/styles.xml", STYLES),
             ("xl/sharedStrings.xml", shared), ("xl/worksheets/sheet1.xml", sheet)]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, text in parts:
            info = zipfile.ZipInfo(path, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, text.encode("utf-8"))
    return buf.getvalue()
