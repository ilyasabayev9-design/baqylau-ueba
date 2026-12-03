"""Сборка пояснительной записки в формате Word по образцу MyDiploma.docx.

Оформление берётся из образца: стили, поля, колонтитулы, титульные страницы, задание,
календарный план, аннотации и таблица содержания. Текст — из пакета content/.

  python docs/thesis/build_thesis.py           # собрать Diploma_UEBA.docx (черновой, без формул)
  powershell -File docs/thesis/finalize.ps1    # Word: формулы, номера страниц, счётчики, PDF

Нумерация таблиц, рисунков, формул и источников выполняется автоматически.
"""
from __future__ import annotations

import copy
import re
import sys
from datetime import datetime
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_COLOR_INDEX
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt
from docx.table import Table
from docx.text.paragraph import Paragraph
from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

from content import back, ch1, ch2, ch3, front, intro  # noqa: E402
from content.refs import REFS  # noqa: E402

TEMPLATE = ROOT / "MyDiploma.docx"
OUT = HERE / "Diploma_UEBA.docx"
BUILD = HERE / "build"
TEXT_WIDTH_CM = 17.0
PORTRAIT_LIMIT = (16.5, 22.5)
LANDSCAPE_LIMIT = (25.0, 14.5)
FRONT_LAST = 151          # последний элемент образца, относящийся к титулу, аннотациям и содержанию
DASH = "–"


# --------------------------------------------------------------------------- нумерация

class Numbering:
    def __init__(self, blocks: list[dict]) -> None:
        self.num: dict[str, str] = {}
        self.refs: list[str] = []
        chapter, counters = None, {}
        for b in blocks:
            kind = b["kind"]
            if kind == "h1":
                chapter = b["text"].split()[0]
                counters = {"t": 0, "f": 0, "e": 0}
            elif kind == "title":
                chapter = None
            elif kind == "appendix":
                chapter = b["letter"]
                counters = {"t": 0, "f": 0, "e": 0}
                self.num[b["key"]] = b["letter"]
            for k, prefix in (("table", "t"), ("fig", "f"), ("eq", "e")):
                if kind == k:
                    counters[prefix] += 1
                    self.num[b["key"]] = f"{chapter}.{counters[prefix]}"
            for text in texts_of(b):
                for key in re.findall(r"\[@([\w]+)\]", text):
                    if key not in REFS:
                        raise KeyError(f"нет источника {key}")
                    if key not in self.refs:
                        self.refs.append(key)

    def resolve(self, text: str) -> str:
        def ref(m):
            kind, key = m.group(1), m.group(2)
            if key not in self.num:
                raise KeyError(f"нет объекта {kind}:{key}")
            return self.num[key]
        text = re.sub(r"\{([TFEA]):(\w+)\}", ref, text)
        text = re.sub(r"\[@(\w+)\]", lambda m: f"[{self.refs.index(m.group(1)) + 1}]", text)
        return text


def texts_of(b: dict) -> list[str]:
    kind = b["kind"]
    if kind in ("p", "h1", "h2", "h3", "title"):
        return [b["text"]]
    if kind in ("li", "ol"):
        return b["items"]
    if kind == "table":
        return [b["caption"], *b["header"], *[c for row in b["rows"] for c in row]]
    if kind == "fig":
        return [b["caption"]]
    return []


# --------------------------------------------------------------------------- низкоуровневые помощники

def add_runs(p: Paragraph, text: str, size: float | None = None, bold: bool = False) -> None:
    """Текст с разметкой **жирный**, _{нижний} и ^{верхний} индексы, ⟪подсветка⟫."""
    for part in re.split(r"(\*\*.+?\*\*|_\{[^}]*\}|\^\{[^}]*\}|⟪[^⟫]*⟫)", text):
        if not part:
            continue
        run_bold, sub, sup, mark = bold, False, False, False
        if part.startswith("**"):
            part, run_bold = part[2:-2], True
        elif part.startswith("_{"):
            part, sub = part[2:-1], True
        elif part.startswith("^{"):
            part, sup = part[2:-1], True
        elif part.startswith("⟪"):
            part, mark = part[1:-1], True
        r = p.add_run(part)
        r.bold = run_bold or None
        if sub:
            r.font.subscript = True
        if sup:
            r.font.superscript = True
        if mark:
            r.font.highlight_color = WD_COLOR_INDEX.YELLOW
        if size:
            r.font.size = Pt(size)


def fmt(p: Paragraph, align=None, indent: float | None = None, keep_next=False, page_break=False) -> Paragraph:
    pf = p.paragraph_format
    if align is not None:
        p.alignment = align
    if indent is not None:
        pf.first_line_indent = Cm(indent)
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    if keep_next:
        pf.keep_with_next = True
    if page_break:
        pf.page_break_before = True
    return p


def bookmark(p: Paragraph, name: str, ident: int) -> None:
    start = OxmlElement("w:bookmarkStart")
    start.set(qn("w:id"), str(ident))
    start.set(qn("w:name"), name)
    end = OxmlElement("w:bookmarkEnd")
    end.set(qn("w:id"), str(ident))
    first_run = p._p.find(qn("w:r"))
    if first_run is not None:
        first_run.addprevious(start)
    else:
        p._p.append(start)
    p._p.append(end)


def add_field(p: Paragraph, instr: str, placeholder: str = "0") -> None:
    def fld(kind):
        r = OxmlElement("w:r")
        c = OxmlElement("w:fldChar")
        c.set(qn("w:fldCharType"), kind)
        r.append(c)
        return r
    p._p.append(fld("begin"))
    r = OxmlElement("w:r")
    t = OxmlElement("w:instrText")
    t.set(qn("xml:space"), "preserve")
    t.text = f" {instr} "
    r.append(t)
    p._p.append(r)
    p._p.append(fld("separate"))
    p.add_run(placeholder)
    p._p.append(fld("end"))


def set_text(p: Paragraph, text: str, run_index: int = 0) -> None:
    """Заменить текст абзаца, сохранив формат выбранного прогона образца."""
    runs = p.runs
    if not runs:
        p.add_run()
        runs = p.runs
    proto = copy.deepcopy(runs[min(run_index, len(runs) - 1)]._r.find(qn("w:rPr")))
    breaks = [r for r in runs if _is_break(r)]
    text_first = bool(breaks) and _text_before_break(p)
    anchor = OxmlElement("w:r")
    if breaks and not text_first:
        breaks[-1]._r.addnext(anchor)
    else:
        runs[0]._r.addprevious(anchor)
    for r in runs:
        if r in breaks:
            for child in list(r._r):
                if child.tag not in (qn("w:rPr"), qn("w:br")):
                    r._r.remove(child)
        else:
            r._r.getparent().remove(r._r)
    if breaks and text_first:
        breaks[0]._r.addprevious(anchor)
    _fill_like(p, anchor, proto, text)
    anchor.getparent().remove(anchor)


def set_parts(p: Paragraph, parts: list[tuple[str, int]]) -> None:
    """Абзац из нескольких частей, каждая — в формате указанного прогона образца."""
    runs = [r for r in p.runs if not _is_break(r)]
    protos = [copy.deepcopy(r._r.find(qn("w:rPr"))) for r in runs]
    anchor = runs[0]._r
    for text, idx in parts:
        _fill_like(p, anchor, protos[min(idx, len(protos) - 1)], text)
    for r in runs:
        r._r.getparent().remove(r._r)


def _is_break(run) -> bool:
    """Прогон с разрывом страницы из образца сохраняется как есть."""
    return any(br.get(qn("w:type")) == "page" for br in run._r.iter(qn("w:br")))


def _text_before_break(p: Paragraph) -> bool:
    for el in p._p.iter(qn("w:t"), qn("w:br")):
        if el.tag == qn("w:br") and el.get(qn("w:type")) == "page":
            return False
        if el.tag == qn("w:t") and el.text and el.text.strip():
            return True
    return False


def clear_para(p: Paragraph) -> None:
    for child in list(p._p):
        if child.tag != qn("w:pPr"):
            p._p.remove(child)


def _fill_like(p: Paragraph, anchor, rpr, text: str) -> None:
    for piece in re.split(r"(⟪[^⟫]*⟫)", text):
        if not piece:
            continue
        mark = piece.startswith("⟪")
        if mark:
            piece = piece[1:-1]
        r = OxmlElement("w:r")
        if rpr is not None:
            r.append(copy.deepcopy(rpr))
        anchor.addprevious(r)
        from docx.text.run import Run
        run = Run(r, p)
        run.text = piece
        if mark:
            run.font.highlight_color = WD_COLOR_INDEX.YELLOW


def replace_in(element, mapping: dict[str, str], doc) -> None:
    """Заменить подстроки во всех абзацах элемента (абзац или таблица)."""
    paras = []
    if element.tag == qn("w:p"):
        paras = [Paragraph(element, doc)]
    else:
        paras = [Paragraph(e, doc) for e in element.iter(qn("w:p"))]
    for p in paras:
        full = "".join(r.text for r in p.runs)
        new = full
        for old, rep in mapping.items():
            new = new.replace(old, rep)
        if new != full and p.runs:
            set_text(p, new)


def cell_text(cell, text: str, doc, size=12, bold=False, align=WD_ALIGN_PARAGRAPH.LEFT) -> None:
    paras = cell.paragraphs
    for extra in paras[1:]:
        extra._p.getparent().remove(extra._p)
    p = paras[0]
    for r in p.runs:
        r._r.getparent().remove(r._r)
    for i, line in enumerate(text.split("\n")):
        if i:
            p = cell.add_paragraph()
        fmt(p, align=align, indent=0)
        add_runs(p, line, size=size, bold=bold)


# --------------------------------------------------------------------------- титульная часть

def build_front(doc, elements: list, counts: dict) -> None:
    """Title pages, assignment and schedule: the sample's English wording with our data."""
    P_ = lambda i: Paragraph(elements[i], doc)   # noqa: E731
    f = front
    # cover
    (n1, s1), (n2, s2), (n3, s3) = f.STUDENTS
    set_text(P_(9), n1)
    set_text(P_(10), n2)
    third = copy.deepcopy(elements[10])
    elements[10].addnext(third)
    set_text(Paragraph(third, doc), n3)
    set_text(P_(13), f.TOPIC)
    set_parts(P_(21), [("Educational Program: ", 0), (f.PROGRAM, 2)])
    set_text(P_(42), f"{f.CITY} {f.YEAR}")
    # title page
    for i, text in zip(range(52, 57), ("Approved", "Head of Department,", f.HEAD_TITLE, f.HEAD_NAME,
                                       f"«_____»________________ {f.YEAR}")):
        set_text(P_(i), text)
    set_text(P_(62), f.TOPIC)
    set_parts(P_(64), [("Education program ", 0), (f.PROGRAM, 1)])
    t = Table(elements[67], doc)
    replace_in(elements[67], {"2026": f.YEAR}, doc)
    set_text(t.rows[1].cells[0].paragraphs[0], s1)
    set_text(t.rows[2].cells[0].paragraphs[0], s2)
    set_text(t.rows[4].cells[0].paragraphs[0], f.ADVISOR_SHORT)
    row3 = copy.deepcopy(t.rows[2]._tr)
    t.rows[2]._tr.addnext(row3)
    set_text(t.rows[3].cells[0].paragraphs[0], s3)
    set_text(P_(75), f"{f.CITY} {f.YEAR}")
    # assignment
    set_parts(P_(80), [("Educational program: ", 0), (f.PROGRAM, 1)])
    set_parts(P_(84), [("Students: ", 0), (f"{n1}, {n2}, {n3}", 2)])
    set_parts(P_(86), [("Diploma project topic: «", 0), (f.TOPIC, 3), ("»", 4)])
    set_text(P_(88), f"Approved by IITU order № _______ dated	«_____»______________{f.YEAR}")
    set_text(P_(90), f"Diploma project submission date	«_____»______________{f.YEAR}")
    set_text(P_(93), f.INITIAL_DATA)
    for i, text in zip(range(96, 102), f.ISSUES):
        set_parts(P_(i), [(f"{i - 95}.", 0), ("	" + text, 1)])
    for i, text in zip((105, 106, 107), f.ATTACHMENTS):
        set_text(P_(i), text)
    t = Table(elements[111], doc)
    replace_in(elements[111], {"2026": f.YEAR}, doc)
    cell = t.rows[2].cells[1]
    for extra in cell.paragraphs[1:]:
        extra._p.getparent().remove(extra._p)
    set_text(cell.paragraphs[0], f.COMPLIANCE)
    P_(113).runs[-1].text = f.YEAR[-2:]
    # schedule
    set_text(P_(120), f"{s1}, {s2}, {s3}")
    set_parts(P_(121), [("Title: ", 0), (f.TOPIC, 1)])
    t = Table(elements[122], doc)
    for r, (stage, when) in zip(t.rows[1:], f.CALENDAR):
        set_text(r.cells[1].paragraphs[0], stage)
        set_text(r.cells[2].paragraphs[0], when)
    for r in list(t.rows)[1 + len(f.CALENDAR):]:
        t._tbl.remove(r._tr)
    t = Table(elements[124], doc)
    set_text(t.rows[0].cells[0].paragraphs[-1], f"Student:		{s1}")
    set_text(t.rows[1].cells[0].paragraphs[-1], f"Student:		{s2}")
    row3 = copy.deepcopy(t.rows[1]._tr)
    t.rows[1]._tr.addnext(row3)
    set_text(t.rows[2].cells[0].paragraphs[-1], f"Student:		{s3}")
    cell = t.rows[3].cells[0]
    paras = [p for p in cell.paragraphs if p.text.strip()]
    set_text(paras[0], f"Research advisor: {f.ADVISOR_SHORT}")
    # abstracts
    for heading, idxs, lines in ((127, (129, 130, 131, 132, 133), f.ANNOTATION_KZ),
                                 (135, (137, 138, 139, 140, 141), f.ANNOTATION_RU),
                                 (142, (144, 145, 146, 147, 148), f.ANNOTATION_EN)):
        for i, text in zip(idxs, lines):
            if text:
                for k, v in counts.items():
                    text = text.replace(k, v)
                set_text(P_(i), text)
    # the topic and programme on the cover are longer than in the sample: drop some blank lines
    for i in range(35, 41):
        if not P_(i).text.strip():
            elements[i].getparent().remove(elements[i])


def build_contents(doc, table_el, entries: list[tuple[str, str, str]]) -> None:
    t = Table(table_el, doc)
    proto = {"title": copy.deepcopy(t.rows[0]._tr), "h1": copy.deepcopy(t.rows[1]._tr),
             "h2": copy.deepcopy(t.rows[2]._tr)}
    for row in list(t.rows):
        t._tbl.remove(row._tr)
    for kind, num, text, key in entries:
        tr = copy.deepcopy(proto[kind])
        t._tbl.append(tr)
        row = t.rows[-1]
        set_text(row.cells[0].paragraphs[0], num)
        set_text(row.cells[1].paragraphs[0], text)
        p = row.cells[2].paragraphs[0]
        for r in p.runs:
            r._r.getparent().remove(r._r)
        add_field(p, f"PAGEREF _h_{key} \\h")


# --------------------------------------------------------------------------- основной текст

class Writer:
    def __init__(self, doc, anchor, numbering: Numbering, body_sect) -> None:
        self.doc, self.anchor, self.n = doc, anchor, numbering
        self.body_sect = body_sect
        self.bm = 100
        self.contents: list[tuple[str, str, str, str]] = []
        BUILD.mkdir(exist_ok=True)

    def para(self) -> Paragraph:
        p = OxmlElement("w:p")
        self.anchor.addprevious(p)
        return Paragraph(p, self.doc)

    def blank(self, n=1, align=None, keep_next=False) -> None:
        for _ in range(n):
            fmt(self.para(), align=align, indent=0, keep_next=keep_next)

    def text_para(self, text: str, align=None, indent=None, keep_next=False, page_break=False) -> Paragraph:
        p = fmt(self.para(), align=align, indent=indent, keep_next=keep_next, page_break=page_break)
        add_runs(p, self.n.resolve(text))
        return p

    def mark(self, p: Paragraph, key: str | None) -> None:
        if key:
            self.bm += 1
            bookmark(p, f"_h_{key}", self.bm)

    # блоки
    def h1(self, b) -> None:
        p = self.text_para(b["text"], keep_next=True, page_break=True)
        self.mark(p, b["key"])
        self.blank(keep_next=True)
        num, title = b["text"].split(" ", 1)
        self.contents.append(("h1", num, title, b["key"]))

    def title(self, b) -> None:
        p = self.text_para(b["text"], align=WD_ALIGN_PARAGRAPH.CENTER, indent=0, keep_next=True, page_break=True)
        self.mark(p, b["key"])
        self.blank(align=WD_ALIGN_PARAGRAPH.CENTER, keep_next=True)
        self.contents.append(("title", "", b["text"], b["key"]))

    def appendix(self, b) -> None:
        p = self.text_para(f"APPENDIX {b['letter']}", align=WD_ALIGN_PARAGRAPH.CENTER, indent=0,
                           keep_next=True, page_break=True)
        self.mark(p, b["key"])
        self.blank(align=WD_ALIGN_PARAGRAPH.CENTER)
        self.text_para(b["text"], align=WD_ALIGN_PARAGRAPH.CENTER, indent=0, keep_next=True)
        self.blank(align=WD_ALIGN_PARAGRAPH.CENTER)
        self.contents.append(("title", "", f"APPENDIX {b['letter']} {DASH} {b['text']}", b["key"]))

    def h2(self, b) -> None:
        self.blank(2)
        p = self.text_para(b["text"], keep_next=True)
        self.mark(p, b["key"])
        self.blank(keep_next=True)
        num, _, title = b["text"].partition(" ")
        if num[0].isdigit() and b["key"]:
            self.contents.append(("h2", num, title, b["key"]))

    def h3(self, b) -> None:
        self.blank(2)
        self.text_para(b["text"], keep_next=True)

    def p(self, b) -> None:
        self.text_para(b["text"])

    def li(self, b) -> None:
        for item in b["items"]:
            self.text_para(f"{DASH} {item}")

    def ol(self, b) -> None:
        for i, item in enumerate(b["items"], 1):
            self.text_para(f"{i}) {item}")

    def table(self, b) -> None:
        cap = self.text_para(f"Table {self.n.num[b['key']]} {DASH} {b['caption']}", keep_next=True)
        cap.paragraph_format.keep_together = True
        widths = fit_widths(b["widths"], b["header"], b["rows"], b["font"])
        scale = min(1.0, TEXT_WIDTH_CM / sum(widths))
        widths = [w * scale for w in widths]
        tbl = self.doc.add_table(rows=1 + len(b["rows"]), cols=len(b["header"]))
        self.anchor.addprevious(tbl._tbl)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        borders(tbl)
        tbl.autofit = False
        for r, values in enumerate([b["header"], *b["rows"]]):
            row = tbl.rows[r]
            for c, value in enumerate(values):
                cell = row.cells[c]
                cell.width = Cm(widths[c])
                cell_text(cell, self.n.resolve(value), self.doc, size=b["font"],
                          align=WD_ALIGN_PARAGRAPH.CENTER if r == 0 else WD_ALIGN_PARAGRAPH.LEFT)
            if r == 0:
                trpr = row._tr.get_or_add_trPr()
                h = OxmlElement("w:tblHeader")
                trpr.append(h)
            cant = OxmlElement("w:cantSplit")
            row._tr.get_or_add_trPr().append(cant)
        grid = tbl._tbl.tblGrid
        for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
            gc.set(qn("w:w"), str(int(w / 2.54 * 1440)))
        self.blank()

    def fig(self, b) -> None:
        path = ROOT / b["path"]
        img = Image.open(path)
        if b["crop"]:
            img = img.crop(b["crop"])
            path = BUILD / f"{b['key']}.png"
            img.save(path)
        w_px, h_px = img.size
        dpi = img.info.get("dpi", (0, 0))[0] or 0
        natural = w_px / dpi * 2.54 if dpi and dpi > 100 else 1e9
        lim_w, lim_h = LANDSCAPE_LIMIT if b["landscape"] else (min(b["width"], PORTRAIT_LIMIT[0]), b["max_height"])
        if b["landscape"]:
            lim_w = min(lim_w, max(b["width"], LANDSCAPE_LIMIT[0]))
        width = min(natural, lim_w)
        if width * h_px / w_px > lim_h:
            width = lim_h * w_px / h_px
        if b["landscape"]:
            self.section_break(landscape=False)
        p = fmt(self.para(), align=WD_ALIGN_PARAGRAPH.CENTER, indent=0, keep_next=True)
        p.add_run().add_picture(str(path), width=Cm(width))
        self.blank(align=WD_ALIGN_PARAGRAPH.CENTER)
        cap = self.text_para(f"Figure {self.n.num[b['key']]} {DASH} {b['caption']}", align=WD_ALIGN_PARAGRAPH.CENTER,
                             indent=0)
        cap.paragraph_format.keep_together = True
        if b["landscape"]:
            self.section_break(landscape=True)
        else:
            self.blank(align=WD_ALIGN_PARAGRAPH.CENTER)

    def eq(self, b) -> None:
        """Выключная формула; «#(n)» в линейной записи Word даёт номер у правого края."""
        p = fmt(self.para(), align=WD_ALIGN_PARAGRAPH.CENTER, indent=0)
        p.add_run(f"⟦EQ⟧{b['formula']}#({self.n.num[b['key']]})⟦/EQ⟧")

    def code(self, b) -> None:
        for line in b["lines"]:
            p = fmt(self.para(), align=WD_ALIGN_PARAGRAPH.LEFT, indent=0)
            r = p.add_run(line if line else " ")
            r.font.name = "Courier New"
            r._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:hAnsi"), "Courier New")
            r.font.size = Pt(9)
        self.blank()

    def section_break(self, landscape: bool) -> None:
        """Завершить текущий раздел (portrait/landscape) абзацем с sectPr."""
        sect = copy.deepcopy(self.body_sect)
        pg = sect.find(qn("w:pgSz"))
        if landscape:
            pg.set(qn("w:w"), "16838")
            pg.set(qn("w:h"), "11906")
            pg.set(qn("w:orient"), "landscape")
        p = self.para()
        fmt(p, indent=0)
        p._p.get_or_add_pPr().append(sect)

    def write(self, blocks) -> None:
        for b in blocks:
            getattr(self, b["kind"])(b)


def borders(tbl) -> None:
    tblpr = tbl._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{side}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:space"), "0")
        e.set(qn("w:color"), "auto")
        b.append(e)
    tblpr.append(b)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblpr.append(layout)


def auto_widths(header, rows, font: float = 12) -> list[float]:
    """Ширины столбцов: не уже самого длинного слова, остаток — по объёму текста."""
    char = 0.23 * font / 12
    n = len(header)
    minimum, weights = [], []
    for c in range(n):
        cells = [str(r[c]) for r in [header, *rows]]
        word = max(len(w) for text in cells for w in re.split(r"[\s/]+", text) if w) if any(cells) else 1
        minimum.append(word * char + 0.45)
        weights.append(max(1.0, min(max(len(t) for t in cells), 80) ** 0.8))
    spare = TEXT_WIDTH_CM - sum(minimum)
    if spare <= 0:
        return [TEXT_WIDTH_CM * m / sum(minimum) for m in minimum]
    total = sum(weights)
    return [m + spare * w / total for m, w in zip(minimum, weights)]


def fit_widths(given, header, rows, font: float = 12) -> list[float]:
    """Given widths, widened so that no word is broken; the excess is taken from wider columns."""
    auto = auto_widths(header, rows, font)
    if not given:
        return auto
    char = 0.23 * font / 12
    minimum = []
    for c in range(len(header)):
        cells = [str(r[c]) for r in [header, *rows]]
        word = max((len(w) for t in cells for w in re.split(r"[\s/]+", t) if w), default=1)
        minimum.append(word * char + 0.45)
    widths = [max(g, m) for g, m in zip(given, minimum)]
    excess = sum(widths) - TEXT_WIDTH_CM
    if excess > 0:
        slack = [w - m for w, m in zip(widths, minimum)]
        total = sum(slack)
        if total <= excess:
            return auto
        widths = [w - excess * sl / total for w, sl in zip(widths, slack)]
    return widths


def plural(n: int, one: str, few: str, many: str) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} {one}"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return f"{n} {few}"
    return f"{n} {many}"


# --------------------------------------------------------------------------- сборка

def main() -> None:
    blocks = (intro.BLOCKS + ch1.BLOCKS + ch2.BLOCKS + ch3.BLOCKS + back.CONCLUSION
              + [{"kind": "title", "text": "REFERENCES", "key": "refs"}]
              + back.APPENDICES)
    numbering = Numbering(blocks)
    n_tables = sum(b["kind"] == "table" for b in blocks)
    n_figs = sum(b["kind"] == "fig" for b in blocks)
    n_apps = sum(b["kind"] == "appendix" for b in blocks)
    n_refs = len(numbering.refs)
    counts = {"§TABLES§": str(n_tables), "§FIGURES§": str(n_figs), "§REFS§": str(n_refs), "§APPS§": str(n_apps),
              "§TABLES_RU§": plural(n_tables, "таблицу", "таблицы", "таблиц"),
              "§FIGURES_RU§": plural(n_figs, "рисунок", "рисунка", "рисунков"),
              "§REFS_RU§": plural(n_refs, "источник", "источника", "источников"),
              "§APPS_RU§": plural(n_apps, "приложение", "приложения", "приложений")}

    doc = Document(str(TEMPLATE))
    body = doc.element.body
    elements = list(body.iterchildren())
    body_sect = elements[-1]
    pgnum = body_sect.find(qn("w:pgNumType"))
    if pgnum is not None:
        body_sect.remove(pgnum)
    for el in elements[FRONT_LAST + 1:-1]:
        body.remove(el)
    build_front(doc, elements, counts)

    writer = Writer(doc, body_sect, numbering, body_sect)
    main_blocks = intro.BLOCKS + ch1.BLOCKS + ch2.BLOCKS + ch3.BLOCKS + back.CONCLUSION
    writer.write(main_blocks)
    writer.title({"text": "REFERENCES", "key": "refs"})
    for i, key in enumerate(numbering.refs, 1):
        writer.text_para(f"[{i}] {REFS[key]}", align=WD_ALIGN_PARAGRAPH.LEFT)
    writer.write(back.APPENDICES)
    build_contents(doc, elements[150], writer.contents)

    # неиспользуемые изображения и ссылки образца
    xml = doc.element.xml
    part = doc.part
    for rid, rel in list(part.rels.items()):
        if ("image" in rel.reltype or "hyperlink" in rel.reltype) and f'"{rid}"' not in xml:
            part.drop_rel(rid)
    cp = doc.core_properties
    cp.author = ""
    cp.last_modified_by = ""
    cp.title = front.TOPIC
    cp.subject = "Diploma project"
    cp.keywords = "UEBA, insider threats, machine learning"
    cp.comments = ""
    cp.revision = 1
    cp.created = cp.modified = datetime.now()
    doc.save(str(OUT))
    print(f"{OUT.name}: таблиц {n_tables}, рисунков {n_figs}, источников {n_refs}, приложений {n_apps}, "
          f"пунктов содержания {len(writer.contents)}")
    unused = sorted(set(REFS) - set(numbering.refs))
    if unused:
        print("источники без ссылок (в список не вошли):", ", ".join(unused))


if __name__ == "__main__":
    main()
