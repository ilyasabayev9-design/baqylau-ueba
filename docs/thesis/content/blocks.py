"""Элементы текста пояснительной записки.

В тексте можно ссылаться:
  {T:ключ} — на таблицу, {F:ключ} — на рисунок, {E:ключ} — на формулу,
  {A:ключ} — на приложение, [@ключ] — на источник (номер по порядку первого упоминания).
Номера проставляет сборщик (build_thesis.py), поэтому порядок элементов можно менять свободно.
"""


def H1(text, key=None):
    """Глава: с новой страницы, прописными буквами (номер пишется в тексте)."""
    return {"kind": "h1", "text": text, "key": key}


def H2(text, key=None):
    return {"kind": "h2", "text": text, "key": key}


def H3(text):
    return {"kind": "h3", "text": text}


def TITLE(text, key=None):
    """Структурный заголовок по центру: ВВЕДЕНИЕ, ЗАКЛЮЧЕНИЕ и т. п."""
    return {"kind": "title", "text": text, "key": key}


def P(text):
    return {"kind": "p", "text": text}


def LI(*items):
    """Маркированный список (тире), каждый пункт — отдельный абзац."""
    return {"kind": "li", "items": list(items)}


def OL(*items):
    """Нумерованный список «1) …»."""
    return {"kind": "ol", "items": list(items)}


def TABLE(key, caption, header, rows, widths, font=12):
    """Таблица: подпись над таблицей, ширины столбцов в сантиметрах (сумма ≤ 17)."""
    return {"kind": "table", "key": key, "caption": caption, "header": header, "rows": rows,
            "widths": widths, "font": font}


def FIG(key, path, caption, width=16.5, landscape=False, crop=None, max_height=22.5):
    """Рисунок: путь относительно корня проекта, ширина в сантиметрах (не больше естественной)."""
    return {"kind": "fig", "key": key, "path": path, "caption": caption, "width": width,
            "landscape": landscape, "crop": crop, "max_height": max_height}


def EQ(key, formula):
    """Формула по центру строки с номером справа; formula — имя построителя OMML в equations.py."""
    return {"kind": "eq", "key": key, "formula": formula}


def CODE(lines):
    return {"kind": "code", "lines": lines}


def APPENDIX(key, letter, title):
    return {"kind": "appendix", "key": key, "letter": letter, "text": title}
