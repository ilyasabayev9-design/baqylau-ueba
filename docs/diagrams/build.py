"""Сборка диаграмм для второй главы пояснительной записки.

Исходники — в каталоге src/ (язык DOT пакета Graphviz); диаграммы последовательности
описаны прямо в этом файле и рисуются matplotlib. Для каждой диаграммы создаются
SVG (вектор, вставляется в Word 2016+ и масштабируется без потерь) и PNG (200 dpi).

Запуск:  python docs/diagrams/build.py
Нужны Graphviz (команда dot) и пакет matplotlib.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
DPI = 200


def render_dot() -> list[str]:
    dot = shutil.which("dot")
    if dot is None:
        sys.exit("Graphviz не найден: установите его и добавьте команду dot в PATH.")
    made = []
    for source in sorted(SRC.glob("*.dot")):
        for fmt, extra in (("svg", []), ("png", [f"-Gdpi={DPI}"])):
            target = HERE / f"{source.stem}.{fmt}"
            subprocess.run([dot, f"-T{fmt}", *extra, str(source), "-o", str(target)], check=True)
        made.append(source.stem)
    return made


# --- Диаграммы последовательности (UML) -------------------------------------

def sequence(name: str, participants: list[str], steps: list[tuple], out: Path = HERE) -> str:
    """Нарисовать диаграмму последовательности.

    steps — кортежи (от, к, текст[, вид]); вид: "call" (по умолчанию), "return" (пунктир),
    "self" (обращение к себе), "note" (примечание над участником `от`).
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyArrowPatch, Rectangle

    plt.rcParams["font.family"] = "DejaVu Sans"
    plt.rcParams["svg.fonttype"] = "none"
    # Ширина рассчитана на лист А4 (16,5 см): при вставке без масштабирования шрифт остаётся 8 пт.
    gap, row, top = 2.45, 0.62, 1.1
    x = {p: i * gap for i, p in enumerate(participants)}
    height = top + row * (len(steps) + 1)
    fig, ax = plt.subplots(figsize=(6.4, 0.3 * (len(steps) + 4)))
    ax.set_xlim(-gap / 2, (len(participants) - 1) * gap + gap / 2)
    ax.set_ylim(height, -0.2)
    ax.axis("off")

    for p in participants:
        ax.add_patch(Rectangle((x[p] - 1.16, 0.0), 2.32, 0.72, facecolor="#e6e6e6", edgecolor="#222222", lw=1.0))
        ax.text(x[p], 0.36, p, ha="center", va="center", fontsize=7, fontweight="bold")
        ax.plot([x[p], x[p]], [0.72, height - 0.1], color="#555555", lw=0.8, ls=(0, (4, 3)))

    for n, step in enumerate(steps, start=1):
        src, dst, text = step[:3]
        kind = step[3] if len(step) > 3 else "call"
        y = top + row * n
        label = f"{n}. {text}"
        if kind == "note":
            ax.add_patch(Rectangle((x[src] - 1.1, y - 0.24), 2.2, 0.44, facecolor="#f7f7f7", edgecolor="#555555", lw=0.7))
            ax.text(x[src], y - 0.02, text, ha="center", va="center", fontsize=7, style="italic")
            continue
        if kind == "self":
            ax.add_patch(FancyArrowPatch((x[src], y - 0.2), (x[src], y + 0.08), connectionstyle="arc3,rad=-1.6",
                                         arrowstyle="-|>", mutation_scale=9, color="#222222", lw=1.0))
            ax.text(x[src] + 0.42, y - 0.06, label, ha="left", va="center", fontsize=7.5)
            continue
        ax.add_patch(FancyArrowPatch((x[src], y), (x[dst], y), arrowstyle="-|>" if kind == "call" else "->",
                                     mutation_scale=10, color="#222222", lw=1.0,
                                     ls="-" if kind == "call" else (0, (5, 3)), shrinkA=0, shrinkB=0))
        ax.text((x[src] + x[dst]) / 2, y - 0.09, label, ha="center", va="bottom", fontsize=7.5,
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.6})

    fig.savefig(out / f"{name}.svg", bbox_inches="tight", pad_inches=0.1)
    fig.savefig(out / f"{name}.png", dpi=DPI, bbox_inches="tight", pad_inches=0.1)
    plt.close(fig)
    return name


def render_sequences() -> list[str]:
    detection = sequence(
        "06_sequence_detection",
        ["Сотрудник", "Портал", "API UEBA", "Kafka", "Конвейер", "SQLite", "OpenSearch"],
        [
            ("Сотрудник", "Портал", "скачать документ"),
            ("Портал", "API UEBA", "GET /access/{user}"),
            ("API UEBA", "Портал", "allow (риск 12)", "return"),
            ("Портал", "Сотрудник", "файл", "return"),
            ("Портал", "API UEBA", "POST /ingest"),
            ("API UEBA", "Kafka", "publish, acks=all"),
            ("API UEBA", "Портал", "202 Accepted", "return"),
            ("Kafka", "Конвейер", "пачка событий"),
            ("Конвейер", "SQLite", "ECS-документ"),
            ("Конвейер", "Конвейер", "признаки, ML, индикаторы", "self"),
            ("Конвейер", "SQLite", "алерты, риск 70"),
            ("Конвейер", "Kafka", "commit смещения"),
            ("Конвейер", "OpenSearch", "индексация"),
            ("Сотрудник", "Портал", "скачать ещё документ"),
            ("Портал", "API UEBA", "GET /access/{user}"),
            ("API UEBA", "Портал", "restrict (риск 70)", "return"),
            ("Портал", "Сотрудник", "403: временно недоступно", "return"),
            ("Портал", "API UEBA", "access_restricted"),
        ])
    investigation = sequence(
        "07_sequence_investigation",
        ["Аналитик", "SOC-консоль", "API UEBA", "SQLite", "Портал", "Канал\nуведомлений"],
        [
            ("API UEBA", "Канал\nуведомлений", "уведомление: открыт инцидент"),
            ("Аналитик", "SOC-консоль", "открыть инцидент"),
            ("SOC-консоль", "API UEBA", "GET /incidents/{id}"),
            ("API UEBA", "SQLite", "алерты, хронология событий"),
            ("API UEBA", "SOC-консоль", "инцидент, техники ATT&CK", "return"),
            ("Аналитик", "SOC-консоль", "открыть расследование"),
            ("SOC-консоль", "API UEBA", "POST /incidents/{id}/case"),
            ("Аналитик", "SOC-консоль", "заблокировать учётную запись"),
            ("SOC-консоль", "API UEBA", "POST /response (lock)"),
            ("API UEBA", "Портал", "lock"),
            ("Портал", "API UEBA", "200: сессии завершены", "return"),
            ("Аналитик", "SOC-консоль", "закрыть с вердиктом"),
            ("SOC-консоль", "API UEBA", "PATCH /cases/{id}: verdict"),
            ("API UEBA", "SQLite", "статусы, инцидент закрыт"),
            ("API UEBA", "API UEBA", "дообучение профиля", "self"),
            ("API UEBA", "SOC-консоль", "риск пересчитан", "return"),
        ])
    return [detection, investigation]


def render_sequences_en(out: Path) -> list[str]:
    """The same sequence diagrams with English labels (for the English explanatory note)."""
    detection = sequence(
        "06_sequence_detection",
        ["Employee", "Portal", "UEBA API", "Kafka", "Pipeline", "SQLite", "OpenSearch"],
        [
            ("Employee", "Portal", "download a document"),
            ("Portal", "UEBA API", "GET /access/{user}"),
            ("UEBA API", "Portal", "allow (risk 12)", "return"),
            ("Portal", "Employee", "file", "return"),
            ("Portal", "UEBA API", "POST /ingest"),
            ("UEBA API", "Kafka", "publish, acks=all"),
            ("UEBA API", "Portal", "202 Accepted", "return"),
            ("Kafka", "Pipeline", "batch of events"),
            ("Pipeline", "SQLite", "ECS document"),
            ("Pipeline", "Pipeline", "features, ML, indicators", "self"),
            ("Pipeline", "SQLite", "alerts, risk 70"),
            ("Pipeline", "Kafka", "commit offset"),
            ("Pipeline", "OpenSearch", "indexing"),
            ("Employee", "Portal", "download another document"),
            ("Portal", "UEBA API", "GET /access/{user}"),
            ("UEBA API", "Portal", "restrict (risk 70)", "return"),
            ("Portal", "Employee", "403: temporarily unavailable", "return"),
            ("Portal", "UEBA API", "access_restricted"),
        ], out)
    investigation = sequence(
        "07_sequence_investigation",
        ["Analyst", "SOC console", "UEBA API", "SQLite", "Portal", "Notification\nchannel"],
        [
            ("UEBA API", "Notification\nchannel", "notification: incident opened"),
            ("Analyst", "SOC console", "open the incident"),
            ("SOC console", "UEBA API", "GET /incidents/{id}"),
            ("UEBA API", "SQLite", "alerts, event timeline"),
            ("UEBA API", "SOC console", "incident, ATT&CK techniques", "return"),
            ("Analyst", "SOC console", "open an investigation"),
            ("SOC console", "UEBA API", "POST /incidents/{id}/case"),
            ("Analyst", "SOC console", "lock the account"),
            ("SOC console", "UEBA API", "POST /response (lock)"),
            ("UEBA API", "Portal", "lock"),
            ("Portal", "UEBA API", "200: sessions terminated", "return"),
            ("Analyst", "SOC console", "close with a verdict"),
            ("SOC console", "UEBA API", "PATCH /cases/{id}: verdict"),
            ("UEBA API", "SQLite", "statuses, incident closed"),
            ("UEBA API", "UEBA API", "profile retraining", "self"),
            ("UEBA API", "SOC console", "risk recomputed", "return"),
        ], out)
    return [detection, investigation]


def main() -> None:
    names = render_dot() + render_sequences()
    print(f"Готово: {len(names)} диаграмм в {HERE} (SVG и PNG)")
    for name in sorted(names):
        print("  " + name)


if __name__ == "__main__":
    main()
