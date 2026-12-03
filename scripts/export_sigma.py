"""Выгрузка индикаторов UEBA в правила Sigma и их самопроверка.

  1. Записывает правила в каталог sigma/ (по файлу на индикатор).
  2. Проверяет их на данных: обучает конвейер на синтетической истории, затем проигрывает
     неделю обычной активности вместе со сценариями атак и сверяет срабатывания каждого
     правила Sigma (эталонный вычислитель ueba/sigma_eval.py) с алертами индикатора UEBA.
  3. Формирует sigma/README.md с таблицей соответствия и результатами проверки.

Запуск:  python -m scripts.export_sigma            (выгрузка и проверка)
         python -m scripts.export_sigma --no-check (только выгрузка)
Код возврата 1 — если хотя бы один алерт UEBA не покрыт своим правилом Sigma.
"""
from __future__ import annotations

import json
import logging
import random
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from demo import behavior, org  # noqa: E402
from shared import settings  # noqa: E402
from ueba import db, sigma, sigma_eval  # noqa: E402
from ueba.detectors import INDICATORS  # noqa: E402
from ueba.pipeline import Pipeline  # noqa: E402

OUT = settings.ROOT / "sigma"
END = datetime(2026, 11, 6, 18, 0, tzinfo=settings.TZ)     # пятница; фиксированная дата — проверка воспроизводима
TRAIN_DAYS, REPLAY_DAYS = 21, 7                            # обучение и период сравнения
# Как сопоставить срабатывание правила с алертом UEBA: по пользователю, адресу или сессии.
SUBJECT_OF = {"password_spray": "ip", "spray_success": "ip", "mass_download": "session", "volume_spike": "session",
              "sensitive_spike": "session", "bulk_records": "session", "automation": "session", "discovery": "session"}
SUBJECT_TITLES = {"user": "пользователь", "ip": "IP-адрес", "session": "сессия"}
DOWNLOADS = "скачиваний"


def write_rules() -> list[Path]:
    OUT.mkdir(exist_ok=True)
    for stale in OUT.glob("ueba_*.yml"):
        stale.unlink()
    paths = []
    for indicator in sigma.RULES:
        path = OUT / sigma.filename(indicator)
        path.write_text(sigma.render(indicator), encoding="utf-8", newline="\n")
        paths.append(path)
    return paths


def _scenarios(rng: random.Random) -> list[dict]:
    users = org.USERS_BY_NAME
    teachers = [u for u in org.USERS if u["role"] == "teacher"]
    admin = next(u for u in org.USERS if u["role"] == "admin")
    day = END.replace(hour=0, minute=0)
    events = behavior.account_takeover(users["a.sadykova"], day + timedelta(hours=3, minutes=5), rng)
    events += behavior.password_spray(teachers, teachers[0], day + timedelta(hours=2), rng)
    events += behavior.insider_exfiltration(users["r.suleimenov"], day + timedelta(hours=14), rng)
    events += behavior.insider_exfiltration(users["n.petrova"], day + timedelta(hours=15), rng)
    events += behavior.stealthy_exfiltration(users["l.dzhumabaeva"], day + timedelta(hours=11), rng)
    events += behavior.privilege_escalation(admin, users["k.bekov"], day - timedelta(hours=2), rng)
    events += behavior.fragmented_exfiltration(users["b.omarov"], END - timedelta(hours=1), rng)
    events.sort(key=lambda e: e["ts"])
    return events


def self_check() -> list[dict]:
    """Сверка правил Sigma с индикаторами UEBA на сценариях атак. По строке на выгруженный индикатор."""
    logging.disable(logging.WARNING)
    previous = db.path()
    db.configure(Path(tempfile.mkdtemp(prefix="ueba-sigma-")) / "check.db")
    try:
        db.init()
        rng = random.Random(2026)
        history = behavior.history(END, TRAIN_DAYS + REPLAY_DAYS, rng)
        cut = END - timedelta(days=REPLAY_DAYS)
        cut_iso = cut.isoformat(timespec="milliseconds")
        pipeline = Pipeline()
        pipeline.process_batch([e for e in history if e["ts"] <= cut_iso], detect=False)
        pipeline.train(now=cut.timestamp(), days=TRAIN_DAYS)
        replay = [e for e in history if e["ts"] > cut_iso] + _scenarios(rng)
        replay.sort(key=lambda e: e["ts"])
        pipeline.process_batch(replay, replay=True)
        conn = db.get()
        docs = [json.loads(r["doc"]) for r in conn.execute("SELECT doc FROM events ORDER BY ts, id")]
        rows = []
        for indicator in sigma.RULES:
            kind = SUBJECT_OF.get(indicator, "user")
            alerts = conn.execute("SELECT subject_id, session, evidence FROM alerts WHERE indicator=?",
                                  (indicator,)).fetchall()
            expected = set()
            for a in alerts:
                evidence = json.loads(a["evidence"] or "{}")
                if indicator in ("daily_volume", "slow_exfiltration") and DOWNLOADS not in evidence.get("exceeded", []):
                    continue        # правило Sigma описывает только скачивания, см. его описание
                expected.add({"user": a["subject_id"], "session": a["session"],
                              "ip": evidence.get("ip") or a["subject_id"]}[kind])
            result = sigma_eval.evaluate(indicator, docs, since=cut.timestamp())
            rows.append({"indicator": indicator, "subject": kind, "ueba": len(expected),
                         "sigma": len(result["subjects"]), "missed": sorted(expected - result["subjects"]),
                         "extra": len(result["subjects"] - expected)})
        conn.close()
        return rows
    finally:
        db.configure(previous)
        logging.disable(logging.NOTSET)


def readme(check: list[dict] | None) -> str:
    catalog = sigma.catalog()
    exported = [c for c in catalog if c["exported"]]
    out = [
        "# Правила Sigma", "",
        "Каталог сформирован автоматически: `python -m scripts.export_sigma`. Не правьте файлы вручную — "
        "правила строятся из индикаторов `ueba/detectors.py` (описание выгрузки — `ueba/sigma.py`).", "",
        "[Sigma](https://sigmahq.io) — открытый формат детектирующих правил, не привязанный к конкретной SIEM. "
        f"Из {len(catalog)} индикаторов UEBA в Sigma выгружено {len(exported)}. Поля — Elastic Common Schema, "
        "источник журнала — `product: uniportal`, `service: audit`.", "",
        "## Как пользоваться", "",
        "```bash", "pip install sigma-cli pysigma-backend-opensearch",
        "sigma check sigma/                                                       # проверка правил",
        "sigma convert -t opensearch_lucene --without-pipeline sigma/ueba_admin_grant.yml", "```", "",
        "Правила по одному событию конвертируются в запрос любой поддерживаемой SIEM. Корреляции (счётчики, суммы, "
        "цепочки событий) описаны по спецификации Sigma Correlations; их поддержка зависит от целевой системы: "
        "например, конвертер OpenSearch PPL понимает счётчики, но не суммы и не цепочки.", "",
        "## Выгруженные правила", "",
        "| Индикатор UEBA | Файл | Тип | Соответствие | Уровень | ATT&CK |", "|---|---|---|---|---|---|",
    ]
    for c in exported:
        kind = "корреляция" if c["kind"] == "correlation" else "событие"
        out.append(f"| {c['title']} | [{c['file']}]({c['file']}) | {kind} | {c['fidelity_title']} | {c['level']} | "
                   f"{', '.join(c['mitre']) or '—'} |")
    out += ["",
            "«Точное» — правило выражает индикатор целиком. «Статическая часть» — в правило вошёл только абсолютный "
            "порог; сравнение с личным профилем пользователя (z-оценка) средствами Sigma не выражается и остаётся в UEBA.",
            "", "## Не выгружаются", "", "| Индикатор UEBA | Почему |", "|---|---|"]
    out += [f"| {c['title']} | {c['reason']} |" for c in catalog if not c["exported"]]
    if check:
        out += ["", "## Самопроверка", "",
                f"Конвейер обучен на {TRAIN_DAYS} сутках синтетической нормальной активности {len(org.USERS)} "
                f"сотрудников, затем проиграны {REPLAY_DAYS} суток обычной работы вместе с шестью сценариями атак. "
                "К событиям этого периода применены правила Sigma (эталонный вычислитель `ueba/sigma_eval.py`). "
                "«Покрыто» — у каждого алерта UEBA есть срабатывание правила на том же субъекте. «Только Sigma» — "
                "субъекты, на которых правило сработало, а UEBA алерта не подняла: столько лишних сигналов за неделю "
                "даёт статический порог без поведенческого профиля.", "",
                "| Индикатор UEBA | Субъект | Алертов UEBA | Срабатываний Sigma | Покрыто | Только Sigma |",
                "|---|---|---|---|---|---|"]
        for row in check:
            covered = "нет алертов в проверке" if not row["ueba"] else \
                ("да" if not row["missed"] else f"НЕТ: {', '.join(map(str, row['missed']))}")
            out.append(f"| {INDICATORS[row['indicator']][0]} | {SUBJECT_TITLES[row['subject']]} | {row['ueba']} | "
                       f"{row['sigma']} | {covered} | {row['extra']} |")
    return "\n".join(out) + "\n"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    paths = write_rules()
    print(f"Правил Sigma записано: {len(paths)} → {OUT}")
    check = None
    if "--no-check" not in sys.argv:
        print("Самопроверка на сценариях атак…")
        check = self_check()
        for row in check:
            state = "нет алертов UEBA" if not row["ueba"] else "покрыто" if not row["missed"] else f"НЕ ПОКРЫТО {row['missed']}"
            print(f"  {row['indicator']:18s} UEBA {row['ueba']:3d} | Sigma {row['sigma']:3d} | {state} | только Sigma {row['extra']}")
    (OUT / "README.md").write_text(readme(check), encoding="utf-8", newline="\n")
    failed = [row["indicator"] for row in check or [] if row["missed"]]
    if failed:
        print("Правила расходятся с индикаторами:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
