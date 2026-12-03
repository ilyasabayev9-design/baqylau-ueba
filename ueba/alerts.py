"""Alert Generator: алерты → инциденты → расследования (Investigation Case).

  * Alert     — одно срабатывание индикатора по субъекту. Повторы того же
                индикатора в той же сессии не плодят новые записи, а обновляют
                существующую (счётчик `count`) — мера против alert fatigue.
  * Incident  — группа алертов одного субъекта; открывается, когда суммарный
                риск достигает уровня High (≥ 61).
  * Case      — расследование по инциденту: статус, исполнитель, заметки,
                вердикт. Создаётся аналитиком либо автоматически при Critical.

Вердикт аналитика замыкает обратную связь: «ложное срабатывание» снимает вклад
алертов в риск и дополняет профиль пользователя (новое устройство/сеть
становятся привычными).
"""
from __future__ import annotations

import json
import time

from . import baseline as baseline_mod
from . import db, notify, risk
from .detectors import INDICATORS, Detection

INCIDENT_THRESHOLD = 61      # High
AUTO_CASE_THRESHOLD = 81     # Critical
CORRELATION_WINDOW = 6 * 3600
INCIDENT_REUSE_WINDOW = 7 * 86400   # пока инцидент открыт, новые алерты субъекта идут в него же
SESSIONLESS_DEDUP = 1800
ACTIVE = ("new", "ack")
REALERT_GROWTH = 1.25        # рост накопленного объёма после вердикта, при котором алерт создаётся заново

_GROUP_TITLES = [
    ({"privilege"}, "Эскалация привилегий и манипуляции с учётными записями"),
    ({"exfiltration", "context"}, "Компрометация учётной записи с выгрузкой данных"),
    ({"exfiltration", "credential"}, "Компрометация учётной записи с выгрузкой данных"),
    ({"exfiltration"}, "Возможная утечка данных (инсайдер)"),
    ({"credential"}, "Подозрение на компрометацию учётной записи"),
    ({"context"}, "Подозрение на компрометацию учётной записи"),
]


def upsert(det: Detection, row: dict, now: float) -> int | None:
    conn = db.get()
    session = row.get("session")
    if det.dedup_seconds:
        # Накопительный индикатор: один алерт на субъект за период, а не по одному на сессию.
        existing = conn.execute(
            "SELECT id, points, score, status, evidence FROM alerts WHERE subject_type=? AND subject_id=? "
            "AND indicator=? AND event_ts>=? ORDER BY id DESC LIMIT 1",
            (det.subject_type, det.subject_id, det.indicator, row["ts"] - det.dedup_seconds)).fetchone()
        if existing and existing["status"] not in ACTIVE:
            # По этому периоду аналитик уже вынес вердикт. Новый алерт нужен, только если
            # с тех пор накопленный объём заметно вырос, — иначе окно «звенело» бы до конца периода.
            judged = json.loads(existing["evidence"] or "{}").get("observed") or 0
            if (det.evidence.get("observed") or 0) < judged * REALERT_GROWTH:
                return None
            existing = None
    elif session:
        existing = conn.execute(
            "SELECT id, points, score FROM alerts WHERE subject_type=? AND subject_id=? AND indicator=? "
            "AND session=? AND status IN ('new','ack')",
            (det.subject_type, det.subject_id, det.indicator, session)).fetchone()
    else:
        existing = conn.execute(
            "SELECT id, points, score FROM alerts WHERE subject_type=? AND subject_id=? AND indicator=? "
            "AND session IS NULL AND status IN ('new','ack') AND event_ts>=? ORDER BY id DESC LIMIT 1",
            (det.subject_type, det.subject_id, det.indicator, row["ts"] - SESSIONLESS_DEDUP)).fetchone()
    evidence = json.dumps(det.evidence, ensure_ascii=False)
    if existing:
        points = max(existing["points"], det.weight)
        if det.dedup_seconds and det.weight < existing["points"]:
            # Окно уже сдвигается с пика: алерт остаётся активным, но описывает максимум.
            conn.execute("UPDATE alerts SET updated=?, event_ts=?, count=count+1 WHERE id=?",
                         (now, row["ts"], existing["id"]))
            return int(existing["id"])
        conn.execute(
            "UPDATE alerts SET updated=?, event_ts=?, count=count+1, points=?, severity=?, score=?, "
            "description=?, evidence=?, event_id=? WHERE id=?",
            (now, row["ts"], points, risk.severity(points),
             max(existing["score"] or 0, det.score or 0) or None, det.description, evidence,
             row.get("id"), existing["id"]))
        return int(existing["id"])
    cur = conn.execute(
        "INSERT INTO alerts(created, updated, event_ts, subject_type, subject_id, indicator, title, "
        "description, severity, points, score, session, event_id, mitre, evidence) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (now, now, row["ts"], det.subject_type, det.subject_id, det.indicator, det.title,
         det.description, risk.severity(det.weight), det.weight, det.score, session, row.get("id"),
         json.dumps(det.mitre, ensure_ascii=False), evidence))
    return int(cur.lastrowid)


def _incident_title(subject_type: str, indicators: list[str]) -> str:
    if subject_type == "ip":
        return "Атака подбора паролей (password spraying)"
    groups = {INDICATORS[i][3] for i in indicators if i in INDICATORS}
    for required, title in _GROUP_TITLES:
        if required <= groups:
            return title
    return "Аномальное поведение пользователя"


def correlate(subject_type: str, subject_id: str, now: float) -> float:
    """Пересчитать риск субъекта и при необходимости открыть/дополнить инцидент."""
    conn = db.get()
    value = risk.score(subject_type, subject_id, now)
    risk.record(subject_type, subject_id, now, value)
    incident = conn.execute(
        "SELECT * FROM incidents WHERE subject_type=? AND subject_id=? AND status!='closed' "
        "AND updated>=? ORDER BY id DESC LIMIT 1",  # открытый инцидент субъекта дополняется, а не дублируется
        (subject_type, subject_id, now - INCIDENT_REUSE_WINDOW)).fetchone()
    if incident is None and round(value) < INCIDENT_THRESHOLD:
        return value
    if incident is None:
        cur = conn.execute(
            "INSERT INTO incidents(created, updated, subject_type, subject_id, title, severity, risk_peak) "
            "VALUES(?,?,?,?,?,?,?)", (now, now, subject_type, subject_id, "", risk.level(value), value))
        incident_id = int(cur.lastrowid)
        peak = value
    else:
        incident_id = int(incident["id"])
        peak = max(incident["risk_peak"], value)
    conn.execute(
        "UPDATE alerts SET incident_id=? WHERE subject_type=? AND subject_id=? AND incident_id IS NULL "
        "AND status IN ('new','ack') AND updated>=?",
        (incident_id, subject_type, subject_id, now - CORRELATION_WINDOW))
    indicators = [r["indicator"] for r in conn.execute(
        "SELECT DISTINCT indicator FROM alerts WHERE incident_id=?", (incident_id,)).fetchall()]
    title = _incident_title(subject_type, indicators)
    conn.execute("UPDATE incidents SET updated=?, risk_peak=?, severity=?, title=? WHERE id=?",
                 (now, peak, risk.level(peak), title, incident_id))
    conn.execute("UPDATE cases SET title=? WHERE incident_id=? AND status!='closed'",
                 (f"{title}: {subject_id}", incident_id))
    # Уведомление — при открытии инцидента и при первом выходе на уровень Critical.
    escalated = incident is not None and risk.level(incident["risk_peak"]) != "critical" \
        and risk.level(peak) == "critical"
    if incident is None or escalated:
        notify.enqueue(incident_id, "escalated" if escalated else "opened", subject_type, subject_id, title,
                       peak, indicators, now)
    if round(peak) >= AUTO_CASE_THRESHOLD:
        has_case = conn.execute("SELECT 1 FROM cases WHERE incident_id=?", (incident_id,)).fetchone()
        if not has_case:
            create_case(incident_id, author="ueba", now=now, commit=False,
                        note=f"Расследование открыто автоматически: риск субъекта достиг {peak:.0f} (Critical).")
    return value


# --- Расследования ---------------------------------------------------------

def create_case(incident_id: int, author: str, now: float | None = None, note: str | None = None,
                commit: bool = True) -> int:
    conn = db.get()
    now = now or time.time()
    existing = conn.execute("SELECT id FROM cases WHERE incident_id=?", (incident_id,)).fetchone()
    if existing:
        return int(existing["id"])
    incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if incident is None:
        raise KeyError(incident_id)
    cur = conn.execute("INSERT INTO cases(incident_id, created, updated, title) VALUES(?,?,?,?)",
                       (incident_id, now, now, f"{incident['title']}: {incident['subject_id']}"))
    case_id = int(cur.lastrowid)
    conn.execute("UPDATE incidents SET status='investigating' WHERE id=?", (incident_id,))
    conn.execute("INSERT INTO case_notes(case_id, ts, author, text) VALUES(?,?,?,?)",
                 (case_id, now, author, note or "Расследование открыто."))
    if commit:
        conn.commit()
    return case_id


def add_note(case_id: int, author: str, text: str, now: float | None = None) -> None:
    conn = db.get()
    now = now or time.time()
    conn.execute("INSERT INTO case_notes(case_id, ts, author, text) VALUES(?,?,?,?)",
                 (case_id, now, author, text))
    conn.execute("UPDATE cases SET updated=? WHERE id=?", (now, case_id))
    conn.commit()


VERDICTS = {"true_positive": "Подтверждённый инцидент", "false_positive": "Ложное срабатывание",
            "benign": "Легитимная нетипичная активность"}


def update_case(case_id: int, author: str, *, status: str | None = None, verdict: str | None = None,
                assignee: str | None = None, baselines: dict | None = None,
                now: float | None = None) -> None:
    """Изменить расследование. Закрытие с вердиктом влияет на риск и профиль."""
    conn = db.get()
    now = now or time.time()
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if case is None:
        raise KeyError(case_id)
    if assignee is not None:
        conn.execute("UPDATE cases SET assignee=?, updated=? WHERE id=?", (assignee, now, case_id))
        conn.execute("INSERT INTO case_notes(case_id, ts, author, text) VALUES(?,?,?,?)",
                     (case_id, now, author, f"Исполнитель: {assignee or '—'}."))
    if status in ("open", "in_progress"):
        conn.execute("UPDATE cases SET status=?, updated=?, closed=NULL WHERE id=?", (status, now, case_id))
    if status == "closed":
        if verdict not in VERDICTS:
            raise ValueError("verdict is required to close a case")
        conn.execute("UPDATE cases SET status='closed', verdict=?, closed=?, updated=? WHERE id=?",
                     (verdict, now, now, case_id))
        incident = conn.execute("SELECT * FROM incidents WHERE id=?", (case["incident_id"],)).fetchone()
        alert_status = "closed" if verdict == "true_positive" else "false_positive"
        alerts = conn.execute("SELECT * FROM alerts WHERE incident_id=?", (case["incident_id"],)).fetchall()
        conn.execute("UPDATE alerts SET status=? WHERE incident_id=?", (alert_status, case["incident_id"]))
        conn.execute("UPDATE incidents SET status='closed', updated=? WHERE id=?", (now, case["incident_id"]))
        conn.execute("INSERT INTO case_notes(case_id, ts, author, text) VALUES(?,?,?,?)",
                     (case_id, now, author, f"Расследование закрыто. Вердикт: {VERDICTS[verdict]}."))
        if verdict != "true_positive" and baselines is not None:
            _learn(alerts, baselines)
        if incident is not None:
            value = risk.score(incident["subject_type"], incident["subject_id"], now)
            risk.record(incident["subject_type"], incident["subject_id"], now, value)
    conn.commit()


def _learn(alerts: list, baselines: dict) -> None:
    """Дообучить профили по алертам, признанным ложными."""
    for alert in alerts:
        if alert["subject_type"] != "user" or alert["indicator"] not in (
                "new_device", "new_geo", "new_city", "new_network"):
            continue
        doc = baselines.get(alert["subject_id"])
        if not doc or doc.get("maturity") != "mature":
            continue
        evidence = json.loads(alert["evidence"] or "{}")
        baseline_mod.learn_context(doc, evidence.get("device"), evidence.get("net"), evidence.get("geo"))
        baseline_mod.save_one(doc)


def set_alert_status(alert_id: int, status: str, baselines: dict | None = None,
                     now: float | None = None) -> None:
    conn = db.get()
    now = now or time.time()
    alert = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if alert is None:
        raise KeyError(alert_id)
    conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
    if status == "false_positive" and baselines is not None:
        _learn([alert], baselines)
    value = risk.score(alert["subject_type"], alert["subject_id"], now)
    risk.record(alert["subject_type"], alert["subject_id"], now, value)
    conn.commit()
