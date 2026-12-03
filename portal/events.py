"""Формат записи журнала аудита портала («сырое» событие источника).

Этим же форматом пользуется генератор истории demo.behavior, поэтому
сгенерированные и реальные события портала неотличимы для UEBA.
"""
from __future__ import annotations

from datetime import datetime

UA_BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")


def doc_res(d) -> dict:
    return {"type": "file", "id": f"doc:{d['id']}", "name": d["title"],
            "path": f"/documents/{d['id']}", "sensitivity": d["sensitivity"], "bytes": d["size"]}


def student_res(s) -> dict:
    return {"type": "student", "id": f"student:{s['id']}", "name": s["full_name"],
            "path": f"/students/{s['id']}", "sensitivity": "internal", "records": 1}


def export_res(group: str | None, records: int) -> dict:
    return {"type": "export", "id": f"export:{group or 'all'}",
            "name": f"Экспорт студентов ({group or 'все группы'})", "path": "/students/export",
            "sensitivity": "internal" if group else "confidential",
            "records": records, "bytes": records * 650}


def course_res(course_id: int, title: str, group: str) -> dict:
    return {"type": "course", "id": f"course:{course_id}", "name": f"{title} ({group})",
            "path": f"/journal/{course_id}", "sensitivity": "internal"}


def page_res(path: str) -> dict:
    return {"type": "page", "id": f"page:{path}", "name": path, "path": path}


def make_event(user: dict, ts: datetime, action: str, *, session: str | None, ip: str | None,
               device: str | None, outcome: str = "success", res: dict | None = None,
               target: str | None = None, details: dict | None = None, ua: str = UA_BROWSER,
               role: str | None = None) -> dict:
    """Собрать запись аудита. `user` — словарь с ключами username, full_name, role, dept."""
    event = {
        "source": "portal",
        "ts": ts.isoformat(timespec="milliseconds"),
        "action": action,
        "outcome": outcome,
        "username": user["username"],
        "full_name": user.get("full_name"),
        "role": role or user.get("role"),
        "department": user.get("dept"),
        "ip": ip,
        "device_id": device,
        "user_agent": ua,
        "session_id": session,
    }
    if res:
        event["resource"] = res
    if target:
        event["target_user"] = target
    if details:
        event["details"] = details
    return event
