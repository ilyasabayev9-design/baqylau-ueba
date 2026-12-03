"""Слой нормализации: «сырые» события источников → Elastic Common Schema (ECS 8.x).

Поддерживаются два источника:
  * portal            — журнал аудита учебного портала (основной источник стенда);
  * windows_security  — события Windows Security (4624/4625/4672), как пример
                        подключения второго источника без изменения аналитики.

Поля, которых нет в ECS, вынесены в собственное пространство имён `portal.*`
и в `labels.*`, как это рекомендует спецификация.
"""
from __future__ import annotations

import ipaddress
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from shared.settings import TZ

from . import geo

ECS_VERSION = "8.11.0"


class NormalizationError(ValueError):
    pass


class Resource(BaseModel):
    model_config = ConfigDict(extra="ignore")
    type: str = Field(max_length=32)
    id: str = Field(max_length=160)
    name: str | None = Field(default=None, max_length=300)
    path: str | None = Field(default=None, max_length=300)
    sensitivity: Literal["public", "internal", "confidential"] | None = None
    bytes: int | None = Field(default=None, ge=0, le=10**13)
    records: int | None = Field(default=None, ge=0, le=10**9)


class PortalEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")
    source: Literal["portal"] = "portal"
    ts: datetime
    action: str = Field(min_length=1, max_length=64, pattern=r"^[a-z_]+$")
    outcome: Literal["success", "failure"] = "success"
    username: str = Field(min_length=1, max_length=128)
    full_name: str | None = Field(default=None, max_length=200)
    role: str | None = Field(default=None, max_length=64)
    department: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=64)
    device_id: str | None = Field(default=None, max_length=128)
    user_agent: str | None = Field(default=None, max_length=400)
    session_id: str | None = Field(default=None, max_length=128)
    resource: Resource | None = None
    target_user: str | None = Field(default=None, max_length=128)
    details: dict[str, Any] | None = None

    @field_validator("ip")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        if v:
            ipaddress.ip_address(v)
        return v


# action → (event.category, event.type)
_PORTAL_MAP = {
    "login_success": (["authentication"], ["start"]),
    "login_failed": (["authentication"], ["start"]),
    "logout": (["authentication"], ["end"]),
    "page_view": (["web"], ["access"]),
    "access_denied": (["web"], ["access", "denied"]),
    "file_view": (["file"], ["access"]),
    "file_download": (["file"], ["access"]),
    "student_view": (["database"], ["access"]),
    "students_export": (["database"], ["access"]),
    "grade_update": (["database"], ["change"]),
    "role_change": (["iam"], ["user", "change"]),
    "password_reset": (["iam"], ["user", "change"]),
    "user_create": (["iam"], ["user", "creation"]),
    "account_locked": (["iam"], ["user", "change"]),
    "account_unlocked": (["iam"], ["user", "change"]),
    # Решения адаптивного доступа, исполненные порталом (portal/trust.py)
    "access_restricted": (["web"], ["access", "denied"]),
    "access_blocked": (["authentication"], ["start", "denied"]),
    "session_terminated": (["session"], ["end"]),
}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _portal(raw: dict) -> dict:
    try:
        ev = PortalEvent.model_validate(raw)
    except ValidationError as exc:
        raise NormalizationError(str(exc)) from exc
    ts = ev.ts if ev.ts.tzinfo else ev.ts.replace(tzinfo=TZ)
    category, etype = _PORTAL_MAP.get(ev.action, (["web"], ["info"]))
    doc: dict[str, Any] = {
        "@timestamp": _iso(ts.timestamp()),
        "ecs": {"version": ECS_VERSION},
        "event": {
            "id": uuid.uuid4().hex, "kind": "event", "category": category, "type": etype,
            "action": ev.action, "outcome": ev.outcome,
            "module": "portal", "dataset": "portal.audit", "ingested": _iso(time.time()),
        },
        "user": {"name": ev.username},
        "related": {"user": [ev.username]},
        "labels": {},
    }
    if ev.full_name:
        doc["user"]["full_name"] = ev.full_name
    if ev.role:
        doc["user"]["roles"] = [ev.role]
    if ev.department:
        doc["user"]["group"] = {"name": ev.department}
    if ev.target_user:
        doc["user"]["target"] = {"name": ev.target_user}
        doc["related"]["user"].append(ev.target_user)
    if ev.ip:
        g = geo.lookup(ev.ip)
        doc["source"] = {
            "ip": ev.ip,
            "geo": {"country_iso_code": g["country_iso_code"], "country_name": g["country_name"],
                    "city_name": g["city_name"]},
        }
        doc["network"] = {"name": g["network"]}
        doc["related"]["ip"] = [ev.ip]
    if ev.device_id:
        doc["device"] = {"id": ev.device_id}
    if ev.user_agent:
        doc["user_agent"] = {"original": ev.user_agent}
    if ev.session_id:
        doc["labels"]["session_id"] = ev.session_id
    if ev.resource:
        r = ev.resource
        doc["portal"] = {"resource": {"type": r.type, "id": r.id, "name": r.name, "records": r.records}}
        if r.path:
            doc["url"] = {"path": r.path}
        if r.sensitivity:
            doc["labels"]["sensitivity"] = r.sensitivity
        if r.type == "file":
            doc["file"] = {"name": r.name, "path": r.path, "size": r.bytes}
        if r.bytes is not None and ev.action in ("file_download", "students_export"):
            doc["http"] = {"response": {"body": {"bytes": r.bytes}}}
    if ev.details:
        doc.setdefault("portal", {})["details"] = ev.details
    return doc


# LogonType 2 — интерактивный, 3 — сетевой, 10 — RDP
def _windows(raw: dict) -> dict:
    try:
        event_id = int(raw["EventID"])
        ts = datetime.fromisoformat(str(raw["TimeCreated"]).replace("Z", "+00:00"))
        username = str(raw["TargetUserName"])[:128]
    except (KeyError, ValueError, TypeError) as exc:
        raise NormalizationError(f"windows_security: {exc}") from exc
    if not username:
        raise NormalizationError("windows_security: empty TargetUserName")
    mapping = {
        4624: ("login_success", "success", ["authentication"], ["start"]),
        4625: ("login_failed", "failure", ["authentication"], ["start"]),
        4634: ("logout", "success", ["authentication"], ["end"]),
        4672: ("special_privileges_assigned", "success", ["iam"], ["admin"]),
    }
    if event_id not in mapping:
        raise NormalizationError(f"windows_security: unsupported EventID {event_id}")
    action, outcome, category, etype = mapping[event_id]
    ts = ts if ts.tzinfo else ts.replace(tzinfo=TZ)
    doc: dict[str, Any] = {
        "@timestamp": _iso(ts.timestamp()),
        "ecs": {"version": ECS_VERSION},
        "event": {
            "id": uuid.uuid4().hex, "kind": "event", "category": category, "type": etype,
            "action": action, "outcome": outcome, "code": str(event_id),
            "module": "windows", "dataset": "windows.security", "ingested": _iso(time.time()),
        },
        "user": {"name": username.lower()},
        "related": {"user": [username.lower()]},
        "labels": {},
        "winlog": {"event_id": event_id, "logon": {"type": str(raw.get("LogonType", ""))}},
    }
    ip = raw.get("IpAddress")
    if ip and ip not in ("-", "::1"):
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise NormalizationError(f"windows_security: {exc}") from exc
        g = geo.lookup(ip)
        doc["source"] = {"ip": ip, "geo": {"country_iso_code": g["country_iso_code"],
                                           "country_name": g["country_name"], "city_name": g["city_name"]}}
        doc["network"] = {"name": g["network"]}
        doc["related"]["ip"] = [ip]
    if raw.get("WorkstationName"):
        doc["device"] = {"id": str(raw["WorkstationName"])[:128]}
        doc["host"] = {"name": str(raw.get("Computer", raw["WorkstationName"]))[:128]}
    if raw.get("TargetLogonId"):
        doc["labels"]["session_id"] = f"win-{raw['TargetLogonId']}"
    return doc


# Действие в датасете CERT → (event.action, category, type). Копирование файла на съёмный носитель
# нормализуется в то же действие, что и скачивание из портала: это один и тот же канал выгрузки данных.
_CERT_MAP = {
    ("logon", "Logon"): ("login_success", ["authentication"], ["start"]),
    ("logon", "Logoff"): ("logout", ["authentication"], ["end"]),
    ("device", "Connect"): ("device_connect", ["host"], ["start"]),
    ("device", "Disconnect"): ("device_disconnect", ["host"], ["end"]),
    ("file", "Copy"): ("file_download", ["file"], ["access"]),
}


def _cert(raw: dict) -> dict:
    """Событие CERT Insider Threat Dataset (r4.2): входы, съёмные носители, копирование файлов."""
    try:
        action, category, etype = _CERT_MAP[(raw["kind"], raw["activity"])]
        ts = datetime.fromisoformat(str(raw["ts"]))
        user, pc = str(raw["user"])[:128], str(raw["pc"])[:128]
    except (KeyError, ValueError, TypeError) as exc:
        raise NormalizationError(f"cert: {exc}") from exc
    if not user:
        raise NormalizationError("cert: empty user")
    ts = ts if ts.tzinfo else ts.replace(tzinfo=TZ)      # в датасете местное время организации
    doc: dict[str, Any] = {
        "@timestamp": _iso(ts.timestamp()),
        "ecs": {"version": ECS_VERSION},
        "event": {"id": str(raw.get("id") or uuid.uuid4().hex)[:64], "kind": "event", "category": category,
                  "type": etype, "action": action, "outcome": "success", "module": "cert",
                  "dataset": f"cert.{raw['kind']}", "ingested": _iso(time.time())},
        "user": {"name": user},
        "related": {"user": [user]},
        "device": {"id": pc},
        "host": {"name": pc},
        "labels": {},
    }
    if raw.get("full_name"):
        doc["user"]["full_name"] = str(raw["full_name"])[:200]
    if raw.get("role"):
        doc["user"]["roles"] = [str(raw["role"])[:64]]
    if raw.get("department"):
        doc["user"]["group"] = {"name": str(raw["department"])[:128]}
    if raw.get("session_id"):
        doc["labels"]["session_id"] = str(raw["session_id"])[:128]
    if action == "file_download":
        name = str(raw.get("filename") or "")[:300]
        doc["file"] = {"name": name}
        doc["cert"] = {"resource": {"type": "file", "id": name, "name": name}}
    elif action == "device_connect":
        doc["cert"] = {"resource": {"type": "removable", "id": f"usb@{pc}", "name": f"Съёмный носитель на {pc}"}}
    return doc


_SOURCES = {"portal": _portal, "windows_security": _windows, "cert": _cert}


def normalize(raw: dict) -> dict:
    """Преобразовать сырое событие в ECS-документ. Бросает NormalizationError."""
    if not isinstance(raw, dict):
        raise NormalizationError("event must be an object")
    handler = _SOURCES.get(raw.get("source", "portal"))
    if handler is None:
        raise NormalizationError(f"unknown source: {raw.get('source')!r}")
    return handler(raw)


def flatten(doc: dict) -> dict:
    """Плоское представление ECS-документа для аналитики и колонок хранилища."""
    event, user = doc["event"], doc["user"]
    source = doc.get("source", {})
    g = source.get("geo", {})
    resource = (doc.get("portal") or doc.get("cert") or {}).get("resource", {})
    details = doc.get("portal", {}).get("details") or {}
    ts = datetime.fromisoformat(doc["@timestamp"].replace("Z", "+00:00")).timestamp()
    return {
        "ts": ts,
        "ingested": time.time(),
        "source": event.get("module"),
        "category": (event.get("category") or [None])[0],
        "action": event.get("action"),
        "outcome": event.get("outcome"),
        "user": user.get("name"),
        "full_name": user.get("full_name"),
        "role": (user.get("roles") or [None])[0],
        "dept": (user.get("group") or {}).get("name"),
        "session": doc.get("labels", {}).get("session_id"),
        "ip": source.get("ip"),
        "device": (doc.get("device") or {}).get("id"),
        "country": g.get("country_iso_code"),
        "city": g.get("city_name"),
        "res_type": resource.get("type"),
        "res_id": resource.get("id"),
        "res_name": resource.get("name"),
        "sensitivity": doc.get("labels", {}).get("sensitivity"),
        "bytes": ((doc.get("http") or {}).get("response", {}).get("body", {}).get("bytes")
                  or (doc.get("file") or {}).get("size")),
        "records": resource.get("records"),
        "target_user": (user.get("target") or {}).get("name"),
        "new_role": details.get("new_role"),
    }
