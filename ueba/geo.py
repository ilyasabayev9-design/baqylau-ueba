"""Обогащение событий геоданными по IP.

Для автономного стенда используется встроенная таблица сетей. Внешние адреса
взяты из диапазонов для документации (RFC 5737), поэтому не пересекаются с
реальными узлами. В промышленной версии модуль заменяется на GeoLite2/GeoIP.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

_NETS = [
    ("10.10.0.0/16", "KZ", "Казахстан", "Алматы", "Кампус (LAN)"),
    ("127.0.0.0/8", "KZ", "Казахстан", "Алматы", "Локальный узел"),
    ("198.51.100.0/24", "KZ", "Казахстан", "Алматы", "Домашний провайдер"),
    ("192.0.2.0/24", "KZ", "Казахстан", "Астана", "Мобильный оператор"),
    ("203.0.113.0/24", "NL", "Нидерланды", "Амстердам", "Хостинг / VPN"),
]
_PARSED = [(ipaddress.ip_network(net), cc, country, city, label) for net, cc, country, city, label in _NETS]

UNKNOWN = {"country_iso_code": "ZZ", "country_name": "Неизвестно", "city_name": "—", "network": "Неизвестная сеть"}


@lru_cache(maxsize=4096)
def lookup(ip: str | None) -> dict:
    if not ip:
        return dict(UNKNOWN)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return dict(UNKNOWN)
    for net, cc, country, city, label in _PARSED:
        if addr in net:
            return {"country_iso_code": cc, "country_name": country, "city_name": city, "network": label}
    return dict(UNKNOWN)


def subnet(ip: str | None) -> str:
    """Подсеть /24 (для IPv6 — /64): на этом уровне сравнивается «привычная сеть»."""
    if not ip:
        return ""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
