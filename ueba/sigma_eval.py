"""Эталонный вычислитель правил Sigma — для самопроверки выгрузки.

Это не движок Sigma общего назначения: поддержаны только конструкции, которые
используются в правилах из sigma.py. Задача — убедиться, что выгруженное правило
срабатывает на тех же событиях, что и индикатор UEBA, не поднимая SIEM.
Синтаксис и соответствие спецификации отдельно проверяет pySigma (см. тесты).

Поддержано:
  * detection: точное совпадение поля, список значений (ИЛИ), модификаторы
    `gte` и `exists`; condition вида `a`, `a and not b`;
  * correlation: event_count, value_count, value_sum (скользящее окно timespan,
    группировка group-by) и temporal_ordered по двум правилам, включая вложенную
    корреляцию.
"""
from __future__ import annotations

from datetime import datetime

from . import sigma

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_OPS = {"gte": lambda a, b: a >= b, "gt": lambda a, b: a > b, "lte": lambda a, b: a <= b, "lt": lambda a, b: a < b}


def _get(doc: dict, path: str):
    value = doc
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _ts(doc: dict) -> float:
    return datetime.fromisoformat(doc["@timestamp"].replace("Z", "+00:00")).timestamp()


def _seconds(timespan: str) -> int:
    return int(timespan[:-1]) * _UNITS[timespan[-1]]


def _field_matches(doc: dict, key: str, expected) -> bool:
    field, _, modifier = key.partition("|")
    actual = _get(doc, field)
    if modifier == "exists":
        return (actual is not None) == bool(expected)
    if modifier in _OPS:
        return actual is not None and _OPS[modifier](actual, expected)
    if modifier:
        raise NotImplementedError(f"модификатор {modifier!r} не поддержан")
    wanted = expected if isinstance(expected, list) else [expected]
    actual_values = actual if isinstance(actual, list) else [actual]
    return any(a in wanted for a in actual_values)


def matches(detection: dict, doc: dict) -> bool:
    """Подходит ли событие под блок detection правила."""
    named = {name: all(_field_matches(doc, k, v) for k, v in body.items())
             for name, body in detection.items() if name != "condition"}
    tokens = detection["condition"].split()
    result, negate, expect_operand = True, False, True
    for token in tokens:
        if token == "and":
            expect_operand = True
        elif token == "not":
            negate = True
        elif expect_operand and token in named:
            result = result and (named[token] != negate)
            negate, expect_operand = False, False
        else:
            raise NotImplementedError(f"условие {detection['condition']!r} не поддержано")
    return result


def _fire(doc_rule: dict, by_name: dict[str, dict], docs: list[dict]) -> list[tuple[float, tuple]]:
    """Срабатывания правила: (время, значения полей group-by)."""
    if "detection" in doc_rule:
        return [(_ts(d), ()) for d in docs if matches(doc_rule["detection"], d)]
    corr = doc_rule["correlation"]
    group_by, span = corr["group-by"], _seconds(corr["timespan"])
    rules = [by_name[name] for name in corr["rules"]]

    if corr["type"] == "temporal_ordered":
        first, second = (_grouped(rule, by_name, docs, group_by) for rule in rules)
        fired = []
        for key, later in second.items():
            earlier = [t for t, _ in first.get(key, [])]
            fired += [(t, key) for t, _ in later if any(t0 <= t <= t0 + span for t0 in earlier)]
        return sorted(fired)

    (base,) = rules
    condition = corr["condition"]
    op = next(name for name in condition if name in _OPS)
    field = condition.get("field")
    groups: dict[tuple, list[tuple[float, object]]] = {}
    for d in docs:
        if not matches(base["detection"], d):
            continue
        key = tuple(_get(d, f) for f in group_by)
        if None in key:
            continue
        groups.setdefault(key, []).append((_ts(d), _get(d, field) if field else None))
    fired = []
    for key, items in groups.items():
        items.sort(key=lambda item: item[0])
        start = 0
        for end, (t, _) in enumerate(items):
            while items[start][0] < t - span:
                start += 1
            window = [value for _, value in items[start:end + 1]]
            if corr["type"] == "event_count":
                measure = len(window)
            elif corr["type"] == "value_count":
                measure = len({v for v in window if v is not None})
            elif corr["type"] == "value_sum":
                measure = sum(v or 0 for v in window)
            else:
                raise NotImplementedError(f"корреляция {corr['type']!r} не поддержана")
            if _OPS[op](measure, condition[op]):
                fired.append((t, key))
    return sorted(fired)


def _grouped(rule: dict, by_name: dict[str, dict], docs: list[dict], group_by: list[str]) -> dict[tuple, list]:
    """Срабатывания правила, разложенные по значениям полей group-by внешней корреляции."""
    out: dict[tuple, list] = {}
    if "detection" in rule:
        for d in docs:
            if matches(rule["detection"], d):
                key = tuple(_get(d, f) for f in group_by)
                if None not in key:
                    out.setdefault(key, []).append((_ts(d), key))
    else:
        assert rule["correlation"]["group-by"] == group_by, "вложенная корреляция должна группировать по тем же полям"
        for t, key in _fire(rule, by_name, docs):
            out.setdefault(key, []).append((t, key))
    return out


def evaluate(indicator: str, docs: list[dict], since: float = 0.0) -> dict:
    """Применить выгруженное правило индикатора к ECS-документам.

    Окна корреляций видят все документы, но в результат идут только срабатывания не раньше
    момента `since` (так правило сравнивается с UEBA на том периоде, где она вела детекцию).
    Возвращает {"events": число подошедших событий (для правила по событию) или срабатываний,
                "subjects": множество субъектов — пользователей, адресов или сессий}.
    """
    rule_docs = sigma.RULES[indicator]["docs"]
    by_name = {d["name"]: d for d in rule_docs if "name" in d}
    main = rule_docs[-1]
    if "detection" in main:
        hit = [d for d in docs if _ts(d) >= since and matches(main["detection"], d)]
        return {"events": len(hit), "subjects": {_get(d, "user.name") for d in hit}}
    fired = [(t, key) for t, key in _fire(main, by_name, docs) if t >= since]
    return {"events": len(fired), "subjects": {key[0] for _, key in fired}}
