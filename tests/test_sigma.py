"""Тесты выгрузки индикаторов в правила Sigma."""
import uuid

import pytest
import yaml

from shared import settings
from ueba import detectors, risk, sigma, sigma_eval
from ueba.normalizer import normalize


def _docs(indicator: str) -> list[dict]:
    return list(yaml.safe_load_all(sigma.render(indicator)))


def test_every_indicator_is_exported_or_explained():
    assert set(sigma.RULES) | set(sigma.NOT_EXPORTED) == set(detectors.INDICATORS)
    assert not set(sigma.RULES) & set(sigma.NOT_EXPORTED)
    catalog = {item["indicator"]: item for item in sigma.catalog()}
    assert catalog["mass_download"]["exported"] and catalog["mass_download"]["yaml"].startswith("title:")
    assert not catalog["ml_anomaly"]["exported"] and "ML" in catalog["ml_anomaly"]["reason"]


def test_rules_are_well_formed_and_stable():
    ids, names = set(), set()
    for indicator in sigma.RULES:
        docs = _docs(indicator)
        main = docs[-1]
        assert main["level"] == risk.severity(detectors.INDICATORS[indicator][1])
        assert main["ueba"]["indicator"] == indicator
        for technique in detectors.INDICATORS[indicator][2]:
            assert f"attack.{technique.lower()}" in main["tags"]
        for doc in docs:
            assert uuid.UUID(doc["id"]).version == 5 and doc["id"] not in ids      # стабильные и уникальные id
            ids.add(doc["id"])
            assert ("detection" in doc) != ("correlation" in doc)
            if "detection" in doc:
                assert doc["logsource"] == {"product": "uniportal", "service": "audit"}
            else:
                assert all(name in {d.get("name") for d in docs} for name in doc["correlation"]["rules"])
            if "name" in doc:
                assert doc["name"] not in names
                names.add(doc["name"])
    assert sigma.render("admin_grant") == sigma.render("admin_grant")


def test_thresholds_come_from_the_detectors():
    burst = _docs("failed_burst")[-1]["correlation"]
    assert burst["condition"] == {"gte": detectors.FAILED_BURST} and burst["timespan"] == f"{detectors.WINDOW // 60}m"
    spray = _docs("password_spray")[-1]["correlation"]
    assert spray["type"] == "value_count" and spray["condition"] == {"field": "user.name", "gte": detectors.SPRAY_USERS}
    assert _docs("mass_download")[-1]["correlation"]["condition"]["gte"] == detectors.MIN_DOWNLOADS
    assert _docs("volume_spike")[-1]["correlation"]["condition"]["gte"] == detectors.MIN_MB_OUT * 1_000_000
    week = _docs("slow_exfiltration")[-1]["correlation"]
    assert week["timespan"] == "7d" and week["condition"]["gte"] == detectors.PERIOD_RULES["week"]["minimum"]["downloads"]


def test_exported_files_match_the_code():
    """Каталог sigma/ не должен расходиться с кодом: после правки индикаторов нужно перезапустить выгрузку."""
    folder = settings.ROOT / "sigma"
    assert {p.name for p in folder.glob("ueba_*.yml")} == {sigma.filename(i) for i in sigma.RULES}
    for indicator in sigma.RULES:
        text = (folder / sigma.filename(indicator)).read_text(encoding="utf-8")
        assert text == sigma.render(indicator), f"sigma/{sigma.filename(indicator)} устарел: python -m scripts.export_sigma"


def _event(ts: str, action: str, user: str = "a.nurlanov", **extra) -> dict:
    return normalize({"source": "portal", "ts": ts, "action": action, "username": user, "role": "teacher",
                      "ip": "10.10.1.21", "device_id": "WS-101", "session_id": f"s-{user}", **extra})


def test_reference_evaluator_counts_within_the_timespan():
    def failures(minutes: list[int]) -> list[dict]:
        return [_event(f"2026-11-06T10:{m:02d}:00+05:00", "login_failed", outcome="failure") for m in minutes]

    assert sigma_eval.evaluate("failed_burst", failures([0, 1, 2, 3, 4]))["subjects"] == {"a.nurlanov"}
    assert sigma_eval.evaluate("failed_burst", failures([0, 1, 2, 3]))["subjects"] == set()
    assert sigma_eval.evaluate("failed_burst", failures([0, 11, 22, 33, 44]))["subjects"] == set()     # вне окна 10 минут
    chain = failures([0, 1, 2, 3, 4]) + [_event("2026-11-06T10:05:00+05:00", "login_success")]
    assert sigma_eval.evaluate("brute_success", chain)["subjects"] == {"a.nurlanov"}
    late = failures([0, 1, 2, 3, 4]) + [_event("2026-11-06T10:40:00+05:00", "login_success")]
    assert sigma_eval.evaluate("brute_success", late)["subjects"] == set()


def test_reference_evaluator_handles_fields_sums_and_filters():
    grant = _event("2026-11-06T10:00:00+05:00", "role_change", target_user="k.bekov", details={"new_role": "admin"})
    other = _event("2026-11-06T10:01:00+05:00", "role_change", target_user="k.bekov", details={"new_role": "teacher"})
    assert sigma_eval.evaluate("admin_grant", [grant, other])["events"] == 1
    abroad = _event("2026-11-06T03:00:00+05:00", "login_success", ip="203.0.113.7")
    home = _event("2026-11-06T09:00:00+05:00", "login_success")
    assert sigma_eval.evaluate("new_geo", [abroad, home])["events"] == 1
    big = [_event(f"2026-11-06T10:0{i}:00+05:00", "file_download",
                  resource={"type": "file", "id": f"d{i}", "name": "x", "bytes": 30_000_000}) for i in range(3)]
    assert sigma_eval.evaluate("volume_spike", big)["subjects"] == {"s-a.nurlanov"}        # 90 МБ за сессию
    assert sigma_eval.evaluate("volume_spike", big[:2])["subjects"] == set()
    spray = [_event(f"2026-11-06T02:0{i}:00+05:00", "login_failed", user=f"user{i}", ip="203.0.113.9", outcome="failure")
             for i in range(4)]
    assert sigma_eval.evaluate("password_spray", spray)["subjects"] == {"203.0.113.9"}


def test_sigma_rules_cover_every_ueba_alert_on_attack_scenarios():
    from scripts.export_sigma import self_check

    rows = {row["indicator"]: row for row in self_check()}
    assert [name for name, row in rows.items() if row["missed"]] == []          # ни один алерт UEBA не потерян
    for indicator in ("failed_burst", "brute_success", "password_spray", "spray_success", "new_geo", "mass_download",
                      "sensitive_spike", "automation", "discovery", "slow_exfiltration", "admin_grant"):
        assert rows[indicator]["ueba"] >= 1, indicator                          # сценарии действительно их вызывают
    for indicator in ("failed_burst", "brute_success", "password_spray", "admin_grant", "discovery"):
        assert rows[indicator]["extra"] == 0, indicator                         # точные правила не шумят
    assert rows["sensitive_spike"]["extra"] > 0     # статический порог без профиля даёт лишние срабатывания


def test_rules_pass_pysigma_validation():
    """Независимая проверка официальной библиотекой Sigma (пропускается, если она не установлена)."""
    pytest.importorskip("sigma.collection")
    from sigma.collection import SigmaCollection
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.validation import SigmaValidator

    text = "---\n".join(sigma.render(indicator) for indicator in sigma.RULES)
    collection = SigmaCollection.from_yaml(text)
    assert [error for rule in collection.rules for error in rule.errors] == []
    validator = SigmaValidator(InstalledSigmaPlugins.autodiscover().validators.values())
    assert [type(issue).__name__ for issue in validator.validate_rules(collection.rules)] == []
