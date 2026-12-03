"""Тесты загрузчика CERT r4.2 и оценки на нём.

Настоящий датасет в репозиторий не входит, поэтому тесты строят небольшой набор
файлов в том же формате (заголовки, даты, разметка) и прогоняют на нём весь путь.
"""
import random
from datetime import datetime, timedelta

import pytest

from ueba import cert, db, features
from ueba.normalizer import NormalizationError, flatten, normalize

USERS = ["AAA0001", "BBB0002", "CCC0003", "DDD0004", "EEE0005", "FFF0006", "GGG0007", "HHH0008"]
USB_USERS = {"GGG0007", "HHH0008"}
INSIDER = "AAA0001"
START = datetime(2010, 1, 4)        # понедельник
DAYS = 100
ATTACK_DAYS = range(77, 82)        # понедельник — пятница


def _stamp(moment: datetime) -> str:
    return moment.strftime(cert.DATE_FORMAT)


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    """Каталог в формате CERT r4.2: 8 сотрудников, 100 суток, один инсайдер (сценарий 1)."""
    root = tmp_path_factory.mktemp("cert")
    (root / "r4.2" / "LDAP").mkdir(parents=True)
    (root / "answers" / "answers" / "r4.2-1").mkdir(parents=True)
    rng = random.Random(1)
    counter = iter(range(1, 10 ** 6))
    logon, device, files, malicious = [], [], [], []

    def uid() -> str:
        return "{T%07d}" % next(counter)

    for offset in range(DAYS):
        day = START + timedelta(days=offset)
        if day.weekday() >= 5:
            continue
        for n, user in enumerate(USERS):
            pc = f"PC-{1000 + n}"
            begin = day + timedelta(hours=8, minutes=rng.randint(0, 50))
            logon.append((uid(), _stamp(begin), user, pc, "Logon"))
            if user in USB_USERS:
                for k in range(rng.randint(1, 2)):
                    t = begin + timedelta(hours=1 + 2 * k, minutes=rng.randint(0, 40))
                    device.append((uid(), _stamp(t), user, pc, "Connect"))
                    for j in range(rng.randint(1, 3)):
                        files.append((uid(), _stamp(t + timedelta(minutes=1 + j)), user, pc,
                                      f"F{rng.randint(0, 10 ** 6)}.doc", "D0-CF-11 words, with, commas"))
                    device.append((uid(), _stamp(t + timedelta(minutes=9)), user, pc, "Disconnect"))
            logon.append((uid(), _stamp(begin + timedelta(hours=8, minutes=rng.randint(30, 59))), user, pc, "Logoff"))
        if offset in ATTACK_DAYS:      # инсайдер: ночной вход, съёмный носитель, копирование
            night = day + timedelta(hours=1, minutes=30)
            rows = [("logon", uid(), _stamp(night), INSIDER, "PC-1000", "Logon")]
            for k in range(4):
                t = night + timedelta(minutes=10 + 12 * k)
                rows.append(("device", uid(), _stamp(t), INSIDER, "PC-1000", "Connect"))
                files.append((uid(), _stamp(t + timedelta(minutes=2)), INSIDER, "PC-1000", f"SECRET{offset}{k}.pdf", "x"))
                rows.append(("device", uid(), _stamp(t + timedelta(minutes=8)), INSIDER, "PC-1000", "Disconnect"))
            rows.append(("logon", uid(), _stamp(night + timedelta(hours=2)), INSIDER, "PC-1000", "Logoff"))
            malicious += rows
            logon += [r[1:] for r in rows if r[0] == "logon"]
            device += [r[1:] for r in rows if r[0] == "device"]

    def write(path, header, rows):
        rows = sorted(rows, key=lambda r: datetime.strptime(r[1], cert.DATE_FORMAT))
        text = [header] + [",".join('"%s"' % c if "," in c else c for c in row) for row in rows]
        path.write_text("\n".join(text) + "\n", encoding="utf-8")

    write(root / "r4.2" / "logon.csv", "id,date,user,pc,activity", logon)
    write(root / "r4.2" / "device.csv", "id,date,user,pc,activity", device)
    write(root / "r4.2" / "file.csv", "id,date,user,pc,filename,content", files)
    ldap = ["employee_name,user_id,email,role,business_unit,functional_unit,department,team,supervisor"]
    ldap += [f"Person {u},{u},{u}@dtaa.com,{'ITAdmin' if u in USB_USERS else 'Salesman'},1,"
             f"2 - ResearchAndEngineering,{'3 - Security' if u in USB_USERS else '2 - Sales'},1 - Team,Boss" for u in USERS]
    (root / "r4.2" / "LDAP" / "2010-01.csv").write_text("\n".join(ldap) + "\n", encoding="utf-8")
    first, final = START + timedelta(days=ATTACK_DAYS[0], hours=1, minutes=30), START + timedelta(days=ATTACK_DAYS[-1], hours=4)
    (root / "answers" / "answers" / "insiders.csv").write_text(
        "dataset,scenario,details,user,start,end\n"
        f"4.2,1,r4.2-1-{INSIDER}.csv,{INSIDER},{_stamp(first)},{_stamp(final)}\n"
        "5.2,1,r5.2-1-ZZZ9999.csv,ZZZ9999,01/10/2010 01:00:00,01/12/2010 01:00:00\n", encoding="utf-8")
    (root / "answers" / "answers" / "r4.2-1" / f"r4.2-1-{INSIDER}.csv").write_text(
        "\n".join(",".join(r) for r in malicious) + "\n", encoding="utf-8")
    return root


def test_directory_and_insiders_are_read(dataset):
    people = cert.load_directory(dataset)
    assert set(people) == set(USERS)
    assert people["GGG0007"] == {"full_name": "Person GGG0007", "role": "ITAdmin", "department": "Security"}
    insiders = cert.load_insiders(dataset)
    assert [(i.user, i.scenario) for i in insiders] == [(INSIDER, 1)]            # чужие выпуски датасета отброшены
    assert insiders[0].start == datetime(2010, 3, 22, 1, 30) and len(insiders[0].event_ids) == 5 * 10


def test_events_are_ordered_and_grouped_into_sessions(dataset):
    events = cert.load_events(dataset, {"GGG0007"}, directory=cert.load_directory(dataset))
    assert {e["user"] for e in events} == {"GGG0007"} and events == sorted(events, key=lambda e: e["ts"])
    assert {e["kind"] for e in events} == {"logon", "device", "file"}
    first_day = [e for e in events if e["ts"].startswith("2010-01-04")]
    assert first_day[0]["activity"] == "Logon" and first_day[-1]["activity"] == "Logoff"
    assert len({e["session_id"] for e in first_day}) == 1                         # всё между входом и выходом — одна сессия
    assert first_day[0]["session_id"] != [e for e in events if e["ts"].startswith("2010-01-05")][0]["session_id"]
    assert first_day[0]["role"] == "ITAdmin" and first_day[0]["source"] == "cert"
    limited = cert.load_events(dataset, {"GGG0007"}, until=datetime(2010, 1, 5))
    assert {e["ts"][:10] for e in limited} == {"2010-01-04"}


def test_cert_events_are_normalized_to_ecs(dataset):
    events = cert.load_events(dataset, {"GGG0007"}, until=datetime(2010, 1, 5), directory=cert.load_directory(dataset))
    rows = [flatten(normalize(e)) for e in events]
    actions = [r["action"] for r in rows]
    assert actions[0] == "login_success" and actions[-1] == "logout"
    assert {"device_connect", "device_disconnect", "file_download"} <= set(actions)
    connect = next(r for r in rows if r["action"] == "device_connect")
    assert connect["device"] == "PC-1006" and connect["res_type"] == "removable" and connect["source"] == "cert"
    assert connect["role"] == "ITAdmin" and connect["dept"] == "Security" and connect["ip"] is None
    copied = next(r for r in rows if r["action"] == "file_download")
    assert copied["res_type"] == "file" and copied["res_name"].endswith(".doc")
    raw = features.raw_counts(rows, 0, frozenset())
    assert raw["n_removable"] == actions.count("device_connect") >= 1 and raw["n_downloads"] == actions.count("file_download")
    doc = normalize(events[0])
    assert doc["event"]["module"] == "cert" and doc["event"]["id"].startswith("{T")
    with pytest.raises(NormalizationError):
        normalize({"source": "cert", "kind": "logon", "activity": "Reboot", "ts": "2010-01-04T08:00:00", "user": "x", "pc": "p"})


def test_walk_forward_evaluation_runs_end_to_end(dataset):
    from scripts import evaluate_cert

    previous = db.path()
    try:
        report = evaluate_cert.run(dataset, normal_users=0, progress=lambda *_: None, db_name="cert_test.db")
    finally:
        db.configure(previous)
    setup = report["setup"]
    assert setup["insiders_evaluated"] == 1 and setup["normal_users"] == 7 and setup["retrains"] >= 2
    assert setup["malicious_events_seen"] == {"logon": 10, "device": 40}
    scenario = report["by_scenario"][1]
    assert scenario["insiders"] == 1 and scenario["medium_alert"] == 1            # ночной вход и первый съёмный носитель замечены
    fired = report["indicators"]["insider_windows"]
    assert fired.get("removable_first", 0) >= 1 and fired.get("unusual_time", 0) >= 1
    assert report["sessions"]["malicious"] == 5 and report["sessions"]["flagged_malicious"] >= 1
    text = evaluate_cert.render(report)
    assert "CERT Insider Threat Dataset r4.2" in text and "| 1. " in text
