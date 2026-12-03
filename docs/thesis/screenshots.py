"""Снимки экрана SOC-консоли и портала для пояснительной записки.

Нужен запущенный стенд (python run.py) и Microsoft Edge. Снимки делаются в светлой
теме с двойной плотностью пикселей, чтобы они оставались чёткими при печати.

Запуск:  python docs/thesis/screenshots.py
"""
from __future__ import annotations

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


OUT = Path(__file__).resolve().parent / "img"
UEBA = "http://127.0.0.1:8100"
PORTAL = "http://127.0.0.1:8000"


def shot(page, name: str, clip_selector: str | None = None) -> None:
    page.wait_for_timeout(1200)
    path = OUT / f"{name}.png"
    if clip_selector:
        page.locator(clip_selector).first.screenshot(path=str(path))
    else:
        page.screenshot(path=str(path))
    print("saved", path.name)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2,
                                  color_scheme="light", locale="ru-RU")
        page = ctx.new_page()
        page.goto(UEBA + "/")
        page.evaluate("() => localStorage.setItem('theme', 'light')")
        page.reload()
        page.wait_for_timeout(1000)
        page.click("button:has-text('Войти')")      # в демо-режиме учётные данные подставлены на странице
        page.wait_for_timeout(2000)
        page.goto(UEBA + "/#/overview")
        shot(page, "console_overview")

        users = page.evaluate("() => fetch('/api/v1/users').then(r => r.json())")
        top = sorted(users, key=lambda u: -(u.get("risk") or 0))
        exfil = next((u["user"] for u in top if u["user"] == "b.omarov"), top[0]["user"])
        page.goto(UEBA + f"/#/users/{exfil}")
        page.wait_for_timeout(2500)
        y = page.evaluate("""() => {
            const h = [...document.querySelectorAll('h2')].find(e => /Скачивания по дням/i.test(e.textContent));
            if (!h) return null;
            const card = h.closest('section') || h.parentElement;
            const r = card.getBoundingClientRect();
            return [r.top + window.scrollY - 12, r.height + 24];
        }""")
        if y:
            page.screenshot(path=str(OUT / "console_user_daily.png"), full_page=True,
                            clip={"x": 0, "y": y[0], "width": 1440, "height": y[1]})
            print("saved console_user_daily.png")
        page.evaluate("() => window.scrollTo(0, 0)")
        shot(page, "console_user")

        alerts = page.evaluate("() => fetch('/api/v1/alerts?status=').then(r => r.json())")
        slow = next((a for a in alerts if a["indicator"] == "slow_exfiltration"), None)
        if slow:
            page.goto(UEBA + f"/#/alerts/{slow['id']}")
            page.evaluate("() => window.scrollTo(0, 0)")
            shot(page, "console_alert_slow")

        incidents = page.evaluate("() => fetch('/api/v1/incidents').then(r => r.json())")
        takeover = next((i for i in incidents if i["subject_id"] == "a.sadykova" and i["status"] != "closed"), None)
        if takeover:
            page.goto(UEBA + f"/#/incidents/{takeover['id']}")
            shot(page, "console_incident")

        page.goto(UEBA + "/#/events")
        shot(page, "console_events")

        portal = ctx.new_page()
        portal.goto(PORTAL + "/login")
        shot(portal, "portal_login")
        browser.close()


if __name__ == "__main__":
    main()
