"""Записывает демонстрацию стенда Baqylau UEBA: кадры через Playwright + сборка MP4 через ffmpeg.

Запуск (стенд должен быть свежим и запущенным: python -m scripts.seed, затем python run.py):
    python docs/demo/record_demo.py
Нужны: pip install playwright, браузер Microsoft Edge, ffmpeg (в PATH или переменная FFMPEG).
"""
import pathlib, shutil, subprocess, sys, time
from playwright.sync_api import sync_playwright

HERE = pathlib.Path(__file__).parent
FRAMES = HERE / "frames"
FFMPEG = (__import__("os").environ.get("FFMPEG") or shutil.which("ffmpeg")
          or r"C:\Program Files\Shutter Encoder\Library\ffmpeg.exe")
PORTAL, CONSOLE = "http://127.0.0.1:8000", "http://127.0.0.1:8100"
W, H = 1920, 1080
VICTIM, INSIDER = "a.nurlanov", "r.suleimenov"

OVERLAY_JS = r"""
(() => {
  const mk = () => {
    if (document.getElementById('__ovl_cap')) return;
    const st = document.createElement('style');
    st.textContent = `
#__ovl_cap{position:fixed;left:50%;bottom:30px;transform:translateX(-50%);max-width:1560px;width:max-content;
 background:rgba(12,20,34,.9);color:#fff;font:500 28px/1.35 "Segoe UI",Arial,sans-serif;padding:14px 28px;
 border-radius:12px;z-index:2147483646;box-shadow:0 6px 24px rgba(0,0,0,.35);text-align:center;pointer-events:none}
#__ovl_cap:empty{display:none}
#__ovl_cap b{color:#F0A060}
#__ovl_cur{position:fixed;left:960px;top:540px;width:28px;height:28px;margin:-14px 0 0 -14px;border-radius:50%;
 background:rgba(224,122,46,.30);border:3px solid #E07A2E;z-index:2147483647;pointer-events:none;
 box-shadow:0 0 0 2px rgba(255,255,255,.8);transition:left .55s ease, top .55s ease}
#__ovl_cur.click{background:rgba(224,122,46,.85)}
#demo-password{filter:blur(10px)}
#__ovl_title{position:fixed;inset:0;background:#0F1B2D;color:#E9EEF5;z-index:2147483645;display:flex;
 flex-direction:column;justify-content:center;padding:0 160px;font-family:"Segoe UI",Arial,sans-serif}
#__ovl_title .e{font-size:26px;letter-spacing:3px;text-transform:uppercase;color:#F0A060;font-weight:600}
#__ovl_title .t{font-size:72px;font-weight:600;line-height:1.12;margin:28px 0 24px}
#__ovl_title .s{font-size:34px;color:#A9B6C8;line-height:1.4}
#__ovl_title .n{font-size:28px;color:#A9B6C8;margin-top:80px}`;
    document.documentElement.appendChild(st);
    const cap = document.createElement('div'); cap.id = '__ovl_cap';
    const cur = document.createElement('div'); cur.id = '__ovl_cur';
    document.documentElement.append(cap, cur);
    if (window.__ovl) window.__ovl().then(s => {
      cap.innerHTML = s.cap; cur.style.transition = 'none';
      cur.style.left = s.x + 'px'; cur.style.top = s.y + 'px';
      setTimeout(() => cur.style.transition = '', 50);
    });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mk); else mk();
})();
"""


class Rec:
    def __init__(self, page):
        self.page, self.frames, self.caption, self.cx, self.cy, self.n = page, [], "", W / 2, H / 2, 0

    def snap(self):
        f = FRAMES / f"f{self.n:05d}.jpg"
        self.n += 1
        try:
            self.page.screenshot(path=str(f), type="jpeg", quality=82)
        except Exception:
            return
        self.frames.append((f, time.monotonic()))

    def hold(self, sec):
        end = time.monotonic() + sec
        self.snap()
        while time.monotonic() < end:
            self.snap()

    def cap(self, html, hold=0.0):
        self.caption = html
        self.page.evaluate("t => { const c = document.getElementById('__ovl_cap'); if (c) c.innerHTML = t; }", html)
        if hold:
            self.hold(hold)

    def move(self, loc):
        loc.scroll_into_view_if_needed()
        bb = loc.bounding_box()
        self.cx, self.cy = bb["x"] + min(bb["width"] / 2, 60), bb["y"] + bb["height"] / 2
        self.page.evaluate("([x, y]) => { const c = document.getElementById('__ovl_cur'); if (c) { c.style.left = x + 'px'; c.style.top = y + 'px'; } }",
                           [self.cx, self.cy])
        self.hold(0.7)

    def press(self, on):
        self.page.evaluate("v => { const c = document.getElementById('__ovl_cur'); if (c) c.classList.toggle('click', v); }", on)

    def click(self, loc, after=1.5, download=False):
        self.move(loc)
        self.press(True)
        self.snap()
        if download:
            try:
                with self.page.expect_download(timeout=5000):
                    loc.click()
            except Exception:
                pass   # вместо файла портал показал страницу ограниченного доступа
        else:
            loc.click()
        self.press(False)
        self.hold(after)

    def type(self, loc, text):
        self.move(loc)
        loc.click()
        loc.fill("")
        for i, ch in enumerate(text):
            self.page.keyboard.type(ch)
            if i % 2:
                self.snap()
        self.hold(0.3)

    def select(self, loc, value, after=0.8):
        self.move(loc)
        loc.select_option(value)
        self.hold(after)

    def goto(self, url, after=1.5):
        self.page.goto(url)
        self.hold(after)

    def scroll(self, dy, steps=14, after=1.0):
        self.page.mouse.move(W / 2 + 200, H / 2)
        for _ in range(steps):
            self.page.mouse.wheel(0, dy / steps)
            self.snap()
        self.hold(after)

    def title(self, eyebrow, title, sub, names="", sec=5):
        self.page.evaluate("""([e, t, s, n]) => { let d = document.getElementById('__ovl_title');
            if (!d) { d = document.createElement('div'); d.id = '__ovl_title'; document.documentElement.appendChild(d); }
            d.innerHTML = `<div class="e">${e}</div><div class="t">${t}</div><div class="s">${s}</div><div class="n">${n}</div>`; }""",
                           [eyebrow, title, sub, names])
        self.hold(sec)
        self.page.evaluate("() => { const d = document.getElementById('__ovl_title'); if (d) d.remove(); }")


def portal_login(r, user, place="office", when="work", wrong=0):
    p = r.page
    r.goto(PORTAL + "/login", 1.0)
    r.select(p.locator("select[name=place]"), place)
    r.select(p.locator("select[name=when]"), when)
    for i in range(wrong):
        r.type(p.locator("#username"), user)
        r.type(p.locator("#password"), "qwerty" + str(2020 + i))
        r.click(p.get_by_role("button", name="Войти"), 0.9)
    row = p.locator(f'tr.pick[data-username="{user}"]')
    r.click(row, 0.6)
    r.click(p.get_by_role("button", name="Войти"), 1.6)


def portal_logout(r):
    loc = r.page.locator('form[action="/logout"] button')
    if loc.count():
        r.click(loc, 1.0)


def console_nav(r, key, after=2.5):
    r.click(r.page.locator(f'a[data-nav="{key}"]'), after)


def main():
    if FRAMES.exists():
        shutil.rmtree(FRAMES)
    FRAMES.mkdir(parents=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge")
        ctx = browser.new_context(viewport={"width": W, "height": H}, accept_downloads=True, locale="ru-RU")
        holder = {}
        ctx.expose_function("__ovl", lambda: {"cap": holder["r"].caption, "x": holder["r"].cx, "y": holder["r"].cy})
        ctx.add_init_script(OVERLAY_JS)
        page = ctx.new_page()
        r = Rec(page)
        holder["r"] = r
        p = page

        # --- Заставка и консоль -------------------------------------------------
        page.goto(CONSOLE + "/")
        page.wait_for_timeout(800)
        r.title("Дипломный проект · МУИТ, 2026", "Baqylau UEBA — демонстрация MVP",
                "Обнаружение аномалий поведения пользователей и инсайдерских угроз<br>на основе машинного обучения",
                "Маханов А.С. · Юлдашов А.Ш. · Абаев І.Қ.", 6)
        r.cap("<b>SOC-консоль аналитика.</b> В демо-режиме учётные данные подставлены автоматически", 2.5)
        r.click(p.get_by_role("button", name="Войти"), 2.5)
        r.cap("<b>Обзор:</b> события за сутки, новые алерты, инциденты и пользователи с наибольшим риском", 5)

        # --- 1. Обычная работа ----------------------------------------------------
        r.goto(PORTAL + "/login", 0.5)
        r.cap("<b>UniPortal</b> — портал сотрудников университета, источник событий безопасности", 3)
        r.cap("<b>Шаг 1. Обычная работа:</b> привычное рабочее место, рабочее время")
        portal_login(r, VICTIM)
        r.click(p.locator('nav a[href="/documents"], a.tile[href="/documents"]').first, 1.5)
        r.cap("Сотрудник открывает свои документы — всё в пределах его обычного поведения")
        r.click(p.locator("table a[href^='/documents/']:not(.btn)").first, 2.0)
        r.goto(CONSOLE + "/#/events", 1.0)
        r.cap("<b>UEBA:</b> действия сотрудника приходят в консоль за 1–3 секунды, приведённые к схеме ECS", 4.5)
        r.goto(CONSOLE + f"/#/users/{VICTIM}", 1.0)
        r.cap("Риск сотрудника не растёт: поведение совпадает с его профилем", 4)

        # --- 2. Компрометация учётной записи ---------------------------------------
        r.goto(PORTAL + "/home", 0.5)
        portal_logout(r)
        r.cap("<b>Шаг 2. Компрометация учётной записи:</b> неизвестное устройство, зарубежный адрес, 03:00 ночи")
        p.wait_for_timeout(200)
        r.select(p.locator("select[name=place]"), "unknown_abroad")
        r.select(p.locator("select[name=when]"), "night")
        r.cap("Злоумышленник подбирает пароль: <b>пять неудачных попыток</b>, затем успешный вход")
        for i in range(5):
            r.type(p.locator("#username"), VICTIM)
            r.type(p.locator("#password"), "qwerty" + str(2020 + i))
            r.click(p.get_by_role("button", name="Войти"), 0.7)
        r.click(p.locator(f'tr.pick[data-username="{VICTIM}"]'), 0.6)
        r.click(p.get_by_role("button", name="Войти"), 1.5)
        r.cap("Вход выполнен. Злоумышленник просматривает документы и пытается открыть чужие")
        r.click(p.locator('nav a[href="/documents"], a.tile[href="/documents"]').first, 1.2)
        links = p.locator("table a[href^='/documents/']:not(.btn)")
        for i in range(min(3, links.count())):
            r.click(links.nth(i), 1.0)
            r.page.go_back()
            r.hold(0.6)
        locked = p.locator("tr:has(span.lock) a[href^='/documents/']")
        for i in range(min(5, locked.count())):
            r.click(locked.nth(i), 0.8)
            r.page.go_back()
            r.hold(0.4)
        r.cap("Каждая попытка — событие <b>«отказ в доступе»</b> в журнале аудита")
        r.hold(1.5)

        # --- Реакция UEBA -----------------------------------------------------------
        r.goto(CONSOLE + "/#/overview", 1.0)
        r.cap("<b>UEBA:</b> риск учётной записи вырос до High/Critical, открыт инцидент", 5)
        r.goto(CONSOLE + f"/#/users/{VICTIM}", 1.0)
        r.cap("Карточка пользователя: риск, алерты и отклонения от личного профиля", 3.5)
        r.scroll(700, after=3)
        r.goto(CONSOLE + "/#/incidents", 1.5)
        r.cap("Алерты одного субъекта объединяются в <b>инцидент</b>")
        r.click(p.locator("tr.click").first, 2.0)
        r.cap("Инцидент: техники <b>MITRE ATT&amp;CK</b> и каждый алерт с объяснением — значение, норма, отклонение", 4.5)
        r.scroll(600, after=3.5)
        r.scroll(-600, steps=8, after=0.5)
        btn = p.get_by_role("button", name="Открыть расследование")
        if btn.count():
            r.click(btn, 2.0)
        else:
            r.click(p.locator("a.btn.primary", has_text="Перейти к расследованию"), 2.0)
        r.cap("<b>Расследование (Investigation Case):</b> хронология событий, заметки, действия и вердикт", 4)
        r.scroll(700, after=3)
        case_url = p.url

        # --- 3. Адаптивный доступ ----------------------------------------------------
        r.goto(PORTAL + "/home", 0.5)
        portal_logout(r)
        r.cap("<b>Шаг 3. Адаптивный доступ:</b> настоящий сотрудник входит с привычного места в рабочее время")
        portal_login(r, VICTIM)
        r.cap("Пока риск учётной записи высокий, портал <b>ограничивает или запрещает</b> доступ без участия администратора", 5)
        if p.locator('form[action="/logout"] button').count():
            r.click(p.locator('nav a[href="/documents"], a.tile[href="/documents"]').first, 1.0)
            conf = p.locator("table a[href^='/documents/']:not(.btn)")
            if conf.count():
                r.click(conf.first, 3.0)
            portal_logout(r)

        # --- 4. Инсайдер --------------------------------------------------------------
        r.cap("<b>Шаг 4. Инсайдер:</b> обычный вход, но массовое скачивание документов и выгрузка списка студентов")
        portal_login(r, INSIDER)
        r.click(p.locator('nav a[href="/documents"], a.tile[href="/documents"]').first, 1.2)
        r.click(p.get_by_role("button", name="Скачать всё доступное (ZIP)"), 1.5, download=True)
        r.click(p.locator('nav a[href="/students"], a.tile[href="/students"]').first, 1.2)
        exp = p.locator("a", has_text="Экспорт в CSV")
        if p.locator("text=Режим ограниченного доступа").count():
            r.cap("Риск вырос прямо во время сессии: портал перевёл инсайдера в <b>режим ограниченного доступа</b>", 3)
        if exp.count():
            r.click(exp.first, 2.5, download=True)
        r.hold(1.5)
        portal_logout(r)
        r.goto(CONSOLE + f"/#/users/{INSIDER}", 1.0)
        r.cap("Контекст входа обычный, но срабатывают <b>«Массовое скачивание»</b>, <b>«Аномальный объём»</b> и ML-аномалия", 5)
        r.scroll(600, after=3)

        # --- 5. Медленная выгрузка (симулятор) ----------------------------------------
        r.goto(CONSOLE + "/#/model", 1.5)
        r.cap("<b>Шаг 5. Симулятор атак:</b> выгрузка данных малыми порциями в течение 5 дней", 2)
        card = p.locator("section.scenario", has_text="Выгрузка малыми порциями")
        r.move(card)
        r.click(card.get_by_role("button", name="Запустить"), 1.5)
        r.goto(CONSOLE + "/#/overview", 1.0)
        r.cap("15 коротких сессий: каждая по отдельности выглядит нормально…", 8)
        r.cap("…но <b>накопительный индикатор за 7 суток</b> видит общий объём и открывает инцидент", 8)
        r.goto(CONSOLE + "/#/users/b.omarov", 1.5)
        r.cap("Карточка пользователя: график скачиваний по дням показывает всю кампанию", 3)
        r.scroll(900, after=4)

        # --- Реагирование ------------------------------------------------------------
        r.goto(case_url, 2.0)
        r.cap("<b>Реагирование:</b> аналитик блокирует учётную запись в портале — сессия злоумышленника завершается")
        lock = p.get_by_role("button", name="Заблокировать УЗ в портале")
        if lock.count():
            r.click(lock, 2.5)
        take = p.get_by_role("button", name="Взять в работу")
        if take.count():
            r.click(take, 1.5)
        tp = p.get_by_role("button", name="Подтверждённый инцидент")
        if tp.count():
            r.cap("Расследование закрывается с вердиктом <b>«Подтверждённый инцидент»</b>")
            r.click(tp, 3.0)
        r.cap("")
        r.title("Baqylau UEBA", "Спасибо за внимание",
                "Профиль поведения · ML-ансамбль · 24 индикатора MITRE ATT&amp;CK · риск · адаптивный доступ", "", 5)
        browser.close()

    frames = r.frames
    lst = HERE / "frames.txt"
    with open(lst, "w", encoding="utf-8") as f:
        for (fp, t), nxt in zip(frames, frames[1:] + [(None, frames[-1][1] + 1.0)]):
            f.write(f"file '{fp.as_posix()}'\nduration {max(nxt[1] - t, 0.04):.3f}\n")
        f.write(f"file '{frames[-1][0].as_posix()}'\n")
    out = HERE / "Baqylau_UEBA_demo.mp4"
    subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(lst),
                    "-vf", "fps=25,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "23",
                    "-movflags", "+faststart", str(out)], check=True)
    total = frames[-1][1] - frames[0][1]
    print(f"frames={len(frames)} duration={total:.1f}s fps~{len(frames) / total:.1f} -> {out}")


if __name__ == "__main__":
    main()
