#!/usr/bin/env python3
# СР №6. Мій сканер вразливостей: шукає SQL-ін'єкції, XSS, CSRF і слабкі заголовки.
# Використовую тільки стандартні модулі Python, щоб нічого не встановлювати.

import argparse, difflib, html, http.cookiejar, ipaddress, json, re, secrets, socket
import sys, time, urllib.error, urllib.parse, urllib.request
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from html.parser import HTMLParser

# Типи вразливостей: назва, рівень, CWE, OWASP і як виправити
KB = {
    "SQLi": ("SQL-ін'єкція", "High", "CWE-89", "A03:2021 Injection",
             "Використовуйте параметризовані запити (prepared statements) або ORM; ніколи не конкатенуйте ввід користувача "
             "в SQL; застосовуйте білі списки/приведення типів; обліковий запис БД — з мінімальними правами; "
             "не показуйте користувачеві тексти помилок СУБД."),
    "XSS": ("Reflected XSS", "High", "CWE-79", "A03:2021 Injection",
            "Екрануйте вивід залежно від контексту (HTML, атрибут, JS, URL); використовуйте шаблонізатор з авто-екрануванням; "
            "додайте заголовок Content-Security-Policy; вмикайте HttpOnly для cookie."),
    "CSRF-NOTOKEN": ("Відсутній анти-CSRF токен у POST-формі", "Medium", "CWE-352", "A01:2021 Broken Access Control",
                     "Додайте випадковий непередбачуваний токен до кожної форми, що змінює стан, і перевіряйте його на сервері; "
                     "встановіть SameSite=Lax/Strict для сесійних cookie; перевіряйте заголовки Origin/Referer."),
    "CSRF-STATIC": ("Анти-CSRF токен статичний (не змінюється між запитами)", "Medium", "CWE-352", "A01:2021 Broken Access Control",
                    "Генеруйте токен окремо для кожної сесії/форми з криптостійкого ГПВЧ та прив'язуйте до сесії."),
    "CSRF-UNVALIDATED": ("Сервер не перевіряє анти-CSRF токен", "High", "CWE-352", "A01:2021 Broken Access Control",
                         "Відхиляйте запити без валідного токена (HTTP 403); перевірка має виконуватися на сервері для всіх небезпечних методів."),
    "HDR-CSP": ("Відсутній заголовок Content-Security-Policy", "Low", "CWE-693", "A05:2021 Security Misconfiguration",
                "Додайте CSP, напр.: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'."),
    "HDR-XFO": ("Відсутній захист від clickjacking (X-Frame-Options / frame-ancestors)", "Low", "CWE-1021", "A05:2021 Security Misconfiguration",
                "Додайте X-Frame-Options: DENY або директиву CSP frame-ancestors 'none'."),
    "HDR-XCTO": ("Відсутній X-Content-Type-Options: nosniff", "Low", "CWE-693", "A05:2021 Security Misconfiguration",
                 "Додайте заголовок X-Content-Type-Options: nosniff."),
    "HDR-HSTS": ("Відсутній Strict-Transport-Security (HTTPS)", "Low", "CWE-319", "A05:2021 Security Misconfiguration",
                 "Додайте Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    "COOKIE": ("Cookie без атрибутів безпеки", "Low", "CWE-1004", "A05:2021 Security Misconfiguration",
               "Встановлюйте для сесійних cookie атрибути HttpOnly, Secure (для HTTPS) та SameSite=Lax/Strict."),
    "INFO-SERVER": ("Розкриття версії серверного ПЗ", "Info", "CWE-200", "A05:2021 Security Misconfiguration",
                    "Приховайте номер версії в заголовку Server / X-Powered-By."),
}
# Порядок сортування: спочатку найнебезпечніші
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}

# Тексти помилок баз даних, за якими розпізнаю SQL-ін'єкцію
SQL_ERRORS = [r"You have an error in your SQL syntax", r"Warning.{0,40}mysql", r"MySQLSyntaxErrorException",
              r"sqlite3?\.(Operational|Programming)Error", r"SQLite(?:/JDBCDriver|Exception)", r"unrecognized token",
              r"near \".{0,20}\": syntax error", r"PostgreSQL.{0,20}ERROR", r"syntax error at or near", r"PSQLException",
              r"Unclosed quotation mark", r"Microsoft OLE DB", r"ODBC SQL Server Driver", r"ORA-\d{5}", r"SQL error", r"quoted string not properly terminated"]
SQL_RE = re.compile("|".join(SQL_ERRORS), re.I)
# Ці посилання не відкриваю, щоб не вийти з акаунта і нічого не видалити
SKIP_URL = re.compile(r"logout|signout|delete|remove|setup\.php", re.I)
# Так зазвичай називається поле з CSRF-токеном
TOKEN_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity|_verify", re.I)


# Одна знахідка: що знайшли, де і як виправити
@dataclass
class Finding:
    kind: str
    url: str
    param: str = ""
    evidence: str = ""
    confidence: str = "High"
    title: str = ""
    severity: str = ""
    cwe: str = ""
    owasp: str = ""
    recommendation: str = ""

    def __post_init__(self):
        t, s, c, o, r = KB[self.kind]
        self.title = self.title or t; self.severity = self.severity or s
        self.cwe, self.owasp, self.recommendation = c, o, r


# Відповідь сервера: код, заголовки, текст, cookie
class Resp:
    def __init__(self, status, headers, body, cookies):
        self.status, self.headers, self.body, self.cookies = status, headers, body, cookies

    @property
    def ctype(self): return self.headers.get("Content-Type", "").lower()


# Вимикаю автоматичні переходи, щоб бачити відповідь як є
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None


# Мій HTTP-клієнт: надсилає запити і пам'ятає cookie
class Client:
    def __init__(self, delay=0.0, timeout=8, cookie=""):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.op.addheaders = [("User-Agent", "webscan/1.0 (educational)")] + ([("Cookie", cookie)] if cookie else [])
        self.delay, self.timeout, self.count = delay, timeout, 0

    # Надсилає GET або POST і повертає Resp
    def fetch(self, url, method="GET", data=None):
        time.sleep(self.delay); self.count += 1
        body = urllib.parse.urlencode(data).encode() if data is not None and method == "POST" else None
        if data and method == "GET":
            sp = urllib.parse.urlsplit(url)
            url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(data), ""))
        req = urllib.request.Request(url, data=body, method=method)
        try:
            r = self.op.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            r = e
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
            return Resp(0, {}, "", [])
        raw = r.read(600_000)
        h = dict(r.headers.items())
        return Resp(r.status if hasattr(r, "status") else r.code, h,
                    raw.decode("utf-8", "replace"), r.headers.get_all("Set-Cookie") or [])


# Парсер HTML: збирає посилання та форми з полями
class Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.links, self.forms, self._f = [], [], None

    def handle_starttag(self, tag, a):
        a = {k: (v or "") for k, v in a}
        if tag == "a" and a.get("href"): self.links.append(a["href"])
        elif tag == "form":
            self._f = {"action": a.get("action", ""), "method": a.get("method", "get").upper(), "inputs": []}
            self.forms.append(self._f)
        elif tag in ("input", "textarea", "select") and self._f is not None and a.get("name"):
            self._f["inputs"].append({"name": a["name"], "type": a.get("type", "text").lower(), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form": self._f = None


# Перевіряю, чи дві відповіді майже однакові
def same(a, b, thr=0.985):
    if a == b: return True
    return difflib.SequenceMatcher(None, a[:20000], b[:20000], autojunk=False).quick_ratio() >= thr and \
        difflib.SequenceMatcher(None, a[:8000], b[:8000], autojunk=False).ratio() >= thr


# Головний клас: обхід сайту і всі перевірки
class Scanner:
    def __init__(self, start, depth=2, max_pages=30, delay=0.0, active_csrf=False, cookie="", log=print):
        self.start, self.depth, self.max_pages, self.active_csrf, self.log = start, depth, max_pages, active_csrf, log
        self.c = Client(delay, cookie=cookie)
        self.netloc = urllib.parse.urlsplit(start).netloc
        self.pages, self.points, self.forms, self.findings, self.seen_f = {}, [], [], [], set()

    # Додаю знахідку, дублікати пропускаю
    def add(self, f: Finding):
        key = (f.kind, f.url.split("?")[0], f.param)
        if key in self.seen_f: return
        self.seen_f.add(key); self.findings.append(f)
        self.log(f"  [{f.severity:<6}] {f.title}  ->  {f.url} {('('+f.param+')') if f.param else ''}")

    # 1. Обходжу сайт і збираю сторінки, форми та параметри для перевірки
    def crawl(self):
        queue, seen = [(self.start, 0)], {self.start}
        while queue and len(self.pages) < self.max_pages:
            url, d = queue.pop(0)
            r = self.c.fetch(url)
            if r.status == 0 or "html" not in r.ctype: continue
            self.pages[url] = r
            self.log(f"[crawl] {r.status} {url}")
            p = Page(); p.feed(r.body)
            for l in p.links:
                u = urllib.parse.urljoin(url, l.split("#")[0])
                if urllib.parse.urlsplit(u).netloc == self.netloc and u not in seen and d < self.depth and not SKIP_URL.search(u):
                    seen.add(u); queue.append((u, d + 1))
            for f in p.forms:
                f["page"] = url; f["target"] = urllib.parse.urljoin(url, f["action"] or url)
                self.forms.append(f)
        # Параметри з посилань (GET)
        for url in self.pages:
            sp = urllib.parse.urlsplit(url); q = dict(urllib.parse.parse_qsl(sp.query))
            for k in q: self.points.append(("GET", url.split("?")[0], q, k))
        for f in self.forms:
            # Поля форм теж перевіряю (крім полів з токеном)
            base = {i["name"]: i["value"] or "test" for i in f["inputs"]}
            for i in f["inputs"]:
                if i["type"] in ("text", "search", "email", "password", "textarea", "number", "url", "tel") and not TOKEN_NAME.search(i["name"]):
                    self.points.append((f["method"], f["target"], base, i["name"]))
        self.log(f"[crawl] сторінок: {len(self.pages)}, форм: {len(self.forms)}, точок впровадження: {len(self.points)}")

    # Підставляю моє значення в один параметр і надсилаю запит
    def send(self, method, url, params, name, value):
        d = dict(params); d[name] = value
        return self.c.fetch(url, method, d)

    # 2. SQL-ін'єкція: шукаю помилку бази і підтверджую двома способами
    def check_sqli(self, m, url, params, name):
        orig = params.get(name, "1") or "1"
        # Звичайна відповідь двічі: якщо вона щоразу різна, булеві тести не роблю
        base = self.send(m, url, params, name, orig); base2 = self.send(m, url, params, name, orig)
        if base.status == 0: return
        stable = same(base.body, base2.body)
        base_err = bool(SQL_RE.search(base.body))
        err_hit = None
        # Додаю лапку і дивлюсь, чи з'явилась помилка бази
        for q in ("'", '"'):
            r = self.send(m, url, params, name, orig + q)
            mt = SQL_RE.search(r.body)
            if mt and not base_err: err_hit = (q, mt.group(0)); break
        # Підтвердження 1: дві лапки підряд не мають давати помилку
        balance = False
        if err_hit:
            q = err_hit[0]
            r2 = self.send(m, url, params, name, orig + q + q)
            balance = not SQL_RE.search(r2.body)
        # Підтвердження 2: умова «істина» дає ту саму сторінку, а «хиба» — іншу
        boolean = None
        if stable:
            for t, f in ((" AND 1=1", " AND 1=2"), ("' AND '1'='1", "' AND '1'='2"), ('" AND "1"="1', '" AND "1"="2')):
                rt = self.send(m, url, params, name, orig + t); rf = self.send(m, url, params, name, orig + f)
                rt2 = self.send(m, url, params, name, orig + t)
                if same(rt.body, base.body) and not same(rf.body, base.body) and same(rt.body, rt2.body):
                    boolean = t; break
        # Підсумок: чим більше підтверджень, тим вища достовірність
        if err_hit and (balance or boolean):
            how = "баланс лапок" if balance else "булева диференціація"
            self.add(Finding("SQLi", url, name, f"Помилка СУБД після {err_hit[0]!r}: «{err_hit[1]}»; підтверджено: {how}", "High"))
        elif boolean:
            self.add(Finding("SQLi", url, name, f"Булева диференціація: «{boolean}» ≈ базова відповідь, хибна умова — інша відповідь (blind SQLi)", "Medium"))
        elif err_hit:
            self.add(Finding("SQLi", url, name, f"Помилка СУБД «{err_hit[1]}», але підтвердження не отримано", "Low",
                             severity="Medium"))

    # 3. XSS: дивлюсь, чи повертається мій ввід без екранування
    def check_xss(self, m, url, params, name):
        # Унікальний маркер, щоб не сплутати з текстом сторінки
        canary = "x" + secrets.token_hex(4)
        r = self.send(m, url, params, name, canary)
        if canary not in r.body or "html" not in r.ctype: return
        # Тепер додаю безпечний тег і лапки
        payload = f"{canary}<i{canary}>\"'"
        r = self.send(m, url, params, name, payload)
        b = r.body; i = b.find(canary)
        if i < 0: return
        # Тег повернувся як є — вразливо; став &lt; — все екрановано
        raw_tag = f"<i{canary}>" in b
        enc_tag = f"&lt;i{canary}" in b
        ctx_tag = b.rfind("<", 0, i) > b.rfind(">", 0, i)
        raw_q = f'{canary}<i{canary}>"' in b or f'{canary}"' in b
        if raw_tag and not enc_tag:
            self.add(Finding("XSS", url, name, "Символи < > \" ' повернуто без екранування; тег-маркер присутній у HTML як елемент", "High"))
        elif ctx_tag and raw_q:
            self.add(Finding("XSS", url, name, "Відображення всередині атрибута; лапка не екранується (можливе виривання з атрибута)",
                             "Medium", severity="Medium"))

    # 4. CSRF: дивлюсь, чи є в POST-формах токен і чи він працює
    def check_csrf(self):
        sess_cookies = [c for r in self.pages.values() for c in r.cookies]
        samesite = bool(sess_cookies) and all(re.search(r"samesite=(lax|strict)", c, re.I) for c in sess_cookies)
        done = set()
        for f in self.forms:
            if f["method"] != "POST" or f["target"] in done: continue
            done.add(f["target"])
            # Шукаю приховане поле з токеном
            toks = [i for i in f["inputs"] if i["type"] == "hidden" and TOKEN_NAME.search(i["name"]) and len(i["value"]) >= 8]
            sev = "Low" if samesite else None
            if not toks:
                self.add(Finding("CSRF-NOTOKEN", f["target"], "", "У формі немає прихованого поля з токеном" +
                                 (" (пом'якшується SameSite)" if samesite else ""), "High", severity=sev or "Medium"))
                continue
            tk = toks[0]
            # Завантажую форму ще раз: токен має змінитись
            p2 = Page(); p2.feed(self.c.fetch(f["page"]).body)
            v2 = next((i["value"] for ff in p2.forms for i in ff["inputs"] if i["name"] == tk["name"]), None)
            if v2 == tk["value"]:
                self.add(Finding("CSRF-STATIC", f["target"], tk["name"], f"Значення токена однакове у двох запитах: {tk['value']}", "Medium"))
            # Активна перевірка: надсилаю форму з неправильним токеном
            if self.active_csrf:
                good = {i["name"]: (i["value"] or "test") for i in f["inputs"]}
                bad = dict(good); bad[tk["name"]] = "invalid" + secrets.token_hex(6)
                rg = self.c.fetch(f["target"], "POST", good); rb = self.c.fetch(f["target"], "POST", bad)
                if rb.status < 400 and rg.status < 400 and not re.search(r"csrf|token|forbidden|invalid", rb.body, re.I):
                    self.add(Finding("CSRF-UNVALIDATED", f["target"], tk["name"], f"Запит з підробленим токеном прийнято (HTTP {rb.status})", "High"))

    # 5. Перевіряю захисні заголовки і cookie
    def check_headers(self):
        r = self.pages.get(self.start) or self.c.fetch(self.start)
        h = {k.lower(): v for k, v in r.headers.items()}
        csp = h.get("content-security-policy", "")
        if not csp: self.add(Finding("HDR-CSP", self.start, "", "Заголовок відсутній"))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            self.add(Finding("HDR-XFO", self.start, "", "Заголовок відсутній"))
        if h.get("x-content-type-options", "").lower() != "nosniff": self.add(Finding("HDR-XCTO", self.start, "", "Заголовок відсутній"))
        if self.start.startswith("https") and "strict-transport-security" not in h: self.add(Finding("HDR-HSTS", self.start, "", "Заголовок відсутній"))
        sv = h.get("server", "") + " " + h.get("x-powered-by", "")
        if re.search(r"\d+\.\d+", sv): self.add(Finding("INFO-SERVER", self.start, "", f"Server: {sv.strip()}"))
        for pg in self.pages.values():
            for ck in pg.cookies:
                miss = [a for a, rx in (("HttpOnly", r"httponly"), ("SameSite", r"samesite")) if not re.search(rx, ck, re.I)]
                if self.start.startswith("https") and not re.search(r"secure", ck, re.I): miss.append("Secure")
                if miss: self.add(Finding("COOKIE", self.start, ck.split("=")[0], f"Відсутні атрибути: {', '.join(miss)}"))

    # Запускаю всі етапи по черзі
    def run(self):
        t0 = time.time()
        self.crawl()
        self.check_headers()
        self.log("[scan] перевірка точок впровадження (SQLi, XSS)…")
        for m, url, params, name in self.points:
            self.check_sqli(m, url, params, name)
            self.check_xss(m, url, params, name)
        self.log("[scan] перевірка CSRF…")
        self.check_csrf()
        self.findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.kind, f.url))
        return {"target": self.start, "started": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "duration_s": round(time.time() - t0, 1), "requests": self.c.count, "pages": len(self.pages),
                "forms": len(self.forms), "points": len(self.points), "findings": [asdict(f) for f in self.findings]}


# Роблю HTML-звіт; html.escape потрібен, щоб сам звіт не мав XSS
def html_report(res):
    e = html.escape
    colors = {"High": "#c0392b", "Medium": "#e67e22", "Low": "#f1c40f", "Info": "#3498db"}
    cnt = {s: sum(1 for f in res["findings"] if f["severity"] == s) for s in SEV_ORDER}
    rows = "".join(f"<span style='background:{colors[s]};color:#fff;padding:4px 12px;border-radius:4px;margin-right:8px'>{s}: {n}</span>" for s, n in cnt.items())
    cards = ""
    for f in res["findings"]:
        cards += (f"<div style='border-left:6px solid {colors[f['severity']]};padding:8px 14px;margin:12px 0;background:#fafafa'>"
                  f"<h3 style='margin:0'>{e(f['title'])} <small>[{f['severity']}, достовірність: {e(f['confidence'])}]</small></h3>"
                  f"<p><b>URL:</b> {e(f['url'])} <b>Параметр:</b> {e(f['param'] or '—')}<br><b>Докази:</b> {e(f['evidence'])}<br>"
                  f"<b>{e(f['cwe'])}</b> · {e(f['owasp'])}</p><p><b>Рекомендація:</b> {e(f['recommendation'])}</p></div>")
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>Звіт webscan</title></head><body style='font-family:Arial;max-width:960px;margin:auto'>"
            f"<h1>Звіт сканування webscan</h1><p><b>Ціль:</b> {e(res['target'])}<br><b>Час:</b> {e(res['started'])}, {res['duration_s']} с, запитів: {res['requests']}<br>"
            f"Сторінок: {res['pages']}, форм: {res['forms']}, точок впровадження: {res['points']}</p><h2>Підсумок: {len(res['findings'])} знахідок</h2>{rows}{cards}</body></html>")


# Дозволяю сканувати тільки локальні адреси
def is_local(url):
    host = urllib.parse.urlsplit(url).hostname or ""
    try: return ipaddress.ip_address(socket.gethostbyname(host)).is_loopback
    except Exception: return False


# Розбираю аргументи командного рядка і запускаю сканування
def main():
    ap = argparse.ArgumentParser(description="webscan — навчальний сканер вразливостей")
    ap.add_argument("url", nargs="?", help="стартова URL (напр. http://127.0.0.1:8080/)")
    ap.add_argument("--depth", type=int, default=2); ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--delay", type=float, default=0.0, help="пауза між запитами, с")
    ap.add_argument("--active-csrf", action="store_true", help="активна перевірка CSRF (змінює стан на цілі)")
    ap.add_argument("--cookie", default="", help='cookie сесії, напр. "PHPSESSID=abc; security=low"')
    ap.add_argument("--authorized", action="store_true", help="підтверджую, що маю дозвіл на сканування віддаленої цілі")
    ap.add_argument("--out", default="report", help="префікс файлів звіту (.json, .html)")
    a = ap.parse_args()
    # Якщо URL не вказано — питаю його в користувача
    if not a.url:
        print("=== webscan: інтерактивний режим ===")
        a.url = input("URL цілі [http://127.0.0.1:8080/]: ").strip() or "http://127.0.0.1:8080/"
        a.active_csrf = input("Активна перевірка CSRF (змінює стан)? [y/N]: ").lower().startswith("y")
    # Захист: чужі сайти без дозволу не скануємо
    if not is_local(a.url) and not a.authorized:
        sys.exit("ВІДМОВА: ціль не є локальною. Скануйте лише власні/дозволені системи та додайте --authorized.")
    print(f"Ціль: {a.url}\n")
    res = Scanner(a.url, a.depth, a.max_pages, a.delay, a.active_csrf, a.cookie).run()
    # Зберігаю звіти у файли
    json.dump(res, open(a.out + ".json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    open(a.out + ".html", "w", encoding="utf-8").write(html_report(res))
    n = len(res["findings"])
    print(f"\nГотово: {n} знахідок, {res['requests']} запитів, {res['duration_s']} с. Звіти: {a.out}.json, {a.out}.html")
    sys.exit(1 if any(f["severity"] in ("High", "Medium") for f in res["findings"]) else 0)


if __name__ == "__main__":
    main()
