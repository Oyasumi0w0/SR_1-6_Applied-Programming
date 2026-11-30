# Мій тестовий сайт з навмисними помилками, щоб було що сканувати.
# Працює тільки на 127.0.0.1, лише для навчання.

import html, secrets, sqlite3, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# Маленька база в пам'яті з товарами і користувачами
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products(id INTEGER, name TEXT, price REAL);
INSERT INTO products VALUES (1,'Ноутбук',25000),(2,'Мишка',450),(3,'Клавіатура',1200);
CREATE TABLE users(id INTEGER, name TEXT, role TEXT);
INSERT INTO users VALUES (1,'alice','admin'),(2,'bob','user');
""")
# Токени для захищеної форми
TOKENS = set()
PAGE = "<!doctype html><html><head><meta charset='utf-8'><title>{t}</title></head><body><h1>{t}</h1>{b}<hr><a href='/'>Головна</a></body></html>"


def page(t, b): return PAGE.format(t=t, b=b).encode()


class H(BaseHTTPRequestHandler):
    server_version = "VulnApp/1.0"

    def log_message(self, *a): pass

    def send(self, body, code=200, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def form_data(self):
        n = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def do_GET(self):
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}; p = u.path
        if p == "/":
            self.send(page("Тестовий застосунок", """<ul>
<li><a href='/search?q=test'>Пошук (вразливий)</a></li>
<li><a href='/product?id=1'>Товар (вразливий)</a></li>
<li><a href='/user?name=alice'>Користувач (вразливий)</a></li>
<li><a href='/login'>Вхід</a></li><li><a href='/profile'>Профіль</a></li>
<li><a href='/feedback'>Відгук</a></li><li><a href='/guestbook'>Гостьова книга (захищена)</a></li>
<li><a href='/safe/search?q=test'>Безпечний пошук</a></li>
<li><a href='/safe/product?id=1'>Безпечний товар</a></li></ul>"""),
                      extra=[("Set-Cookie", "sid=" + secrets.token_hex(8) + "; Path=/"), ("Server", "VulnApp/1.0 (Python)")])
        # ВРАЗЛИВО: ввід виводиться без екранування (XSS)
        elif p == "/search":
            self.send(page("Пошук", f"<p>Результати для: {q.get('q','')}</p>"))
        # БЕЗПЕЧНО: використовую html.escape
        elif p == "/safe/search":
            self.send(page("Безпечний пошук", f"<p>Результати для: {html.escape(q.get('q',''))}</p>"))
        # ВРАЗЛИВО: id додається прямо в SQL (SQL-ін'єкція)
        elif p == "/product":
            try:
                r = DB.execute("SELECT name, price FROM products WHERE id = " + q.get("id", "1")).fetchall()
                self.send(page("Товар", f"<p>{html.escape(str(r[0][0]))}: {r[0][1]} грн</p>" if r else "<p>Не знайдено</p>"))
            except Exception as e:
                self.send(page("Помилка", f"<pre>sqlite3.OperationalError: {html.escape(str(e))}</pre>"), 500)
        # ВРАЗЛИВО: name у лапках, теж SQL-ін'єкція
        elif p == "/user":
            try:
                r = DB.execute("SELECT name, role FROM users WHERE name = '" + q.get("name", "") + "'").fetchall()
                self.send(page("Користувач", f"<p>{html.escape(r[0][0])} ({r[0][1]})</p>" if r else "<p>Не знайдено</p>"))
            except Exception as e:
                self.send(page("Помилка", f"<pre>SQL error: {html.escape(str(e))}</pre>"), 500)
        # БЕЗПЕЧНО: параметризований запит
        elif p == "/safe/product":
            try:
                r = DB.execute("SELECT name, price FROM products WHERE id = ?", (int(q.get("id", "1")),)).fetchall()
                self.send(page("Товар", f"<p>{html.escape(str(r[0][0]))}</p>" if r else "<p>Не знайдено</p>"))
            except ValueError:
                self.send(page("Помилка", "<p>Некоректний запит</p>"), 400)
        # ВРАЗЛИВО: форми без CSRF-токена
        elif p == "/login":
            self.send(page("Вхід", "<form method='post' action='/login'><input name='username'><input type='password' name='password'><input type='submit' value='Увійти'></form>"))
        elif p == "/profile":
            self.send(page("Профіль", "<form method='post' action='/profile'><input name='email'><input type='submit' value='Змінити e-mail'></form>"))
        # ВРАЗЛИВО: токен завжди однаковий і сервер його не перевіряє
        elif p == "/feedback":
            self.send(page("Відгук", "<form method='post' action='/feedback'><input type='hidden' name='csrf_token' value='abcdef123456'><input name='text'><input type='submit'></form>"))
        # БЕЗПЕЧНО: випадковий токен, сервер його перевіряє
        elif p == "/guestbook":
            t = secrets.token_hex(16); TOKENS.add(t)
            self.send(page("Гостьова книга", f"<form method='post' action='/guestbook'><input type='hidden' name='csrf_token' value='{t}'><input name='msg'><input type='submit'></form>"))
        else:
            self.send(page("404", "Не знайдено"), 404)

    # Обробка форм (POST)
    def do_POST(self):
        d = self.form_data(); p = urlparse(self.path).path
        if p == "/login":
            self.send(page("Вхід", "<p>Невірний логін або пароль</p>"), 401)
        elif p == "/profile":
            self.send(page("Профіль", "<p>E-mail змінено</p>"))
        elif p == "/feedback":
            self.send(page("Відгук", "<p>Дякуємо за відгук</p>"))
        elif p == "/guestbook":
            # Приймаю запис тільки з правильним токеном
            if d.get("csrf_token") in TOKENS:
                TOKENS.discard(d["csrf_token"]); self.send(page("Гостьова книга", "<p>Запис додано</p>"))
            else:
                self.send(page("Заборонено", "<p>Invalid CSRF token</p>"), 403)
        else:
            self.send(page("404", "Не знайдено"), 404)


# Запуск сервера
if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"VulnApp на http://127.0.0.1:{port}  (лише для навчання)")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
