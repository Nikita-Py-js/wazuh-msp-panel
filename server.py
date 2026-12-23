"""Single-process, loopback-only administration UI. Reach it over SSH."""
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory
from waitress import serve
from access import check, view, sync
from wazuh_api import API, Problem
from access import valid_user
from incidents import incidents

WEB = Path(__file__).resolve().parent/"web"
PORT = 18765
DB = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/wazuh-msp"))/"changes.db"
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 65536
lock = threading.RLock()
sessions = {}
attempts = deque()
TTL = 900


def database():
    conn = sqlite3.connect(DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS log(
        id INTEGER PRIMARY KEY, date TEXT, actor TEXT, action TEXT, name TEXT,
        old TEXT, target TEXT, status TEXT, detail TEXT)""")
    return conn


def log_start(action, name, old, target):
    with database() as db:
        return db.execute("INSERT INTO log VALUES(NULL,?,?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(), "admin", action, name,
                       json.dumps(old), json.dumps(target), "pending", "")).lastrowid


def log_end(i, status, detail):
    with database() as db:
        db.execute("UPDATE log SET status=?, detail=? WHERE id=?", (status, detail, i))


def history():
    with database() as db:
        db.row_factory = sqlite3.Row
        return [dict(dict(r), old=json.loads(r["old"]), target=json.loads(r["target"]))
                for r in db.execute("SELECT * FROM log ORDER BY id DESC LIMIT 200")]


def expire():
    now = time.monotonic()
    for sid, (expiry, api) in list(sessions.items()):
        if now >= expiry:
            sessions.pop(sid)
            api.close()


def reaper():
    while True:
        time.sleep(30)
        with lock:
            expire()


@app.before_request
def origin():
    if request.host in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
        scheme = "http"
    elif request.host in (os.environ.get("MSP_HTTPS_HOST"), os.environ.get("MSP_SHARED_HOST")):
        scheme = "https"
    else:
        raise Problem("Неизвестный адрес панели.", 403)
    if request.method == "POST" and (request.headers.get("Origin") != f"{scheme}://{request.host}"
            or not request.is_json or request.headers.get("X-MSP") != "1"):
        raise Problem("Запрос отклонён. Откройте панель заново.", 403)


@app.after_request
def secure(r):
    r.headers.update({"X-Content-Type-Options":"nosniff", "X-Frame-Options":"DENY",
                      "Referrer-Policy":"no-referrer", "Cache-Control":"no-store",
                      "Content-Security-Policy":"default-src 'self'; object-src 'none'; base-uri 'none'; "
                       "form-action 'none'; frame-ancestors 'none'; connect-src 'self'"})
    return r


@app.errorhandler(Problem)
def problem(e):
    return jsonify(error=str(e)), e.status


@app.get("/")
def main_page():
    return send_from_directory(WEB, "index.html")


@app.get("/<name>")
def asset(name):
    if name not in ("panel.css","panel.js","logo.svg"):
        raise Problem("Нет такого файла.", 404)
    return send_from_directory(WEB, name)


def get_state(api):
    if getattr(api, "username", "admin") != "admin":
        return incidents(api, {})
    return dict(**view(api.load()), history=history())


@app.post("/api/<operation>")
def endpoint(operation):
    payload = request.get_json()
    if type(payload) is not dict:
        raise Problem("Ожидается объект JSON.", 400)
    with lock:
        expire()
        now = time.monotonic()
        if operation == "login":
            while attempts and now-attempts[0] > 90:
                attempts.popleft()
            if len(attempts) >= 5:
                raise Problem("Слишком много попыток входа. Повторите через 90 секунд.", 429)
            pw = payload.get("password")
            if not isinstance(pw, str) or not 1 <= len(pw) <= 512:
                raise Problem("Введите пароль Wazuh.", 401)
            attempts.append(now)
            user = payload.get("username", "admin")
            if user != "admin" and not valid_user(user):
                raise Problem("Проверьте имя пользователя.", 401)
            api = API(pw) if user == "admin" else API(pw, username=user)
            try:
                data = get_state(api)
            except Exception:
                api.close()
                raise
            attempts.clear()
            sid = secrets.token_urlsafe(32)
            sessions[sid] = (now+TTL, api)
            return jsonify(**data, session=sid)
        sid = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if sid not in sessions:
            raise Problem("Сеанс завершён. Войдите снова.", 401)
        _, api = sessions[sid]
        if operation == "logout":
            sessions.pop(sid)
            api.close()
            return jsonify(ok=True)
        sessions[sid] = (now+TTL, api)
        if operation == "incidents":
            return jsonify(incidents(api, payload))
        if operation == "state":
            return jsonify(get_state(api))
        if getattr(api, "username", "admin") != "admin":
            raise Problem("Требуются права администратора.", 403)
        if operation != "apply":
            raise Problem("Неизвестная операция.", 404)
        live = api.load()
        old, target = check(live, payload)
        i = log_start(payload["action"], payload["name"], old, target)
        done = []
        try:
            sync(api, live, payload, done)
        except Exception as e:
            msg = str(e) if isinstance(e, Problem) else "Не удалось проверить ответ API."
            log_end(i, "error", " · ".join(done+[msg]))
            raise Problem(msg+" Операция могла выполниться частично. Обновите данные и проверьте журнал.", 502) from None
        log_end(i, "ok", " · ".join(done))
        return jsonify(get_state(api))


if __name__ == "__main__":
    threading.Thread(target=reaper, daemon=True).start()
    serve(app, host="127.0.0.1", port=PORT, threads=4, max_request_body_size=65536,
          channel_timeout=35, expose_tracebacks=False)

