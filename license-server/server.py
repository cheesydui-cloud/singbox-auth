#!/usr/bin/env python3
"""Sing-box 安装授权服务。

后台签发授权码。客户执行安装命令时，服务核验授权码，通过后才下发安装脚本。
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.environ.get("DATA_PATH", os.path.join(BASE_DIR, "data", "store.json"))
SCRIPT_PATH = os.environ.get(
    "SCRIPT_PATH", os.path.join(BASE_DIR, "installer", "install-singbox-yyds.sh")
)
INSTALL_SH_PATH = os.environ.get(
    "INSTALL_SH_PATH", os.path.join(os.path.dirname(BASE_DIR), "install.sh")
)

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
TOKEN_TTL = 15 * 60
SESSION_TTL = 12 * 3600
TZ = timezone(timedelta(hours=8))
LOCK = threading.Lock()
SESSIONS: dict[str, dict] = {}
FAILS: dict[str, list[float]] = {}
LOGIN_FAILS: dict[str, list[float]] = {}

ADMIN_PASSWORD = ""
PUBLIC_BASE_URL = ""
TRUST_PROXY = False
PORT = 8787


def log(msg: str) -> None:
    print(datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def mask_code(code: str) -> str:
    if len(code) < 4:
        return "****"
    return "****" + code[-4:]


def norm_code(raw: str) -> str | None:
    chars = "".join(ch for ch in str(raw).upper() if ch.isalnum())
    if len(chars) != 16 or any(ch not in ALPHABET for ch in chars):
        return None
    return f"{chars[0:4]}-{chars[4:8]}-{chars[8:12]}-{chars[12:16]}"


def make_code() -> str:
    chars = "".join(secrets.choice(ALPHABET) for _ in range(16))
    return f"{chars[0:4]}-{chars[4:8]}-{chars[8:12]}-{chars[12:16]}"


def esc(value: object) -> str:
    text = str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def fmt_ts(ts: float | None, empty: str = "—") -> str:
    if not ts:
        return empty
    return datetime.fromtimestamp(ts, TZ).strftime("%Y-%m-%d %H:%M")


def load_store() -> dict:
    if not os.path.exists(DATA_PATH):
        return {"codes": {}, "tokens": {}}
    with open(DATA_PATH, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("授权数据文件损坏")
    if not isinstance(data.get("codes"), dict):
        data["codes"] = {}
    if not isinstance(data.get("tokens"), dict):
        data["tokens"] = {}
    return data


def save_store(store: dict) -> None:
    directory = os.path.dirname(DATA_PATH) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = DATA_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, DATA_PATH)


def update_store(mutator):
    with LOCK:
        store = load_store()
        result = mutator(store)
        save_store(store)
        return result


def code_error(rec: dict | None, now: float) -> str | None:
    if rec is None:
        return "授权码无效"
    if rec.get("disabled"):
        return "授权码已停用"
    expires_at = rec.get("expires_at")
    if expires_at and float(expires_at) < now:
        return "授权码已过期"
    if int(rec.get("used", 0)) >= int(rec.get("max_uses", 1)):
        return "授权次数已用完"
    return None


def status_of(rec: dict, now: float) -> str:
    if rec.get("disabled"):
        return "已停用"
    expires_at = rec.get("expires_at")
    if expires_at and float(expires_at) < now:
        return "已过期"
    if int(rec.get("used", 0)) >= int(rec.get("max_uses", 1)):
        return "已用完"
    return "有效"


def cleanup_tokens(store: dict, now: float) -> None:
    dead = [
        key
        for key, item in store["tokens"].items()
        if float(item.get("expires_at", 0)) < now
    ]
    for key in dead:
        store["tokens"].pop(key, None)


def prune_events(bucket: dict[str, list[float]], ip: str, window: float) -> list[float]:
    now = time.time()
    kept = [item for item in bucket.get(ip, []) if now - item < window]
    bucket[ip] = kept
    return kept


def too_many(bucket: dict[str, list[float]], ip: str, limit: int, window: float) -> bool:
    return len(prune_events(bucket, ip, window)) >= limit


def record_fail(bucket: dict[str, list[float]], ip: str, window: float) -> None:
    events = prune_events(bucket, ip, window)
    events.append(time.time())
    bucket[ip] = events


def clear_fail(bucket: dict[str, list[float]], ip: str) -> None:
    bucket.pop(ip, None)


def issue_token(code: str) -> dict:
    def mutate(store: dict) -> dict:
        now = time.time()
        cleanup_tokens(store, now)
        err = code_error(store["codes"].get(code), now)
        if err:
            return {"ok": False, "error": err}
        own = [
            key
            for key, item in store["tokens"].items()
            if item.get("code") == code
        ]
        if len(own) >= 5:
            oldest = min(own, key=lambda key: float(store["tokens"][key].get("expires_at", 0)))
            store["tokens"].pop(oldest, None)
        token = secrets.token_hex(24)
        store["tokens"][token] = {"code": code, "expires_at": now + TOKEN_TTL}
        return {"ok": True, "token": token}

    return update_store(mutate)


def confirm_token(code: str, token: str, ip: str) -> str | None:
    def mutate(store: dict) -> str | None:
        now = time.time()
        cleanup_tokens(store, now)
        info = store["tokens"].get(token)
        if not info or info.get("code") != code or float(info.get("expires_at", 0)) < now:
            return "安装令牌无效或已过期"
        rec = store["codes"].get(code)
        err = code_error(rec, now)
        store["tokens"].pop(token, None)
        if err:
            return err
        rec["used"] = int(rec.get("used", 0)) + 1
        rec["last_used_at"] = now
        rec.setdefault("uses_log", []).append({"at": now, "ip": ip})
        rec["uses_log"] = rec["uses_log"][-20:]
        return None

    return update_store(mutate)


def render_script(token: str, code: str) -> str:
    with open(SCRIPT_PATH, encoding="utf-8") as handle:
        body = handle.read()
    if "require_install_authorization" not in body:
        raise RuntimeError("安装脚本缺少授权校验")
    confirm = PUBLIC_BASE_URL + "/v1/confirm"
    inject = (
        f"export SINGBOX_AUTH_CODE='{code}'\n"
        f"export SINGBOX_INSTALL_TOKEN='{token}'\n"
        f"export SINGBOX_LICENSE_CONFIRM_URL='{confirm}'\n"
    )
    lines = body.splitlines(keepends=True)
    if lines and lines[0].startswith("#!"):
        lines.insert(1, inject)
    else:
        lines.insert(0, inject)
    return "".join(lines)


def render_install_sh() -> str:
    with open(INSTALL_SH_PATH, encoding="utf-8") as handle:
        text = handle.read()
    if "__LICENSE_BASE__" not in text:
        raise RuntimeError("install.sh 缺少授权地址占位")
    return text.replace("__LICENSE_BASE__", PUBLIC_BASE_URL)


def parse_int(raw: str, default: int, low: int, high: int) -> int | None:
    text = (raw or "").strip()
    if text == "":
        return default
    try:
        value = int(text)
    except ValueError:
        return None
    if value < low or value > high:
        return None
    return value


class Handler(BaseHTTPRequestHandler):
    server_version = "license"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(60)
        self._new_sid: str | None = None

    def log_message(self, fmt: str, *args) -> None:
        log(f"{self.client_address[0]} {fmt % args}")

    def client_ip(self) -> str:
        if TRUST_PROXY:
            forwarded = self.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[0].strip()[:64] or self.client_address[0]
        return self.client_address[0]

    def read_sid(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sb_session" and value:
                return value[:128]
        return ""

    def ensure_session(self) -> dict:
        now = time.time()
        if len(SESSIONS) > 500:
            for key in list(SESSIONS):
                if SESSIONS[key]["exp"] < now:
                    del SESSIONS[key]
        sid = self.read_sid()
        sess = SESSIONS.get(sid) if sid else None
        if not sess or sess["exp"] < now:
            sid = secrets.token_urlsafe(24)
            sess = {
                "exp": now + SESSION_TTL,
                "csrf": secrets.token_urlsafe(16),
                "user": None,
                "flash": None,
            }
            SESSIONS[sid] = sess
            self._new_sid = sid
        else:
            sess["exp"] = now + SESSION_TTL
        return sess

    def cookie_header(self, sid: str, max_age: int) -> str:
        parts = [
            f"sb_session={sid}",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            f"Max-Age={max_age}",
        ]
        if PUBLIC_BASE_URL.startswith("https://"):
            parts.append("Secure")
        return "; ".join(parts)

    def send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra: dict[str, str] | None = None,
        clear_cookie: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self._new_sid:
            self.send_header("Set-Cookie", self.cookie_header(self._new_sid, SESSION_TTL))
        elif clear_cookie:
            self.send_header("Set-Cookie", self.cookie_header("gone", 0))
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, status: int, text: str, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_bytes(status, text.encode("utf-8"), content_type, extra)

    def send_json(self, status: int, payload: dict) -> None:
        self.send_text(status, json.dumps(payload, ensure_ascii=False), "application/json; charset=utf-8")

    def redirect(self, location: str, clear_cookie: bool = False) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if self._new_sid:
            self.send_header("Set-Cookie", self.cookie_header(self._new_sid, SESSION_TTL))
        elif clear_cookie:
            self.send_header("Set-Cookie", self.cookie_header("gone", 0))
        self.end_headers()

    def read_body(self, limit: int = 8192) -> bytes | None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length < 0 or length > limit:
            return None
        if length == 0:
            return b""
        return self.rfile.read(length)

    def form(self) -> dict[str, list[str]]:
        body = self.read_body()
        if body is None:
            return {}
        return parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)

    def json_body(self) -> dict | None:
        body = self.read_body()
        if not body:
            return None
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def csrf_ok(self, sess: dict, form: dict[str, list[str]]) -> bool:
        given = form.get("csrf", [""])[0]
        expect = sess.get("csrf") or ""
        if not given or not expect:
            return False
        return hmac.compare_digest(given, expect)

    def take_flash(self, sess: dict) -> str:
        flash = sess.get("flash")
        sess["flash"] = None
        if not flash:
            return ""
        kind = "error" if flash.get("kind") == "error" else "ok"
        return f'<div class="flash {kind}">{esc(flash.get("text", ""))}</div>'

    def page(self, title: str, body: str, sess: dict | None = None) -> None:
        nav = ""
        if sess and sess.get("user"):
            nav = (
                '<form method="post" action="/logout" class="logout">'
                f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
                '<button type="submit" class="ghost">退出</button></form>'
            )
        scheme_note = ""
        if PUBLIC_BASE_URL.startswith("https://") and self.request_scheme() != "https":
            scheme_note = (
                '<div class="flash error">当前不是 HTTPS。请用 '
                f"{esc(PUBLIC_BASE_URL)} 打开后台，否则登录状态可能无法保存。</div>"
            )
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
:root {{ color-scheme: light; }}
body {{ margin: 0; font: 15px/1.55 "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: #f3f5f7; color: #1f2933; }}
.wrap {{ max-width: 980px; margin: 0 auto; padding: 28px 16px 64px; }}
header {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
h1 {{ font-size: 22px; margin: 0; }}
h2 {{ font-size: 16px; margin: 0 0 12px; }}
.card {{ background: #fff; border: 1px solid #e4e7eb; border-radius: 12px; padding: 18px; margin: 16px 0; }}
label {{ display: block; font-size: 13px; margin: 10px 0 4px; color: #52606d; }}
input {{ width: 100%; box-sizing: border-box; padding: 8px 10px; border: 1px solid #cbd2d9; border-radius: 8px; font: inherit; }}
.grid {{ display: grid; grid-template-columns: 1.4fr .6fr .6fr auto; gap: 12px; align-items: end; }}
button {{ background: #0b6e4f; color: #fff; border: 0; border-radius: 8px; padding: 8px 14px; cursor: pointer; font: inherit; }}
button.danger {{ background: #b42318; }}
button.ghost, a.ghost {{ background: #fff; color: #1f2933; border: 1px solid #cbd2d9; }}
pre, .mono {{ font-family: ui-monospace, Consolas, monospace; }}
pre {{ background: #f8fafc; border-radius: 8px; padding: 12px; overflow: auto; white-space: pre-wrap; word-break: break-all; }}
.cmd {{ display: flex; gap: 8px; align-items: center; background: #f8fafc; border-radius: 8px; padding: 8px 8px 8px 12px; }}
.cmd pre {{ margin: 0; flex: 1; background: transparent; padding: 4px 0; }}
.cmd button {{ flex: none; min-height: 40px; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid #e4e7eb; vertical-align: top; font-size: 14px; }}
.muted {{ color: #52606d; font-size: 13px; }}
.flash {{ border-radius: 8px; padding: 12px; margin: 12px 0; }}
.flash.ok {{ background: #e3f9e5; border: 1px solid #8eedc7; }}
.flash.error {{ background: #ffe3e3; border: 1px solid #ffc9c9; }}
.actions {{ display: flex; gap: 6px; flex-wrap: wrap; }}
.actions form {{ margin: 0; }}
.actions button {{ padding: 4px 8px; font-size: 13px; }}
.logout {{ margin: 0; }}
code {{ font-family: ui-monospace, Consolas, monospace; }}
@media (max-width: 720px) {{
  .wrap {{ padding: 16px 12px 48px; }}
  .card {{ padding: 14px; }}
  .grid {{ grid-template-columns: 1fr; }}
  .grid button, .login-card button {{ width: 100%; min-height: 44px; }}
  input {{ font-size: 16px; padding: 10px 12px; }}
  .cmd {{ flex-direction: column; align-items: stretch; padding: 10px; }}
  .cmd button {{ width: 100%; min-height: 44px; }}
  .table-wrap {{ overflow: visible; }}
  table.codes thead {{ display: none; }}
  table.codes, table.codes tbody, table.codes tr, table.codes td {{ display: block; width: auto; }}
  table.codes tr {{ border: 1px solid #e4e7eb; border-radius: 10px; margin: 0 0 12px; padding: 8px 12px 10px; }}
  table.codes td {{ border: 0; display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; padding: 7px 0; text-align: right; }}
  table.codes td::before {{ content: attr(data-label); color: #52606d; flex: none; text-align: left; }}
  table.codes td.act {{ display: block; text-align: left; padding-top: 8px; }}
  table.codes td.act::before {{ content: none; }}
  .actions button {{ min-height: 40px; padding: 8px 12px; }}
}}
</style>
</head>
<body>
<div class="wrap">
<header><h1>{esc(title)}</h1>{nav}</header>
{scheme_note}
{body}
</div>
</body>
</html>
"""
        self.send_text(200, html, "text/html; charset=utf-8")

    def request_scheme(self) -> str:
        if TRUST_PROXY:
            forwarded = self.headers.get("X-Forwarded-Proto", "")
            if forwarded:
                return forwarded.split(",")[0].strip().lower()
        return "http"

    def require_admin(self) -> dict | None:
        sess = self.ensure_session()
        if sess.get("user") != "admin":
            self.redirect("/login")
            return None
        return sess

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/healthz":
            self.send_text(200, "ok", "text/plain; charset=utf-8")
            return
        if path == "/install.sh":
            try:
                body = render_install_sh()
            except Exception as exc:
                log(f"install.sh error: {exc}")
                self.send_text(500, "安装入口未就绪\n", "text/plain; charset=utf-8")
                return
            self.send_text(200, body, "text/x-shellscript; charset=utf-8")
            return
        if path == "/login":
            sess = self.ensure_session()
            if sess.get("user") == "admin":
                self.redirect("/")
                return
            flash = self.take_flash(sess)
            body = f"""
{flash}
<div class="card login-card">
<p class="muted">登录后可以签发、停用和查看授权码。</p>
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">
<label>管理密码</label>
<input type="password" name="password" autocomplete="current-password" required>
<div style="height:12px"></div>
<button type="submit">登录</button>
</form>
</div>
"""
            self.page("授权登录", body, sess)
            return
        if path == "/":
            sess = self.require_admin()
            if not sess:
                return
            self.render_dashboard(sess)
            return
        self.send_text(404, "not found\n", "text/plain; charset=utf-8")

    def render_dashboard(self, sess: dict) -> None:
        now = time.time()
        with LOCK:
            store = load_store()
        codes = sorted(
            store["codes"].items(),
            key=lambda item: float(item[1].get("created_at") or 0),
            reverse=True,
        )
        rows = []
        for code, rec in codes:
            last = ""
            uses = rec.get("uses_log") or []
            if uses:
                last = f'{esc(uses[-1].get("ip", ""))}<br><span class="muted">{esc(fmt_ts(uses[-1].get("at")))}</span>'
            else:
                last = "—"
            expires = "永久" if not rec.get("expires_at") else fmt_ts(rec.get("expires_at"))
            state = status_of(rec, now)
            if rec.get("disabled"):
                toggle = "enable"
                toggle_label = "启用"
                toggle_class = ""
            else:
                toggle = "disable"
                toggle_label = "停用"
                toggle_class = "ghost"
            rows.append(
                "<tr>"
                f"<td class='mono' data-label='授权码'>{esc(code)}</td>"
                f"<td data-label='备注'>{esc(rec.get('note') or '—')}</td>"
                f"<td data-label='到期'>{esc(expires)}</td>"
                f"<td data-label='已用'>{int(rec.get('used', 0))}/{int(rec.get('max_uses', 1))}</td>"
                f"<td data-label='状态'>{esc(state)}</td>"
                f"<td data-label='最近安装'>{last}</td>"
                "<td class='act' data-label=''><div class='actions'>"
                f"<form method='post' action='/codes/{toggle}'>"
                f"<input type='hidden' name='csrf' value='{esc(sess['csrf'])}'>"
                f"<input type='hidden' name='code' value='{esc(code)}'>"
                f"<button class='{toggle_class}' type='submit'>{toggle_label}</button></form>"
                "<form method='post' action='/codes/reset'>"
                f"<input type='hidden' name='csrf' value='{esc(sess['csrf'])}'>"
                f"<input type='hidden' name='code' value='{esc(code)}'>"
                "<button class='ghost' type='submit'>重置次数</button></form>"
                "<form method='post' action='/codes/delete'>"
                f"<input type='hidden' name='csrf' value='{esc(sess['csrf'])}'>"
                f"<input type='hidden' name='code' value='{esc(code)}'>"
                "<button class='danger' type='submit'>删除</button></form>"
                "</div></td></tr>"
            )
        table = (
            "<p class='muted'>还没有授权码。</p>"
            if not rows
            else "<div class='table-wrap'><table class='codes'><thead><tr><th>授权码</th><th>备注</th><th>到期</th><th>已用</th><th>状态</th><th>最近安装</th><th></th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
        command = f'bash -c "$(curl -fsSL {PUBLIC_BASE_URL}/install.sh)"'
        flash = self.take_flash(sess)
        body = f"""
{flash}
<div class="card">
<h2>客户安装命令</h2>
<p class="muted">把下面这条命令和授权码一起发给对方。对方需要 root。命令会先问授权码，通过后才开始安装。</p>
<div class="cmd">
<pre id="install-cmd">{esc(command)}</pre>
<button type="button" class="ghost" id="copy-cmd">复制</button>
</div>
<script>
document.getElementById("copy-cmd").addEventListener("click", function () {{
  var btn = this;
  var text = document.getElementById("install-cmd").innerText.trim();
  function done() {{
    btn.textContent = "已复制";
    setTimeout(function () {{ btn.textContent = "复制"; }}, 1500);
  }}
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(text).then(done).catch(function () {{
      fallback();
    }});
    return;
  }}
  fallback();
  function fallback() {{
    var area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
    done();
  }}
}});
</script>
</div>
<div class="card">
<h2>签发授权码</h2>
<form method="post" action="/codes">
<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">
<div class="grid">
<div><label>备注</label><input name="note" maxlength="80" placeholder="例如：客户 A"></div>
<div><label>有效天数，0 为永久</label><input name="days" type="number" min="0" max="3650" value="30"></div>
<div><label>可安装次数</label><input name="max_uses" type="number" min="1" max="1000" value="1"></div>
<div><button type="submit">签发</button></div>
</div>
</form>
</div>
<div class="card">
<h2>授权码</h2>
{table}
<p class="muted">次数在对方机器真正开始安装时扣掉。只下载、还没开始安装，不扣次数。安装中途失败可以点“重置次数”。数据在服务器的 data 目录，请备份。</p>
</div>
"""
        self.page("安装授权", body, sess)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/v1/install":
            self.post_install()
            return
        if path == "/v1/confirm":
            self.post_confirm()
            return
        if path == "/login":
            self.post_login()
            return
        if path == "/logout":
            self.post_logout()
            return
        if path == "/codes":
            self.post_create()
            return
        if path in ("/codes/disable", "/codes/enable", "/codes/reset", "/codes/delete"):
            self.post_code_action(path.rsplit("/", 1)[-1])
            return
        self.send_text(404, "not found\n", "text/plain; charset=utf-8")

    def post_install(self) -> None:
        ip = self.client_ip()
        if too_many(FAILS, ip, 20, 600):
            self.send_json(429, {"ok": False, "error": "尝试过于频繁，请稍后再试"})
            return
        data = self.json_body()
        code = norm_code((data or {}).get("code", ""))
        if not code:
            record_fail(FAILS, ip, 600)
            self.send_json(403, {"ok": False, "error": "授权码无效"})
            return
        if not os.path.isfile(SCRIPT_PATH):
            log("missing installer script")
            self.send_json(500, {"ok": False, "error": "安装脚本未就绪"})
            return
        result = issue_token(code)
        if not result.get("ok"):
            record_fail(FAILS, ip, 600)
            log(f"install denied code={mask_code(code)} ip={ip} reason={result.get('error')}")
            self.send_json(403, {"ok": False, "error": result.get("error") or "授权失败"})
            return
        try:
            script = render_script(result["token"], code)
        except Exception as exc:
            log(f"render script failed: {exc}")
            self.send_json(500, {"ok": False, "error": "安装脚本生成失败"})
            return
        clear_fail(FAILS, ip)
        log(f"install granted code={mask_code(code)} ip={ip}")
        self.send_text(
            200,
            script,
            "text/x-shellscript; charset=utf-8",
            {
                "X-Install-Token": result["token"],
                "X-License-Confirm": PUBLIC_BASE_URL + "/v1/confirm",
            },
        )

    def post_confirm(self) -> None:
        ip = self.client_ip()
        data = self.json_body() or {}
        code = norm_code(str(data.get("code", "")))
        token = str(data.get("token", ""))
        if not code or len(token) != 48 or any(ch not in "0123456789abcdef" for ch in token):
            self.send_json(403, {"ok": False, "error": "安装令牌无效或已过期"})
            return
        err = confirm_token(code, token, ip)
        if err:
            log(f"confirm denied code={mask_code(code)} ip={ip} reason={err}")
            self.send_json(403, {"ok": False, "error": err})
            return
        log(f"confirm ok code={mask_code(code)} ip={ip}")
        self.send_json(200, {"ok": True})

    def post_login(self) -> None:
        sess = self.ensure_session()
        form = self.form()
        if not self.csrf_ok(sess, form):
            self.send_text(400, "请求无效，请刷新页面\n", "text/plain; charset=utf-8")
            return
        ip = self.client_ip()
        if too_many(LOGIN_FAILS, ip, 8, 600):
            sess["flash"] = {"kind": "error", "text": "尝试过于频繁，请稍后再试"}
            self.redirect("/login")
            return
        password = form.get("password", [""])[0]
        if not hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
            record_fail(LOGIN_FAILS, ip, 600)
            sess["flash"] = {"kind": "error", "text": "密码不正确"}
            self.redirect("/login")
            return
        clear_fail(LOGIN_FAILS, ip)
        sess["user"] = "admin"
        sess["csrf"] = secrets.token_urlsafe(16)
        log(f"admin login ip={ip}")
        self.redirect("/")

    def post_logout(self) -> None:
        sess = self.ensure_session()
        form = self.form()
        if sess.get("user") == "admin" and not self.csrf_ok(sess, form):
            self.send_text(400, "请求无效\n", "text/plain; charset=utf-8")
            return
        sid = self.read_sid()
        if sid:
            SESSIONS.pop(sid, None)
        self._new_sid = None
        self.redirect("/login", clear_cookie=True)

    def post_create(self) -> None:
        sess = self.require_admin()
        if not sess:
            return
        form = self.form()
        if not self.csrf_ok(sess, form):
            self.send_text(400, "请求无效，请刷新页面\n", "text/plain; charset=utf-8")
            return
        note = form.get("note", [""])[0].strip()
        if len(note) > 80:
            note = note[:80]
        days = parse_int(form.get("days", [""])[0], 30, 0, 3650)
        uses = parse_int(form.get("max_uses", [""])[0], 1, 1, 1000)
        if days is None or uses is None:
            sess["flash"] = {"kind": "error", "text": "天数或次数不在允许范围内"}
            self.redirect("/")
            return
        now = time.time()
        expires_at = None if days == 0 else now + days * 86400

        def mutate(store: dict) -> str:
            code = make_code()
            while code in store["codes"]:
                code = make_code()
            store["codes"][code] = {
                "note": note,
                "created_at": now,
                "expires_at": expires_at,
                "max_uses": uses,
                "used": 0,
                "disabled": False,
                "last_used_at": None,
                "uses_log": [],
            }
            return code

        code = update_store(mutate)
        log(f"issued code={mask_code(code)} uses={uses} days={days}")
        sess["flash"] = {"kind": "ok", "text": f"已签发授权码：{code}"}
        self.redirect("/")

    def post_code_action(self, action: str) -> None:
        sess = self.require_admin()
        if not sess:
            return
        form = self.form()
        if not self.csrf_ok(sess, form):
            self.send_text(400, "请求无效，请刷新页面\n", "text/plain; charset=utf-8")
            return
        code = norm_code(form.get("code", [""])[0])
        if not code:
            sess["flash"] = {"kind": "error", "text": "授权码不存在"}
            self.redirect("/")
            return

        def mutate(store: dict) -> str:
            rec = store["codes"].get(code)
            if rec is None:
                return "授权码不存在"
            if action == "disable":
                rec["disabled"] = True
                return "已停用"
            if action == "enable":
                rec["disabled"] = False
                return "已启用"
            if action == "reset":
                rec["used"] = 0
                return "已重置次数"
            if action == "delete":
                store["codes"].pop(code, None)
                dead = [key for key, item in store["tokens"].items() if item.get("code") == code]
                for key in dead:
                    store["tokens"].pop(key, None)
                return "已删除"
            return "未知操作"

        message = update_store(mutate)
        kind = "error" if message == "授权码不存在" else "ok"
        sess["flash"] = {"kind": kind, "text": f"{code} {message}" if kind == "ok" else message}
        self.redirect("/")


def load_runtime_config() -> None:
    global ADMIN_PASSWORD, PUBLIC_BASE_URL, TRUST_PROXY, PORT
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
    PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    TRUST_PROXY = os.environ.get("TRUST_PROXY", "0").strip() == "1"
    PORT = int(os.environ.get("PORT", "8787"))
    weak = {"change-me-now", "change-me-please", "password", "admin123"}
    if len(ADMIN_PASSWORD) < 8 or ADMIN_PASSWORD.lower() in weak:
        raise SystemExit("ADMIN_PASSWORD 至少 8 位，且不能使用示例密码")
    parsed = urlparse(PUBLIC_BASE_URL)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.netloc
        or parsed.path not in ("",)
        or any(ch in PUBLIC_BASE_URL for ch in "'\"\\\n\r ")
    ):
        raise SystemExit("PUBLIC_BASE_URL 需要是 https://你的域名 这种形式，不要带路径或结尾斜杠")
    if not os.path.isfile(SCRIPT_PATH):
        raise SystemExit(f"找不到安装脚本: {SCRIPT_PATH}")
    if not os.path.isfile(INSTALL_SH_PATH):
        raise SystemExit(f"找不到 install.sh: {INSTALL_SH_PATH}")


def serve() -> None:
    load_runtime_config()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    log(f"listening on 0.0.0.0:{PORT} public={PUBLIC_BASE_URL}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("stopped")


def cmd_issue(args: argparse.Namespace) -> None:
    days = args.days
    uses = args.max_uses
    if days < 0 or days > 3650 or uses < 1 or uses > 1000:
        raise SystemExit("天数或次数超出范围")
    now = time.time()
    expires_at = None if days == 0 else now + days * 86400
    note = (args.note or "").strip()[:80]

    def mutate(store: dict) -> str:
        code = make_code()
        while code in store["codes"]:
            code = make_code()
        store["codes"][code] = {
            "note": note,
            "created_at": now,
            "expires_at": expires_at,
            "max_uses": uses,
            "used": 0,
            "disabled": False,
            "last_used_at": None,
            "uses_log": [],
        }
        return code

    print(update_store(mutate))


def cmd_list() -> None:
    store = load_store()
    now = time.time()
    if not store["codes"]:
        print("没有授权码")
        return
    for code, rec in store["codes"].items():
        print(
            f"{code}\t{status_of(rec, now)}\t{rec.get('used', 0)}/{rec.get('max_uses', 1)}\t{rec.get('note', '')}"
        )


def cmd_mutate(code_raw: str, action: str) -> None:
    code = norm_code(code_raw)
    if not code:
        raise SystemExit("授权码格式不正确")

    def mutate(store: dict) -> None:
        rec = store["codes"].get(code)
        if rec is None:
            raise SystemExit("授权码不存在")
        if action == "revoke":
            rec["disabled"] = True
        elif action == "reset":
            rec["used"] = 0
        else:
            raise SystemExit("未知操作")

    update_store(mutate)
    print(f"{code} ok")


def main() -> None:
    parser = argparse.ArgumentParser(description="Sing-box 安装授权服务")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("serve")
    issue = sub.add_parser("issue")
    issue.add_argument("--note", default="")
    issue.add_argument("--days", type=int, default=30)
    issue.add_argument("--max-uses", type=int, default=1)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("code")
    reset = sub.add_parser("reset")
    reset.add_argument("code")
    sub.add_parser("list")
    args = parser.parse_args()
    if args.cmd in (None, "serve"):
        serve()
    elif args.cmd == "issue":
        cmd_issue(args)
    elif args.cmd == "list":
        cmd_list()
    elif args.cmd == "revoke":
        cmd_mutate(args.code, "revoke")
    elif args.cmd == "reset":
        cmd_mutate(args.code, "reset")


if __name__ == "__main__":
    main()
