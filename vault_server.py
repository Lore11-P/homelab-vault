#!/usr/bin/env python3
"""Vault password del homelab: password maestra + TOTP, stdlib only.

Configurazione tramite variabili d'ambiente:
- VAULT_BIND (default 127.0.0.1)
- VAULT_PORT (default 8081)
- VAULT_DATA_DIR (default: directory di questo script; contiene auth.json e vault.json)
- VAULT_ALLOWED_NETWORKS (CIDR separati da virgola; default 127.0.0.0/8,::1/128;
  se impostata a stringa vuota l'allowlist è vuota e ogni richiesta viene rifiutata)
- VAULT_TITLE (default "Homelab Vault")
- VAULT_MARK (default "HV")
- VAULT_TOTP_ISSUER (default: VAULT_TITLE)
- VAULT_TOTP_ACCOUNT (default "admin")
- VAULT_COOKIE_SECURE ("1" o "true" per aggiungere ; Secure ai cookie di sessione)
"""
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote


def env_str(name, default):
    value = os.environ.get(name, "")
    return value if value else default


BASE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE, "static")
DATA_DIR = os.path.abspath(env_str("VAULT_DATA_DIR", BASE))
AUTH_FILE = os.path.join(DATA_DIR, "auth.json")
VAULT_FILE = os.path.join(DATA_DIR, "vault.json")
BIND = env_str("VAULT_BIND", "127.0.0.1")
try:
    PORT = int(env_str("VAULT_PORT", "8081"))
except ValueError as exc:
    raise SystemExit(f"VAULT_PORT non valido: {os.environ.get('VAULT_PORT', '')!r}") from exc
TITLE = env_str("VAULT_TITLE", "Homelab Vault")
MARK = env_str("VAULT_MARK", "HV")
TOTP_ISSUER = env_str("VAULT_TOTP_ISSUER", TITLE)
TOTP_ACCOUNT = env_str("VAULT_TOTP_ACCOUNT", "admin")
COOKIE_SECURE = os.environ.get("VAULT_COOKIE_SECURE", "").strip().lower() in ("1", "true")
DEFAULT_ALLOWED_NETWORKS = "127.0.0.0/8,::1/128"


def parse_allowed_networks(raw):
    networks = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=True))
        except ValueError as exc:
            raise ValueError(
                f"VAULT_ALLOWED_NETWORKS contains invalid network {item!r}: {exc}"
            ) from exc
    return tuple(networks)


# Default is loopback only (secure default). Tailscale direct clients use
# 100.64.0.0/10 and can be explicitly enabled via VAULT_ALLOWED_NETWORKS, e.g.
# "127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10".
ALLOWED_NETWORKS = parse_allowed_networks(
    os.environ.get("VAULT_ALLOWED_NETWORKS", DEFAULT_ALLOWED_NETWORKS)
)
SESSION_COOKIE = "vault_session"
SESSION_TTL = 8 * 3600
MAX_BODY = 8192
TOTP_STEP = 30
TOTP_DIGITS = 6
FAIL_WINDOW = 600
FAIL_MAX = 5

TEMPLATE_RE = re.compile(r"\{\{(VAULT_TITLE|VAULT_MARK)\}\}")

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

sessions = {}
failures = {}
lock = threading.Lock()
auth_lock = threading.Lock()


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return default


def load_auth():
    data = read_json(AUTH_FILE, {})
    return data if isinstance(data, dict) else {}


def write_json(path, data):
    """Scrittura atomica con file temporaneo esclusivo e permessi 0600."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    prefix = os.path.basename(path) + "."
    fd, tmp = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        fd = -1
        with f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        try:
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass


def render_html(text):
    values = {
        "VAULT_TITLE": html.escape(TITLE, quote=True),
        "VAULT_MARK": html.escape(MARK, quote=True),
    }
    return TEMPLATE_RE.sub(lambda m: values[m.group(1)], text)


def b32decode(secret):
    if not isinstance(secret, str) or not secret:
        raise ValueError("segreto TOTP mancante")
    return base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))


def totp(secret, at=None):
    counter = int((time.time() if at is None else at) // TOTP_STEP)
    mac = hmac.new(b32decode(secret), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{value % (10 ** TOTP_DIGITS):0{TOTP_DIGITS}d}"


def verify_totp(secret, code, window=1):
    if not isinstance(secret, str) or not secret or not isinstance(code, str):
        return False
    code = code.strip().replace(" ", "")
    if len(code) != TOTP_DIGITS or not code.isascii() or not code.isdigit():
        return False
    try:
        now = time.time()
        for i in range(-window, window + 1):
            if hmac.compare_digest(totp(secret, now + i * TOTP_STEP), code):
                return True
    except Exception:
        return False
    return False


def is_utf8_str(value):
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeError:
        return False


def secrets_match(value, expected):
    if not isinstance(expected, str) or not expected or not is_utf8_str(value):
        return False
    try:
        return hmac.compare_digest(value.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeError:
        return False


def hash_password(password):
    salt = secrets.token_bytes(16)
    n, r, p = 32768, 8, 1
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    return {
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(dk).decode(),
        "n": n,
        "r": r,
        "p": p,
    }


def verify_password(password, rec):
    try:
        salt = base64.b64decode(rec["salt"])
        expected = base64.b64decode(rec["hash"])
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=rec["n"], r=rec["r"], p=rec["p"],
            maxmem=64 * 1024 * 1024, dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def begin_attempt(ip):
    """Registra atomicamente un tentativo; False se il rate limit è superato."""
    now = time.time()
    with lock:
        recent = [t for t in failures.get(ip, []) if now - t < FAIL_WINDOW]
        if len(recent) >= FAIL_MAX:
            failures[ip] = recent
            return False
        recent.append(now)
        failures[ip] = recent
        if len(failures) > 4096:
            for key in list(failures):
                alive = [t for t in failures[key] if now - t < FAIL_WINDOW]
                if alive:
                    failures[key] = alive
                else:
                    failures.pop(key, None)
        return True


def cancel_attempt(ip):
    """Annulla l'ultimo tentativo prenotato (per errori di validazione)."""
    with lock:
        entries = failures.get(ip)
        if entries:
            entries.pop()
            if not entries:
                failures.pop(ip, None)


def clear_failures(ip):
    with lock:
        failures.pop(ip, None)


def new_session(ip):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with lock:
        for key, val in list(sessions.items()):
            if val["expires"] < now:
                sessions.pop(key, None)
        sessions[token] = {"expires": now + SESSION_TTL, "ip": ip}
    return token


def valid_session(token, ip):
    if not token:
        return False
    with lock:
        sess = sessions.get(token)
        if not sess:
            return False
        if sess["expires"] < time.time():
            sessions.pop(token, None)
            return False
        return sess["ip"] == ip


def drop_session(token, ip=None):
    if not token:
        return
    with lock:
        sess = sessions.get(token)
        if not sess:
            return
        if ip is None or sess["ip"] == ip:
            sessions.pop(token, None)


def valid_vault_data(data):
    """Verifica che vault.json sia una lista di oggetti con soli valori stringa."""
    if not isinstance(data, list):
        return False
    for item in data:
        if not isinstance(item, dict):
            return False
        for key, value in item.items():
            if not isinstance(key, str) or not is_utf8_str(key):
                return False
            if not isinstance(value, str) or not is_utf8_str(value):
                return False
    return True


def addr_matches(addr, networks):
    """Confronta un indirizzo con le reti, gestendo anche IPv4-mapped IPv6."""
    candidates = [addr]
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        candidates.append(addr.ipv4_mapped)
    elif isinstance(addr, ipaddress.IPv4Address):
        candidates.append(ipaddress.IPv6Address("::ffff:" + str(addr)))
    return any(
        cand.version == net.version and cand in net
        for net in networks
        for cand in candidates
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def log_message(self, fmt, *args):
        return

    def ip_allowed(self):
        try:
            addr = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        return addr_matches(addr, ALLOWED_NETWORKS)

    def send_bytes(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        if self.close_connection:
            self.send_header("Connection", "close")
        for key, value in (extra or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_bytes(code, body, "application/json; charset=utf-8", extra)

    def send_text(self, code, text):
        self.send_bytes(code, text.encode("utf-8"), "text/plain; charset=utf-8")

    def serve_file(self, path):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self.send_text(HTTPStatus.NOT_FOUND, "Not found")
            return
        ext = os.path.splitext(path)[1]
        ctype = MIME.get(ext, "application/octet-stream")
        if ext == ".html":
            body = render_html(body.decode("utf-8")).encode("utf-8")
        self.send_bytes(HTTPStatus.OK, body, ctype)

    def cookie_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        try:
            c = SimpleCookie()
            c.load(raw)
            morsel = c.get(SESSION_COOKIE)
            return morsel.value if morsel else None
        except Exception:
            return None

    def session_ok(self):
        if load_auth().get("configured") is not True:
            return False
        return valid_session(self.cookie_token(), self.client_address[0])

    def has_body_headers(self):
        return (
            self.headers.get("Content-Length") is not None
            or self.headers.get("Transfer-Encoding") is not None
        )

    def read_json(self):
        """Legge un corpo JSON; su framing non valido chiude la connessione."""
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            return None
        values = self.headers.get_all("Content-Length") or []
        if not values:
            return None
        if len(values) != 1:
            self.close_connection = True
            return None
        raw_len = values[0].strip()
        if not re.fullmatch(r"[0-9]+", raw_len):
            self.close_connection = True
            return None
        length = int(raw_len)
        if length == 0:
            return None
        if length > MAX_BODY:
            self.close_connection = True
            return None
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self):
        if self.has_body_headers():
            self.close_connection = True
        if not self.ip_allowed():
            self.close_connection = True
            self.send_text(HTTPStatus.FORBIDDEN, "Accesso non consentito.")
            return
        path = self.path.split("?", 1)[0]
        auth = load_auth()
        configured = auth.get("configured") is True
        if path == "/":
            name = "app.html" if self.session_ok() else "login.html"
            self.serve_file(os.path.join(STATIC_DIR, name))
            return
        if path == "/setup":
            if configured:
                self.send_text(HTTPStatus.FORBIDDEN, "Vault gia configurato.")
                return
            self.serve_file(os.path.join(STATIC_DIR, "setup.html"))
            return
        if path == "/api/session":
            self.send_json(HTTPStatus.OK, {"configured": configured, "authenticated": self.session_ok()})
            return
        if path == "/api/secrets":
            if not self.session_ok():
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "auth"})
                return
            data = read_json(VAULT_FILE, None)
            if not valid_vault_data(data):
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "vault"})
                return
            self.send_json(HTTPStatus.OK, data)
            return
        if path in ("/style.css", "/login.js", "/setup.js", "/vault.js", "/favicon.svg"):
            self.serve_file(os.path.join(STATIC_DIR, path.lstrip("/")))
            return
        self.send_text(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self):
        if not self.ip_allowed():
            self.close_connection = True
            self.send_text(HTTPStatus.FORBIDDEN, "Accesso non consentito.")
            return
        path = self.path.split("?", 1)[0]
        ip = self.client_address[0]
        if path == "/api/setup":
            self.handle_setup(ip)
            return
        if path == "/api/setup/confirm":
            self.handle_setup_confirm(ip)
            return
        if path == "/api/login":
            self.handle_login(ip)
            return
        if path == "/api/logout":
            if self.has_body_headers():
                self.close_connection = True
            drop_session(self.cookie_token(), self.client_address[0])
            secure = "; Secure" if COOKIE_SECURE else ""
            cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
            self.send_json(HTTPStatus.OK, {"ok": True}, [("Set-Cookie", cookie)])
            return
        self.close_connection = True
        self.send_text(HTTPStatus.NOT_FOUND, "Not found")

    def handle_setup(self, ip):
        auth = load_auth()
        if auth.get("configured") is True or auth.get("pending") is True:
            self.close_connection = True
            self.send_json(HTTPStatus.CONFLICT, {"error": "configured"})
            return
        if not begin_attempt(ip):
            self.close_connection = True
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate"})
            return
        data = self.read_json() or {}
        token = data.get("token", "")
        password = data.get("password", "")
        with auth_lock:
            auth = load_auth()
            if auth.get("configured") is True or auth.get("pending") is True:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.CONFLICT, {"error": "configured"})
                return
            expected = auth.get("setup_token")
            if not secrets_match(token, expected):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "token"})
                return
            if not isinstance(password, str) or len(password) < 12:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "password_short"})
                return
            if len(password) > 200:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "password_long"})
                return
            if not is_utf8_str(password):
                cancel_attempt(ip)
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "password_invalid"})
                return
            secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            auth.update({
                "configured": False,
                "pending": True,
                "password": hash_password(password),
                "totp_secret": secret,
            })
            try:
                write_json(AUTH_FILE, auth)
            except OSError:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "storage"})
                return
            clear_failures(ip)
            label = f"{quote(TOTP_ISSUER, safe='')}:{quote(TOTP_ACCOUNT, safe='')}"
            otpauth = (
                f"otpauth://totp/{label}?secret={secret}"
                f"&issuer={quote(TOTP_ISSUER, safe='')}&algorithm=SHA1"
                f"&digits={TOTP_DIGITS}&period={TOTP_STEP}"
            )
        self.send_json(HTTPStatus.OK, {"secret": secret, "otpauth": otpauth})

    def handle_setup_confirm(self, ip):
        auth = load_auth()
        if auth.get("configured") is True:
            self.close_connection = True
            self.send_json(HTTPStatus.CONFLICT, {"error": "configured"})
            return
        if not begin_attempt(ip):
            self.close_connection = True
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate"})
            return
        data = self.read_json() or {}
        token = data.get("token", "")
        code = data.get("code", "")
        with auth_lock:
            auth = load_auth()
            if auth.get("configured") is True:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.CONFLICT, {"error": "configured"})
                return
            expected = auth.get("setup_token")
            secret = auth.get("totp_secret")
            if not secrets_match(token, expected):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "token"})
                return
            if auth.get("pending") is not True or not isinstance(secret, str) or not verify_totp(secret, code):
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "code"})
                return
            auth.update({"configured": True, "pending": False, "setup_token": None})
            try:
                write_json(AUTH_FILE, auth)
            except OSError:
                cancel_attempt(ip)
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "storage"})
                return
            clear_failures(ip)
        self.send_json(HTTPStatus.OK, {"ok": True})

    def handle_login(self, ip):
        auth = load_auth()
        if auth.get("configured") is not True:
            self.close_connection = True
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "not_configured"})
            return
        if not begin_attempt(ip):
            self.close_connection = True
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate"}, [("Retry-After", "600")])
            return
        data = self.read_json() or {}
        password = data.get("password", "")
        code = data.get("code", "")
        rec = auth.get("password")
        secret = auth.get("totp_secret")
        ok = (
            isinstance(password, str)
            and isinstance(rec, dict)
            and isinstance(secret, str)
            and bool(secret)
            and verify_password(password, rec)
            and verify_totp(secret, code)
        )
        if not ok:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid"})
            return
        clear_failures(ip)
        token = new_session(ip)
        secure = "; Secure" if COOKIE_SECURE else ""
        cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}{secure}"
        self.send_json(HTTPStatus.OK, {"ok": True}, [("Set-Cookie", cookie)])

    def method_not_allowed(self):
        self.close_connection = True
        if not self.ip_allowed():
            self.send_text(HTTPStatus.FORBIDDEN, "Accesso non consentito.")
            return
        self.send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "method"},
            [("Allow", "GET, HEAD, POST")],
        )

    do_PUT = method_not_allowed
    do_DELETE = method_not_allowed
    do_PATCH = method_not_allowed
    do_OPTIONS = method_not_allowed
    do_TRACE = method_not_allowed
    do_CONNECT = method_not_allowed

    def do_HEAD(self):
        self.do_GET()


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def make_server(bind, port):
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(bind).version == 6 else socket.AF_INET
    except ValueError:
        family = socket.AF_INET
    cls = Server
    if family == socket.AF_INET6:
        cls = type("Server6", (Server,), {"address_family": socket.AF_INET6})
    return cls((bind, port), Handler)


if __name__ == "__main__":
    if not 1 <= PORT <= 65535:
        raise SystemExit(f"VAULT_PORT non valido: {PORT} (atteso 1-65535)")
    srv = make_server(BIND, PORT)
    allowed = ",".join(str(net) for net in ALLOWED_NETWORKS) or "none"
    display_bind = f"[{BIND}]" if ":" in BIND else BIND
    print(f"vault listening on http://{display_bind}:{PORT} (allowed: {allowed})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
