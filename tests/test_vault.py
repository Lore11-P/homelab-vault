"""Test funzionali e di sicurezza per vault_server.py (stdlib only).

Avviano un server locale su 127.0.0.1 con directory dati temporanea.
"""
import base64
import concurrent.futures
import http.client
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vault_server  # noqa: E402

PASSWORD = "correct horse battery staple"
SECRET = "JBSWY3DPEHPK3PXP"
TOKEN = "tok_test_123456789"


class VaultHTTPTests(unittest.TestCase):
    TITLE = 'Test <Vault> & "X"'
    MARK = "T&"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.saved = {
            "AUTH_FILE": vault_server.AUTH_FILE,
            "VAULT_FILE": vault_server.VAULT_FILE,
            "COOKIE_SECURE": vault_server.COOKIE_SECURE,
            "ALLOWED_NETWORKS": vault_server.ALLOWED_NETWORKS,
            "TITLE": vault_server.TITLE,
            "MARK": vault_server.MARK,
            "TOTP_ISSUER": vault_server.TOTP_ISSUER,
            "TOTP_ACCOUNT": vault_server.TOTP_ACCOUNT,
        }
        vault_server.AUTH_FILE = os.path.join(self.tmp.name, "auth.json")
        vault_server.VAULT_FILE = os.path.join(self.tmp.name, "vault.json")
        vault_server.COOKIE_SECURE = False
        vault_server.ALLOWED_NETWORKS = vault_server.parse_allowed_networks(
            vault_server.DEFAULT_ALLOWED_NETWORKS
        )
        vault_server.TITLE = self.TITLE
        vault_server.MARK = self.MARK
        vault_server.TOTP_ISSUER = "Test Issuer"
        vault_server.TOTP_ACCOUNT = "tester"
        with vault_server.lock:
            vault_server.sessions.clear()
            vault_server.failures.clear()
        self.write_auth({
            "configured": False,
            "pending": False,
            "setup_token": TOKEN,
            "password": None,
            "totp_secret": None,
        })
        self.write_vault([{
            "category": "Sistema",
            "name": "Voce demo",
            "url": "http://192.0.2.10:8080",
            "username": "demo",
            "password": "segreta",
            "note": "nota demo",
        }])
        self.server = vault_server.make_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        for key, value in self.saved.items():
            setattr(vault_server, key, value)
        with vault_server.lock:
            vault_server.sessions.clear()
            vault_server.failures.clear()

    def write_auth(self, auth):
        vault_server.write_json(vault_server.AUTH_FILE, auth)

    def write_vault(self, items):
        vault_server.write_json(vault_server.VAULT_FILE, items)

    def write_configured_auth(self, password=PASSWORD, secret=SECRET):
        self.write_auth({
            "configured": True,
            "pending": False,
            "setup_token": None,
            "password": vault_server.hash_password(password),
            "totp_secret": secret,
        })

    def request(self, method, path, body=None, headers=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        if cookie:
            hdrs["Cookie"] = cookie
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
            hdrs.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            response_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, response_headers, data
        finally:
            conn.close()

    def json_request(self, method, path, body=None, headers=None, cookie=None):
        status, hdrs, data = self.request(method, path, body, headers, cookie)
        parsed = None
        if data:
            try:
                parsed = json.loads(data.decode("utf-8"))
            except ValueError:
                parsed = None
        return status, hdrs, parsed

    @staticmethod
    def session_cookie(headers):
        raw = headers.get("set-cookie", "")
        return raw.split(";", 1)[0] if raw else ""

    def complete_setup(self):
        status, _, data = self.json_request("POST", "/api/setup", {"token": TOKEN, "password": PASSWORD})
        self.assertEqual(status, 200)
        secret = data["secret"]
        code = vault_server.totp(secret)
        status, _, data = self.json_request("POST", "/api/setup/confirm", {"token": TOKEN, "code": code})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        return secret

    def login(self):
        code = vault_server.totp(SECRET)
        return self.json_request("POST", "/api/login", {"password": PASSWORD, "code": code})

    # --- flusso completo -------------------------------------------------

    def test_full_setup_login_vault_logout_flow(self):
        status, hdrs, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        self.assertIn("Test &lt;Vault&gt; &amp; &quot;X&quot;", html)
        self.assertIn("T&amp;", html)
        self.assertNotIn("<Vault>", html)
        self.assertIn("Accesso riservato", html)

        status, _, session = self.json_request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertEqual(session, {"configured": False, "authenticated": False})

        status, _, data = self.json_request("POST", "/api/setup", {"token": TOKEN, "password": PASSWORD})
        self.assertEqual(status, 200)
        secret = data["secret"]
        self.assertEqual(len(secret), 32)
        self.assertIn("otpauth://totp/Test%20Issuer:tester?secret=" + secret, data["otpauth"])
        self.assertIn("issuer=Test%20Issuer", data["otpauth"])
        self.assertIn("digits=6", data["otpauth"])
        self.assertEqual(stat.S_IMODE(os.stat(vault_server.AUTH_FILE).st_mode), 0o600)

        # Un secondo setup mentre e' pending viene rifiutato.
        status, _, data = self.json_request("POST", "/api/setup", {"token": TOKEN, "password": "un'altra password"})
        self.assertEqual(status, 409)
        self.assertEqual(data["error"], "configured")

        status, _, data = self.json_request("POST", "/api/setup/confirm", {"token": TOKEN, "code": vault_server.totp(secret)})
        self.assertEqual(status, 200)
        self.assertEqual(data, {"ok": True})

        status, _, session = self.json_request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertEqual(session["configured"], True)

        # Password sbagliata.
        status, _, data = self.json_request("POST", "/api/login", {"password": "sbagliata", "code": vault_server.totp(secret)})
        self.assertEqual(status, 401)
        self.assertEqual(data["error"], "invalid")

        # Login corretto.
        status, hdrs, data = self.json_request("POST", "/api/login", {"password": PASSWORD, "code": vault_server.totp(secret)})
        self.assertEqual(status, 200)
        cookie = self.session_cookie(hdrs)
        self.assertTrue(cookie.startswith("vault_session="))
        self.assertIn("HttpOnly", hdrs["set-cookie"])
        self.assertIn("SameSite=Strict", hdrs["set-cookie"])
        self.assertNotIn("Secure", hdrs["set-cookie"])

        status, _, body = self.request("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(b'id="groups"', body)

        status, _, data = self.json_request("GET", "/api/secrets", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(data[0]["name"], "Voce demo")

        # Senza cookie: 401.
        status, _, data = self.json_request("GET", "/api/secrets")
        self.assertEqual(status, 401)

        status, hdrs, _ = self.json_request("POST", "/api/logout", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", hdrs["set-cookie"])

        status, _, _ = self.json_request("GET", "/api/secrets", cookie=cookie)
        self.assertEqual(status, 401)

    def test_cookie_secure_flag_on_login_and_logout(self):
        vault_server.COOKIE_SECURE = True
        self.write_configured_auth()
        status, hdrs, _ = self.login()
        self.assertEqual(status, 200)
        self.assertIn("; Secure", hdrs["set-cookie"])
        cookie = self.session_cookie(hdrs)
        status, hdrs, _ = self.json_request("POST", "/api/logout", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("; Secure", hdrs["set-cookie"])

    def test_setup_rejects_short_long_and_surrogate_passwords(self):
        cases = [
            ("corta", 400, "password_short"),
            ("a" * 201, 400, "password_long"),
            ("abcdefghijkl\ud800", 400, "password_invalid"),
        ]
        for password, code, error in cases:
            with self.subTest(error=error, length=len(password)):
                status, _, data = self.json_request("POST", "/api/setup", {"token": TOKEN, "password": password})
                self.assertEqual(status, code)
                self.assertEqual(data["error"], error)
                # I 400 non devono consumare i tentativi: lo stato resta non configurato.
                self.assertEqual(vault_server.load_auth().get("pending"), False)

    def test_surrogate_token_does_not_crash(self):
        status, _, data = self.json_request("POST", "/api/setup", {"token": "\ud800", "password": PASSWORD})
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "token")

    def test_unicode_totp_code_is_rejected_without_crashing(self):
        self.write_configured_auth()
        for bad_code in ("\u00b2" * 6, "\u0661\u0662\u0663\u0664\u0665\u0666", "\ud800" * 6):
            with self.subTest(code=repr(bad_code)):
                status, _, data = self.json_request("POST", "/api/login", {"password": PASSWORD, "code": bad_code})
                self.assertEqual(status, 401)
                self.assertEqual(data["error"], "invalid")

    def test_empty_or_missing_totp_secret_fails_closed(self):
        secret = ""
        self.write_auth({
            "configured": True,
            "pending": False,
            "setup_token": None,
            "password": vault_server.hash_password(PASSWORD),
            "totp_secret": secret,
        })
        # TOTP calcolato sulla chiave vuota (quello che sfruttava il fail-open).
        empty_code = f"{503837:06d}"
        status, _, data = self.json_request("POST", "/api/login", {"password": PASSWORD, "code": empty_code})
        self.assertEqual(status, 401)
        self.assertFalse(vault_server.verify_totp("", empty_code))
        self.assertFalse(vault_server.verify_totp(None, empty_code))
        self.assertFalse(vault_server.verify_totp("!!!nonbase32!!!", empty_code))

    def test_confirm_requires_pending_setup(self):
        status, _, data = self.json_request("POST", "/api/setup/confirm", {"token": TOKEN, "code": "123456"})
        self.assertEqual(status, 401)
        self.assertEqual(data["error"], "code")

    # --- file corrotti / mancanti ---------------------------------------

    def test_corrupt_auth_file_is_handled(self):
        self.write_auth({"configured": True, "pending": False, "totp_secret": SECRET})
        vault_server.AUTH_FILE = os.path.join(self.tmp.name, "auth.json")
        with open(vault_server.AUTH_FILE, "w", encoding="utf-8") as f:
            f.write("{questo non e json")
        status, _, session = self.json_request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertEqual(session, {"configured": False, "authenticated": False})
        status, _, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        status, _, data = self.json_request("POST", "/api/setup", {"token": TOKEN, "password": PASSWORD})
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "token")

    def test_corrupt_or_wrong_vault_file_returns_500(self):
        self.write_configured_auth()
        status, hdrs, _ = self.login()
        self.assertEqual(status, 200)
        cookie = self.session_cookie(hdrs)
        tests = [
            "{rotto",
            '{"non": "una lista"}',
            "[null]",
            '["\\ud800"]',
            '[{"name": 123}]',
            '[{"name": "\\ud800"}]',
            '[[{"name": "annidato"}]]',
        ]
        for content in tests:
            with self.subTest(content=content):
                with open(vault_server.VAULT_FILE, "w", encoding="utf-8") as f:
                    f.write(content)
                status, _, data = self.json_request("GET", "/api/secrets", cookie=cookie)
                self.assertEqual(status, 500)
                self.assertEqual(data["error"], "vault")
        os.unlink(vault_server.VAULT_FILE)
        status, _, data = self.json_request("GET", "/api/secrets", cookie=cookie)
        self.assertEqual(status, 500)

    def test_logout_from_other_ip_does_not_drop_session(self):
        self.write_configured_auth()
        status, hdrs, _ = self.login()
        self.assertEqual(status, 200)
        cookie = self.session_cookie(hdrs)
        token = cookie.split("=", 1)[1]
        vault_server.drop_session(token, "192.0.2.99")
        self.assertTrue(vault_server.valid_session(token, "127.0.0.1"))
        vault_server.drop_session(token, "127.0.0.1")
        self.assertFalse(vault_server.valid_session(token, "127.0.0.1"))

    def test_session_invalidated_when_auth_file_removed(self):
        self.write_configured_auth()
        status, hdrs, _ = self.login()
        cookie = self.session_cookie(hdrs)
        status, _, _ = self.json_request("GET", "/api/secrets", cookie=cookie)
        self.assertEqual(status, 200)
        os.unlink(vault_server.AUTH_FILE)
        status, _, data = self.json_request("GET", "/api/secrets", cookie=cookie)
        self.assertEqual(status, 401)

    # --- concorrenza e rate limit ---------------------------------------

    def test_parallel_setup_has_single_winner(self):
        def do_setup(i):
            return self.json_request("POST", "/api/setup", {"token": TOKEN, "password": f"password-lunga-{i:02d}"})

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(do_setup, range(4)))
        codes = sorted(r[0] for r in results)
        self.assertEqual(codes, [200, 409, 409, 409])
        winner = next(r for r in results if r[0] == 200)
        secret = winner[2]["secret"]
        auth = vault_server.load_auth()
        self.assertEqual(auth["totp_secret"], secret)
        self.assertTrue(auth["pending"])
        self.assertFalse(auth["configured"])
        # Il secret vincente permette la conferma.
        status, _, _ = self.json_request("POST", "/api/setup/confirm", {"token": TOKEN, "code": vault_server.totp(secret)})
        self.assertEqual(status, 200)
        self.assertTrue(vault_server.load_auth()["configured"])

    def test_rate_limit_is_atomic_under_parallel_attempts(self):
        self.write_configured_auth()

        def bad_login(_):
            return self.json_request("POST", "/api/login", {"password": "sbagliata", "code": "000000"})[0]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(bad_login, range(8)))
        self.assertEqual(codes.count(401), 5)
        self.assertEqual(codes.count(429), 3)

        # Anche il login corretto ora e' bloccato finche' dura la finestra.
        status, hdrs, data = self.login()
        self.assertEqual(status, 429)
        self.assertEqual(hdrs.get("retry-after"), "600")
        self.assertEqual(data["error"], "rate")

    def test_successful_login_clears_failures(self):
        self.write_configured_auth()
        for _ in range(2):
            status, _, _ = self.json_request("POST", "/api/login", {"password": "sbagliata", "code": "000000"})
            self.assertEqual(status, 401)
        status, _, _ = self.login()
        self.assertEqual(status, 200)
        with vault_server.lock:
            self.assertNotIn("127.0.0.1", vault_server.failures)

    # --- keep-alive / framing -------------------------------------------

    def test_early_reject_closes_connection_and_ignores_body(self):
        # auth non configurato: /api/login rifiuta con 403 prima di leggere il body.
        smuggled = b"GET /api/session HTTP/1.1\r\nHost: x\r\n\r\n"
        payload = (
            b"POST /api/login HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: " + str(len(smuggled)).encode() + b"\r\n\r\n" + smuggled
        )
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks)
        self.assertTrue(raw.startswith(b"HTTP/1.1 403"), raw[:80])
        self.assertIn(b"Connection: close", raw)
        self.assertNotIn(b"HTTP/1.1 200", raw)

    def test_invalid_content_length_closes_connection(self):
        self.write_configured_auth()
        payload = (
            b"POST /api/login HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: 1_0\r\n\r\n{}"
        )
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            raw = b""
            sock.settimeout(3)
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                raw += chunk
        self.assertIn(b"Connection: close", raw)
        self.assertNotIn(b"HTTP/1.1 200", raw)

    def test_chunked_post_is_rejected_and_closed(self):
        self.write_configured_auth()
        payload = (
            b"POST /api/login HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"2b\r\n{\"password\":\"x\",\"code\":\"000000\"}\r\n0\r\n\r\n"
        )
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            raw = b""
            sock.settimeout(3)
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                raw += chunk
        self.assertIn(b"Connection: close", raw)

    def test_unsupported_methods_and_security_headers(self):
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
            with self.subTest(method=method):
                status, hdrs, data = self.json_request(method, "/api/session", body={"x": 1})
                self.assertEqual(status, 405)
                self.assertEqual(hdrs.get("allow"), "GET, HEAD, POST")
                self.assertIn("content-security-policy", hdrs)
                self.assertEqual(hdrs.get("connection"), "close")

    def test_security_headers_on_all_app_responses(self):
        for method, path, body in (
            ("GET", "/", None),
            ("GET", "/api/session", None),
            ("GET", "/api/secrets", None),
            ("GET", "/non-esiste", None),
            ("POST", "/api/setup/confirm", {"token": "x"}),
            ("POST", "/sconosciuto", {}),
        ):
            with self.subTest(method=method, path=path):
                status, hdrs, _ = self.request(method, path, body)
                self.assertIn(status, (200, 401, 403, 404))
                self.assertIn("content-security-policy", hdrs)
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("cache-control"), "no-store")


class UnitTests(unittest.TestCase):
    def test_totp_rfc6238_vector(self):
        # RFC 6238 (SHA1), troncato a 6 cifre: secret "12345678901234567890" in Base32.
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(vault_server.totp(secret, 59), "287082")
        self.assertEqual(vault_server.totp(secret, 1111111109), "081804")
        self.assertTrue(vault_server.verify_totp(secret, vault_server.totp(secret)))
        self.assertTrue(vault_server.verify_totp(secret, vault_server.totp(secret, time.time() - 30)))
        self.assertTrue(vault_server.verify_totp(secret, vault_server.totp(secret, time.time() + 30)))
        self.assertFalse(vault_server.verify_totp(secret, vault_server.totp(secret, time.time() - 90)))

    def test_password_hash_roundtrip(self):
        rec = vault_server.hash_password(PASSWORD)
        self.assertEqual((rec["n"], rec["r"], rec["p"]), (32768, 8, 1))
        self.assertTrue(vault_server.verify_password(PASSWORD, rec))
        self.assertFalse(vault_server.verify_password("sbagliata", rec))
        self.assertFalse(vault_server.verify_password(PASSWORD, {"rotto": True}))

    def test_session_ip_binding_does_not_drop_valid_session(self):
        with vault_server.lock:
            vault_server.sessions.clear()
        token = vault_server.new_session("192.0.2.1")
        self.assertFalse(vault_server.valid_session(token, "192.0.2.2"))
        # La sessione legittima non deve essere stata eliminata dal tentativo da altro IP.
        self.assertTrue(vault_server.valid_session(token, "192.0.2.1"))
        with vault_server.lock:
            vault_server.sessions.clear()

    def test_ipv4_mapped_networks_are_matched(self):
        nets = vault_server.parse_allowed_networks("127.0.0.0/8,::ffff:192.0.2.0/120")
        self.assertTrue(vault_server.addr_matches(vault_server.ipaddress.ip_address("::ffff:127.0.0.1"), nets))
        self.assertTrue(vault_server.addr_matches(vault_server.ipaddress.ip_address("192.0.2.5"), nets))
        self.assertTrue(vault_server.addr_matches(vault_server.ipaddress.ip_address("::ffff:192.0.2.5"), nets))
        self.assertFalse(vault_server.addr_matches(vault_server.ipaddress.ip_address("198.51.100.1"), nets))

    def test_ipv6_server_bind(self):
        try:
            srv = vault_server.make_server("::1", 0)
        except OSError as exc:
            self.skipTest(f"IPv6 non disponibile: {exc}")
        saved_allowed = vault_server.ALLOWED_NETWORKS
        vault_server.ALLOWED_NETWORKS = vault_server.parse_allowed_networks("::1/128")
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("::1", srv.server_address[1], timeout=5)
            conn.request("GET", "/api/session")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            resp.read()
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)
            vault_server.ALLOWED_NETWORKS = saved_allowed


if __name__ == "__main__":
    unittest.main()
