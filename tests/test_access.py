"""Tests for the access-control allowlist in vault_server.

These tests are stdlib-only and never start the HTTP server, bind ports,
touch auth.json/vault.json, or rely on the network.
"""
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vault_server  # noqa: E402  (import after sys.path setup)


DEFAULT_RAW = "127.0.0.0/8,::1/128"
CONFIGURED_RAW = "127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10"


def make_handler(ip, headers=None):
    """Build a Handler without running BaseHTTPRequestHandler.__init__."""
    handler = object.__new__(vault_server.Handler)
    handler.client_address = (ip, 12345)
    handler.headers = headers if headers is not None else {}
    return handler


def ip_allowed(ip, headers=None):
    return make_handler(ip, headers).ip_allowed()


class ParseAllowedNetworksTests(unittest.TestCase):
    def test_default_constant_is_loopback_only(self):
        self.assertEqual(vault_server.DEFAULT_ALLOWED_NETWORKS, DEFAULT_RAW)
        nets = vault_server.parse_allowed_networks(
            vault_server.DEFAULT_ALLOWED_NETWORKS
        )
        self.assertEqual([str(n) for n in nets], ["127.0.0.0/8", "::1/128"])

    def test_whitespace_and_empty_entries_are_ignored(self):
        raw = "  127.0.0.0/8 ,,  ::1/128 , 192.168.1.0/24, 100.64.0.0/10 , "
        nets = vault_server.parse_allowed_networks(raw)
        self.assertEqual(
            [str(n) for n in nets],
            [
                "127.0.0.0/8",
                "::1/128",
                "192.168.1.0/24",
                "100.64.0.0/10",
            ],
        )

    def test_empty_and_commas_only_return_empty_collection(self):
        for raw in ("", "   ", ",", ",,,", " , , ", ",\t,\n,"):
            with self.subTest(raw=raw):
                nets = vault_server.parse_allowed_networks(raw)
                self.assertEqual(len(nets), 0)
                self.assertEqual(tuple(nets), ())

    def test_invalid_cidr_raises_value_error_naming_env(self):
        for raw in (
            "not-a-network",
            "192.168.1.0/33",
            "192.168.1.999/24",
            "192.168.1.0/",
            "300.1.1.0/24",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as ctx:
                    vault_server.parse_allowed_networks(raw)
                self.assertIn("VAULT_ALLOWED_NETWORKS", str(ctx.exception))

    def test_host_bits_set_raises_value_error_naming_env(self):
        for raw in ("192.168.1.5/24", "10.1.2.3/8", "2001:db8::1/64"):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as ctx:
                    vault_server.parse_allowed_networks(raw)
                self.assertIn("VAULT_ALLOWED_NETWORKS", str(ctx.exception))

    def test_mixed_valid_and_invalid_raises_value_error(self):
        for raw in (
            "127.0.0.0/8,not-a-cidr,100.64.0.0/10",
            "127.0.0.0/8,192.168.1.5/24,100.64.0.0/10",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as ctx:
                    vault_server.parse_allowed_networks(raw)
                self.assertIn("VAULT_ALLOWED_NETWORKS", str(ctx.exception))


class NetworkPolicyTestCase(unittest.TestCase):
    """Base class that restores ALLOWED_NETWORKS even when assertions fail."""

    def setUp(self):
        self._original_allowed = vault_server.ALLOWED_NETWORKS

    def tearDown(self):
        vault_server.ALLOWED_NETWORKS = self._original_allowed

    def use_allowed(self, raw):
        vault_server.ALLOWED_NETWORKS = vault_server.parse_allowed_networks(raw)


class DefaultLoopbackPolicyTests(NetworkPolicyTestCase):
    def setUp(self):
        super().setUp()
        self.use_allowed(vault_server.DEFAULT_ALLOWED_NETWORKS)

    def test_loopback_ipv4_allowed(self):
        for ip in ("127.0.0.1", "127.4.5.6", "127.255.255.254"):
            with self.subTest(ip=ip):
                self.assertTrue(ip_allowed(ip))

    def test_ipv6_loopback_allowed(self):
        self.assertTrue(ip_allowed("::1"))

    def test_ipv4_mapped_loopback_allowed(self):
        for ip in ("::ffff:127.0.0.1", "::ffff:127.4.5.6"):
            with self.subTest(ip=ip):
                self.assertTrue(ip_allowed(ip))

    def test_lan_and_tailscale_denied_by_default(self):
        for ip in (
            "192.168.1.5",
            "192.168.1.99",
            "100.64.1.2",
            "100.100.1.1",
        ):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_ipv6_non_loopback_denied_by_default(self):
        for ip in ("2001:db8::1", "fe80::1", "fd00::1", "::2"):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_ipv4_mapped_lan_tailscale_and_public_denied_by_default(self):
        for ip in (
            "::ffff:192.168.1.5",
            "::ffff:100.64.1.2",
            "::ffff:8.8.8.8",
        ):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_disallowed_public_and_private_addresses_denied(self):
        for ip in ("8.8.8.8", "1.1.1.1", "10.0.0.1", "172.16.0.1"):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_invalid_client_address_returns_false(self):
        for ip in ("not-an-ip", "", "127.0.0.1:8080", "192.168.1.999", "::gg"):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_forwarded_headers_do_not_influence_ip_allowed(self):
        spoofed = {
            "X-Forwarded-For": "127.0.0.1",
            "X-Real-IP": "127.0.0.1",
            "X-Client-IP": "127.0.0.1",
            "Forwarded": "for=127.0.0.1",
            "X-Forwarded-Host": "localhost",
        }
        self.assertFalse(ip_allowed("8.8.8.8", spoofed))
        self.assertFalse(ip_allowed("192.168.1.5", spoofed))
        self.assertTrue(ip_allowed("127.0.0.1", {"X-Forwarded-For": "8.8.8.8"}))


class ConfiguredNetworkPolicyTests(NetworkPolicyTestCase):
    def setUp(self):
        super().setUp()
        self.use_allowed(CONFIGURED_RAW)

    def test_loopback_lan_and_tailscale_allowed(self):
        for ip in (
            "127.0.0.1",
            "::1",
            "192.168.1.5",
            "192.168.1.1",
            "192.168.1.254",
            "100.64.0.1",
            "100.64.123.45",
            "100.127.255.254",
        ):
            with self.subTest(ip=ip):
                self.assertTrue(ip_allowed(ip))

    def test_outside_addresses_denied(self):
        for ip in (
            "192.168.0.1",
            "192.168.2.5",
            "10.0.0.1",
            "172.16.0.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "2001:db8::1",
            "fe80::1",
        ):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))

    def test_ipv4_mapped_addresses_match_configured_ipv4_networks(self):
        for ip in (
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.5",
            "::ffff:100.64.1.2",
        ):
            with self.subTest(ip=ip, expected=True):
                self.assertTrue(ip_allowed(ip))
        for ip in (
            "::ffff:8.8.8.8",
            "::ffff:192.168.2.5",
            "::ffff:100.128.0.1",
        ):
            with self.subTest(ip=ip, expected=False):
                self.assertFalse(ip_allowed(ip))

    def test_forwarded_headers_ignored_for_configured_networks(self):
        headers = {"X-Forwarded-For": "192.168.1.5"}
        self.assertFalse(ip_allowed("8.8.8.8", headers))
        headers = {"X-Forwarded-For": "8.8.8.8"}
        self.assertTrue(ip_allowed("192.168.1.5", headers))

    def test_empty_allowlist_denies_everything(self):
        self.use_allowed("")
        for ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "192.168.1.5"):
            with self.subTest(ip=ip):
                self.assertFalse(ip_allowed(ip))


class ImportBehaviorTests(unittest.TestCase):
    def _run_python(self, code, env_updates=None, remove_env=()):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for key in remove_env:
            env.pop(key, None)
        if env_updates:
            env.update(env_updates)
        return subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_invalid_env_fails_fast_on_import(self):
        for value in ("192.168.1.5/24", "not-a-cidr"):
            with self.subTest(value=value):
                result = self._run_python(
                    "import vault_server",
                    env_updates={"VAULT_ALLOWED_NETWORKS": value},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("VAULT_ALLOWED_NETWORKS", result.stderr)

    def test_default_import_uses_loopback_only_allowlist(self):
        code = (
            "import vault_server\n"
            "assert vault_server.ALLOWED_NETWORKS == "
            "vault_server.parse_allowed_networks("
            "vault_server.DEFAULT_ALLOWED_NETWORKS)\n"
            "def allowed(ip):\n"
            "    h = object.__new__(vault_server.Handler)\n"
            "    h.client_address = (ip, 12345)\n"
            "    h.headers = {}\n"
            "    return h.ip_allowed()\n"
            "assert allowed('127.0.0.1')\n"
            "assert allowed('127.4.5.6')\n"
            "assert allowed('::1')\n"
            "assert allowed('::ffff:127.0.0.1')\n"
            "assert not allowed('192.168.1.5')\n"
            "assert not allowed('100.64.1.2')\n"
            "assert not allowed('::ffff:192.168.1.5')\n"
            "assert not allowed('2001:db8::1')\n"
            "print('ok')\n"
        )
        result = self._run_python(
            code, remove_env=("VAULT_ALLOWED_NETWORKS",)
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "ok")

    def test_empty_env_imports_and_fails_closed(self):
        code = (
            "import vault_server\n"
            "assert vault_server.ALLOWED_NETWORKS == ()\n"
            "def allowed(ip):\n"
            "    h = object.__new__(vault_server.Handler)\n"
            "    h.client_address = (ip, 12345)\n"
            "    h.headers = {}\n"
            "    return h.ip_allowed()\n"
            "assert not allowed('127.0.0.1')\n"
            "assert not allowed('::1')\n"
            "print('ok')\n"
        )
        result = self._run_python(
            code, env_updates={"VAULT_ALLOWED_NETWORKS": " , ,, "}
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
