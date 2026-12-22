"""Test per homelab-vault-reset (parser env, validazione, scrittura atomica)."""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "homelab-vault-reset"


def run_sourced(body, *args, env=None):
    """Esegue `body` in bash dopo aver caricato le funzioni dello script."""
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    command = 'source "$1"; shift; ' + body
    return subprocess.run(
        ["bash", "-c", command, "bash", str(SCRIPT), *map(str, args)],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=20,
    )


class ResetScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_parse_env_file_is_safe_and_supports_keys(self):
        pwned = os.path.join(self.tmp.name, "pwned")
        env_file = os.path.join(self.tmp.name, "vault.env")
        with open(env_file, "w", encoding="utf-8") as f:
            f.write(
                "# commento\n"
                'export VAULT_DATA_DIR="/tmp/data dir"\n'
                "VAULT_PORT=08081\n"
                "VAULT_BIND='::'\n"
                f"VAULT_SERVICE_NAME=$(touch {pwned})\n"
                "VAULT_SERVICE_USER=homelab-vault\n"
                "VAULT_SERVICE_GROUP=homelab-vault\n"
                f"UNKNOWN=$(touch {pwned})\n"
                "riga_non_valida\n"
            )
        result = run_sourced(
            'parse_env_file "$1"; printf "%s\\n" "$VAULT_DATA_DIR" "$VAULT_BIND" '
            '"$VAULT_PORT" "$VAULT_SERVICE_NAME" "$VAULT_SERVICE_USER" "$VAULT_SERVICE_GROUP"',
            env_file,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[:3], ["/tmp/data dir", "::", "8081"])
        self.assertEqual(lines[3], f"$(touch {pwned})")
        self.assertEqual(lines[4:6], ["homelab-vault", "homelab-vault"])
        self.assertFalse(os.path.exists(pwned), "il parser non deve eseguire comandi")

    def test_validate_config_rejects_unsafe_values(self):
        base = {
            "VAULT_DATA_DIR": "/srv/homelab-vault",
            "VAULT_BIND": "127.0.0.1",
            "VAULT_PORT": "8081",
            "VAULT_SERVICE_NAME": "homelab-vault",
            "VAULT_SERVICE_USER": "homelab-vault",
            "VAULT_SERVICE_GROUP": "homelab-vault",
        }
        bad_cases = [
            {"VAULT_DATA_DIR": "relativo/dir"},
            {"VAULT_DATA_DIR": ""},
            {"VAULT_PORT": "0"},
            {"VAULT_PORT": "70000"},
            {"VAULT_PORT": "abc"},
            {"VAULT_SERVICE_NAME": "bad;name"},
            {"VAULT_SERVICE_NAME": "-evil"},
            {"VAULT_SERVICE_USER": "-oops"},
            {"VAULT_SERVICE_GROUP": "bad group"},
        ]
        for overrides in bad_cases:
            values = dict(base)
            values.update(overrides)
            assignments = " ".join(f"{k}={json.dumps(v)}" for k, v in values.items())
            with self.subTest(overrides=overrides):
                result = run_sourced(f"{assignments}; validate_config")
                self.assertNotEqual(result.returncode, 0)

        good = " ".join(f"{k}={json.dumps(v)}" for k, v in base.items())
        result = run_sourced(f"{good}; validate_config; printf '%s' \"$VAULT_PORT\"")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "8081")

        trailing = dict(base, VAULT_DATA_DIR="/srv/homelab-vault///")
        assignments = " ".join(f"{k}={json.dumps(v)}" for k, v in trailing.items())
        result = run_sourced(f'{assignments}; validate_config; printf "%s" "$VAULT_DATA_DIR"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "/srv/homelab-vault")

    def test_load_env_file_rejects_symlink_and_world_writable(self):
        target = os.path.join(self.tmp.name, "target.env")
        with open(target, "w", encoding="utf-8") as f:
            f.write("VAULT_PORT=9000\n")
        link = os.path.join(self.tmp.name, "link.env")
        os.symlink(target, link)
        result = run_sourced("load_env_file", env={"VAULT_ENV_FILE": link})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)

        # File non di proprieta' di root: rifiutato se il test non gira come root.
        if os.geteuid() != 0:
            result = run_sourced("load_env_file", env={"VAULT_ENV_FILE": target})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("root", result.stderr)

    def test_write_auth_file_is_atomic_and_does_not_follow_symlinks(self):
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w", encoding="utf-8") as f:
            f.write("ORIGINAL")
        os.chmod(victim, 0o644)
        auth_path = os.path.join(self.tmp.name, "auth.json")
        old_tmp = auth_path + ".tmp"
        os.symlink(victim, auth_path)
        os.symlink(victim, old_tmp)

        result = run_sourced(
            'write_auth_file "$1" "$2" "$3"',
            auth_path,
            os.getuid(),
            os.getgid(),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        token = result.stdout.strip()
        self.assertRegex(token, r"^[A-Za-z0-9_-]{32}$")

        self.assertFalse(os.path.islink(auth_path))
        self.assertEqual(stat.S_IMODE(os.stat(auth_path).st_mode), 0o600)
        with open(auth_path, "r", encoding="utf-8") as f:
            auth = json.load(f)
        self.assertEqual(auth["setup_token"], token)
        self.assertFalse(auth["configured"])
        self.assertFalse(auth["pending"])
        self.assertIsNone(auth["password"])
        self.assertIsNone(auth["totp_secret"])

        # Il bersaglio del vecchio attacco symlink non e' stato toccato.
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)
        with open(victim, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "ORIGINAL")
        self.assertTrue(os.path.islink(old_tmp))
        leftovers = [n for n in os.listdir(self.tmp.name) if n.startswith(".auth-reset-")]
        self.assertEqual(leftovers, [])

    def test_script_requires_root_when_executed(self):
        if os.geteuid() == 0:
            self.skipTest("test eseguito come root")
        result = subprocess.run(
            ["bash", str(SCRIPT)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("root", result.stderr)

    def _patched_script(self, bindir):
        """Copia di test: neutralizza solo il controllo root e antepone bindir al PATH."""
        text = SCRIPT.read_text(encoding="utf-8")
        text = text.replace("if [[ ${EUID:-$(id -u)} -ne 0 ]]; then", "if false; then")
        text = text.replace(
            'PATH="/usr/sbin:/usr/bin:/sbin:/bin"',
            f'PATH="{bindir}:/usr/sbin:/usr/bin:/sbin:/bin"',
        )
        path = os.path.join(self.tmp.name, "reset-test.sh")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o755)
        return path

    def _mock_systemctl(self, bindir, log):
        path = os.path.join(bindir, "systemctl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$*" >> "$SYSTEMCTL_LOG"\nexit 0\n')
        os.chmod(path, 0o755)

    def _reset_env(self, data_dir, log):
        import grp
        import pwd

        user = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        env = os.environ.copy()
        env.update({
            "SYSTEMCTL_LOG": log,
            "VAULT_ENV_FILE": os.path.join(self.tmp.name, "nessun.env"),
            "VAULT_DATA_DIR": data_dir,
            "VAULT_BIND": "127.0.0.1",
            "VAULT_PORT": "8081",
            "VAULT_SERVICE_NAME": "homelab-vault",
            "VAULT_SERVICE_USER": user,
            "VAULT_SERVICE_GROUP": group,
        })
        return env

    def test_main_integration_success_and_trap_restart(self):
        bindir = os.path.join(self.tmp.name, "bin")
        os.makedirs(bindir)
        log = os.path.join(self.tmp.name, "systemctl.log")
        self._mock_systemctl(bindir, log)
        script = self._patched_script(bindir)
        data_dir = os.path.join(self.tmp.name, "data")
        os.makedirs(data_dir)
        os.chmod(data_dir, 0o777)
        env = self._reset_env(data_dir, log)

        result = subprocess.run(["bash", script], capture_output=True, text=True, env=env, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Reset di Homelab Vault completato.", result.stdout)
        self.assertIn("/setup?token=", result.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(data_dir).st_mode), 0o700)
        auth_path = os.path.join(data_dir, "auth.json")
        self.assertEqual(stat.S_IMODE(os.stat(auth_path).st_mode), 0o600)
        with open(auth_path, "r", encoding="utf-8") as f:
            auth = json.load(f)
        self.assertIn("token=" + auth["setup_token"], result.stdout)
        with open(log, "r", encoding="utf-8") as f:
            calls = f.read().splitlines()
        self.assertEqual(calls, ["stop homelab-vault", "start homelab-vault"])

        # Fallimento dopo lo stop: il trap deve riavviare il servizio.
        os.unlink(log)
        os.chmod(data_dir, 0o500)
        try:
            result = subprocess.run(["bash", script], capture_output=True, text=True, env=env, timeout=20)
        finally:
            os.chmod(data_dir, 0o700)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Errore durante il reset", result.stderr)
        with open(log, "r", encoding="utf-8") as f:
            calls = f.read().splitlines()
        self.assertEqual(calls, ["stop homelab-vault", "start homelab-vault"])


if __name__ == "__main__":
    unittest.main()
