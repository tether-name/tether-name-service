#!/usr/bin/env python3
"""Validate credential preparation using synthetic inputs in an isolated checkout."""

import base64
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


KEYS = (
    "ADMIN_SECRET",
    "RESEND_API_KEY",
    "SESSION_SECRET",
    "FIREBASE_SERVICE_ACCOUNT",
)


class PrepareRuntimeSecretsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="tether-preparation-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.script = self.root / "scripts" / "prepare-runtime-secrets.py"
        self.script.parent.mkdir()
        shutil.copyfile(Path(__file__).with_name(self.script.name), self.script)
        self.bundle = self.root / "runner-temp" / "tether-runtime-secrets.json"
        self.github_env = self.root / "github-env"
        self.account = {
            "type": "service_account",
            "project_id": "tether-name",
            "client_email": "synthetic@example.test",
            "private_key": "synthetic-not-a-private-key",
        }
        self.env = {
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(self.bundle.parent),
            "GITHUB_ENV": str(self.github_env),
        }
        self.env.update({name: f'synthetic-{name.lower()}-"-\\-\n-é' for name in KEYS})
        self.env["FIREBASE_SERVICE_ACCOUNT"] = json.dumps(self.account)

    def run_script(self):
        result = subprocess.run(
            [sys.executable, str(self.script), "server"],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        for name in KEYS:
            value = self.env.get(name, "")
            if value.strip():
                self.assertNotIn(value, result.stdout + result.stderr)
        self.assertNotIn(self.account["private_key"], result.stdout + result.stderr)
        return result

    def test_preserves_exact_values_and_limits_permissions(self):
        self.env["GOOGLE_APPLICATION_CREDENTIALS"] = "synthetic-deployment-auth-must-not-be-bundled"
        self.github_env.write_text("EXISTING_VALUE=preserved\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.bundle.read_text()), {name: self.env[name] for name in KEYS})
        self.assertEqual(stat.S_IMODE(self.bundle.stat().st_mode), 0o600)
        self.assertEqual(
            self.github_env.read_text(),
            f"EXISTING_VALUE=preserved\nSERVER_SECRETS_FILE={self.bundle}\n",
        )

    def test_firebase_accepts_base64_without_reencoding(self):
        encoded = base64.b64encode(json.dumps(self.account).encode()).decode()
        self.env["FIREBASE_SERVICE_ACCOUNT"] = encoded
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.bundle.read_text())["FIREBASE_SERVICE_ACCOUNT"], encoded)

    def test_missing_values_remove_stale_bundle(self):
        for name in KEYS:
            with self.subTest(name=name):
                value = self.env.pop(name)
                self.bundle.parent.mkdir(exist_ok=True)
                self.bundle.write_text("stale")
                result = self.run_script()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertFalse(self.bundle.exists())
                self.assertFalse(self.github_env.exists())
                self.env[name] = value

    def test_blank_values_fail_without_creating_output(self):
        for name in KEYS:
            with self.subTest(name=name):
                value = self.env[name]
                self.env[name] = " \t\n"
                result = self.run_script()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.bundle.exists())
                self.assertFalse(self.github_env.exists())
                self.env[name] = value

    def test_invalid_firebase_inputs_remove_stale_output_without_leaking(self):
        invalid_values = (
            "malformed-synthetic-value",
            "[]",
            json.dumps(dict(self.account, project_id="wrong-project")),
            json.dumps(dict(self.account, type="authorized_user")),
            json.dumps(dict(self.account, private_key=" \t")),
            json.dumps(dict(self.account, client_email=42)),
        )
        for value in invalid_values:
            with self.subTest():
                self.bundle.parent.mkdir(exist_ok=True)
                self.bundle.write_text("stale")
                self.env["FIREBASE_SERVICE_ACCOUNT"] = value
                result = self.run_script()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.bundle.exists())
                self.assertFalse(self.github_env.exists())

    def test_local_fallback_works_without_actions_environment(self):
        self.env.pop("RUNNER_TEMP")
        self.env.pop("GITHUB_ENV")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.root / ".secrets" / "tmp" / "tether-runtime-secrets.json"
        self.assertEqual(json.loads(bundle.read_text()), {name: self.env[name] for name in KEYS})
        self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o600)

    def test_export_failure_removes_bundle_and_sanitizes_error(self):
        self.github_env.mkdir()
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.strip(), "Could not prepare private server runtime configuration")
        self.assertFalse(self.bundle.exists())


if __name__ == "__main__":
    unittest.main()
