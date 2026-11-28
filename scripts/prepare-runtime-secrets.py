#!/usr/bin/env python3
"""Prepare private server build inputs from GitHub Actions secrets without logging values."""

import argparse
import base64
import json
import os
from pathlib import Path


SERVER_KEYS = (
    "ADMIN_SECRET",
    "RESEND_API_KEY",
    "SESSION_SECRET",
    "FIREBASE_SERVICE_ACCOUNT",
)


def validate_firebase(value):
    try:
        text = value.strip()
        if not text.startswith("{"):
            text = base64.b64decode(text, validate=True).decode("utf-8")
        account = json.loads(text)
        valid = (
            isinstance(account, dict)
            and account.get("type") == "service_account"
            and account.get("project_id") == "tether-name"
            and isinstance(account.get("private_key"), str)
            and bool(account["private_key"].strip())
            and isinstance(account.get("client_email"), str)
            and bool(account["client_email"].strip())
        )
    except Exception:
        valid = False
    if not valid:
        raise SystemExit(
            "FIREBASE_SERVICE_ACCOUNT must be valid service-account JSON for tether-name (raw or base64)"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("server",))
    parser.parse_args()
    os.umask(0o077)
    root = Path(__file__).resolve().parent.parent
    directory = Path(os.environ.get("RUNNER_TEMP", root / ".secrets" / "tmp"))
    destination = directory / "tether-runtime-secrets.json"

    # A failed preparation must not leave a previous deployment's credentials available.
    destination.unlink(missing_ok=True)
    values = {}
    for name in SERVER_KEYS:
        value = os.environ.get(name, "")
        if not value.strip():
            raise SystemExit(f"Required GitHub Actions secret {name} is missing")
        values[name] = value
    validate_firebase(values["FIREBASE_SERVICE_ACCOUNT"])

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as output:
            json.dump(values, output, ensure_ascii=False)
            output.write("\n")
        destination.chmod(0o600)
        if os.environ.get("GITHUB_ENV"):
            with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as output:
                output.write(f"SERVER_SECRETS_FILE={destination}\n")
    except OSError:
        destination.unlink(missing_ok=True)
        raise
    print(f"Prepared private server runtime configuration ({len(values)} values).")


if __name__ == "__main__":
    try:
        main()
    except OSError:
        raise SystemExit("Could not prepare private server runtime configuration") from None
