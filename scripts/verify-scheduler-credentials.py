#!/usr/bin/env python3
"""Ensure existing Scheduler jobs keep authenticating after a backend deployment."""
import hmac
import json
import os
import subprocess

expected = os.environ["ADMIN_SECRET"].strip()
for name in ("nightly", "domain-reverify"):
    result = subprocess.run(
        ["gcloud", "scheduler", "jobs", "describe", name, "--location=us-central1",
         "--project=tether-name", "--format=json", "--quiet"], capture_output=True,
    )
    if result.returncode:
        raise SystemExit("Could not verify existing Scheduler configuration")
    try:
        target = json.loads(result.stdout)["httpTarget"]
        headers = {key.lower(): value for key, value in target.get("headers", {}).items()}
        # Mirror AdminAuthorizer: legacy Scheduler headers may omit the optional Bearer prefix.
        supplied = headers.get("authorization", "").removeprefix("Bearer ").strip()
        matches = hmac.compare_digest(supplied.encode(), expected.encode())
    except Exception:
        matches = False
    if not matches:
        raise SystemExit("Update the Scheduler admin credential to match Actions ADMIN_SECRET before deploying")
print("Both existing Scheduler credentials match the private backend input.")
