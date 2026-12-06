"""Read-only SDK verification against an operator-started local hosted application."""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from appsec_sdk import Client

origin = os.environ.get("APPSEC_SDK_BASE_URL", "http://localhost:4180")
if urlparse(origin).hostname not in ("localhost", "127.0.0.1", "::1"):
    raise SystemExit("Smoke verification is restricted to localhost.")
token = os.environ.get("APPSEC_SDK_TOKEN")
if not token:
    raise SystemExit("APPSEC_SDK_TOKEN must be a local OIDC user token.")
client = Client(origin, token, timeout=5, retries=0)
orgs = client.organizations()
if not orgs["items"]:
    raise SystemExit("No authorized local organizations.")
org = orgs["items"][0]["id"]
print(
    {
        "organizations": len(orgs["items"]),
        "applications": len(client.applications(org)["items"]),
        "policy_versions": len(client.policy_versions(org)["items"]),
    }
)
