"""After installing appsec-sdk; use an existing local OIDC access token."""

import os

from appsec_sdk import Client

client = Client("http://localhost:4180", os.environ["APPSEC_SDK_TOKEN"])
for organization in client.organizations()["items"]:
    for application in client.iter_applications(organization["id"]):
        print(application["id"], application["name"])
