"""Exercise all packaged declarative extensions offline; no network or domain writes."""

import json
from pathlib import Path

from appsec import plugins

ROOT = Path(__file__).resolve().parents[1]
for file in sorted((ROOT / "examples/plugins").glob("*.json")):
    manifest = plugins.PluginManifest.model_validate_json(file.read_bytes())
    payload = (
        json.loads((ROOT / "examples/cloud/aws.json").read_bytes())
        if manifest.kind == "evidence_importer"
        else {"rows": [{"control": "django.hsts", "decision": "unknown"}]}
        if manifest.kind == "report_exporter"
        else {"event": "evaluation.failed", "reference": "synthetic-run"}
        if manifest.kind == "notification"
        else {}
    )
    result = plugins.execute(manifest, {}, payload)
    print(
        json.dumps(
            {
                "name": manifest.name,
                "version": manifest.version,
                "result_fields": list(result),
                "external_calls": 0,
            }
        )
    )
