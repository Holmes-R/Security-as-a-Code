"""Deterministic local advisory demonstration; no network or policy mutation."""

import json

from appsec.ai import MockProvider, minimize, validated

provider = MockProvider()
sources = [
    minimize(
        "synthetic-run:django.hsts",
        {
            "control": "django.hsts",
            "decision": "unknown",
            "evidence_available": False,
            "snippet": "NOT_EXPORTED",
        },
    )
]
explanation = validated(
    provider.generate("Explain missing evidence", sources, "explain"),
    sources,
    "explain",
    [],
    [],
)
unsupported = validated(
    provider.generate(
        "Require administrator MFA and quarterly access reviews", [], "generate_policy"
    ),
    [],
    "generate_policy",
    [],
    [],
)
policy = validated(
    provider.generate("Require HSTS", [], "generate_policy"),
    [],
    "generate_policy",
    [],
    ["django-static.v2"],
)
print(
    json.dumps(
        {
            "advisory": True,
            "external_calls": 0,
            "unknown_evidence_explanation": explanation,
            "unsupported_requirements": unsupported,
            "draft_only": policy,
        },
        indent=2,
    )
)
