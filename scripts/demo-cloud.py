"""Offline cloud fixtures: no SDKs, credentials, network calls or external changes."""

import json
from datetime import UTC, datetime
from pathlib import Path

from appsec.cloud import Policy, Snapshot, compare, evaluate, seal

ROOT = Path(__file__).resolve().parents[1]


def main():
    policy = Policy(
        version=1,
        policy_id="cloud-baseline",
        revision=1,
        requirements={
            "asset_ownership": {},
            "encryption": {},
            "backup": {},
            "logging": {},
            "resource_tagging": {"values": ["owner", "environment"]},
            "approved_regions": {"values": ["region-approved"]},
            "retention": {"days": 30},
            "data_classification": {"values": ["internal"]},
            "access_review": {"days": 90},
            "business_continuity": {"days": 365},
        },
    )
    at = datetime(2026, 12, 5, 12, tzinfo=UTC)
    summaries = []
    for provider in ("aws", "azure", "gcp", "kubernetes"):
        snapshot = Snapshot.model_validate_json(
            (ROOT / f"examples/cloud/{provider}.json").read_bytes()
        )
        before = evaluate(snapshot, policy, at)
        changed = snapshot.model_dump(mode="json", exclude={"integrity"})
        changed["snapshot_id"] += ":regression"
        changed["collected_at"] = "2026-12-05T11:00:00+00:00"
        changed["resources"][0]["facts"]["encrypted"] = False
        regression = seal(changed)
        after = evaluate(regression, policy, at)
        summaries.append(
            {
                "provider": provider,
                "before": before["outcome"],
                "after": after["outcome"],
                "drift": compare(snapshot, regression, policy, policy, at),
                "coverage": after["coverage"],
            }
        )
    print(
        json.dumps(
            {"external_calls": 0, "cloud_writes": 0, "results": summaries}, indent=2
        )
    )


if __name__ == "__main__":
    main()
