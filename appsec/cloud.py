"""Versioned sanitized cloud evidence and deterministic, offline governance assessment."""

from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .core import canonical, digest

Provider = Literal["aws", "azure", "gcp", "kubernetes"]
Category = Literal[
    "asset_ownership",
    "resource_tagging",
    "data_classification",
    "encryption",
    "backup",
    "retention",
    "approved_regions",
    "logging",
    "access_review",
    "business_continuity",
]
CATEGORIES = {
    "asset_ownership": "A responsible owner is identified in the inspected export.",
    "resource_tagging": "Required tag keys are present; tag values are not collected.",
    "data_classification": "The exported data classification is permitted.",
    "encryption": "The inspected configuration reports encryption enabled.",
    "backup": "The inspected configuration reports backup enabled.",
    "retention": "Configured retention meets the minimum number of days.",
    "approved_regions": "The resource region is permitted by this policy.",
    "logging": "The inspected configuration reports logging enabled.",
    "access_review": "The exported access review date is within the required interval.",
    "business_continuity": "The exported continuity exercise date is within the required interval.",
}
ENGINE = "cloud-governance-1"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("version", mode="before", check_fields=False)
    @classmethod
    def version_type(cls, value):
        if type(value) is not int:
            raise ValueError("version must be an integer")
        return value


class Facts(Strict):
    owner: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.@-]{1,100}$")
    tag_keys: list[str] | None = Field(default=None, max_length=50)
    classification: (
        Literal["public", "internal", "confidential", "restricted"] | None
    ) = None
    encrypted: bool | None = None
    backup_enabled: bool | None = None
    retention_days: int | None = Field(default=None, ge=0, le=365000)
    region: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    logging_enabled: bool | None = None
    access_reviewed_at: datetime | None = None
    continuity_tested_at: datetime | None = None

    @field_validator("access_reviewed_at", "continuity_tested_at", mode="before")
    @classmethod
    def parse_dates(cls, value):
        return datetime.fromisoformat(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def dates(self):
        for value in (self.access_reviewed_at, self.continuity_tested_at):
            if value and value.tzinfo is None:
                raise ValueError("timezone required")
        if self.tag_keys and any(
            not key or len(key) > 80 or not all(c.isalnum() or c in "_.:-" for c in key)
            for key in self.tag_keys
        ):
            raise ValueError("invalid tag key")
        return self


class Resource(Strict):
    reference: str = Field(pattern=r"^[A-Za-z0-9_./:@=-]{1,250}$")
    facts: Facts = Field(default_factory=Facts)
    # Sanitized provider judgments, independently labeled from configuration facts.
    assessments: dict[Category, Literal["pass", "fail", "unknown"]] = Field(
        default_factory=dict
    )


class IaC(Strict):
    tool: Literal["terraform", "kubernetes", "cloudformation", "helm"]
    repository_id: str
    application_id: str
    commit: str = Field(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    environment: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")


class Snapshot(Strict):
    version: Literal[1]
    snapshot_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,120}$")
    provider: Provider
    account: str = Field(pattern=r"^[A-Za-z0-9_.:@/-]{1,200}$")
    environment: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    scope: str = Field(pattern=r"^[A-Za-z0-9_.:/-]{1,120}$")
    categories: list[Category] = Field(min_length=1, max_length=10)
    collected_at: datetime
    expires_at: datetime
    source: Literal["configuration_export", "provider_report", "synthetic"]
    assessment_policy_digest: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$"
    )
    collector_version: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    status: Literal["complete", "partial", "unavailable"]
    full_inventory: bool = False
    resources: list[Resource] = Field(max_length=2000)
    iac: IaC | None = None
    integrity: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("collected_at", "expires_at", mode="before")
    @classmethod
    def parse_dates(cls, value):
        return datetime.fromisoformat(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def validate_snapshot(self):
        if (
            self.collected_at.tzinfo is None
            or self.expires_at.tzinfo is None
            or self.expires_at <= self.collected_at
        ):
            raise ValueError("invalid collection/freshness interval")
        if len(set(self.categories)) != len(self.categories) or len(
            {r.reference for r in self.resources}
        ) != len(self.resources):
            raise ValueError("duplicate category or resource")
        if self.status != "complete" and self.full_inventory:
            raise ValueError("incomplete collection cannot assert full inventory")
        if self.status == "unavailable" and self.resources:
            raise ValueError("unavailable collection cannot contain resources")
        if self.iac and self.iac.environment != self.environment:
            raise ValueError("IaC environment mismatch")
        if any(set(r.assessments) - set(self.categories) for r in self.resources):
            raise ValueError("assessment category outside collection scope")
        if (
            digest(canonical(self.model_dump(mode="json", exclude={"integrity"})))
            != self.integrity
        ):
            raise ValueError("evidence integrity mismatch")
        return self


def seal(body):
    """Normalize typed input before hashing, so timezone serialization is deterministic."""
    # Validate every field without accepting an unchecked digest.
    from pydantic import create_model

    unsigned = create_model(
        "UnsignedSnapshot",
        **{
            k: (f.annotation, f)
            for k, f in Snapshot.model_fields.items()
            if k != "integrity"
        },
        __base__=Strict,
    )
    value = unsigned.model_validate_json(canonical(body)).model_dump(mode="json")
    return Snapshot.model_validate_json(
        canonical({**value, "integrity": digest(canonical(value))})
    )


class CloudRequirement(Strict):
    values: list[str] = Field(default_factory=list, max_length=50)
    days: int | None = Field(default=None, ge=1, le=365000)


class Policy(Strict):
    version: Literal[1]
    policy_id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    revision: int = Field(ge=1)
    requirements: dict[Category, CloudRequirement] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def parameters(self):
        for category, parameter in self.requirements.items():
            uses_values = category in {
                "resource_tagging",
                "data_classification",
                "approved_regions",
            }
            uses_days = category in {
                "retention",
                "access_review",
                "business_continuity",
            }
            if (
                bool(parameter.values) != uses_values
                or (parameter.days is not None) != uses_days
            ):
                raise ValueError(f"requirements.{category}: invalid parameters")
            if parameter.values and any(
                not v or len(v) > 100 for v in parameter.values
            ):
                raise ValueError(f"requirements.{category}.values: invalid value")
        return self


def evaluate(snapshot: Snapshot, policy: Policy, at: datetime):
    if at.tzinfo is None:
        raise ValueError("evaluation timestamp requires timezone")
    results = []
    for resource in snapshot.resources or [Resource(reference="collection")]:
        for category, requirement in policy.requirements.items():
            decision = "unknown"
            basis = "configuration"
            reason = "evidence_unavailable"
            if snapshot.status != "complete":
                reason = "collection_" + snapshot.status
            elif not snapshot.collected_at <= at < snapshot.expires_at:
                reason = (
                    "evidence_expired"
                    if at >= snapshot.expires_at
                    else "evidence_from_future"
                )
            elif category not in snapshot.categories:
                reason = "category_not_collected"
            elif category in resource.assessments:
                basis = "provider_assessment"
                if snapshot.assessment_policy_digest == digest(
                    canonical(policy.model_dump(mode="json"))
                ):
                    decision = resource.assessments[category]
                    reason = "reported_result"
                else:
                    reason = "provider_policy_mismatch"
            else:
                f = resource.facts
                value = None
                if category == "asset_ownership":
                    value = bool(f.owner) if f.owner is not None else None
                elif category == "resource_tagging":
                    value = (
                        set(requirement.values) <= set(f.tag_keys)
                        if f.tag_keys is not None
                        else None
                    )
                elif category == "data_classification":
                    value = (
                        f.classification in requirement.values
                        if f.classification
                        else None
                    )
                elif category == "approved_regions":
                    value = f.region in requirement.values if f.region else None
                elif category == "retention":
                    value = (
                        f.retention_days >= requirement.days
                        if f.retention_days is not None
                        else None
                    )
                elif category in ("encryption", "backup", "logging"):
                    value = getattr(
                        f,
                        {
                            "encryption": "encrypted",
                            "backup": "backup_enabled",
                            "logging": "logging_enabled",
                        }[category],
                    )
                else:
                    date = getattr(
                        f,
                        "access_reviewed_at"
                        if category == "access_review"
                        else "continuity_tested_at",
                    )
                    value = (
                        date <= at < date + timedelta(days=requirement.days)
                        if date
                        else None
                    )
                if value is not None:
                    decision = "pass" if value else "fail"
                    reason = "inspected_configuration"
            results.append(
                {
                    "resource": resource.reference,
                    "category": category,
                    "decision": decision,
                    "basis": basis,
                    "reason": reason,
                    "evidence_ref": snapshot.integrity,
                }
            )
    counts = {
        d: sum(r["decision"] == d for r in results) for d in ("pass", "fail", "unknown")
    }
    return {
        "version": 1,
        "engine": ENGINE,
        "at": at.isoformat(),
        "policy": policy.model_dump(mode="json"),
        "policy_digest": digest(canonical(policy.model_dump(mode="json"))),
        "snapshot_id": snapshot.snapshot_id,
        "evidence_digest": snapshot.integrity,
        "results": results,
        "coverage": {
            "denominator": len(results),
            "passing": counts["pass"],
            "percent": 100 * counts["pass"] / len(results) if results else None,
            "counts": counts,
        },
        "outcome": "satisfied"
        if results and counts["pass"] == len(results)
        else "unsatisfied"
        if counts["fail"]
        else "unknown",
        "certification_status": "not_determined",
    }


def compare(
    before: Snapshot,
    after: Snapshot,
    before_policy: Policy,
    after_policy: Policy,
    at: datetime,
):
    if any(
        getattr(before, k) != getattr(after, k)
        for k in ("provider", "account", "environment", "scope")
    ) or set(before.categories) != set(after.categories):
        raise ValueError("incompatible snapshot scope")
    if after.collected_at < before.collected_at:
        raise ValueError("snapshot order reversed")
    changes = []
    policy_changed = before_policy.model_dump() != after_policy.model_dump()
    if policy_changed:
        changes.append({"kind": "policy_changed", "resource": None})
    if after.status != "complete":
        changes.append({"kind": "collection_unavailable", "resource": None})
    elif not after.collected_at <= at < after.expires_at:
        changes.append(
            {
                "kind": "evidence_expired"
                if at >= after.expires_at
                else "collection_unavailable",
                "resource": None,
            }
        )
    old = {r.reference: r for r in before.resources}
    new = {r.reference: r for r in after.resources}
    if after.status == "complete":
        for ref, r in new.items():
            prior = old.get(ref)
            if not prior or prior.model_dump() != r.model_dump():
                kind = (
                    "ownership_changed"
                    if prior and prior.facts.owner != r.facts.owner
                    else "configuration_changed"
                )
                changes.append({"kind": kind, "resource": ref})
        if (
            before.full_inventory
            and after.full_inventory
            and before.status == "complete"
        ):
            changes.extend(
                {"kind": "resource_retired", "resource": ref}
                for ref in sorted(old.keys() - new.keys())
            )
    return {
        "changes": changes,
        "cause_uncertain": before.status != "complete"
        or policy_changed
        and any(c["kind"] != "policy_changed" for c in changes),
        "before": before.integrity,
        "after": after.integrity,
    }


def recommendation(result):
    if result["decision"] == "unknown":
        return "Collect complete, fresh, authorized evidence for this resource and category; do not infer a configuration failure."
    if result["decision"] == "pass":
        return "Retain the scoped evidence and schedule renewal before expiry."
    return f"Review {result['category']} for {result['resource']}; propose the minimum configuration change through an approved change workflow, then collect fresh evidence to verify it."


def now():
    return datetime.now(UTC)
