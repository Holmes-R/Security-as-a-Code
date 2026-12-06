"""Reviewed declarative plugins. No uploaded code, subprocess, network or HTML execution."""

import csv
import io
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .core import canonical, digest
from .enterprise import EVENTS
from .policy_management import validate

CAPABILITIES = {
    "evidence_importer": "evidence:normalize",
    "policy_template": "policy:draft",
    "compliance_mapping": "compliance:suggest",
    "report_exporter": "report:export",
    "notification": "notification:local",
    "dashboard": "dashboard:card",
}


class PluginManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    manifest_version: Literal[1]
    name: str = Field(pattern=r"^[a-z][a-z0-9.-]{1,79}$")
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    publisher: str = Field(pattern=r"^[A-Za-z0-9_. -]{1,100}$")
    description: str = Field(min_length=1, max_length=1000)
    kind: Literal[
        "evidence_importer",
        "policy_template",
        "compliance_mapping",
        "report_exporter",
        "notification",
        "dashboard",
    ]
    required_capabilities: list[str] = Field(max_length=1, min_length=1)
    compatibility: Literal["appsec-plugin/1"]
    configuration_schema: dict[str, Any]
    payload: dict[str, Any]
    integrity: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("manifest_version", mode="before")
    @classmethod
    def version_type(cls, value):
        if type(value) is not int:
            raise ValueError("manifest version must be an integer")
        return value

    @model_validator(mode="after")
    def check(self):
        if self.required_capabilities != [CAPABILITIES[self.kind]]:
            raise ValueError("capability is not permitted for this extension")
        config_schema(self.configuration_schema)
        if len(canonical(self.payload)) > 128000:
            raise ValueError("plugin payload too large")
        if self.kind == "policy_template":
            validate(self.payload)
        elif self.kind == "dashboard":
            if set(self.payload) != {"title", "description"} or any(
                type(v) is not str or len(v) > 500 for v in self.payload.values()
            ):
                raise ValueError("invalid dashboard card")
        elif self.kind == "compliance_mapping":
            from .catalog import CATALOG

            if (
                set(self.payload) != {"control_id", "requirement_reference", "coverage"}
                or self.payload["control_id"] not in CATALOG
                or self.payload["coverage"] != "partial"
                or not isinstance(self.payload["requirement_reference"], str)
                or len(self.payload["requirement_reference"]) > 100
            ):
                raise ValueError("invalid suggested mapping")
        elif self.payload != {}:
            raise ValueError("this host extension accepts no executable payload")
        if digest(canonical(self.model_dump(exclude={"integrity"}))) != self.integrity:
            raise ValueError("plugin integrity mismatch")
        return self


def config_schema(schema):
    # Deliberately small, documented JSON Schema subset; never resolve remote refs.
    if (
        set(schema) != {"type", "properties", "required", "additionalProperties"}
        or schema["type"] != "object"
        or schema["additionalProperties"] is not False
        or not isinstance(schema["properties"], dict)
        or not isinstance(schema["required"], list)
    ):
        raise ValueError("unsupported configuration schema")
    if (
        any(type(k) is not str for k in schema["required"])
        or len(schema["properties"]) > 20
        or not set(schema["required"]) <= set(schema["properties"])
    ):
        raise ValueError("invalid required configuration")
    for key, prop in schema["properties"].items():
        if (
            not isinstance(key, str)
            or len(key) > 80
            or not isinstance(prop, dict)
            or set(prop) != {"type"}
            or prop["type"] not in ("string", "integer", "boolean")
        ):
            raise ValueError("unsupported configuration property")


def configuration(schema, body):
    config_schema(schema)
    if (
        not isinstance(body, dict)
        or set(body) - set(schema["properties"])
        or not set(schema["required"]) <= set(body)
    ):
        raise ValueError("invalid plugin configuration")
    for key, value in body.items():
        if (
            type(value)
            is not {"string": str, "integer": int, "boolean": bool}[
                schema["properties"][key]["type"]
            ]
        ):
            raise ValueError("invalid plugin configuration type")
        if isinstance(value, str) and len(value) > 500:
            raise ValueError("plugin configuration too long")
    return body


def seal(body):
    return PluginManifest.model_validate({**body, "integrity": digest(canonical(body))})


def execute(manifest: PluginManifest, config: dict, payload: dict):
    configuration(manifest.configuration_schema, config)
    if len(canonical(payload)) > 256000:
        raise ValueError("plugin input too large")
    if manifest.kind == "evidence_importer":
        from .cloud import Snapshot

        value = Snapshot.model_validate_json(canonical(payload))
        if value.source != "synthetic":
            raise ValueError("sample importer accepts only synthetic evidence")
        return {
            "kind": "cloud.snapshot.v1",
            "evidence": value.model_dump(mode="json"),
            "persisted": False,
        }
    if manifest.kind == "policy_template":
        if payload:
            raise ValueError("template input must be empty")
        return {"policy": manifest.payload, "state": "draft", "published": False}
    if manifest.kind == "compliance_mapping":
        if payload:
            raise ValueError("mapping input must be empty")
        return {
            "suggestion": manifest.payload,
            "review_required": True,
            "persisted": False,
        }
    if manifest.kind == "notification":
        if (
            set(payload) != {"event", "reference"}
            or payload["event"] not in EVENTS
            or not isinstance(payload["reference"], str)
            or len(payload["reference"]) > 100
        ):
            raise ValueError("invalid local notification")
        return {"delivered_externally": False, "local_event": payload}
    if manifest.kind == "dashboard":
        if payload:
            raise ValueError("card input must be empty")
        return {"card": manifest.payload, "rendering": "text"}
    if (
        set(payload) != {"rows"}
        or not isinstance(payload["rows"], list)
        or len(payload["rows"]) > 1000
    ):
        raise ValueError("invalid report input")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["control", "decision"])
    for row in payload["rows"]:
        from .catalog import CATALOG

        if (
            not isinstance(row, dict)
            or set(row) != {"control", "decision"}
            or row["control"] not in CATALOG
            or row["decision"] not in ("pass", "fail", "unknown")
        ):
            raise ValueError("invalid report row")
        writer.writerow([row["control"], row["decision"]])
    return {"media_type": "text/csv", "content": output.getvalue()}
