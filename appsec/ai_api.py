"""AI authorization, minimized grounding, budgets and advisory-only persistence."""

import json
import os
import uuid
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from .administration_api import Connection, User, access, identifier
from .ai import (
    PROMPT_VERSION,
    AIError,
    JSONGatewayProvider,
    MockProvider,
    minimize,
    summarize,
    validated,
)
from .audit import record
from .core import InputError

router = APIRouter(prefix="/api/v1/orgs/{org}/ai")


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    provider_key: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    monthly_request_limit: int = Field(ge=1, le=100000)
    monthly_budget_micros: int = Field(ge=0, le=100000000000)
    capabilities: list[str] = Field(default_factory=list, max_length=3)


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    type: Literal[
        "run", "policy", "assessment", "evidence", "report", "simulation", "requirement"
    ]
    id: str = Field(min_length=1, max_length=150)
    repository_id: str | None = None
    run_id: str | None = None
    environment: str = Field(default="production", max_length=100)


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    task: Literal[
        "generate_policy",
        "explain",
        "compliance",
        "impact",
        "executive",
        "weekly",
        "remediation",
        "adoption",
    ]
    question: str = Field(min_length=1, max_length=4000)
    sources: list[Source] = Field(default_factory=list, max_length=10)


def registry():
    path = os.environ.get("APPSEC_AI_REGISTRY")
    return (
        json.loads(Path(path).read_text())
        if path
        else {
            "mock": {
                "kind": "mock",
                "model": "mock-governance-1",
                "input_micros_per_token": 0,
                "output_micros_per_token": 0,
            }
        }
    )


def provider(key):
    try:
        item = registry().get(key)
    except (OSError, ValueError, TypeError, AttributeError):
        raise AIError("provider_configuration_unavailable") from None
    if not isinstance(item, dict):
        raise AIError("provider_configuration_unavailable")
    prices = [
        item.get("input_micros_per_token", 0),
        item.get("output_micros_per_token", 0),
    ]
    if any(type(p) is not int or not 0 <= p <= 1000000 for p in prices):
        raise AIError("invalid_provider_pricing")
    if item.get("kind") == "mock":
        return MockProvider(), item, prices
    if item.get("kind") != "gateway" or not all(
        isinstance(item.get(k), str) and item[k]
        for k in ("model", "url", "credential_reference")
    ):
        raise AIError("unsupported_provider")
    if type(item.get("timeout", 15)) not in (int, float):
        raise AIError("invalid_provider_timeout")
    return (
        JSONGatewayProvider(
            item["url"],
            item["model"],
            item["credential_reference"],
            item.get("timeout", 15),
        ),
        item,
        prices,
    )


def check_app(conn, user, org, app):
    from .hosted import repository

    rows = conn.execute(
        "SELECT r.id FROM repositories r JOIN applications a ON a.id=r.app_id WHERE a.id=%s AND a.org_id=%s",
        (app, org),
    ).fetchall()
    if not rows:
        raise HTTPException(404, "application unavailable")
    for (repo,) in rows:
        repository(conn, user, str(repo))


def grounding(conn, user, org, source):
    from .hosted import repository

    facts = []
    link = ""
    sid = source.type + ":" + source.id
    if source.type == "requirement":
        row = conn.execute(
            "SELECT reference FROM compliance_requirements WHERE id=%s AND org_id=%s",
            (identifier(source.id), org),
        ).fetchone()
        if not row:
            raise HTTPException(404, "requirement unavailable")
        facts = [minimize(sid, {"status": "requires_human_mapping_review"})]
        link = f"/api/v1/orgs/{org}/compliance/mappings"
    elif source.type == "simulation":
        if not source.repository_id or not source.run_id:
            raise HTTPException(422, "simulation requires repository and saved run")
        grounding(
            conn,
            user,
            org,
            Source(type="run", id=source.run_id, repository_id=source.repository_id),
        )
        row = conn.execute(
            "SELECT body FROM policy_drafts WHERE id=%s AND org_id=%s",
            (identifier(source.id), org),
        ).fetchone()
        if not row:
            raise HTTPException(404, "policy unavailable")
        run = conn.execute(
            "SELECT r.body FROM hosted_runs h JOIN appsec_runs r ON r.id=h.history_id WHERE h.repo_id=%s AND h.external_id=%s",
            (identifier(source.repository_id), source.run_id),
        ).fetchone()[0]
        from datetime import UTC, datetime

        import yaml

        from .policy_api import Context, Simulation, simulate

        result = simulate(
            org,
            Simulation(
                context=Context(
                    applications=run["effective"]["policy"]["application"],
                    environments=source.environment,
                ),
                source=yaml.safe_dump(row[0]),
                repository_id=source.repository_id,
                run_ids=[source.run_id],
                evaluated_at=datetime.now(UTC).isoformat(),
            ),
            user=user,
            conn=conn,
        )
        facts = [
            minimize(
                sid,
                {
                    "affected_applications": len(result["affected_applications"]),
                    "changed_decisions": result["estimated_gate_changes"],
                    "unknown_controls": sum(
                        len(r["unknown"]) for r in result["results"]
                    ),
                },
            )
        ]
        link = f"/api/v1/orgs/{org}/policy-workspace/versions/{source.id}"
    elif source.type == "run":
        if not source.repository_id:
            raise HTTPException(422, "repository required")
        repo = identifier(source.repository_id)
        actual, _ = repository(conn, user, repo)
        if str(actual) != org:
            raise HTTPException(404, "source unavailable")
        row = conn.execute(
            "SELECT r.body FROM hosted_runs h JOIN appsec_runs r ON r.id=h.history_id WHERE h.repo_id=%s AND h.external_id=%s",
            (repo, source.id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "source unavailable")
        for result in row[0]["decision"]["results"]:
            facts.append(
                minimize(
                    sid + ":" + result["control_id"],
                    {
                        "control": result["control_id"],
                        "decision": result["decision"],
                        "gate": result["gate"],
                        "evidence_available": result["evidence_ref"] != "unavailable",
                        "exception_changed_gate": result["exception_changed_gate"],
                    },
                )
            )
        link = f"/api/v1/repositories/{repo}/runs/{source.id}"
    elif source.type == "policy":
        row = conn.execute(
            "SELECT body,state FROM policy_drafts WHERE id=%s AND org_id=%s",
            (identifier(source.id), org),
        ).fetchone()
        if not row:
            raise HTTPException(404, "source unavailable")
        p, state = row
        facts.append(
            minimize(
                sid, {"revision": p["revision"], "level": p["level"], "status": state}
            )
        )
        for cid, c in p["controls"].items():
            facts.append(
                minimize(
                    sid + ":" + cid,
                    {
                        "control": cid,
                        "scope": c["scope"],
                        "mandatory": c["mandatory"],
                        "minimum_seconds": c["parameters"].get("min_seconds"),
                        "threshold": c["parameters"].get("threshold"),
                    },
                )
            )
        link = f"/api/v1/orgs/{org}/policy-workspace/versions/{source.id}"
    elif source.type in ("assessment", "evidence"):
        if source.type == "assessment":
            row = conn.execute(
                "SELECT application_id,judgment,outcome FROM compliance_assessments WHERE id=%s AND org_id=%s",
                (identifier(source.id), org),
            ).fetchone()
            if not row:
                raise HTTPException(404, "source unavailable")
            check_app(conn, user, org, row[0])
            facts = [minimize(sid, {"judgment": row[1], "outcome": row[2]})]
        else:
            row = conn.execute(
                "SELECT application_id,status,expires_at,control_id FROM compliance_evidence WHERE id=%s AND org_id=%s",
                (identifier(source.id), org),
            ).fetchone()
            if not row:
                raise HTTPException(404, "source unavailable")
            check_app(conn, user, org, row[0])
            facts = [
                minimize(
                    sid,
                    {
                        "status": row[1],
                        "expires_at": row[2].isoformat(),
                        "control": row[3],
                    },
                )
            ]
        link = f"/api/v1/orgs/{org}/compliance/" + (
            "evidence/" + source.id if source.type == "evidence" else "assessments"
        )
    else:
        from .analytics_api import saved

        report = saved(org, source.id, "json", user=user, conn=conn)
        for name, metric in report["metrics"].items():
            facts.append(minimize(sid + ":" + name, {"count": metric.get("numerator")}))
        link = f"/api/v1/orgs/{org}/analytics/reports/{source.id}"
    return facts, {"source": source.model_dump(), "href": link}


@router.get("/settings")
def settings(org: str, *, user: User, conn: Connection):
    org = identifier(org)
    access(conn, user, org)
    row = conn.execute(
        "SELECT enabled,provider_key,monthly_request_limit,monthly_budget_micros,capabilities FROM ai_organization_settings WHERE org_id=%s",
        (org,),
    ).fetchone()
    return (
        dict(
            zip(
                [
                    "enabled",
                    "provider_key",
                    "monthly_request_limit",
                    "monthly_budget_micros",
                    "capabilities",
                ],
                row,
                strict=True,
            )
        )
        if row
        else {"enabled": False}
    )


@router.put("/settings")
def configure(org: str, body: Settings, *, user: User, conn: Connection):
    org = identifier(org)
    access(conn, user, org, "members")
    from .catalog import CATALOG

    if not set(body.capabilities) <= {x["evidence_type"] for x in CATALOG.values()}:
        raise HTTPException(422, "unsupported evidence capability")
    if body.enabled:
        try:
            provider(body.provider_key)
        except AIError:
            raise HTTPException(422, "provider configuration unavailable") from None
    conn.execute(
        "INSERT INTO ai_organization_settings VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(org_id) DO UPDATE SET enabled=EXCLUDED.enabled,provider_key=EXCLUDED.provider_key,monthly_request_limit=EXCLUDED.monthly_request_limit,monthly_budget_micros=EXCLUDED.monthly_budget_micros,capabilities=EXCLUDED.capabilities",
        (
            org,
            body.enabled,
            body.provider_key,
            body.monthly_request_limit,
            body.monthly_budget_micros,
            body.capabilities,
        ),
    )
    record(
        conn,
        org,
        user,
        "ai.configuration_changed",
        org,
        status="enabled" if body.enabled else "disabled",
    )
    return {"enabled": body.enabled}


@router.post("/assist")
def assist(org: str, body: Request, *, user: User, conn: Connection):
    org = identifier(org)
    access(conn, user, org, "request" if body.task == "generate_policy" else "read")
    row = conn.execute(
        "SELECT enabled,provider_key,monthly_request_limit,monthly_budget_micros,capabilities FROM ai_organization_settings WHERE org_id=%s FOR UPDATE",
        (org,),
    ).fetchone()
    if not row or not row[0]:
        raise HTTPException(409, "AI assistance is disabled")
    _enabled, key, limit, budget, capabilities = row
    sources = []
    references = []
    for source in body.sources:
        facts, reference = grounding(conn, user, org, source)
        sources.extend(facts)
        references.append(reference)
    if body.task != "generate_policy" and not sources:
        raise HTTPException(422, "authorized source records required")
    try:
        engine, config, prices = provider(key)
    except AIError:
        raise HTTPException(503, "AI provider unavailable") from None
    usage = conn.execute(
        "SELECT count(*),COALESCE(sum(cost_micros),0) FROM ai_usage WHERE org_id=%s AND created_at>=date_trunc('month',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
        (org,),
    ).fetchone()
    reservation = 100000 * sum(prices)
    if usage[0] >= limit or usage[1] + reservation > budget:
        raise HTTPException(429, "AI organization usage limit reached")
    from .saas import preflight

    preflight(conn, org, "ai_requests")
    identity = str(uuid.uuid4())
    status = "failed"
    result = None
    tokens_in = tokens_out = 0
    cost = reservation
    model = config.get("model", "unknown")
    try:
        reply = engine.generate(body.question, sources, body.task)
        tokens_in, tokens_out = reply.input_tokens, reply.output_tokens
        model = reply.model_version
        if (
            type(tokens_in) is not int
            or type(tokens_out) is not int
            or not 0 <= tokens_in <= 100000
            or not 0 <= tokens_out <= 100000
        ):
            raise AIError("invalid_usage")
        cost = tokens_in * prices[0] + tokens_out * prices[1]
        from .policy_service import published

        result = validated(
            reply, sources, body.task, published(conn, org), capabilities
        )
        status = "validated"
    except (AIError, InputError, ValueError, TypeError, KeyError):
        result = None
    conn.execute(
        "INSERT INTO ai_usage(id,org_id,actor,task,provider_key,model_version,template_version,status,input_tokens,output_tokens,cost_micros) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            identity,
            org,
            user,
            body.task,
            key,
            model,
            PROMPT_VERSION,
            status,
            tokens_in,
            tokens_out,
            cost,
        ),
    )
    record(conn, org, user, "ai.request_completed", identity, status=status)
    if result is None:
        return {
            "id": identity,
            "status": "unavailable",
            "advisory": True,
            "error": "Provider output unavailable or failed validation. Deterministic records remain authoritative.",
        }
    response = {
        "id": identity,
        "status": status,
        "advisory": True,
        "label": "AI-assisted advisory; human review required",
        "template_version": PROMPT_VERSION,
        "model_version": model,
        "content": result,
        "summary": summarize(result),
        "references": references,
        "estimated_cost_micros": cost,
    }
    conn.execute(
        "INSERT INTO ai_responses(id,org_id,actor,task,sources,body) VALUES (%s,%s,%s,%s,%s,%s)",
        (
            identity,
            org,
            user,
            body.task,
            Jsonb([s.model_dump() for s in body.sources]),
            Jsonb(response),
        ),
    )
    return response


def owned_response(conn, org, user, response):
    row = conn.execute(
        "SELECT sources,body FROM ai_responses WHERE id=%s AND org_id=%s AND actor=%s",
        (identifier(response), org, user),
    ).fetchone()
    if not row:
        raise HTTPException(404, "AI response unavailable")
    for source in row[0]:
        grounding(conn, user, org, Source(**source))
    return row[1]


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    rating: Literal["helpful", "unhelpful", "inaccurate"]


@router.post("/responses/{response}/feedback")
def feedback(org: str, response: str, body: Feedback, *, user: User, conn: Connection):
    org = identifier(org)
    access(conn, user, org)
    owned_response(conn, org, user, response)
    conn.execute(
        "INSERT INTO ai_feedback VALUES (%s,%s,%s,%s,%s,now())",
        (str(uuid.uuid4()), response, org, user, body.rating),
    )
    record(conn, org, user, "ai.feedback_recorded", response, status=body.rating)
    return {"recorded": True}


@router.post("/responses/{response}/draft", status_code=201)
def save_draft(org: str, response: str, *, user: User, conn: Connection):
    import yaml

    from .policy_service import create

    org = identifier(org)
    access(conn, user, org, "request")
    output = owned_response(conn, org, user, response)
    policy = output["content"]["policy"]
    if policy is None:
        raise HTTPException(409, "no supported draft generated")
    from .policy_management import publication_conflicts
    from .policy_service import published

    publication_conflicts(published(conn, org), policy)
    # Persist only as draft; normal independent reviewer and publisher workflow remains mandatory.
    return {
        "id": create(conn, org, user, yaml.safe_dump(policy, sort_keys=False)),
        "state": "draft",
    }
