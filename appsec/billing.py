"""Test-only billing interface. No real payment credentials or charge operations."""

import hashlib
import hmac
import json
import os
import uuid
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from .config import secret
from .enterprise import HTTPTransport


class BillingError(Exception):
    pass


class SubscriptionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    test_only: Literal[True]
    subscription_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,160}$")
    plan: str
    revision: int = Field(ge=1)
    status: Literal["active", "trialing", "past_due", "canceled"]
    sequence: int = Field(ge=1)


class Provider(Protocol):
    def change(
        self,
        org: str,
        plan: str,
        revision: int,
        key: str,
        sequence: int,
        cancel: bool = False,
    ) -> SubscriptionResult: ...


class MockBilling:
    def change(self, org, plan, revision, key, sequence, cancel=False):
        return SubscriptionResult(
            test_only=True,
            subscription_id="sandbox-" + str(uuid.uuid5(uuid.NAMESPACE_URL, org)),
            plan=plan,
            revision=revision,
            status="canceled" if cancel else "active",
            sequence=sequence,
        )


class StripeTestBilling:
    """Stripe test-mode adapter. Refuses live keys and never performs real charges."""

    def __init__(self, url, credential_reference="APPSEC_BILLING_STRIPE_KEY",
                 transport_factory=HTTPTransport):
        self.url = url
        self.credential_reference = credential_reference
        self.transport = transport_factory(url, credential_reference)

    def change(self, org, plan, revision, key, sequence, cancel=False):
        token = secret(self.credential_reference)
        if not token or not token.startswith("sk_test_"):
            raise BillingError("stripe test-mode key required")
        value = self.transport.request(
            "POST",
            "/v1/subscriptions",
            {
                "organization": org,
                "plan": plan,
                "revision": revision,
                "sequence": sequence,
                "cancel": cancel,
                "test_only": True,
            },
            {"Idempotency-Key": org + ":" + key},
        )
        return SubscriptionResult(
            test_only=True,
            subscription_id=value["subscription_id"],
            plan=plan,
            revision=revision,
            status="canceled" if cancel else value.get("status", "active"),
            sequence=sequence,
        )


class SandboxGateway:
    def __init__(self, url, credential_reference):
        self.transport = HTTPTransport(url, credential_reference)

    def change(self, org, plan, revision, key, sequence, cancel=False):
        value = self.transport.request(
            "POST",
            "/subscriptions",
            {
                "organization": org,
                "plan": plan,
                "revision": revision,
                "sequence": sequence,
                "cancel": cancel,
                "test_only": True,
            },
            {"Idempotency-Key": org + ":" + key},
        )
        return SubscriptionResult.model_validate(value)


def provider():
    mode = os.environ.get("APPSEC_BILLING_PROVIDER", "mock")
    if mode == "mock":
        return MockBilling()
    if mode == "sandbox-gateway":
        return SandboxGateway(
            os.environ["APPSEC_BILLING_URL"], "APPSEC_BILLING_GATEWAY_TOKEN"
        )
    if mode == "stripe-test":
        return StripeTestBilling(os.environ["APPSEC_BILLING_URL"])
    raise BillingError("unsupported billing provider; real payments are not enabled")


def verify_signature(raw, signature, timestamp, key, now):
    if len(raw) > 65536 or not key:
        raise BillingError("invalid billing webhook")
    try:
        at = int(timestamp)
        if abs(now.timestamp() - at) > 300:
            raise ValueError()
    except (ValueError, TypeError):
        raise BillingError("invalid billing webhook timestamp") from None
    expected = hmac.new(
        key.encode(), str(at).encode() + b"." + raw, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise BillingError("invalid billing webhook signature")


class BillingEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,160}$")
    subscription_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,160}$")
    sequence: int = Field(ge=1)
    test_only: Literal[True]
    plan: Literal["community", "professional", "business", "enterprise"]
    revision: int = Field(ge=1)
    status: Literal["active", "trialing", "past_due", "canceled"]
    invoice_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,160}$")
    invoice_status: Literal["open", "paid", "void"] | None = None
    amount_minor: int | None = Field(default=None, ge=0)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")


def signed_event(raw, headers):
    verify_signature(
        raw,
        headers.get("x-billing-signature", ""),
        headers.get("x-billing-timestamp", ""),
        secret("APPSEC_BILLING_WEBHOOK_SECRET"),
        datetime.now(UTC),
    )
    return BillingEvent.model_validate_json(raw)


def fingerprint(event):
    return hashlib.sha256(
        json.dumps(event.model_dump(), sort_keys=True).encode()
    ).hexdigest()
