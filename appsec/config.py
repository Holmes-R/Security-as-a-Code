"""Typed process configuration. CLI evaluation deliberately does not import this module."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse, urlunparse


class ConfigurationError(ValueError):
    pass


class SecretProvider(Protocol):
    def resolve(self, reference: str) -> str: ...


class EnvironmentSecrets:
    def resolve(self, reference):
        if reference not in os.environ:
            raise ConfigurationError("secret reference unavailable")
        return os.environ[reference]


class DirectorySecrets:
    """Adapter for Docker/Kubernetes/Vault Agent projected secrets, never arbitrary paths."""

    def __init__(self, root):
        self.root = Path(root).resolve()

    def resolve(self, reference):
        if not reference.replace("_", "").replace("-", "").isalnum():
            raise ConfigurationError("invalid secret reference")
        path = (self.root / reference).resolve()
        if self.root not in path.parents:
            raise ConfigurationError("secret path escapes mount")
        try:
            return path.read_text().strip()
        except OSError:
            raise ConfigurationError("secret reference unavailable") from None


def secret(name, environ=None):
    env = os.environ if environ is None else environ
    if name + "_FILE" in env:
        path = Path(env[name + "_FILE"])
        # Explicit operator-configured path, not repository/request input.
        try:
            return path.read_text().strip()
        except OSError:
            raise ConfigurationError(name + ": mounted secret unavailable") from None
    if name + "_REF" in env:
        root = env.get("APPSEC_SECRET_DIRECTORY")
        provider = DirectorySecrets(root) if root else EnvironmentSecrets()
        return provider.resolve(env[name + "_REF"])
    if name not in env and env.get("APPSEC_SECRET_DIRECTORY"):
        return DirectorySecrets(env["APPSEC_SECRET_DIRECTORY"]).resolve(name)
    return env.get(name, "")


@dataclass(frozen=True)
class Settings:
    environment: str = "development"
    database_url: str = field(default="", repr=False)
    public_url: str = "http://localhost:4180"
    oidc_issuer: str = ""
    oidc_jwks_url: str = ""
    oidc_client_id: str = ""
    integrations_file: str = ""
    worker_id_file: str = "/tmp/appsec-worker-id"
    ai_enabled: bool = False
    ai_provider: str = "mock"
    ai_model: str = "gpt-4o"
    ai_api_key: str = field(default="", repr=False)
    ai_request_timeout: int = 30
    saas_enabled: bool = False
    billing_provider: str = "mock"
    billing_url: str = ""
    auto_migrate: bool = True
    pool_size: int = 8
    pool_timeout: int = 5
    statement_timeout_ms: int = 30000
    job_timeout: int = 180
    job_attempts: int = 5
    retry_base: int = 5
    retry_cap: int = 900
    heartbeat_seconds: int = 5
    worker_stale_seconds: int = 30
    job_retention_days: int = 30
    delivery_retention_days: int = 30
    error_endpoint: str = ""
    trace_endpoint: str = ""
    otlp_endpoint: str = ""

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        mode = env.get("APPSEC_ENV", "development")
        if mode not in {"development", "testing", "staging", "production"}:
            raise ConfigurationError("APPSEC_ENV: invalid environment")
        values = {
            "environment": mode,
            "database_url": secret("APPSEC_DATABASE_URL", env),
        }
        for field_name, key in {
            "public_url": "PUBLIC_URL",
            "oidc_issuer": "OIDC_ISSUER",
            "oidc_jwks_url": "OIDC_JWKS_URL",
            "oidc_client_id": "OIDC_CLIENT_ID",
            "integrations_file": "APPSEC_INTEGRATIONS_FILE",
            "error_endpoint": "APPSEC_ERROR_ENDPOINT",
            "trace_endpoint": "APPSEC_TRACE_ENDPOINT",
            "otlp_endpoint": "APPSEC_OTLP_ENDPOINT",
            "worker_id_file": "APPSEC_WORKER_ID_FILE",
            "ai_provider": "APPSEC_AI_PROVIDER",
            "ai_model": "APPSEC_AI_MODEL",
            "ai_api_key": "APPSEC_AI_API_KEY",
            "billing_provider": "APPSEC_BILLING_PROVIDER",
            "billing_url": "APPSEC_BILLING_URL",
        }.items():
            if key in env:
                values[field_name] = env[key]
        raw_saas = env.get("APPSEC_SAAS_ENABLED", "false")
        if raw_saas not in ("true", "false"):
            raise ConfigurationError("APPSEC_SAAS_ENABLED: expected true/false")
        values["saas_enabled"] = raw_saas == "true"
        raw_ai = env.get("APPSEC_AI_ENABLED", "false")
        if raw_ai not in ("true", "false"):
            raise ConfigurationError("APPSEC_AI_ENABLED: expected true/false")
        values["ai_enabled"] = raw_ai == "true"
        raw_timeout = env.get("APPSEC_AI_REQUEST_TIMEOUT", "30")
        try:
            values["ai_request_timeout"] = int(raw_timeout)
        except ValueError:
            raise ConfigurationError("APPSEC_AI_REQUEST_TIMEOUT: expected integer") from None
        for name in [
            "pool_size",
            "pool_timeout",
            "statement_timeout_ms",
            "job_timeout",
            "job_attempts",
            "retry_base",
            "retry_cap",
            "heartbeat_seconds",
            "worker_stale_seconds",
            "job_retention_days",
            "delivery_retention_days",
        ]:
            try:
                value = int(env.get("APPSEC_" + name.upper(), getattr(cls, name)))
            except (ValueError, TypeError):
                raise ConfigurationError(name + ": expected positive integer") from None
            if value <= 0:
                raise ConfigurationError(name + ": expected positive integer")
            values[name] = value
        raw = env.get(
            "APPSEC_AUTO_MIGRATE",
            "false" if mode in ("production", "staging") else "true",
        )
        if raw not in ("true", "false"):
            raise ConfigurationError("APPSEC_AUTO_MIGRATE: expected true/false")
        values["auto_migrate"] = raw == "true"
        if values["database_url"].startswith(("postgresql://", "postgres://")):
            parsed = urlparse(values["database_url"])
            query = dict(parse_qsl(parsed.query, keep_blank_values=True))
            query["connect_timeout"] = str(values["pool_timeout"])
            values["database_url"] = urlunparse(parsed._replace(query=urlencode(query)))
        result = cls(**values)
        if (
            result.retry_cap < result.retry_base
            or result.worker_stale_seconds < result.heartbeat_seconds * 2
        ):
            raise ConfigurationError("invalid retry or heartbeat bounds")
        return result

    def validate_startup(self, worker=False):
        if not self.database_url.startswith(("postgresql://", "postgres://")):
            raise ConfigurationError("APPSEC_DATABASE_URL: PostgreSQL URL required")
        if self.environment in ("staging", "production"):
            for value in [self.public_url, self.oidc_issuer, self.oidc_jwks_url]:
                parsed = urlparse(value)
                if (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username
                    or parsed.password
                ):
                    raise ConfigurationError("HTTPS identity/public URLs required")
            if self.oidc_client_id in ("", "appsec-local"):
                raise ConfigurationError("production OIDC client required")
            if parse_qs(urlparse(self.database_url).query).get("sslmode") != [
                "verify-full"
            ]:
                raise ConfigurationError("database TLS sslmode=verify-full required")
            for endpoint in (self.error_endpoint, self.trace_endpoint, self.otlp_endpoint):
                if endpoint and (
                    urlparse(endpoint).scheme != "https" or urlparse(endpoint).username
                ):
                    raise ConfigurationError(
                        "HTTPS telemetry endpoints without embedded credentials required"
                    )
            if self.auto_migrate:
                raise ConfigurationError(
                    "run migrations separately in staging/production"
                )
            if self.saas_enabled and self.billing_provider == "mock":
                raise ConfigurationError(
                    "sandbox billing provider required outside development"
                )
            if self.billing_provider not in {
                "mock",
                "sandbox-gateway",
                "stripe-test",
            }:
                raise ConfigurationError("unsupported billing provider")
            if self.billing_provider != "mock":
                parsed = urlparse(self.billing_url)
                if (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username
                    or parsed.password
                ):
                    raise ConfigurationError(
                        "HTTPS billing endpoint without embedded credentials required"
                    )
                if self.saas_enabled and not secret("APPSEC_BILLING_WEBHOOK_SECRET"):
                    raise ConfigurationError("billing webhook secret required")
            if any(
                marker in self.database_url
                for marker in ["local-database-only", "localhost:", "@db/appsec"]
            ):
                raise ConfigurationError("development database settings rejected")
            if self.integrations_file:
                try:
                    registry = json.loads(Path(self.integrations_file).read_text())
                except (OSError, ValueError):
                    raise ConfigurationError(
                        "integration registry unavailable"
                    ) from None
                if any(s.get("provider") == "local" for s in registry.values()):
                    raise ConfigurationError(
                        "local Git providers disabled outside development"
                    )
                for spec in registry.values():
                    if (
                        spec.get("provider") != "github"
                        or not spec.get("repository")
                        or not spec.get("token_env")
                    ):
                        raise ConfigurationError(
                            "production GitHub integration contract invalid"
                        )
                    if not secret(spec["token_env"]):
                        raise ConfigurationError("integration credential unavailable")
                    if spec.get("webhook_secret_env") and not secret(
                        spec["webhook_secret_env"]
                    ):
                        raise ConfigurationError("webhook credential unavailable")

        if not worker and not all(
            [self.oidc_issuer, self.oidc_jwks_url, self.oidc_client_id]
        ):
            raise ConfigurationError("OIDC configuration required")
        return self


# Process configuration is immutable between startup and shutdown. Secret *values*
# used by Git integrations may rotate via mounted providers; database/identity changes
# require a restart and another complete startup validation.
_active = None


def current_settings():
    return _active if _active is not None else Settings.from_env()


def activate(cfg):
    global _active
    previous = _active
    _active = cfg
    return previous
