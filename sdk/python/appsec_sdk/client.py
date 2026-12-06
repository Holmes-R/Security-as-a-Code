import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Generic, Literal, Protocol, TypedDict, TypeVar

T = TypeVar("T")
JSON = Any


class Organization(TypedDict):
    id: str
    name: str
    role: str


class Application(TypedDict):
    id: str
    name: str
    repository_id: str | None
    repository: str | None
    run_count: int


class Version(TypedDict):
    id: str
    policy_id: str
    revision: int
    state: str
    edit_version: int
    author: str
    created_at: str


class Page(TypedDict, Generic[T]):
    items: list[T]
    next_offset: int | None
    limit: int


class VersionResult(TypedDict):
    id: str


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]
    data: JSON


class Transport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Response: ...


class APIError(Exception):
    def __init__(self, status: int, code: str, request_id: str | None = None):
        self.status, self.code, self.request_id = status, code, request_id
        super().__init__(f"Security-as-Code request failed: {code} (HTTP {status})")


def transport(method, url, headers, body, timeout):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise APIError(0, "redirect_refused")

    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        response = urllib.request.build_opener(NoRedirect()).open(
            request, timeout=timeout
        )
    except urllib.error.HTTPError as error:
        response = error
    except OSError:
        raise APIError(0, "transport_unavailable") from None
    with response:
        data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise APIError(response.status, "response_too_large")
        try:
            parsed = json.loads(data) if data else None
        except ValueError:
            raise APIError(response.status, "invalid_json") from None
        return Response(
            response.status, {k.lower(): v for k, v in response.headers.items()}, parsed
        )


def segment(value: str) -> str:
    if not value or value in (".", ".."):
        raise ValueError("invalid resource identifier")
    return urllib.parse.quote(value, safe="")


class Client:
    def __init__(
        self,
        base_url: str,
        token: str = "",
        *,
        timeout: float = 15,
        retries: int = 2,
        send: Transport = transport,
        sleep: Callable[[float], None] = time.sleep,
    ):
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme != "https" and not (
            parsed.scheme == "http"
            and parsed.hostname in ("localhost", "127.0.0.1", "::1")
        ):
            raise ValueError("HTTPS required except localhost development")
        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise ValueError("base_url must be a credential-free origin")
        if not math.isfinite(timeout) or timeout <= 0 or not 0 <= retries <= 5:
            raise ValueError("invalid retry/timeout")
        self.base_url, self._token, self.timeout, self.retries = (
            base_url.rstrip("/"),
            token,
            timeout,
            retries,
        )
        self._send, self._sleep = send, sleep

    def request(
        self, method: str, path: str, body: JSON = None, *, key: str | None = None
    ) -> JSON:
        if not path.startswith("/api/v1/") or "://" in path:
            raise ValueError("only API v1 relative paths are accepted")
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = "Bearer " + self._token
        if key:
            headers["Idempotency-Key"] = key
        data = json.dumps(body).encode() if body is not None else None
        if data:
            headers["Content-Type"] = "application/json"
        safe = (
            method == "GET"
            or path == "/api/v1/ci/runs"
            or (key is not None and path.endswith("/commands"))
        )
        for attempt in range(self.retries + 1):
            response = None
            try:
                response = self._send(
                    method, self.base_url + path, headers, data, self.timeout
                )
                if 200 <= response.status < 300:
                    return response.data
                error = (
                    response.data.get("error", {})
                    if isinstance(response.data, dict)
                    else {}
                )
                failure = APIError(
                    response.status,
                    str(error.get("code", "request_failed")),
                    error.get("request_id") or response.headers.get("x-request-id"),
                )
            except APIError as error:
                failure = error
            if (
                not safe
                or attempt == self.retries
                or failure.status not in (0, 429, 502, 503, 504)
            ):
                raise failure
            retry_after = response.headers.get("retry-after", "") if response else ""
            delay = (
                min(int(retry_after), 30)
                if retry_after.isdigit()
                else min(0.25 * 2**attempt, 4)
            )
            self._sleep(delay)
        raise AssertionError("retry loop exhausted")

    def organizations(self, offset: int = 0, limit: int = 50) -> Page[Organization]:
        return self.request(
            "GET", f"/api/v1/developer/organizations?offset={offset}&limit={limit}"
        )

    def applications(
        self, org: str, offset: int = 0, limit: int = 50, name: str | None = None
    ) -> Page[Application]:
        query = urllib.parse.urlencode(
            {"offset": offset, "limit": limit, **({"name": name} if name else {})}
        )
        return self.request(
            "GET", f"/api/v1/developer/orgs/{segment(org)}/applications?{query}"
        )

    def iter_applications(
        self, org: str, *, name: str | None = None
    ) -> Iterator[Application]:
        offset = 0
        while True:
            page = self.applications(org, offset, name=name)
            yield from page["items"]
            next_offset = page["next_offset"]
            if next_offset is None:
                return
            if next_offset <= offset:
                raise APIError(0, "invalid_pagination")
            offset = next_offset

    def policies(self, org: str, offset: int = 0) -> Page[Version]:
        return self.policy_versions(org, offset)

    def policy_versions(
        self, org: str, offset: int = 0, state: str | None = None
    ) -> Page[Version]:
        query = urllib.parse.urlencode(
            {"offset": offset, **({"state": state} if state else {})}
        )
        return self.request(
            "GET", f"/api/v1/developer/orgs/{segment(org)}/policy-versions?{query}"
        )

    def policy_version(self, org: str, version: str) -> dict[str, JSON]:
        return self.request(
            "GET",
            f"/api/v1/orgs/{segment(org)}/policy-workspace/versions/{segment(version)}",
        )

    def create_policy_draft(self, org: str, source: str, *, key: str) -> VersionResult:
        return self.request(
            "POST",
            f"/api/v1/developer/orgs/{segment(org)}/commands",
            {"operation": "policy_draft", "payload": {"source": source}},
            key=key,
        )

    def register_application(
        self, org: str, name: str, repository: str, *, key: str
    ) -> dict[str, str]:
        return self.request(
            "POST",
            f"/api/v1/developer/orgs/{segment(org)}/commands",
            {
                "operation": "application_register",
                "payload": {"name": name, "repository": repository},
            },
            key=key,
        )

    def submit_evidence(self, run: Mapping[str, JSON]) -> dict[str, JSON]:
        """Submit a complete sanitized v2 run with a repository CI credential."""
        return self.request("POST", "/api/v1/ci/runs", dict(run))

    def evaluations(
        self, repo: str, offset: int = 0, gate: Literal["allow", "block"] | None = None
    ) -> list[dict[str, JSON]]:
        query = urllib.parse.urlencode(
            {"offset": offset, "limit": 50, **({"gate": gate} if gate else {})}
        )
        return self.request("GET", f"/api/v1/repositories/{segment(repo)}/runs?{query}")

    def evaluation(self, repo: str, run_id: str) -> dict[str, JSON]:
        return self.request(
            "GET", f"/api/v1/repositories/{segment(repo)}/runs/{segment(run_id)}"
        )

    def service_evaluations(self, repo: str, offset: int = 0) -> Page[dict[str, JSON]]:
        return self.request(
            "GET",
            f"/api/v1/developer/repositories/{segment(repo)}/service-runs?offset={offset}",
        )

    def exceptions(self, repo: str) -> list[dict[str, JSON]]:
        return self.request("GET", f"/api/v1/repositories/{segment(repo)}/exceptions")

    def request_exception(
        self, repo: str, exception: Mapping[str, JSON]
    ) -> dict[str, JSON]:
        return self.request(
            "POST", f"/api/v1/repositories/{segment(repo)}/exceptions", dict(exception)
        )

    def compliance(self, org: str, offset: int = 0) -> list[dict[str, JSON]]:
        return self.request(
            "GET",
            f"/api/v1/orgs/{segment(org)}/compliance/frameworks?offset={offset}&limit=50",
        )

    def reports(self, org: str, offset: int = 0) -> list[dict[str, JSON]]:
        return self.request(
            "GET", f"/api/v1/orgs/{segment(org)}/analytics/reports?offset={offset}"
        )

    def report(self, org: str, report_id: str) -> dict[str, JSON]:
        return self.request(
            "GET",
            f"/api/v1/orgs/{segment(org)}/analytics/reports/{segment(report_id)}?format=json",
        )

    def review_remediation(
        self, repo: str, environment: str, plan: str, digest: str, approved: bool
    ) -> dict[str, JSON]:
        return self.request(
            "POST",
            f"/api/v1/repositories/{segment(repo)}/posture/{segment(environment)}/plans/{segment(plan)}/approve",
            {"digest": digest, "approved": approved},
        )


def iter_pages(fetch: Callable[[int], Page[T]]) -> Iterator[T]:
    """Consume a bounded facade page function without swallowing authorization failures."""
    offset = 0
    while True:
        page = fetch(offset)
        yield from page["items"]
        next_offset = page["next_offset"]
        if next_offset is None:
            return
        if next_offset <= offset:
            raise APIError(0, "invalid_pagination")
        offset = next_offset
