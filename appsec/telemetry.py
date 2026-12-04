"""Bounded-cardinality metrics and redacted integration interfaces; no source/request content."""

import json
import logging
import re
import threading
import time
import urllib.request
import uuid
from collections import defaultdict
from contextlib import contextmanager
from contextvars import ContextVar

correlation_id = ContextVar("correlation_id", default="system")
trace_id = ContextVar("trace_id", default="")


def outbound_headers():
    identity = trace_id.get() or uuid.uuid4().hex
    return {
        "traceparent": "00-" + identity + "-" + uuid.uuid4().hex[:16] + "-01",
        "X-Request-ID": correlation_id.get(),
    }


_lock = threading.Lock()
_counts = defaultdict(float)
log = logging.getLogger("appsec.events")
log.setLevel(logging.INFO)
if not log.handlers:
    log.addHandler(logging.StreamHandler())
log.propagate = False


def emit(event, **safe_fields):
    # Callers can supply identifiers/counts/enums, never arbitrary exception messages or payloads.
    permitted = {
        "status",
        "method",
        "route",
        "duration_seconds",
        "job_id",
        "attempt",
        "error_type",
        "component",
    }
    record = {
        "event": event,
        "correlation_id": correlation_id.get(),
        "trace_id": trace_id.get(),
    }
    record.update(
        {
            k: v
            for k, v in safe_fields.items()
            if k in permitted and isinstance(v, (int, float, bool, str))
        }
    )
    log.info(json.dumps(record, separators=(",", ":")))


def metric(name, amount=1, **labels):
    if not re.fullmatch(r"appsec_[a-z_]+", name):
        raise ValueError("invalid metric")
    key = (name, tuple(sorted(labels.items())))
    with _lock:
        _counts[key] += amount


def exposition():
    with _lock:
        snapshot = list(_counts.items())
    rows = []
    for (name, labels), value in sorted(snapshot):
        suffix = (
            "{" + ",".join(k + "=" + json.dumps(str(v)) for k, v in labels) + "}"
            if labels
            else ""
        )
        rows.append(f"{name}{suffix} {value}")
    return "\n".join(rows) + "\n"


class ErrorTracker:
    """Collector receives only generated correlation ID, component and exception class."""

    def __init__(self, endpoint=""):
        self.endpoint = endpoint

    def capture(self, exc, component):
        metric("appsec_errors_total", component=component)
        emit("operation_failed", component=component, error_type=type(exc).__name__)
        if self.endpoint:
            _send(
                self.endpoint,
                {
                    "event": "error",
                    "correlation_id": correlation_id.get(),
                    "trace_id": trace_id.get(),
                    "component": component,
                    "error_type": type(exc).__name__,
                },
            )


def _send(endpoint, payload):
    try:
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=1):
            pass
    except Exception as exc:  # noqa: BLE001 -- Observability outages must never change a gate.
        metric("appsec_telemetry_delivery_failures_total")
        emit("telemetry_delivery_failed", error_type=type(exc).__name__)


@contextmanager
def span(component, endpoint=""):
    start = time.perf_counter()
    start_ns = time.time_ns()
    try:
        yield
    finally:
        duration = time.perf_counter() - start
        metric("appsec_operation_seconds_sum", duration, component=component)
        metric("appsec_operation_seconds_count", component=component)
        if endpoint:
            _send(endpoint, {'event': 'span', 'component': component, 'duration_seconds': duration,
                             'correlation_id': correlation_id.get(), 'trace_id': trace_id.get()})
        from .config import current_settings
        otlp = current_settings().otlp_endpoint
        if otlp:
            _send(otlp, otlp_span(component, start_ns, time.time_ns()))



def otlp_span(component, start_ns, end_ns, identity=None):
    """OTLP/HTTP JSON ExportTraceServiceRequest; only controlled operation names."""
    return {'resourceSpans': [{
        'resource': {'attributes': [{'key': 'service.name', 'value': {'stringValue': 'appsec'}}]},
        'scopeSpans': [{'scope': {'name': 'appsec.operations', 'version': '1'}, 'spans': [{
            'traceId': identity or trace_id.get() or uuid.uuid4().hex,
            'spanId': uuid.uuid4().hex[:16], 'name': component, 'kind': 1,
            'startTimeUnixNano': str(start_ns), 'endTimeUnixNano': str(end_ns),
        }]}],
    }]}
