ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE} AS build
WORKDIR /build
COPY requirements /build/requirements
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements/build.lock -r requirements/production.lock
COPY pyproject.toml ./
COPY appsec ./appsec
RUN /opt/venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation . && /opt/venv/bin/pip check

FROM ${PYTHON_IMAGE} AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home appsec
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APPSEC_ENV=production APPSEC_AUTO_MIGRATE=false
WORKDIR /app
USER 10001:10001
STOPSIGNAL SIGTERM
EXPOSE 8000
CMD ["uvicorn","appsec.hosted:app","--host","0.0.0.0","--port","8000","--workers","2","--limit-concurrency","128","--timeout-keep-alive","5","--timeout-graceful-shutdown","30","--no-access-log"]
