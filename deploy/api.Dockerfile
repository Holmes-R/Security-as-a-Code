FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml ./
COPY appsec ./appsec
RUN pip install --no-cache-dir '.[web,test-web]'
RUN useradd --uid 10001 --create-home appsec
USER appsec
CMD ["uvicorn", "appsec.hosted:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
