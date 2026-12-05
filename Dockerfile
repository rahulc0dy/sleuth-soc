# SleuthSOC: API + web UI + CLI tools in one image.
# Build:  docker build -t sleuthsoc .
# Run:    docker compose up            (see docker-compose.yml and docs/deploy.md)

FROM oven/bun:1 AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

FROM python:3.13-slim AS app
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra api
COPY config*.json ./
COPY rules ./rules
COPY scripts ./scripts
COPY data ./data
COPY --from=web /web/dist ./web/dist
# Bundled synthetic demo data: telemetry DB and Sigma alerts.
RUN python scripts/build_data.py && python scripts/generate_alerts.py --db data/telemetry.db --out data/alerts.jsonl \
    && useradd --create-home --uid 10001 sleuth && mkdir -p runs cases && chown -R sleuth runs cases data
USER sleuth
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"
CMD ["sleuthsoc-api", "--host", "0.0.0.0", "--config", "config.local.json"]
