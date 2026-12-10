# syntax=docker/dockerfile:1
# Base images are pinned by digest (python:3.12-slim and uv).
ARG PYTHON_IMAGE=python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG UV_IMAGE=ghcr.io/astral-sh/uv@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS lock
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_CACHE_DIR=/tmp/uv HOME=/tmp UV_PYTHON_DOWNLOADS=never
WORKDIR /work
ENTRYPOINT ["uv"]

FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM ${PYTHON_IMAGE} AS test
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    RUFF_CACHE_DIR=/tmp/ruff MYPY_CACHE_DIR=/tmp/mypy COVERAGE_FILE=/tmp/.coverage PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home --uid 10001 app && mkdir /app && chown app /app
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project
COPY src ./src
COPY tests ./tests
COPY contract ./contract
COPY scripts ./scripts
COPY README.md LICENSE .mcp.json.example ./
RUN uv sync --frozen && chown -R app /app
USER app
CMD ["pytest"]

FROM ${PYTHON_IMAGE} AS runtime
RUN useradd --no-create-home --uid 10001 --shell /usr/sbin/nologin app
COPY --from=builder /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
ENTRYPOINT ["ndxer-mcp"]
