FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.16 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PYTHON=/usr/local/bin/python3.12 \
    UV_NO_CACHE=1

WORKDIR /app

# Install pinned runtime dependencies first for Docker layer caching.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

# Copy application package source and install briefit into /app/.venv.
COPY src/ ./src/
RUN uv sync --locked --no-dev


FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}" \
    BRIEFIT_DATA_DIR="/data/vault/data" \
    BRIEFIT_VAULT_ROOT="/data/vault/docs" \
    BRIEFIT_HOST="0.0.0.0" \
    BRIEFIT_PORT="8000" \
    BRIEFIT_SYNTHESIS_MODE="extractive"

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data/vault --shell /usr/sbin/nologin app \
    && mkdir -p /data/vault/data /data/vault/docs/uploads \
    && chown -R app:app /data/vault \
    && chmod 750 /data/vault

WORKDIR /app

# Keep application code and venv root-owned (read-only for runtime user); only /data/vault is writable.
COPY --from=builder /app/.venv /app/.venv
COPY src/ /app/src/
COPY data/eval_corpus/ /app/data/eval_corpus/
COPY pyproject.toml README.md /app/

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import sys, urllib.request; resp = urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3); sys.exit(0 if resp.status == 200 else 1)"]

CMD ["/app/.venv/bin/briefit", "serve", "--host", "0.0.0.0", "--port", "8000"]
