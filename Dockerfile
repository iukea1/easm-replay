# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_PROJECT_ENVIRONMENT=/usr/local \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1

# The base image comes without the bytecode of Python's own library, and nothing here may write it later. Every
# command would compile what it imports, each time.
RUN python -m compileall -q /usr/local/lib/python3.12

# What we need comes first and changes rarely, so an edit in src doesn't install it all again. uv.lock says which
# versions. uv is only here for this step and doesn't end up in the image.
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN --mount=from=uv,source=/uv,target=/bin/uv --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --inexact --no-dev --extra web --no-install-project \
 && useradd --system --uid 10001 --create-home easm \
 && mkdir -p /data/evidence /spool && chown -R easm:easm /data /spool
COPY src ./src
RUN --mount=from=uv,source=/uv,target=/bin/uv --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --inexact --no-dev --extra web --no-editable

COPY migrations ./migrations
COPY examples ./examples
COPY scripts ./scripts
# The package is installed, so it cannot find the folder by itself.
ENV EASM_MIGRATIONS=/app/migrations

USER easm
# The CLI's local evidence store defaults to ./evidence, i.e. /data/evidence (a volume).
WORKDIR /data
ENTRYPOINT ["easm"]
CMD ["--help"]

# Same image plus the test suite: `make test-docker`
FROM runtime AS test
WORKDIR /app
USER root
RUN --mount=from=uv,source=/uv,target=/bin/uv --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --inexact --no-dev --extra test --no-editable
USER easm
COPY --chown=easm:easm tests ./tests
COPY compose.yaml compose.test.yaml compose.worktree.yaml ./
ENTRYPOINT ["python", "-m", "pytest", "-p", "no:cacheprovider", "-n", "auto"]
CMD []
