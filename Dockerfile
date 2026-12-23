# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install '.[web]' \
 && useradd --system --uid 10001 --create-home easm \
 && mkdir -p /data/evidence /spool && chown -R easm:easm /data /spool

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

# Same image plus the test suite: `docker compose run --rm test`
FROM runtime AS test
WORKDIR /app
USER root
RUN pip install '.[test]'
USER easm
COPY --chown=easm:easm tests ./tests
COPY compose.yaml ./
ENTRYPOINT ["python", "-m", "unittest"]
CMD ["discover", "-s", "tests", "-v"]
