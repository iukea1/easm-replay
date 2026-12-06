# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . \
 && useradd --system --uid 10001 --create-home easm \
 && mkdir -p /data/evidence && chown -R easm:easm /data

COPY migrations ./migrations
COPY examples ./examples
COPY scripts ./scripts

USER easm
# The CLI's local evidence store defaults to ./evidence, i.e. /data/evidence (a volume).
WORKDIR /data
ENTRYPOINT ["easm"]
CMD ["--help"]

# Same image plus the test suite: `docker compose run --rm test`
FROM runtime AS test
COPY --chown=easm:easm tests /app/tests
WORKDIR /app
ENTRYPOINT ["python", "-m", "unittest"]
CMD ["discover", "-s", "tests", "-v"]
