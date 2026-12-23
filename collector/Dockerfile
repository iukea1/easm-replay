# BBOT 3.x plus the easm CLI. BBOT publishes linux/amd64 images only
# (Apple Silicon runs them under emulation: slower, but it works).
# stable-full: the newest stable BBOT release with every module's tools pre-installed
# (nuclei, gowitness, masscan, trufflehog, ...), pulled fresh by `make build` / `make update-bbot`.
# Pin a release for reproducible builds, e.g. BBOT_TAG=3.1.0-full in .env.
ARG BBOT_TAG=stable-full
FROM blacklanternsecurity/bbot:${BBOT_TAG}

# easm lives in its own virtualenv so its dependencies can never break BBOT's.
# No `web` extra: the collector needs neither the service nor accounts.
COPY pyproject.toml README.md /opt/easm-src/
COPY src /opt/easm-src/src
RUN python3 -m venv /opt/easm \
 && /opt/easm/bin/pip install --no-cache-dir /opt/easm-src \
 && ln -s /opt/easm/bin/easm /usr/local/bin/easm \
 && mkdir -p /data/evidence /scans

COPY collector/collect.sh /usr/local/bin/collect
RUN chmod +x /usr/local/bin/collect

# BBOT needs root for its dependency installs (and for masscan, if you enable portscan).
WORKDIR /data
ENTRYPOINT ["collect"]
