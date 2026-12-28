# The scanner: BBOT and easm.scan, and nothing that belongs to a customer or to the platform.
# BBOT publishes linux/amd64 images only (Apple Silicon runs them under emulation: slower, but it works).
# The version is pinned: what a profile may do was checked against this one. Raise it together with
# src/easm/jobs.py (PROFILES) and src/easm/recon/modules.py (INVASIVE, LOUD), and run `make test-scanner`.
FROM blacklanternsecurity/bbot:3.1.1-full

# BBOT's own Python runs this code. The rest of easm needs packages that aren't here.
COPY src/easm/__init__.py /opt/easm/easm/
COPY src/easm/recon/*.py src/easm/recon/*.yml src/easm/recon/*.gz /opt/easm/easm/recon/
COPY src/easm/scan /opt/easm/easm/scan
# The spool belongs to the worker's user. Root here has no right to change that, see compose.yaml.
RUN mkdir -p /spool && chown 10001:10001 /spool

ENV PYTHONPATH=/opt/easm PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/home/scan
WORKDIR /opt/easm
ENTRYPOINT ["python", "-m", "easm.scan.fence"]
CMD ["python", "-m", "easm.scan.runner"]
