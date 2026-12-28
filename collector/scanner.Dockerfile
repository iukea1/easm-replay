# The scanner: BBOT and easm.scan, and nothing that belongs to a customer or to the platform.
# BBOT publishes linux/amd64 images only (Apple Silicon runs them under emulation: slower, but it works).
# The version is pinned: what a profile may do was checked against this one. Raise it together with
# src/easm/jobs.py (PROFILES) and src/easm/recon/modules.py (INVASIVE, LOUD), and run `make test-scanner`.
FROM blacklanternsecurity/bbot:3.1.1-full AS tools
# ProjectDiscovery's tools (MIT), see src/easm/scan/tools.py. The checksums are those of the releases: a file that was
# swapped ends the build. Raise a version there too, take the new sum from the release, and run `make test-scanner`.
WORKDIR /zip
ADD --checksum=sha256:a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37 https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip ./
ADD --checksum=sha256:438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533 https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/dnsx_1.3.1_linux_amd64.zip ./
ADD --checksum=sha256:04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866 https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip ./
ADD --checksum=sha256:9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4 https://github.com/projectdiscovery/tlsx/releases/download/v1.5.0/tlsx_1.5.0_linux_amd64.zip ./
ADD --checksum=sha256:6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7 https://github.com/projectdiscovery/naabu/releases/download/v2.8.0/naabu_2.8.0_linux_amd64.zip ./
ADD --checksum=sha256:143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_linux_amd64.zip ./
ADD --checksum=sha256:88ea978937c2e8e8c658053c46800010a29a7747f4b6b9335355de62f41f4977 https://github.com/projectdiscovery/cdncheck/releases/download/v1.4.0/cdncheck_1.4.0_linux_amd64.zip ./
RUN mkdir /tools && for zip in *.zip; do name="${zip%%_*}" && python -m zipfile -e "$zip" "/tmp/$name" \
 && install -m 755 "/tmp/$name/$name" "/tools/$name" || exit 1; done

FROM blacklanternsecurity/bbot:3.1.1-full

COPY --from=tools /tools /opt/projectdiscovery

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
