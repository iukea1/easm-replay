"""Exposures that BBOT does not report as findings: mail spoofing, lookalike domains, certificates.

`email` and `lookalike` only ask the system's DNS resolver. `certificate` opens a TLS
connection, so it runs only in active scans, and only where the scan saw an open port in scope.
A lookup or connection without a clear answer never turns into a finding, and never counts as
proof that a known problem is gone: the check is then listed in `failed`, or the place in `silent`.
"""

import asyncio
import datetime as dt
import functools
import hashlib
import ipaddress
import itertools
import ssl

from ..recon import model
from ..recon.model import finding

CHECK_SECONDS = 150  # per check; the checks run at the same time
DNS_AT_ONCE = 40
MAX_VARIANTS = 200  # per domain
MAX_SILENT = 0.1  # share of lookalikes nobody knew about that may stay unanswered
LOOKALIKE = "Lookalike domain "  # then the domain; also how a known finding is read back
TLS_AT_ONCE = 20
TLS_SECONDS = 8
MIN_ASKED = 4  # places. If more than half of so many give no answer, the network may have failed
MAX_PLACES, MAX_NAMES = model.MAX_CERTIFICATES, model.MAX_NAMES  # the names are those of one certificate
EXPIRY_DAYS = 21

# Everyone at these providers gets the same nameservers or addresses, so sharing them proves nothing.
SHARED_DNS = (
    "registrar-servers.com domaincontrol.com dns-parking.com googledomains.com wixdns.net squarespacedns.com"
    " digitalocean.com vercel-dns.com worldnic.com name.com sedoparking.com parkingcrew.net bodis.com"
    " above.com afternic.com ui-dns.com ui-dns.org ui-dns.de ui-dns.biz gandi.net ovh.net dreamhost.com"
).split()
SHARED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "23.227.38.0/24",  # Shopify
        "185.199.108.0/22",  # GitHub Pages
        "198.185.159.0/24",  # Squarespace
        "198.49.23.0/24",  # Squarespace
        "185.230.60.0/22",  # Wix
        "75.2.60.5/32",  # Netlify
        "76.76.21.0/24",  # Vercel
    )
]

SUFFIXES = "com net org co io app info biz online shop site store xyz top dev cloud us eu".split()
BEFORE = ("login-", "secure-", "my", "www")
AFTER = "-login -secure -support -portal -mail -account -pay -help -sso -vpn -hr -online".split()
SWAPS = {
    "o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"), "e": ("3",), "s": ("5",), "5": ("s",),
    "g": ("q",), "q": ("g",), "u": ("v",), "v": ("u",), "m": ("rn",), "w": ("vv",), "d": ("cl",),
    "rn": ("m",), "vv": ("w",), "cl": ("d",),
}  # fmt: skip
ACCENTS = dict(zip("abcdeghiklmnorstuyz", "ạḅçḍẹġḥıḳḷṃṇọṛṣṭụỵż"))
CYRILLIC = dict(zip("aceopxyshijdqwl", "асеорхуѕһіјԁԛԝӏ"))
KEYS = {
    key: "".join(row[max(i - 1, 0) : i] + row[i + 1 : i + 2])
    for row in ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
    for i, key in enumerate(row)
}


# One name per problem: a finding's identity contains its name, and a problem that changes must not look fixed.
SPF = "SPF does not protect the domain"
DMARC = "DMARC does not protect the domain"
EXPIRY = "Expired or expiring certificate"


class NoAnswer(Exception):
    """A lookup or connection that says nothing about the target."""


class NoCertificate(NoAnswer):
    """The service answered, but no certificate could be read."""


class Stopped(Exception):
    """The scan may not go on. The text says why."""


# What to check


@functools.cache
def _suffix_list():
    import tldextract

    # No URLs and no cache: use the list inside the package, never download one.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _split(host):
    """("example", "co.uk") if `host` is a domain someone can register, else None."""
    parts = _suffix_list()(host)
    return (parts.domain, parts.suffix) if parts.domain and parts.suffix and not parts.subdomain else None


def _bbot_target(scope):
    from bbot.scanner.target import BBOTTarget

    return BBOTTarget(target=scope.targets, blacklist=scope.off_limits, strict_scope=scope.strict)


def domains(scope):
    """The registered domains among the targets. Mail policy of a parent domain is not ours to judge."""
    allowed = _bbot_target(scope)
    names = {t.lower() for t in scope.targets}
    return sorted(n for n in names if _split(n) and allowed.in_scope(n))


# Email


def _mechanisms(records):
    return [term for record in records for term in record.lower().split()[1:]]


def _enforced(dmarc):
    """True if receivers are told to act on mail that fails. Two records count as none (RFC 7489)."""
    if len(dmarc) != 1:
        return False
    pairs = (part.partition("=") for part in dmarc[0].lower().split(";"))
    tags = {key.strip(): value.strip() for key, _, value in pairs}
    return tags.get("p") in ("quarantine", "reject") and tags.get("pct") != "0" and tags.get("t") != "y"


def judge_mail(txt, dmarc_txt, mx):
    """[(name, severity, description)] for the DNS records of one domain."""
    spf = [r for r in txt if r.lower().split(" ")[0] == "v=spf1"]
    dmarc = [r for r in dmarc_txt if r.lower().replace(" ", "").startswith("v=dmarc1")]
    terms = _mechanisms(spf)
    enforced = _enforced(dmarc)
    # "0 ." is the null MX: this domain accepts no mail (RFC 7505).
    receives = any(r.split()[-1].strip(".") for r in mx if r.split())
    sends = receives or any(t.lstrip("+-~?") != "all" and not t.startswith("exp=") for t in terms)
    found = []
    if {"all", "+all"} & set(terms):
        found.append((SPF, "HIGH", f"The SPF record allows every server (+all): {_short(' | '.join(spf))}"))
    if len(spf) > 1:
        text = f"{len(spf)} SPF records. Receivers treat this as an error and ignore them all."
        found.append(("Multiple SPF records", "MEDIUM", text))
    if not sends:
        if not enforced:
            locked = "-all" in terms
            text = "This domain sends no mail, but DMARC does not tell receivers to reject mail that forges it."
            found.append((DMARC, "INFO" if locked else "LOW", text))
        return found
    if not spf:
        text = "No SPF record lists the servers that may send mail for this domain."
        found.append((SPF, "LOW" if enforced else "MEDIUM", text))
    if not dmarc:
        text = "Without a DMARC record, receivers may deliver mail that forges this domain."
        found.append((DMARC, "MEDIUM", text))
    elif len(dmarc) > 1:
        text = f"{len(dmarc)} DMARC records. Receivers then ignore them all."
        found.append((DMARC, "MEDIUM", text))
    elif not enforced:
        text = f"The DMARC policy only monitors. Forged mail is still delivered: {_short(dmarc[0])}"
        found.append((DMARC, "MEDIUM", text))
    return found


async def _email(job):
    silent = []

    async def one(domain):
        try:
            job.ask()
            if not await job.lookup(domain, "NS"):
                # Every registered domain has nameservers, so this resolver's other answers prove nothing.
                silent.append(domain)
                return
            job.ask()
            records = await asyncio.gather(
                job.lookup(domain, "TXT"), job.lookup(f"_dmarc.{domain}", "TXT"), job.lookup(domain, "MX")
            )
        except NoAnswer:
            silent.append(domain)
            return
        for name, severity, text in judge_mail(*records):
            job.add("email", name, severity, "CONFIRMED", domain, text, f"read the mail records of {domain}")

    await asyncio.gather(*map(one, domains(job.scope)))
    return f"no DNS answer for {_list(silent)}" if silent else None


# Lookalike domains


def _swap(label):
    for old, news in SWAPS.items():
        for i in range(len(label)):
            if label.startswith(old, i):
                yield from (label[:i] + new + label[i + len(old) :] for new in news)


def _foreign(label):
    """Labels that look the same in a browser: one accented letter, or all letters Cyrillic."""
    if all(c in CYRILLIC or not c.isalpha() for c in label) and any(c.isalpha() for c in label):
        yield "".join(CYRILLIC.get(c, c) for c in label)
    for i, c in enumerate(label):
        if c in ACCENTS:
            yield label[:i] + ACCENTS[c] + label[i + 1 :]


def _ascii(label):
    import idna

    try:
        return label if label.isascii() else idna.encode(label).decode()
    except idna.IDNAError:
        return ""


def variants(domain):
    """At most MAX_VARIANTS names that could be mistaken for `domain`, always in the same order."""
    label, suffix = _split(domain)
    if label.startswith("xn--"):  # changing the encoded form would not look similar
        families = [(f"{label}.{s}" for s in SUFFIXES)]
    else:
        families = [
            (f"{new}.{suffix}" for new in _swap(label)),
            (f"{new}.{suffix}" for new in map(_ascii, _foreign(label)) if new),
            (f"{label}.{s}" for s in SUFFIXES),
            (f"{new}.{suffix}" for new in [label + a for a in AFTER] + [b + label for b in BEFORE]),
        ]
        if len(label) >= 5:  # typos of a short name are mostly other people's names
            spots = range(len(label))
            typos = (
                (label[:i] + label[i + 1 :] for i in spots),
                (label[:i] + label[i + 1] + label[i] + label[i + 2 :] for i in spots[:-1]),
                (label[:i] + label[i] + label[i:] for i in spots),
                (label[:i] + key + label[i + 1 :] for i in spots for key in KEYS.get(label[i], "")),
                (f"{label[:i]}-{label[i:]}" for i in spots[1:]),
            )
            families += [(f"{new}.{suffix}" for new in family) for family in typos]
    names = {}
    for name in itertools.chain(*itertools.zip_longest(*families)):
        first = (name or "").split(".")[0]
        if name and name != domain and len(first) <= 63 and first.strip("-") == first and _split(name):
            names[name] = None
    return list(names)[:MAX_VARIANTS]


def _same_owner(own_ns, own_ips, ns, ips):
    def telling(servers):
        return {s for s in servers if not any(s == p or s.endswith(f".{p}") for p in SHARED_DNS)}

    def dedicated(addresses):
        return {a for a in addresses if not any(ipaddress.ip_address(a) in net for net in SHARED_NETWORKS)}

    # Big DNS providers reuse a server now and then, so one in common is not enough.
    shared = telling(own_ns) & telling(ns)
    return len(shared) >= min(2, len(own_ns)) or bool(dedicated(own_ips) & dedicated(ips))


async def _lookalike(job):
    ours = domains(job.scope)
    allowed = _bbot_target(job.scope)
    problems = []

    async def one(domain):
        own_ns = (await _all(job, [domain], "NS"))[domain]
        own_ips = (await _all(job, [domain], "A"))[domain]
        if not own_ns or own_ips is None:
            problems.append(f"no DNS answer for {domain}")
            return
        known = _known_lookalikes(job, domain)
        names = [n for n in dict.fromkeys([*known, *variants(domain)]) if not allowed.in_target(n)]
        names = [n for n in names if not allowed.blacklisted(n)]
        # Some registries answer for every name. A name nobody registers shows which.
        nobody = "x" + hashlib.sha256(domain.encode()).hexdigest()[:20]
        control = {n: f"{nobody}.{_split(n)[1]}" for n in names}
        answers = await _all(job, [*dict.fromkeys(control.values()), *names], "NS")
        taken = [n for n in names if answers[n] and answers[control[n]] == []]
        ips, mx = await _all(job, taken, "A"), await _all(job, taken, "MX")
        proven = [n for n in taken if ips[n] is not None and mx[n] is not None]
        for name in proven:
            if not _same_owner(own_ns, own_ips, answers[name], ips[name]):
                _report_lookalike(job, domain, name, answers[name], mx[name])

        silent = {n for n in names if answers[n] is None or answers[n] and answers[control[n]] is None}
        silent |= set(taken) - set(proven)
        # Behind a registry that answers for every name, nobody can tell if a known one is gone.
        matter = names if job.known is None else [n for n in known if n in names]
        lost = [n for n in matter if n in silent or n in known and answers[control[n]]]
        if lost:
            problems.append(f"no clear DNS answer for {_list(sorted(lost))}")
        elif len(silent) > MAX_SILENT * len(names):
            problems.append(f"{len(silent)} of {len(names)} lookups for {domain} had no answer")

    await asyncio.gather(*map(one, ours))
    return "; ".join(problems[:3]) or None


def _known_lookalikes(job, domain):
    """Names from earlier findings that are not settled yet. They are looked up again, whatever `variants` says."""
    found = [
        f["name"].removeprefix(LOOKALIKE).lower()
        for f in job.known or ()
        if f["module"] == "lookalike" and f["host"].lower() == domain and f.get("status") != "fixed"
    ]
    return sorted({name for name in found if _split(name)})


async def _all(job, names, kind):
    """{name: records, or None without an answer}. Silent names are asked a second time."""
    answers = dict.fromkeys(names)

    async def one(name):
        try:
            answers[name] = await job.lookup(name, kind)
        except NoAnswer:
            pass

    for _ in range(2):
        for batch in itertools.batched([n for n in names if answers[n] is None], DNS_AT_ONCE):
            job.ask()
            await asyncio.gather(*map(one, batch))
    return answers


def _report_lookalike(job, domain, name, servers, mx):
    mail = any(r.split()[-1].strip(".") for r in mx if r.split())
    label = name.split(".")[0]
    shown = f" It is displayed as {_unicode(name)}." if label.startswith("xn--") else ""
    text = (
        f"{name} is registered and can be mistaken for {domain}.{shown}"
        f" It {'has a mail server, so it can be used for phishing' if mail else 'has no mail server'}."
        f" Nameservers: {_short(', '.join(sorted(servers)))}"
    )
    # The host is our own domain, so that nothing treats the lookalike as an asset to scan.
    job.add(
        "lookalike", f"{LOOKALIKE}{name}", "MEDIUM" if mail else "LOW", "MEDIUM", domain, text,
        f"found {name} registered in public DNS",
    )  # fmt: skip


def _unicode(name):
    import idna

    try:
        return idna.decode(name)
    except idna.IDNAError:
        return name


# Certificates


def places(scope, snapshot):
    """{(host, port): address to connect to, or ""} for the TLS services the scan saw, inside the scope only."""
    allowed = _bbot_target(scope)
    seen = [(s["host"], s["port"]) for s in snapshot.sites.values() if s["url"].startswith("https://")]
    seen += [(p["host"], p["port"]) for p in snapshot.ports.values() if p["port"] == 443]
    found = {}
    for host, port in sorted({(h, int(p)) for h, p in seen if h and p}):
        ips = snapshot.hosts.get(host, {}).get("ips", [])
        if allowed.in_scope(host) and not any(allowed.blacklisted(ip) for ip in ips):
            # Use the address the scan resolved: a new lookup could point outside the scope, or into our own network.
            fallback = host if _is_ip(host) else ""
            found[host, port] = next(iter(sorted(ips, key=lambda ip: ":" in ip)), fallback)
    return found


def _names(cert):
    from cryptography import x509

    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return names.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def _covers(pattern, host):
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    return pattern == host or (pattern.startswith("*.") and "." in host and pattern[2:] == host.split(".", 1)[1])


def describe_certificate(der):
    """{org, domains}: whom it was issued to and the domains on it, as a hint at what else is ours. Or None."""
    from cryptography import x509

    from ..recon.family import registered

    try:
        cert = x509.load_der_x509_certificate(der)
        org = [str(a.value) for a in cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)]
        if cert.issuer == cert.subject:
            return None  # anyone can sign that
        domains = sorted({d for name in _names(cert) if (d := registered(name))})
    except ValueError:
        return None
    return {"org": org[0][:200] if org else "", "domains": domains[:50]}


def certificate_facts(der):
    """What the certificate says, good or bad, or None. Nobody can ask an old one again, so every scan keeps this."""
    from cryptography import x509

    def name(who):
        found = [str(a.value) for kind in (x509.NameOID.COMMON_NAME, x509.NameOID.ORGANIZATION_NAME)
                 for a in who.get_attributes_for_oid(kind)]
        return _short(found[0] if found else who.rfc4514_string(), model.MAX_WHO)

    try:
        cert = x509.load_der_x509_certificate(der)
        names = sorted({_short(n.lower(), model.MAX_HOST) for n in _names(cert)})
        found = {
            "issuer": name(cert.issuer), "subject": name(cert.subject), "names": names[:MAX_NAMES],
            "not_before": model.moment(cert.not_valid_before_utc),
            "not_after": model.moment(cert.not_valid_after_utc),
            "self_signed": cert.issuer == cert.subject, "sha256": hashlib.sha256(der).hexdigest(),
        }  # fmt: skip
    except ValueError:
        return None
    return found | ({"more_names": len(names) - MAX_NAMES} if len(names) > MAX_NAMES else {})


def judge_certificate(der, host, now):
    """[(name, severity, description)] for the certificate that `host` presents.

    Each problem is judged on its own. Leaving one out would make it look fixed.
    """
    from cryptography import x509

    try:
        cert = x509.load_der_x509_certificate(der)
        issuer, subject = _short(cert.issuer.rfc4514_string()), cert.subject
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        names = _names(cert)
    except ValueError as e:
        raise NoCertificate(host) from e  # malformed
    found = []
    if cert.issuer == subject:
        text = f"The certificate is signed by itself ({issuer}), so browsers warn every visitor."
        found.append(("Self-signed certificate", "LOW", text))
    # Short-lived certificates renew late by design, so the warning time shrinks with the lifetime.
    warning = min(dt.timedelta(days=EXPIRY_DAYS), (end - start) / 4)
    if now > end:
        found.append((EXPIRY, "MEDIUM", f"The certificate expired on {end:%Y-%m-%d}. Issuer: {issuer}"))
    elif end - now < warning:
        text = f"The certificate expires on {end:%Y-%m-%d}. Issuer: {issuer}"
        found.append((EXPIRY, "LOW", text))
    # An address says nothing about which name the server expects.
    if not _is_ip(host) and not any(_covers(name, host) for name in names):
        shown = _short(", ".join(names)) or "no name at all"
        found.append(("Certificate name mismatch", "LOW", f"The certificate does not cover {host}. It covers {shown}."))
    return found


async def _certificate(job):
    wanted = places(job.scope, job.snapshot)
    chosen = list(wanted.items())[:MAX_PLACES]
    job.silent.update(f"{host}:{port}" for host, port in list(wanted)[MAX_PLACES:])
    slots = asyncio.Semaphore(TLS_AT_ONCE)
    rate = getattr(getattr(job.scope, "limits", None), "max_rate", None)
    asked, mute = 0, 0

    async def one(number, host, port, address):
        nonlocal asked, mute
        await asyncio.sleep(number / rate if rate else 0)
        async with slots:
            job.ask()
            if not address:
                job.silent.add(f"{host}:{port}")
                return
            asked += 1
            try:
                der = await job.connect(address, port, host)
                problems = judge_certificate(der, host, job.now)
            except NoAnswer as e:
                mute += not isinstance(e, NoCertificate)
                job.silent.add(f"{host}:{port}")
                return
        if about := describe_certificate(der):
            job.certificates.append({"host": host, **about})
        if facts := certificate_facts(der):
            job.tls.append({"host": host, "port": port, **facts})
        for name, severity, text in problems:
            job.add(
                "certificate", name, severity, "CONFIRMED", host, text,
                f"read the certificate on {host}:{port}", port,
            )  # fmt: skip

    await asyncio.gather(*(one(i, *place, address) for i, (place, address) in enumerate(chosen)))
    return f"{mute} of {asked} places gave no answer" if asked >= MIN_ASKED and mute > asked / 2 else None


# Running


CHECKS = {"email": _email, "lookalike": _lookalike, "certificate": _certificate}


class _Job:
    def __init__(self, scope, snapshot, lookup, connect, now, known, may_continue):
        self.scope, self.snapshot, self.now, self.known = scope, snapshot, now, known
        self._lookup, self.connect = lookup, connect
        self._excluded = _bbot_target(scope) if scope.excluded else None
        self.findings, self.silent, self.certificates, self.tls = [], set(), [], []
        self._may_continue = may_continue
        self.stopped = asyncio.get_running_loop().create_future()  # the reason, once there is one

    async def lookup(self, name, kind):
        if self._excluded and self._excluded.blacklisted(name):
            raise NoAnswer(name)
        return await self._lookup(name, kind)

    def ask(self):
        """Raise Stopped unless the scan may go on. Asked before every connection and batch of lookups."""
        if not self.stopped.done():
            reason = self._may_continue() if self._may_continue else None
            if not reason:
                return
            self.stopped.set_result(str(reason))
        raise Stopped(self.stopped.result())

    def add(self, module, name, severity, confidence, host, text, how, port=None):
        known = self.snapshot.ports.get(f"{host}:{port}") or self.snapshot.hosts.get(host) or {}
        step = {"type": "FINDING", "value": name, "module": module, "text": f"The {module} check {how}"}
        self.findings.append(
            finding(
                name, module=module, severity=severity, confidence=confidence, host=host, port=port,
                description=text, path=[*known.get("path", []), step],
            )  # fmt: skip
        )


def run(scope, snapshot, active, *, known=None, may_continue=None, lookup=None, connect=None, now=None):
    """{"findings": [...], "failed": {check: reason}, "ran": [checks], "silent": ["host:port"],
    "certificates": [{host, org, domains}], "tls": [{host, port, and the facts of its certificate}]}.
    Never raises, always ends.

    `failed` is for a check that broke, was stopped or learned too little. `silent` lists the
    places without a readable certificate; it says nothing about the other places.
    `known` holds the findings already on record for this target. Silence about one of those fails
    the lookalike check. Without `known`, silence about any name does.
    `may_continue()` returns None, or the reason to stop at once.
    `lookup(name, type)` returns the records as text and `connect(address, port, name)` the
    certificate as DER. Both are coroutines and raise NoAnswer when nothing can be said.
    """
    names = ["email"]
    if getattr(scope, "kind", "owned") != "supplier":
        names += ["lookalike", "certificate"] if active else ["lookalike"]
    now = now or dt.datetime.now(dt.timezone.utc)
    known = None if known is None else list(known)
    return asyncio.run(_run(names, scope, snapshot, lookup, connect or _connect, now, known, may_continue))


async def _run(names, scope, snapshot, lookup, *options):
    job = _Job(scope, snapshot, lookup or _resolver(), *options)
    tasks = {name: asyncio.ensure_future(_guard(CHECKS[name], job)) for name in names}
    while not job.stopped.done() and (busy := [t for t in tasks.values() if not t.done()]):
        await asyncio.wait([*busy, job.stopped], return_when=asyncio.FIRST_COMPLETED)
    reasons = {name: task.result() if task.done() else job.stopped.result() for name, task in tasks.items()}
    for task in tasks.values():
        task.cancel()
    await asyncio.gather(*tasks.values(), return_exceptions=True)
    findings = sorted(job.findings, key=lambda f: (f["module"], f["place"], f["name"]))
    failed = {name: why for name, why in reasons.items() if why}
    return {
        "findings": findings, "failed": failed, "ran": names, "silent": sorted(job.silent),
        "certificates": sorted(job.certificates, key=lambda c: c["host"]),
        "tls": sorted(job.tls, key=lambda c: (c["host"], c["port"])),
    }  # fmt: skip


async def _guard(check, job):
    try:
        return await asyncio.wait_for(check(job), CHECK_SECONDS)
    except Stopped as e:
        return str(e)
    except TimeoutError:
        return f"stopped after {CHECK_SECONDS} seconds"
    except Exception as e:  # a finished scan must not be lost because an extra check broke
        return f"stopped by an error: {type(e).__name__}"


def _resolver():
    """`lookup` on top of blastdns, the DNS client that BBOT itself uses."""
    import blastdns

    slots = asyncio.Semaphore(DNS_AT_ONCE)
    client = None
    try:
        options = blastdns.ClientConfig(request_timeout_ms=4000, max_retries=2, max_inflight_per_resolver=DNS_AT_ONCE)
        client = blastdns.Client(blastdns.get_system_resolvers(), options)
    except blastdns.BlastDNSError:
        pass  # no usable resolver: every lookup fails, and the checks say so

    async def lookup(name, kind):
        if client is None:
            raise NoAnswer(name)
        async with slots:
            try:
                response = (await client.resolve_full(name, kind)).response
            except blastdns.BlastDNSError as e:
                raise NoAnswer(name) from e
        if response.header.response_code not in ("NoError", "NXDomain"):  # SERVFAIL is not "no record"
            raise NoAnswer(name)
        texts = [a.to_text() for a in response.answers if kind in a.rdata]
        return texts if kind == "TXT" else [t.lower().rstrip(".") if kind == "NS" else t for t in texts]

    return lookup


async def _connect(address, port, name):
    """The certificate in DER form."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # The point is to read bad certificates too. Nothing is sent over this connection.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    try:
        async with asyncio.timeout(TLS_SECONDS):
            _, writer = await asyncio.open_connection(address, port, ssl=context, server_hostname=name)
    except ssl.SSLError as e:  # not TLS, or it refused before showing a certificate
        raise NoCertificate(name) from e
    except (OSError, TimeoutError) as e:
        raise NoAnswer(name) from e
    der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    writer.transport.abort()
    if not der:
        raise NoCertificate(name)
    return der


# Text


def _is_ip(host):
    try:
        return bool(ipaddress.ip_address(host))
    except ValueError:
        return False


def _short(text, limit=200):
    text = "".join(c if c.isprintable() else " " for c in text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _list(names):
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
