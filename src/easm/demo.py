"""Fictional companies to try the platform with, without scanning anyone.

`recon/demo_story.yml` says what was there in which scan. This module turns it into scan folders in BBOT's own
format and stores them like any other run, so the normal pipeline reads them.
"""
import datetime as dt
import hashlib
import json
import re
import shutil
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from psycopg.errors import InsufficientPrivilege
from psycopg.types.json import Jsonb

from . import runs, targets
from .inventory import audit
from .recon import KitError, assets, bundled, cloud, health, model, owners, ranges, register, rules, scope, tickets

STORY = Path(__file__).with_name("recon") / "demo_story.yml"
SHOTS = STORY.with_name("demo_shots")
PERSON = "Demo Person"  # who decided everything in the story
BROKE = "Setting error state: Setting error state due to "  # BBOT says it twice
UTC = dt.timezone.utc
SOURCES = {"crt": "crt.sh", "certspotter": "Certspotter", "otx": "OTX", "rapiddns": "RapidDNS", "anubisdb": "AnubisDB"}


def _digest(text, size=40):
    return hashlib.sha256(text.encode()).hexdigest()[:size]


def _between(spec, number):
    """Is scan `number` in "1-3,6-"? Nothing means every scan."""
    for part in str(spec or "1-").split(","):
        first, dash, last = part.strip().partition("-")
        if int(first) <= number <= (int(last) if last else 10**6 if dash else int(first)):
            return True
    return False


def _parts(url):
    parts = urlsplit(url)
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


class Scan:
    """One scan folder. Events are kept in the order BBOT would have found them."""

    def __init__(self, company, number, name, started, profile):
        self.company, self.number, self.name = company, number, name
        self.started, self.clock = started, started.timestamp()
        self.profile = profile
        self.modules = sorted({*company["modules"][profile], *company["no_key"]})
        self.scan_id = "SCAN:" + _digest(name)
        self.root = {"uuid": self._uuid("SCAN", name), "id": self.scan_id, "discovery_path": [], "parent_chain": []}
        self.events, self.hosts, self.ports, self.sites = [], {}, {}, {}

    def _uuid(self, kind, key):
        return f"{kind}:{uuid.uuid5(uuid.NAMESPACE_URL, f'{self.name}/{kind}/{key}')}"

    def add(self, kind, value, parent, module, text, *, host="", port=None, tags=(), ips=(), write=True):
        """One event. `value` is a string or a dict, as in BBOT."""
        key = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        self.clock += 0.3 + int(_digest(kind + key, 4), 16) / 65536
        event = {
            "type": kind,
            "id": f"{kind}:{_digest(key)}",
            "uuid": self._uuid(kind, f"{key}/{parent['uuid']}"),
            "scope_description": "in-scope",
            "netloc": f"{host}:{port}" if port else host,
            "data" if isinstance(value, str) else "data_json": value,
            "host": host,
            "resolved_hosts": list(ips),
            "dns_children": {"A" if "a-record" in tags else "CNAME": list(ips)} if kind == "DNS_NAME" and ips else {},
            "scope_distance": 0,
            "scan": self.scan_id,
            "timestamp": round(self.clock, 6),
            "parent": parent["id"],
            "parent_uuid": parent["uuid"],
            "tags": sorted({"in-scope", *tags}),
            "module": module,
            "module_sequence": module,
            "discovery_context": text,
            "discovery_path": [*parent["discovery_path"], text],
        }
        event["parent_chain"] = [*parent["parent_chain"], event["uuid"]]
        if port:
            event |= {"port": port, "web_spider_distance": 0}
        if write:  # BBOT leaves raw responses and unvisited URLs out of output.json
            self.events.append(event)
        return event

    def host(self, name):
        """The DNS_NAME event of a host, added with everything that led to it. None if not in this scan."""
        if name in self.hosts:
            return self.hosts[name]
        about = self.company["hosts"].get(name)
        if about is None:
            raise ValueError(f"demo story: unknown host {name}")
        if not _between(about.get("scans"), self.number):
            return None
        via = about.get("via")
        kind = next((k for k in ("ip", "alias") if about.get(k)), None)
        ips = [about[kind]] if kind else []
        tags = ["subdomain" if via else "domain", {"ip": "a-record", "alias": "cname-record"}.get(kind, "unresolved")]
        parent, module, text = self._source(name, about, via)
        if parent is None:
            return None
        event = self.add("DNS_NAME", name, parent, module, text, host=name, ips=ips, tags=tags)
        self.hosts[name] = event
        return event

    def _source(self, name, about, via):
        found = f"found DNS_NAME: {name}"
        if not via:
            return self.root, "SEED", f"Scan {self.name} seeded with DNS_NAME: {name}"
        where = about["from"]
        if via in ("link", "robots"):
            page = self.site(where)
            return (None, "", "") if page is None else self._from_page(name, page, via)
        parent = self.host(where)
        if parent is None:
            return None, "", ""
        if via == "sslcert":
            text = f"sslcert parsed TLS certificate at {where}:443 and {found}"
            return self.port(where, 443), "sslcert", text
        if via in ("CNAME", "MX", "NS", "SRV", "TXT"):
            return parent, via, f"{via} record for {where} contains DNS_NAME: {name}"
        if via == "wayback":
            url = f"https://{name}/"
            text = f'wayback queried archive.org for "{where}" and found URL_UNVERIFIED: {url}'
            seen = self.add("URL_UNVERIFIED", {"url": url}, parent, "wayback", text, host=name, port=443, write=False)
            return seen, "host", f"URL_UNVERIFIED has host DNS_NAME: {name}"
        if via == "shodan_idb":
            asked = f"{where} ({self.company['hosts'][where]['ip']})"
            return parent, via, f'shodan_idb queried Shodan\'s InternetDB API for "{asked}" and {found}'
        return parent, via, f'{via} searched {SOURCES.get(via, via)} for "{where}" and {found}'

    def _from_page(self, name, page, via):
        url, source = f"https://{name}/", page["data_json"]["url"]
        if via == "robots":
            text = f"robots found robots.txt at {source}robots.txt and extracted URL_UNVERIFIED: {url}"
            seen = self.add("URL_UNVERIFIED", {"url": url}, page, "robots", text, host=name, port=443, write=False)
            return seen, "host", f"URL_UNVERIFIED has host DNS_NAME: {name}"
        text = (
            f"Excavate's HostnameExtractor emitted DNS_NAME {name}, because HTTP response (body) "
            "matches DNS hostname pattern derived from target(s)"
        )
        return self.response(page), "excavate", text

    def response(self, page):
        size = 4000 + int(_digest(page["id"], 4), 16)
        text = f"HTTP_RESPONSE was {size / 1000:.1f}KB with text/html content type"
        value = {"url": page["data_json"]["url"]}
        return self.add("HTTP_RESPONSE", value, page, "http", text, host=page["host"], port=page["port"], write=False)

    def port(self, name, number):
        key = f"{name}:{number}"
        if key not in self.ports:
            parent = self.host(name)
            if parent is None:
                return None
            module, text = "speculate", f"speculated OPEN_TCP_PORT: {key}"
            if number not in (80, 443):
                module = "portscan" if "portscan" in self.modules else "shodan_idb"
                text = f"{module} executed a SYN scan against {name} and found: OPEN_TCP_PORT: {key}"
            if module == "shodan_idb" or self.profile == "passive":
                module, ips = "shodan_idb", ", ".join(parent["resolved_hosts"])
                asked = f"{name} ({ips})"
                text = f'shodan_idb queried Shodan\'s InternetDB API for "{asked}" and found OPEN_TCP_PORT: {key}'
            ips = parent["resolved_hosts"]
            self.ports[key] = self.add("OPEN_TCP_PORT", key, parent, module, text, host=name, port=number, ips=ips)
        return self.ports[key]

    def site(self, url):
        """The URL event of a site, with its screenshot and technologies."""
        if url in self.sites:
            return self.sites[url]
        about = self.company["sites"].get(url)
        if about is None:
            raise ValueError(f"demo story: unknown site {url}")
        for change in about.get("changes", []):
            if _between(change["scans"], self.number):
                about = {**about, **change}
        if not _between(about.get("scans"), self.number):
            return None
        host, port = _parts(url)
        parent = self.port(host, port)
        if parent is None:
            return None
        status, title = about.get("status", 200), about.get("title", "")
        body = _digest(f"{title}/{about.get('shot')}/{about.get('body')}/{url}", 64)
        mmh3 = int(body[:8], 16) - 2**31
        page = self.add(
            "URL",
            {"url": url, "http_title": title, "hash": {"body_mmh3": mmh3, "body_sha256": body}},
            parent,
            "http",
            f"http visited {host}:{port} and got status code {status} at {url}",
            host=host,
            port=port,
            tags=["dir", f"status-{status}"],
            ips=parent["resolved_hosts"],
        )
        self.sites[url] = page
        self._picture(url, page, about.get("shot"))
        for tech in about.get("tech", []):
            text = f"gowitness visited {url} and found TECHNOLOGY: {tech}"
            value = {"host": host, "technology": tech.lower(), "url": url}
            self.add("TECHNOLOGY", value, page, "gowitness", text, host=host, port=port)
        return page

    def _picture(self, url, page, shot):
        if not shot:
            return
        name = re.sub(r"[^A-Za-z0-9.]", "-", f"{url.split('/')[0]}//{page['netloc']}/")
        file = f"gowitness/screenshots/{name}.jpeg"
        text = f"gowitness visited {url} and saved WEBSCREENSHOT to {file}"
        value = {"path": file, "url": url}
        where = {"host": page["host"], "port": page["port"]}
        event = self.add("WEBSCREENSHOT", value, page, "gowitness", text, tags=["file"], **where)
        event["_shot"] = SHOTS / f"{shot}.jpg"

    def issue(self, about, gone=False):
        """A FINDING event, unless the module that finds it did not run or its place is not in this scan.

        With `gone` only the way to its place is added: the module looked and found nothing.
        """
        if about["module"] not in self.modules or not _between(about.get("scans"), self.number):
            return
        url, name, port = about.get("url", ""), about.get("host"), about.get("port")
        if url:
            name, port = _parts(url)
            home = next((s for s in self.company["sites"] if model.origin(s) == model.origin(url)), None)
            parent = self.site(home) if home else self.host(name)
        else:
            parent = self.port(name, port) if port else self.host(name)
        if parent is None or gone:
            return
        data = {"host": name, "severity": about["severity"], "name": about["name"]}
        data |= {"description": self._fill(about["description"]), "confidence": about.get("confidence", "HIGH")}
        data |= {"url": url} if url else {"port": port} if port else {}
        data |= {"cves": about["cves"]} if about.get("cves") else {}
        if about["module"] in ("trufflehog", "retirejs", "excavate", "js_unpacker"):
            parent = self.response(parent)
        text = self._fill(about.get("text") or f"{about['module']} detected FINDING: {about['name']}")
        tags = [f"severity-{about['severity'].lower()}", f"confidence-{data['confidence'].lower()}"]
        self.add("FINDING", data, parent, about["module"], text, host=name, port=port, tags=tags)

    def check(self, about):
        """A finding of the kit's own checks (kit.json), or None."""
        if not _between(about.get("scans"), self.number):
            return None
        keys = ("module", "severity", "confidence", "host", "port", "url")
        known = {"confidence": "CONFIRMED", **{key: about[key] for key in keys if key in about}}
        host = self.hosts.get(about.get("from") or about.get("host"))
        path = model._path(host, {e["uuid"]: e for e in self.events}, {}) if host else []
        text = self._fill(about.get("text") or about["name"])
        path.append({"type": "FINDING", "value": about["name"], "module": about["module"], "text": text})
        return model.finding(about["name"], description=self._fill(about["description"]), path=path, **known)

    def _fill(self, text):
        """{day+9} becomes the date nine days after the newest scan."""
        newest = self.company["newest"]
        return re.sub(r"\{day([+-]\d+)\}", lambda m: f"{newest + dt.timedelta(days=int(m[1])):%Y-%m-%d}", text)

    def run(self):
        for name in self.company["hosts"]:
            event = self.host(name)
            for number in self.company["hosts"][name].get("ports", []) if event else []:
                self.port(name, number)
        if self.profile != "passive":
            for url in self.company["sites"]:
                self.site(url)
        for about in self.company.get("issues", []):
            self.issue(about)

    def write(self, root):
        folder = root / self.name
        folder.mkdir(parents=True)
        self.clock += 41
        events = [self._status("RUNNING"), *self.events, self._status("FINISHED")]
        for event in events:
            shot = event.pop("_shot", None)
            if shot:
                file = folder / event["data_json"]["path"]
                file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(shot, file)
        (folder / "output.json").write_text("".join(json.dumps(e) + "\n" for e in events))
        failed = {
            name: reason
            for entry in self.company.get("failed", [])
            if _between(entry["scans"], self.number)
            for name, reason in entry["modules"].items()
        }
        self._log(folder, failed)
        found = [self.check(about) for about in self.company.get("checks", [])]
        checks = self.company["checks_run"][self.profile]
        own = rules.compile(rules.common())
        extra = {"modules": sorted({*self.modules, *checks, *own}), "failed": {}, "rules": rules.versions(own)}
        extra["findings"] = [f for f in found if f] + rules.findings(own, model.read(self.name, events))
        if "certificate" in checks:
            extra["certificates"] = self.company.get("certificates", [])
            extra["tls"], extra["silent"] = self.certificates()
        (folder / runs.KIT).write_text(json.dumps(extra, indent=2) + "\n")
        return folder

    def certificates(self):
        """(facts of the certificates, places that did not answer), as the certificate check writes them."""
        seen = {_parts(url) for url in self.sites if url.startswith("https:")}
        seen |= {(event["host"], event["port"]) for event in self.ports.values() if event["port"] == 443}
        silent = {place for place in seen if place[0] in self.company["silent"]}
        return [self.certificate(*place) for place in sorted(seen - silent)], sorted(f"{h}:{p}" for h, p in silent)

    def certificate(self, host, port):
        about = next((row for row in self.company["tls"] if host in row["hosts"]), {})
        # What sslcert read on it is on it.
        read = [name for name, h in self.company["hosts"].items() if h.get("via") == "sslcert" and h["from"] == host]
        names = about.get("names") or [host, *read]
        before, after = about.get("days", (10, 80))
        start = self.company["newest"].replace(hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=before)
        life = dt.timedelta(days=before + after)
        while start > self.started:  # an earlier scan saw the one before. They are renewed after two thirds of their time
            start -= life * 2 / 3
        own = about.get("self_signed", False)
        return {
            "host": host, "port": port, "issuer": names[0] if own else "Example Trust CA 3", "subject": names[0],
            "names": sorted(names), "not_before": f"{start:%Y-%m-%dT%H:%M:%SZ}",
            "not_after": f"{start + life:%Y-%m-%dT%H:%M:%SZ}", "self_signed": own,
            "sha256": _digest(f"{names}{start}", 64),
        }  # fmt: skip

    def _status(self, status):
        started, took = self.started.timestamp(), round(self.clock - self.started.timestamp(), 3)
        done = status == "FINISHED"
        data = {
            "id": self.scan_id,
            "name": self.name,
            "target": {"target": self.company["targets"], "blacklist": [], "strict_scope": False},
            "preset": {"description": self.name, "modules": self.modules, "scan_name": self.name},
            "started_at": started,
            "status": status,
            "status_code": 6 if done else 3,
        }
        if done:
            data |= {"finished_at": self.clock, "duration_seconds": took, "duration": f"{took:.0f} seconds"}
        text = f"Scan {self.name} " + (f"completed in {took:.0f} seconds" if done else f"started at {self.started}")
        own = {"parent": self.scan_id, "parent_uuid": self.root["uuid"], "tags": [], "module": "SEED"}
        event = {"type": "SCAN", **self.root, "scope_description": "in-scope", "data_json": data, "scope_distance": 0}
        event |= {"scan": self.scan_id, "timestamp": self.clock if done else started, "module_sequence": "SEED"}
        return event | own | {"discovery_context": text}

    def _log(self, folder, failed):
        """scan.log and error.log lines as BBOT writes them for sources without a key and sources that broke."""

        def line(seconds, level, logger, place, message):
            at = self.started + dt.timedelta(seconds=seconds)
            return f"{at:%Y-%m-%d %H:%M:%S},{at.microsecond // 1000:03d} [{level}] {logger} {place} {message}\n"

        lines = [line(1, "INFO", "bbot.scanner", "scanner.py:300", f"Starting scan {self.name}")]
        for module in self.company.get("no_key", []):
            message = f"Setup soft-failed for {module}: No API key set"
            lines.append(line(2, "INFO", "bbot.scanner", "scanner.py:661", message))
        errors = [
            line(60, "ERROR", f"bbot.modules.{module}", "base.py:1165", BROKE + reason)
            for module, reason in failed.items()
        ]
        if failed:
            message = f"{self.name}: Modules errored: {len(failed)} ({', '.join(failed)})"
            lines += [*errors, line(75, "VERBOSE", "bbot.scanner", "scanner.py:867", message)]
        took = self.clock - self.started.timestamp()
        message = f"Scan {self.name} completed in {took:.0f} seconds with status FINISHED"
        lines.append(line(took, "SUCCESS", "bbot.scanner", "scanner.py:500", message))
        (folder / "scan.log").write_text("".join(lines))
        (folder / "error.log").write_text("".join(errors))


def _expand(company, modules):
    """Turn the short names of the story into full ones."""
    domain = company["targets"][0]

    def full(name):
        return name if name.endswith(".example") else f"{name}.{domain}"

    def link(url):
        scheme, slashes, rest = url.partition("://")
        host, slash, path = rest.partition("/")
        name, colon, port = host.partition(":")
        return f"{scheme}{slashes}{full(name)}{colon}{port}/{path}"

    def tidy(item):
        item = dict(item)
        for key in ("host", "from"):
            if key in item:
                item[key] = link(item[key]) if "://" in item[key] else full(item[key])
        if "url" in item:
            item["url"] = link(item["url"])
        return item

    company["hosts"] = {full(name): tidy(about or {}) for name, about in company["hosts"].items()}
    company["sites"] = {link(url): about for url, about in (company.get("sites") or {}).items()}
    company["silent"] = [full(name) for name in company.get("silent") or ()]
    company["tls"] = [
        {**row, **{key: [full(name) for name in row[key]] for key in ("hosts", "names") if key in row}}
        for row in company.get("tls") or ()
    ]
    for key in ("issues", "checks", "decisions"):
        company[key] = [tidy(item) for item in company.get(key) or []]
    company |= {key: modules[key] for key in ("modules", "checks_run", "no_key")}
    return company


# What people did


def _host(about):
    return _parts(about["url"])[0] if about.get("url") else about.get("host")


def _seen(folder):
    """The run as a replay will see it."""
    kit = json.loads((folder / runs.KIT).read_text())
    snap = model.read(folder.name, model.events((folder / runs.EVENTS).read_text().split("\n")), extra=kit)
    logs = {path.name: path.read_text() for path in folder.glob("*.log")}
    return register.Run(snap, health.report(logs, kit["failed"], modules=snap.modules), True)


def _live(company, now, root):
    """Let the weeks pass: scan, decide, scan again. Returns ([(folder, manifest)], [Run], [decision], [check])."""
    target, folders, seen, decided, checks = company["name"], [], [], [], []
    times = [now - dt.timedelta(days=run["ago"], hours=3, minutes=7 * i) for i, run in enumerate(company["scans"])]
    company["newest"] = times[-1]
    for number, (run, at) in enumerate(zip(company["scans"], times), 1):
        scan = Scan(company, number, f"{target}.{run['profile']}.{at:%Y%m%d-%H%M%S}", at, run["profile"])
        scan.run()
        folders.append((scan.write(root), {}))
        seen.append(_seen(folders[-1][0]))
        known = {(f["host"], f["name"]): f["id"] for run in seen for f in run.snapshot.findings}
        for decision in company["decisions"]:
            if decision["after"] != number:
                continue
            when = at + dt.timedelta(days=decision["days"], hours=2)
            row = {"issue_id": known[decision["host"], decision["name"]], "at": f"{when:%Y-%m-%dT%H:%M:%SZ}"}
            if "action" in decision:
                fields = {key: decision[key] for key in ("owner", "reason", "text") if key in decision}
                if "days_valid" in decision:
                    fields["until"] = (when + dt.timedelta(days=decision["days_valid"])).date().isoformat()
                fields = register.check_action(decision["action"], fields, when.date())
                row |= {"id": len(decided), "action": decision["action"], "fields": fields, "actor": PERSON}
                decided.append(row)
                continue
            about = next(a for a in company["issues"] if a["name"] == decision["name"] and _host(a) == decision["host"])
            started = when - dt.timedelta(minutes=2)
            proof = Scan(company, number, f"{target}.{runs.VERIFY}full.{started:%Y%m%d-%H%M%S}", started, "full")
            proof.issue(about, gone=decision["check"] == "gone")
            row |= {"result": decision["check"], "detail": decision["detail"]}
            folders.append((proof.write(root), row))
            checks.append({**row, "scan": proof.name})
    return folders, seen, decided, checks


def _permission(company, today):
    about = company["scope"]
    allowed = dict(about["authorization"])
    allowed["expires"] = (today + dt.timedelta(days=allowed.pop("days"))).isoformat()
    body = {key: value for key, value in about.items() if key not in ("description", "kind")}
    return body | {"targets": company["targets"], "authorization": allowed}


def _family(company, now):
    """What a look at the public list of companies would have brought."""
    rows, below = {row["id"]: row for row in company["family"]}, {}
    for row in company["family"]:
        below.setdefault(row.get("owner"), []).append(row)
    found = []

    def visit(row, depth):
        domain = _parts(row["site"])[0].removeprefix("www.") if row.get("site") else ""
        found.append({
            "id": f"Q{row['id']}", "name": row["name"],
            "parent": f"Q{row['owner']}" if row.get("owner") in rows else "",
            "depth": depth, "since": row.get("since", ""), "until": row.get("until", ""),
            "dissolved": row.get("dissolved", ""),
            "domains": [{"domain": domain, "own": True, "shared": False}] if domain else [],
        })  # fmt: skip
        for child in sorted(below.get(row["id"], ()), key=lambda r: (bool(r.get("until")), r["name"].casefold())):
            visit(child, depth + 1)

    visit(company["family"][0], 0)
    return {"id": found[0]["id"], "name": found[0]["name"], "at": f"{now:%Y-%m-%dT%H:%M:%SZ}", "companies": found}


def _cloud(company, now, known):
    """What the company's cloud command would have printed."""
    about = company["cloud"]
    listed = [h for name, h in company["hosts"].items() if name.split(".")[0] not in about["unknown"]]
    ips = {h["ip"] for h in listed if h.get("ip")}
    ips = sorted(ip for ip in ips if ip.startswith("192.0.2.")) + about["unseen"]
    addresses = [{"PublicIp": ip, "AllocationId": f"eipalloc-{_digest(ip, 8)}",
                  "NetworkInterfaceOwnerId": about["account"],
                  "NetworkBorderGroup": about["region"]} for ip in ips]  # fmt: skip
    records = [{"Name": f"{name}.", "Type": kind, "ResourceRecords": [{"Value": value}]}
               for name, kind, value in about["records"]]
    text = json.dumps({"Addresses": addresses}) + json.dumps({"ResourceRecordSets": records})
    return cloud.add({}, text, now, known)[0]


def _records(company, now, known, issues):
    """{kind: record} of everything people entered about the company."""
    found, allowed = {}, scope.parse(company["name"], _permission(company, now.date()))
    if company.get("family"):
        found["family"] = _family(company, now)
    if company.get("cloud"):
        found["cloud"] = _cloud(company, now, known)
    for row in company.get("tracked", []):
        found["assets"] = assets.mark(found.get("assets", {}), allowed, row["hosts"], mine=row.get("mine"),
                                      tags=row.get("tags", []), today=now)  # fmt: skip
    for what, owner in (company.get("owners") or {}).items():
        found["owners"] = owners.save(found.get("owners", {}), what, owner)
    for row in company.get("tickets", []):  # opened before the last scan
        issue = next(i for i in issues if i["host"].startswith(f"{row['host']}.") and i["module"] == row["module"])
        shown = {**issue, "status": row.get("told", issue["status"])}
        found["tickets"] = tickets.open_ticket(found.get("tickets", {}), tickets.DEMO, shown, None)
    return found


def _companies():
    story = bundled.read(STORY)
    return [_expand(company, story) for company in story["companies"]]


def lists(now=None):
    """{"intel", "ranges"}: the public lists of the story, in the form of the table public_lists.

    Demo targets are judged by these, and no other target ever is: their addresses belong to nobody.
    """
    story, at = bundled.read(STORY), f"{(now or dt.datetime.now(UTC)).astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"
    exploited = {
        cve: {"cve": cve, "vendor": vendor, "product": product, "name": name, "ransomware": known == "Known",
              "added": str(added)}
        for cve, vendor, product, name, added, known in story["intel"]["exploited"]
    }
    known = {"kev": {"at": at, "exploited": exploited}, "epss": {"at": at, "scores": story["intel"]["likelihood"]}}
    rows = next(company["cloud"]["ranges"] for company in story["companies"] if company.get("cloud"))
    return {"intel": known, "ranges": {provider: ranges.table(nets) for provider, nets in rows.items()}}


def create(conn, store, t, now=None):
    """Give the tenant the fictional companies, as targets marked `demo`. Returns their names.

    The files are stored first, then everything else appears in one transaction. After a crash, do it again.
    """
    now = (now or dt.datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    companies, known = _companies(), ranges.Ranges(lists(now)["ranges"])
    names = [company["name"] for company in companies]
    used = conn.execute("SELECT id, demo FROM targets WHERE tenant=%s AND id=ANY(%s) ORDER BY id",
                        (t, names)).fetchall()  # fmt: skip
    if used:
        active = conn.execute("SELECT active_projection FROM tenants WHERE id=%s", (t,)).fetchone()[0]
        if used == [(name, True) for name in sorted(names)] and (active is None or runs.missing(conn, t, active)):
            runs.refresh(conn, store, t)  # a crash came between the two
            return names
        raise KitError(f"'{t}' already has a target named '{used[0][0]}'. Create the demo in a tenant of its own")
    made = []
    with tempfile.TemporaryDirectory() as root:
        for company in companies:
            folders, seen, decided, checks = _live(company, now, Path(root))
            issues = register.fold(company["name"], seen, decided, checks, now.date(), None)["issues"].values()
            stored = [runs.keep(conn, store, t, company["name"], folder, manifest) for folder, manifest in folders]
            made.append((company, stored, decided, _records(company, now, known, issues)))
    with conn.transaction():
        for company, stored, decided, records in made:
            _enter(conn, t, now, company, stored, decided, records)
        audit(conn, t, "demo_created", {"targets": names}, PERSON)
    runs.refresh(conn, store, t)
    return names


def _enter(conn, t, now, company, stored, decided, records):
    target, about = company["name"], company["scope"]
    kind = about.get("kind", "owned")
    conn.execute("INSERT INTO targets(tenant, id, description, kind, demo) VALUES(%s,%s,%s,%s,true)",
                 (t, target, about["description"], kind))  # fmt: skip
    targets.grant(conn, t, target, _permission(company, now.date()), PERSON, None)
    word = targets.FOR_SUPPLIER if kind == "supplier" else targets.OPERATOR
    for value in company["targets"]:
        try:
            with conn.transaction():  # only the owner may write an operator's proof; a demo is never scanned anyway
                conn.execute("INSERT INTO scan_proofs(tenant, value, token, method, checked_at, verified_at) "
                             "VALUES(%s,%s,%s,'operator',%s,%s) ON CONFLICT DO NOTHING",
                             (t, value, word, now, now))  # fmt: skip
        except InsufficientPrivilege:
            break
    for run in stored:
        runs.catalogue(conn, t, run)
    for row in decided:
        conn.execute("INSERT INTO issue_decisions(tenant, target, issue_id, action, fields, actor, decided_at) "
                     "VALUES(%s,%s,%s,%s,%s,%s,%s)",
                     (t, target, row["issue_id"], row["action"], Jsonb(row["fields"]), row["actor"],
                      row["at"]))  # fmt: skip
    for kind, body in records.items():
        conn.execute("INSERT INTO target_records(tenant, target, kind, body) VALUES(%s,%s,%s,%s)",
                     (t, target, kind, Jsonb(body)))  # fmt: skip
