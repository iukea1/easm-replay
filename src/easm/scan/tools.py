"""ProjectDiscovery's open source tools. They run after BBOT, in the same container, and add what it does not say.

    subfinder   more names of the permitted domains, from public sources that BBOT does not ask
    dnsx        where names point, with every alias on the way
    cdncheck    whose network an address is in, from a list inside the tool
    httpx       websites on new names and ports, and the server's own name on all of them
    tlsx        which versions of TLS a place still accepts
    naabu       the 1,000 most common ports. Only on networks that the operator approved, like BBOT's port scan
    katana      the pages of a website, and which of them ask for a password

(nuclei, their vulnerability scanner, is part of BBOT's `full` profile already.)

BBOT asks the permission on its own; these tools know nothing about it. So this module decides what each one gets:

- Only hosts in scope that nobody marked as not ours, and that lead to no place that is off limits. All answers are
  judged the same way again.
- The tools that visit a host get its address from `names`, as it was checked, and leave through `door`, which opens to
  nothing else.
- Never louder than the profile and the permission, and never faster than the agreed rate.
- No update checks, no cloud account, no lookups at ProjectDiscovery, and nothing of our environment.

New hosts, ports and websites become events like BBOT's, so everything after the scan treats them like the rest. What
else the tools know goes to `facts`, which `model.read` puts into the Snapshot.
"""
import ipaddress
import json
import os
import re
import signal
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from ..recon import model
from ..recon.assets import LeftOut
from ..recon.model import cut, strings
from ..recon.scope import HOST, INTENSITIES
from . import bounded, door, names

HOME = Path("/opt/projectdiscovery")


class Tool(NamedTuple):
    version: str  # the same as in collector/scanner.Dockerfile
    intensity: str  # what the permission has to allow
    seconds: int  # before it is ended


TOOLS = {
    "subfinder": Tool("2.17.0", "passive", 420),
    "dnsx": Tool("1.3.1", "passive", 300),
    "cdncheck": Tool("1.4.0", "passive", 60),
    "naabu": Tool("2.8.0", "full", 1800),
    "httpx": Tool("1.13.1", "standard", 900),
    "tlsx": Tool("1.5.0", "standard", 600),
    "katana": Tool("1.9.0", "full", 900),
}
PROFILES = {
    "passive": ("subfinder", "dnsx", "cdncheck"),
    "standard": ("subfinder", "dnsx", "cdncheck", "httpx", "tlsx"),
    "full": tuple(TOOLS),
    "lab": ("dnsx", "cdncheck", "httpx", "tlsx"),
}
# BBOT asked these a moment ago. Twice in a row only gets us blocked.
ASKED = "anubis,crtsh,hackertarget,subdomaincenter,waybackarchive"
# A crawler must not press what changes something.
HANDS_OFF = (r"(?i)\?|(log|sign)[-_]?(out|off)|delete|destroy|remove|purge|unsubscribe|cancel|reset|revoke|disable"
             r"|deactivate|activate|approve|confirm|/(add|buy|cart|checkout|do|run|start|stop|restart|send|vote)\b")
PASSWORD = re.compile(r"pass(word|wd|phrase)?$|^pwd$|^pw$", re.I)
SOURCE = re.compile(r"\s*(\S+)\s+[\d.]+[µnm]?s?\S*\s+(\d+)\s+(\d+)\s+(\d+)\s*")  # name, time, results, requests, errors
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 8443, 8883}
MAX_OUTPUT = 64 * 2**20  # bytes of one tool
MAX_NEW, MAX_HOSTS, MAX_CRAWLS, MAX_PAGES = 2000, 5000, 50, 2000
MAX_PLACES = model.MAX_PLACES
MAX_EVENTS = 20_000  # of ours in one scan
ROOM = 450_000  # events of BBOT and ours together. A scan with more than 500,000 is not kept at all, see runs.py
FLOOD = 100  # open ports of one address. More than that is a firewall that says yes to everything
LOOK_EVERY = 0.2


class Broke(Exception):
    """Why the tool's silence means nothing. `rows` are what it said until then."""

    def __init__(self, why, rows=(), text=""):
        super().__init__(why)
        self.rows, self.text = list(rows), text


def choose(scope, profile):
    """The tools for this scan, in the order in which they run."""
    most = "passive" if scope.kind == "supplier" else scope.max_intensity
    loudest = INTENSITIES.index(most)
    wanted = [name for name in PROFILES.get(profile, ()) if INTENSITIES.index(TOOLS[name].intensity) <= loudest]
    return [name for name in wanted if name != "subfinder" or not scope.strict]


def run(scope, events, name, profile, *, networks=(), may_continue=lambda: None, emit=print):
    """{"events": [...], "facts": {...}, "ran": [tools], "failed": {tool: why its results have a gap}}. Never raises.

    `events` are those of BBOT, `networks` the ones the operator approved, and `name` is that of the run.
    `may_continue()` returns None, or the reason to stop at once.
    """
    work = _Work(scope, events, name, networks, may_continue, emit)
    chosen = choose(scope, profile)
    with tempfile.TemporaryDirectory() as home:
        work.home = home
        for tool in chosen:
            reason = may_continue()
            if reason:
                work.failed[tool] = str(reason)
                continue
            try:
                work.tool = tool
                getattr(work, tool)()
            except Broke as e:
                work.failed[tool] = str(e)
            except Exception as e:  # a finished scan must not be lost because an extra tool broke
                work.failed[tool] = f"stopped by an error: {type(e).__name__}"
            if tool in work.failed:
                emit(f"{tool}: {work.failed[tool]}")
    if chosen:
        work.facts["versions"] = {tool: TOOLS[tool].version for tool in chosen}
    return {"events": work.made, "facts": model.clean(work.facts), "ran": sorted(chosen),
            "failed": model.clean(work.failed)}


class _Work:
    def __init__(self, scope, events, name, networks, may_continue, emit):
        self.scope, self.networks, self.may_continue, self.emit = scope, list(networks), may_continue, emit
        self.rate = scope.limits.max_rate if scope.limits else None
        self.made, self.failed, self.facts = [], {}, {}
        self._denied = LeftOut(scope.excluded).by
        self.room, self.tool = max(0, min(MAX_EVENTS, ROOM - len(events))), ""
        self.hosts, self.by_host, self.ports, self.sites, self.fresh = {}, {}, set(), {}, []
        self.root = next((e for e in events if e.get("type") == "SCAN"), {})
        self.scan = next((e["scan"] for e in events if e.get("scan")), f"SCAN:{name}")
        for event in events:
            host = str(event.get("host") or "").lower()
            if not host or not model.in_scope(event) or not self.covered(host):
                continue
            if event["type"] == "DNS_NAME" or _is_ip(host):
                self.by_host.setdefault(host, event)
                self.hosts.setdefault(host, set()).update(event.get("resolved_hosts") or ([host] if _is_ip(host) else []))
            if event["type"] == "OPEN_TCP_PORT":
                self.ports.add((host, event.get("port")))
            elif event["type"] == "URL":
                url = str((event.get("data_json") or {}).get("url") or "")
                if place := _place(url):
                    self.sites.setdefault(place, _root(url))
                    self.ports.add(place)

    # What may be visited

    def off_limits(self, place):
        return self.scope.border.blacklisted(place) or bool(self._denied(place))

    def covered(self, host):
        return bool(self.scope.border.covering(host)) and not self.off_limits(host)

    def addresses(self, host):
        """The host's IPv4 addresses, or none if it leads to a single place that is off limits, as BBOT does it."""
        found = self.hosts.get(host, ())  # addresses and aliases
        if any(map(self.off_limits, found)):
            return []
        return sorted(a for a in found if _is_ip(a) and ":" not in a)

    def open_hosts(self):
        return {host: found for host in sorted(self.hosts) if self.covered(host) and (found := self.addresses(host))}

    # Running

    def ask(self, tool, args, lines, visits=None):
        """The rows (dicts) a tool prints for these lines, and its messages. Broke if it did not work.

        `visits`: the places {(host, port)} it may connect to, for the tools that visit hosts."""
        if visits is None:
            return self._start(tool, args, lines)
        table = self.open_hosts()
        with names.Pinned(table) as server, door.Door(table, visits, self.rate) as way:
            return self._start(tool, [*args, "-r", server.address, "-proxy", way.address], lines)

    def _start(self, tool, args, lines):
        limit = TOOLS[tool].seconds
        with tempfile.TemporaryDirectory(dir=self.home) as folder:
            paths = [Path(folder) / name for name in ("in", "out", "err")]
            paths[0].write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
            with paths[0].open("rb") as given, paths[1].open("wb") as out, paths[2].open("wb") as err:
                try:
                    process = subprocess.Popen(
                        [str(HOME / tool), *args, "-duc", "-nc"], stdin=given, stdout=out, stderr=err, cwd=folder,
                        env={"HOME": folder, "PATH": os.defpath, "LANG": "C.UTF-8"}, start_new_session=True)
                except OSError:
                    raise Broke("the tool is missing from the scanner") from None
            why, end = None, time.monotonic() + limit
            try:
                while process.poll() is None and not why:
                    if reason := self.may_continue():
                        why = str(reason)
                    elif time.monotonic() > end:
                        why = f"ended after {limit} second{'s' if limit != 1 else ''}"
                    elif sum(p.stat().st_size for p in paths[1:]) > MAX_OUTPUT:
                        why = "ended, because it wrote too much"
                    else:
                        time.sleep(LOOK_EVERY)
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                process.wait()
            if not why and sum(p.stat().st_size for p in paths[1:]) > MAX_OUTPUT:
                why = "ended, because it wrote too much"
            rows, text = _rows(paths[1]), _text(paths[2])
        if not why and process.returncode:
            last = next((line for line in reversed(text.splitlines()) if line.strip()), "")
            why = f"exit code {process.returncode}. {last.strip()[:150]}".strip()
        if why:
            raise Broke(why, rows, text)
        return rows, text

    def rows(self, tool, args, lines, visits=None):
        """Like `ask`, for tools whose rows are true also if they broke off: the gap is written down."""
        lines = list(lines)
        if not lines:
            return []
        try:
            return self.ask(tool, args, lines, visits)[0]
        except Broke as e:
            self.failed[tool] = str(e)
            return e.rows

    def limited(self, option, usual):
        return [option, str(min(usual, self.rate or usual))]

    # The tools

    def subfinder(self):
        domains = [t.lower() for t in self.scope.targets if HOST.fullmatch(t) and not _is_ip(t)]
        if not domains:
            return
        args = ["-dL", "/dev/stdin", "-json", "-stats", "-v", "-es", ASKED, "-timeout", "20", "-max-time", "5",
                *self.limited("-rl", 10)]
        try:
            rows, text = self.ask("subfinder", args, domains)
        except Broke as e:
            self.failed["subfinder"], rows, text = str(e), e.rows, e.text
        # It ends well even if nobody answered, which must not read as "there are no other names".
        asked = [(int(results), int(errors)) for _, results, requests, errors in
                 (m.groups() for m in map(SOURCE.fullmatch, text.splitlines()) if m) if int(requests)]
        if "subfinder" not in self.failed and not rows and not any(not errors for _, errors in asked):
            self.failed["subfinder"] = f"none of the {len(asked)} sources answered" if asked else "no sources were asked"
        found = {str(row.get("host") or "").lower().rstrip(".") for row in rows}
        new = sorted(h for h in found if HOST.fullmatch(h) and self.covered(h) and h not in self.hosts)
        if len(new) > MAX_NEW:
            self.failed.setdefault("subfinder", f"{len(new)} new names, of which only {MAX_NEW} were looked at")
        self.fresh = new[:MAX_NEW]

    def dnsx(self):
        servers = _resolvers()
        if not servers:
            raise Broke("the scanner has no DNS server")
        args = ["-json", "-silent", "-omit-raw", "-a", "-aaaa", "-cname", "-r", ",".join(servers), *self.limited("-rl", 200)]
        known = [h for h in sorted(self.hosts) if not _is_ip(h) and self.covered(h)]
        if len(known) > MAX_HOSTS:
            self.failed["dnsx"] = f"{len(known)} names, of which only {MAX_HOSTS} were looked up"
            known = known[:MAX_HOSTS]
        rows = self.rows("dnsx", args, known)
        if known and not rows:
            self.failed.setdefault("dnsx", "no DNS server answered")
        # A domain that answers for every name would turn each guess of a source into a host.
        rows += self.rows("dnsx", [*args, "-auto-wildcard"], self.fresh)
        asked, fresh, about = {*known, *self.fresh}, set(self.fresh), {}
        for row in rows:
            host = str(row.get("host") or "").lower().rstrip(".")
            if host not in asked:
                continue
            addresses, aliases = [*strings(row.get("a")), *strings(row.get("aaaa"))], [a.lower().rstrip(".") for a in strings(row.get("cname"))]
            about[host] = {"a": [a for a in addresses if _is_ip(a)], "cname": aliases}
            if host in self.hosts:  # it may have moved since BBOT asked, to a place that is off limits
                self.hosts[host].update(about[host]["a"], aliases)
        self.facts["names"] = about
        # dnsx says nothing about these: they don't exist, or their server is broken. `fresh` ones may be of a wildcard.
        self.facts["unanswered"] = sorted(set(known) - about.keys())
        count = away = 0
        for host in sorted(fresh & about.keys()):
            leads = {*about[host]["a"], *about[host]["cname"]}
            if not leads or any(map(self.off_limits, leads)):
                away += bool(leads)
                continue
            # Also without an address: an alias that leads nowhere is what others can take over.
            self.hosts[host] = leads
            count += 1
            parent = self.by_host.get(self.scope.border.covering(host).lower())
            self.by_host[host] = self.add(
                "DNS_NAME", host, host, "subfinder", f"subfinder found {host} in public sources", parent,
                resolved_hosts=[*about[host]["a"], *about[host]["cname"]],
                dns_children={k: v for k, v in (("A", [a for a in about[host]["a"] if ":" not in a]),
                                                ("AAAA", [a for a in about[host]["a"] if ":" in a]),
                                                ("CNAME", about[host]["cname"])) if v})
        if fresh:
            left = f". {away} more lead to a place that is off limits" if away else ""
            self.emit(f"subfinder and dnsx: {count} new name{'s' if count != 1 else ''}{left}")

    def cdncheck(self):
        addresses = sorted({a for found in self.open_hosts().values() for a in found})
        if len(addresses) > model.MAX_ADDRESSES:
            self.failed["cdncheck"] = f"{len(addresses)} addresses, of which only {model.MAX_ADDRESSES} were looked at"
            addresses = addresses[:model.MAX_ADDRESSES]
        about = {}
        for row in self.rows("cdncheck", ["-jsonl", "-silent"], addresses):
            kind = next((k for k in ("waf", "cdn", "cloud") if row.get(k) is True), None)
            if kind and row.get("ip") in addresses:
                about[row["ip"]] = {"kind": kind, "name": str(row.get(f"{kind}_name") or "")[:model.MAX_NETWORK]}
        self.facts["networks"] = about

    def naabu(self):
        by_address = {}
        for host, found in self.open_hosts().items():
            for address in found:
                by_address.setdefault(address, []).append(host)
        allowed = sorted(a for a in by_address if bounded.covers(self.networks, a))
        outside = sorted(by_address.keys() - set(allowed))
        # Connections and no raw packets: those get past the first filter of the fence.
        args = ["-json", "-silent", "-s", "c", "-Pn", "-top-ports", "1000", *self.limited("-rate", 300)]
        count, found = 0, {}
        for row in self.rows("naabu", args, allowed):
            port = row.get("port")
            if row.get("ip") in by_address and row["ip"] in allowed and type(port) is int and 0 < port < 65536:
                found.setdefault(row["ip"], set()).add(port)
        for address, ports in sorted(found.items()):
            if len(ports) > FLOOD:
                self.failed.setdefault("naabu", f"{address} says that {len(ports)} ports are open, as some firewalls "
                                                "do, so they were left out")
                continue
            for host, port in ((h, p) for h in by_address[address] for p in sorted(ports)):
                count += self.port(host, port, "naabu", f"naabu found {host}:{port} open")
        if allowed:
            self.emit(f"naabu: {count} new open port{'s' if count != 1 else ''}")
        if outside:
            self.failed.setdefault("naabu", f"{len(outside)} not probed, such as {outside[0]}: "
                                            "its network was not approved by the operator")

    def httpx(self):
        ready = self.open_hosts()
        known = [url for (host, _), url in sorted(self.sites.items()) if host in ready]
        seen = {e["host"] for e in self.made if e["type"] == "DNS_NAME"}
        known += [f"{kind}://{host}/" for host in sorted(seen & ready.keys()) for kind in ("https", "http")]
        ports = sorted({(e["host"], e["port"]) for e in self.made if e["type"] == "OPEN_TCP_PORT"})
        # Redirects are written down and not followed: they lead out of the permission.
        args = ["-json", "-silent", "-title", "-server", "-status-code", "-tech-detect", "-location", "-timeout", "10",
                "-retries", "1", *self.limited("-threads", 20), *self.limited("-rl", 100)]
        rows = self.rows("httpx", [*args, "-no-fallback-scheme"], known[:MAX_PLACES], visits=set(map(_place, known)))
        if not rows and any(host in ready for host, _ in self.sites):
            self.failed.setdefault("httpx", "no answer from any website, although BBOT got some")
        rows += self.rows("httpx", args, [f"{h}:{p}" for h, p in ports if h in ready][:MAX_PLACES], visits=set(ports))
        if len(known) > MAX_PLACES or len(ports) > MAX_PLACES:
            self.failed.setdefault("httpx", f"more than {MAX_PLACES} websites, and the rest was not visited")
        web, count = {}, 0
        for row in rows:
            url = str(row.get("url") or "")
            place, status = _place(url), row.get("status_code")
            if not place or place[0] not in ready or type(status) is not int:
                continue
            tech = strings(row.get("tech"))[:50]
            web[place, urlsplit(url).scheme] = {
                "url": _root(url), "host": place[0], "port": place[1], "status": status, "title": cut(row.get("title"), model.MAX_TITLE),
                "server": cut(row.get("webserver"), model.MAX_TITLE), "location": cut(row.get("location"), model.MAX_URL), "tech": tech}
            if place not in self.sites:
                count += 1
                self.site(place, url, status, cut(row.get("title"), model.MAX_TITLE), tech)
        self.facts["web"] = [web[key] for key in sorted(web)]
        if count:
            self.emit(f"httpx: {count} new website{'s' if count != 1 else ''}")

    def tlsx(self):
        ready = self.open_hosts()
        places = {place for place, url in self.sites.items() if url.startswith("https:")}
        places |= {place for place in self.ports if place[1] in TLS_PORTS}
        places = sorted(p for p in places if p[0] in ready)
        if len(places) > MAX_PLACES:
            self.failed["tlsx"] = f"{len(places)} places, of which only {MAX_PLACES} were looked at"
            places = places[:MAX_PLACES]
        # One connection for each version of TLS, so a slow permission goes without.
        pace = ["-c", str(min(20, self.rate)), "-delay", "1s"] if self.rate else ["-c", "20", "-version-enum"]
        # Only IPv4: tlsx 1.5.0 loses a host, without a word, if there is no IPv6 address.
        args = ["-json", "-silent", "-tls-version", "-cipher", "-timeout", "6", "-retry", "1", "-ip-version", "4", *pace]
        rows, about = self.rows("tlsx", args, [f"{_bracketed(h)}:{p}" for h, p in places], visits=set(places)), {}
        if places and not rows:
            self.failed.setdefault("tlsx", f"no answer from any of {len(places)} places")
        for row in rows:
            place = (str(row.get("host") or "").lower(), int(row["port"]) if str(row.get("port")).isdigit() else 0)
            if place in places:
                about[place] = {"host": place[0], "port": place[1], "version": cut(row.get("tls_version"), model.MAX_VERSION),
                                "cipher": cut(row.get("cipher"), 80), "versions": sorted(strings(row.get("version_enum")))[:model.MAX_VERSIONS]}
        self.facts["tls"] = [about[place] for place in sorted(about)]

    def katana(self):
        ready = self.open_hosts()
        starts = [url for (host, _), url in sorted(self.sites.items()) if host in ready]
        if len(starts) > MAX_CRAWLS:
            self.failed["katana"] = f"{len(starts)} websites, of which only {MAX_CRAWLS} were crawled"
        args = ["-jsonl", "-silent", "-depth", "2", "-crawl-duration", "120s", "-max-domain-pages", "100", "-field-scope",
                "fqdn", "-disable-redirects", "-form-extraction", "-omit-raw", "-omit-body", "-ignore-query-params",
                "-crawl-out-scope", HANDS_OFF, *self.limited("-concurrency", 5), *self.limited("-parallelism", 5),
                *self.limited("-rl", 30)]
        pages = {}
        for row in self.rows("katana", args, starts[:MAX_CRAWLS], visits=set(map(_place, starts))):
            asked, answer = row.get("request"), row.get("response")
            url = str(asked.get("endpoint") or "") if isinstance(asked, dict) else ""
            place = _place(url)
            if not place or place[0] not in ready or not isinstance(answer, dict) or type(answer.get("status_code")) is not int:
                continue
            fields = [p for form in answer.get("forms") or () if isinstance(form, dict) for p in strings(form.get("parameters"))]
            page = cut(url.split("?")[0].split("#")[0], model.MAX_URL)
            pages.setdefault(page, {"url": page, "status": answer["status_code"], "login": any(map(PASSWORD.search, fields))})
        self.facts["pages"] = [pages[url] for url in sorted(pages)[:MAX_PAGES]]
        # The door stays shut if a name points somewhere else by now, and that site has no pages here then.
        silent = {_place(url) for url in starts[:MAX_CRAWLS]} - set(map(_place, pages))
        if silent:
            self.failed.setdefault("katana", f"{len(silent)} of {min(len(starts), MAX_CRAWLS)} websites did not answer, "
                                             "or point somewhere else now")

    # Events like BBOT's

    def port(self, host, port, tool, text):
        if (host, port) in self.ports:
            return 0
        self.ports.add((host, port))
        self.add("OPEN_TCP_PORT", f"{host}:{port}", host, tool, text, self.by_host.get(host), port=port)
        return 1

    def site(self, place, url, status, title, tech):
        host, port = place
        self.port(host, port, "httpx", f"httpx got an answer on {host}:{port}")
        self.sites[place] = _root(url)
        made = self.add("URL", {"url": _root(url), "http_title": title}, host, "httpx",
                        f"httpx visited {_root(url)} and got status code {status}", self.by_host.get(host),
                        port=port, tags=["in-scope", f"status-{status}"])
        for one in tech:  # BBOT writes them like this too
            self.add("TECHNOLOGY", {"technology": one.lower(), "url": _root(url), "host": host}, host, "httpx",
                     f"httpx recognized {one}", made, port=port)

    def add(self, kind, value, host, module, text, parent, **more):
        parent = parent or self.root
        uid = f"{kind}:{uuid.uuid4()}"
        event = {
            "type": kind, "id": uid, "uuid": uid, "scope_description": "in-scope", "netloc": host,
            "data_json" if isinstance(value, dict) else "data": value, "host": host, "resolved_hosts": sorted(self.hosts.get(host, ())),
            "scope_distance": 0, "scan": self.scan, "timestamp": time.time(), "parent": parent.get("id", ""),
            "parent_uuid": parent.get("uuid", ""), "tags": ["in-scope"], "module": module, "module_sequence": module,
            "discovery_context": text, "discovery_path": [*(parent.get("discovery_path") or ()), text],
            "parent_chain": [*(parent.get("parent_chain") or ()), uid], **more,
        }  # fmt: skip
        event = model.clean(event)
        if len(self.made) < self.room:
            self.made.append(event)
        else:
            self.failed.setdefault(self.tool, f"more than {self.room} new things, and the rest was left out")
        return event


# What the tools say is text from strangers


def _rows(path):
    found = []
    with path.open("rb") as lines:
        for line in lines:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue  # a message, or a line that was cut off
            if isinstance(row, dict):
                found.append(row)
    return found


def _text(path, most=2**20):
    with path.open("rb") as text:
        return text.read(most).decode("utf-8", "replace")


def _is_ip(text):
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def _bracketed(host):
    return f"[{host}]" if ":" in host else host


def _place(url):
    """(host, port) of a web address, or None."""
    try:
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.hostname:
            return parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        pass
    return None


def _root(url):
    host, port = _place(url)
    scheme = urlsplit(url).scheme
    return f"{scheme}://{_bracketed(host)}{'' if port == (443 if scheme == 'https' else 80) else f':{port}'}/"


def _resolvers(path=Path("/etc/resolv.conf")):
    """The system's DNS servers. Without this the tools would ask public ones."""
    try:
        words = [line.split() for line in path.read_text(encoding="utf-8").splitlines()]
    except OSError:
        return []
    return [f"{w[1]}:53" for w in words if len(w) > 1 and w[0] == "nameserver" and _is_ip(w[1]) and ":" not in w[1]]
