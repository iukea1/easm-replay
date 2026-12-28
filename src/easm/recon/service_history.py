"""What became of each service (host and port), and what changed on it: told anew from the saved scans.

A service that a scan does not show may be gone, or the scan could not see it: `_Story._verdict` has the rules. Once a scan
has called a service gone, only one that shows it again takes that back: the others know nothing better.

BBOT alone never proves that a name was removed. When a DNS server fails, it writes nothing down, and the name has no
address or is missing. So there has to be a second witness, dnsx, which asks again after BBOT: see `_Scan.removed`.
"""
from functools import cached_property
from typing import NamedTuple

from . import cloud, model, technology, view
from .health import broke
from .register import ALWAYS_ON
from .scope import registrable

MOST_CHANGES = 20  # of one service
HERE, UNSEEN, GONE = "here", "unseen", "gone"
STARTS = ("SEED", "confirmed")  # what a scan is told to look at, by a permission or a person's answer
# BBOT names the record of DNS as if it were a module.
RECORDS = frozenset("A AAAA CNAME MX NS SOA TXT SRV PTR host".split())
TIMED_OUT = frozenset(("a-error", "aaaa-error"))  # BBOT's tags for some of the lookups that failed, by far not for all
NO_RECORD = "No record of what found it"


def history(runs, shared=lambda address: False):
    """{(host, port): {
      first_seen, last_seen,
      scan: the last one that showed its port, website or software, or None if only findings name it,
      seen: "here", "unseen" or "gone", seen_why: why it is "unseen", or how a scan found it "gone",
      changes: the newest first, [{at, what, before, after, sure}],
      changed_at: when the newest sure one was seen, or None}}

    runs: [register.Run], in any order. shared: whether an address belongs to a network that many customers share.
    """
    by_name = {run.snapshot.name: run for run in runs}
    story, ports = _Story(shared), {}
    for snap in view._finished(runs):
        story.add(_Scan(by_name[snap.name], ports))
    return story.told()


def software(snap, ports=None):
    """{(host, port or None): {(name, version, CPE)}} of one scan, as it told them. ports: {address of a page: its port}, to read each once."""
    found, ports = {}, {} if ports is None else ports
    for tech in snap.tech:
        port, url = tech["port"], tech["url"]
        if url and (port := ports.get(url)) is None:
            # The address of the page says the port. Not urlsplit again: an origin with IPv6 has no brackets.
            port = ports[url] = int(model.origin(url).rpartition(":")[2])
        found.setdefault((tech["host"], port), set()).add((tech["name"], tech["version"], tech["cpe"]))
    return found


class _Scan:
    """One scan. Large targets have thousands of services in each, so only those that are missing or different are
    looked at closely."""

    def __init__(self, run, ports):
        self.run, self.snap = run, run.snapshot
        self.software = {key: names for key, names in software(self.snap, ports).items() if key[1]}
        self.rows = {}  # service -> what the scan says about its port and websites
        for found in (self.snap.ports, self.snap.sites):
            for row in found.values():
                self.rows.setdefault((row["host"], row["port"]), []).append(row)
        self.places = self.rows.keys() | self.software.keys()
        self._by_domain = {}  # domain -> its names in this scan
        self.services = self.places | {(row["host"], row["port"]) for row in self.snap.findings}

    def found_by(self, key):
        """The modules that found the port and the website of a service. "" stands for one that nobody wrote down."""
        if key in self.rows:
            return {_module(row["path"]) for row in self.rows[key]}
        return {module for name, _, cpe in self.software[key]
                for module in self.recognised_by(key, _proper(name, cpe).lower())}

    def paths(self, key):
        """How the scan got to a service: the steps before it, for its port and each website."""
        return [row["path"][:-1] for row in self.rows.get(key, ())]

    @cached_property
    def starts(self):
        """The starting points that this scan shows. A host that something else found too may be none, so a name counts
        only as a host of its own. Networks and addresses are only seen in the paths of what was found there."""
        rows = [*self.snap.hosts.values(), *(row for rows in self.rows.values() for row in rows), *self.snap.findings]
        first = [path[0] for row in rows if (path := row["path"])]
        return {host for host, row in self.snap.hosts.items() if _module(row["path"]) in STARTS} | {
            step["value"] for step in first if step["module"] in STARTS and step["type"] != "DNS_NAME"}

    def astray(self, path):
        """Why this scan would not have got to a host along this path, or "" if it would have."""
        if not path or not path[0]["module"]:
            return NO_RECORD
        for step in path:
            if step["module"] in STARTS and step["value"] not in self.starts:
                if step["type"] == "DNS_NAME":
                    return _not_from(step["value"])
                # Of addresses and networks, a snapshot keeps only those where something was found.
                return f"Nothing shows that the scan looked at {step['value']}"
        # BBOT leaves some steps out of its output, so not all of them say who took them.
        return self.gap({"dnsresolve" if step["module"] in RECORDS else step["module"] for step in path} - {"", *STARTS})

    def recognised_by(self, key, software):
        """The modules that recognised some software, by its proper name in lower case, on a service."""
        places = [f"{scheme}://{key[0]}:{key[1]}" for scheme in ("http", "https")]
        paths = [self.snap.tech_paths.get((place, name, version)) for name, version, cpe in self.software[key]
                 if _proper(name, cpe).lower() == software for place in places]
        return {path[-1]["module"] for path in paths if path} or {""}

    @cached_property
    def _busy(self):
        """The modules that found something. BBOT doesn't always list every one that ran."""
        paths = [*(row["path"] for rows in self.rows.values() for row in rows), *self.snap.tech_paths.values()]
        return set(map(_module, paths))

    def gap(self, modules):
        """Why the silence of these modules means nothing, or "" if all of them worked."""
        for module in sorted(modules):
            if module in ("", *STARTS):
                return NO_RECORD
            if broke(self.run.health, module):
                return f"{module} failed"
            listed = module in self.snap.modules or module in ALWAYS_ON
            if module in self.run.health["skipped"] or not listed and module not in self._busy:
                return f"{module} did not run"
        # Without its last file, nobody wrote down which tools failed.
        return "" if self.run.complete else "Not every check ended"

    @cached_property
    def _answering(self):
        """The hosts with a port, a website, software on one, or a finding on one. A finding without a port doesn't
        count: our own checks write such ones about a domain, from what DNS and registries say."""
        return {host for host, port in self.services if port}

    def without_address(self, name):
        """The scan has the name, but BBOT found no address for it, and nothing answered there."""
        return name in self.snap.hosts and not _has_address(self.snap.hosts[name]) and name not in self._answering

    def reached(self, host):
        """The scan had an address for the host, so the modules could look at it."""
        return host in self._answering or host in self.snap.hosts and not self.without_address(host)

    def no_address(self, name):
        """What is known of a name that the scan has without an address, if that doesn't prove that it was removed."""
        if self.snap.lookups.get(name):
            return f"BBOT found no address for {name}, but dnsx did"
        if self.snap.hosts[name]["ips"]:
            return f"DNS gave only an alias for {name}, and no address"
        return f"DNS gave no answer for {name}"

    def removed(self, name):
        """Whether the name has no address any more, as BBOT and dnsx say, and dnsx got answers for others like it.

        dnsx is only asked for names that BBOT still has, so one that is missing from the scan is never proven removed."""
        return (self.snap.lookups.get(name) is False and self.without_address(name)
                and TIMED_OUT.isdisjoint(self.snap.hosts[name]["tags"]) and not self.run.left_out.by(name)
                and not self.gap({"dnsresolve", "dnsx"}) and self._answers(registrable(name), name))

    def _answers(self, domain, name):
        """Whether dnsx found an address for another name of the domain, or for any name if the scan has no other there."""
        if domain not in self._by_domain:
            names = self.snap.hosts.keys() | self.snap.lookups.keys()
            self._by_domain[domain] = {n for n in names if domain and (n == domain or n.endswith(f".{domain}"))}
        return any(map(self.snap.lookups.get, self._by_domain[domain] - {name} or self.snap.lookups))


def _proper(name, cpe):
    """One name for all spellings of a product, or another scanner would look like another server."""
    return technology.about(name, cpe)["name"]


def _not_from(name):
    return f"The scan did not start from {name}"


def _has_address(row):
    return any(map(cloud._is_ip, row["ips"]))  # the others are aliases


def _module(path):
    return path[-1]["module"] if path else ""


class _Software(NamedTuple):
    name: str
    version: str | None  # "" if nobody could read it, None if the software is not there
    scan: _Scan  # the last one that showed it


class _Story:
    """What is known after the scans so far. Values are compared within a profile, because each looks differently."""

    def __init__(self, shared):
        self.shared = shared
        self.first, self.last = {}, {}  # service -> when a scan saw it
        self.shown = {}  # service -> the last _Scan that showed its port, website or software
        self.holders = {}  # profile -> the services that a scan of it was the last to see
        self.missing = {}  # service -> ("unseen" or "gone", why)
        self.changes, self.moves = {}, {}  # service -> its changes, host -> those of its addresses
        self.known = {}  # (profile, what) -> {place: the last value that a scan could read}
        self.scans = {}  # profile -> its scans so far
        self.unsure = {}  # (profile, service) -> {name of software: the change that a second scan has to show}

    def add(self, scan):
        at, profile = scan.snap.at, scan.snap.profile
        for key in scan.services:
            self.first.setdefault(key, at)
        self.last.update(dict.fromkeys(scan.services, at))
        self._judge(scan, at, profile)
        self.shown.update(dict.fromkeys(scan.places, scan))
        self._compare_sites(scan, at, profile)
        self._compare_certificates(scan, at, profile)
        self._compare_addresses(scan, at, profile)
        self._compare_software(scan, profile)
        self.scans.setdefault(profile, []).append(scan)

    def _log(self, key, at, what, before, after, sure=True):
        change = {"at": at, "what": what, "before": before, "after": after, "sure": sure}
        changes = self.changes.setdefault(key, [])
        if change not in changes[-1:]:  # http and https on one port say the same
            changes.append(change)
        return change

    # Here or not

    def _judge(self, scan, at, profile):
        mine = self.holders.setdefault(profile, set())
        for key in self.last.keys() - scan.services:
            if self.missing.get(key, (HERE, ""))[0] == GONE:
                continue
            if verdict := self._verdict(key, scan, key in mine):
                self.missing[key] = verdict
                if verdict[0] == GONE:
                    self._log(key, at, "service", HERE, GONE)
        for key in self.missing.keys() & scan.services:
            if self.missing.pop(key)[0] == GONE:
                self._log(key, at, "service", GONE, HERE)
        for held in self.holders.values():
            held -= scan.services
        mine.update(scan.services)

    def _verdict(self, key, scan, mine):
        """("gone" or "unseen", why) for a service that the scan does not show, or None if it says nothing about it.
        mine: whether a scan of the same profile was the last to see the service."""
        removed = key in self.shown and scan.removed(key[0])
        if not removed:
            if not mine:
                return None  # each profile looks differently
            if why := self._doubt(key, scan):
                return UNSEEN, why
        # When that was is in the changes.
        what = (f"found no address for {key[0]}" if removed else "looked there and didn't find it" if scan.reached(key[0])
                else f"found nothing that leads to {key[0]} any more")
        return GONE, f"The {scan.snap.profile} scan {what}"

    def _doubt(self, key, scan):
        """Why a service may be there although a scan of its profile does not show it, or "" if the scan had a good look."""
        if scan.run.left_out.by(key[0]):
            return "Left out as not yours"
        if key not in self.shown:
            return "No scan has seen its port or website"
        if scan.without_address(key[0]):
            return scan.no_address(key[0])
        if why := scan.gap(self.shown[key].found_by(key)):
            return why
        # Nobody got to look at the ports of a host that nothing led to.
        return "" if scan.reached(key[0]) else self._astray(key, scan)

    def _astray(self, key, scan):
        """Why the scan may have missed a host that it does not have, or "" if there is no way to it any more. That is
        never so for a name: only its removal would show it, which has a rule of its own."""
        shown = self.shown[key]
        if not (paths := shown.paths(key)):
            return NO_RECORD
        own = [] if cloud._is_ip(key[0]) else [key[0]]
        way = dict.fromkeys([*own, *(step["value"] for path in paths for step in path if step["type"] == "DNS_NAME")])
        lost = [name for name in way if not scan.reached(name) and not scan.removed(name)]
        for name in lost:
            # Its path may tell of what found it first, in an earlier scan, and not that it was a starting point since.
            if name not in scan.snap.hosts and "seed" in shown.snap.hosts.get(name, {}).get("tags", ()):
                return _not_from(name)
        if nameless := next(filter(scan.without_address, lost), ""):
            return scan.no_address(nameless)
        if why := next(filter(None, map(scan.astray, paths)), ""):
            return why
        return (f"The scan did not find {lost[0]}" if lost[0] else NO_RECORD) if lost else ""

    # What is different

    def _values(self, profile, what):
        return self.known.setdefault((profile, what), {})

    def _compare(self, values, place, new, key, at, what):
        """One value that a scan read: whether it changed. Whatever it could not read is empty, and that is no change."""
        if new is None or new == "":
            return False
        old = values.get(place)
        if old == new:
            return False
        values[place] = new
        if old is not None:
            self._log(key, at, what, str(old), str(new))
        return old is not None

    def _compare_sites(self, scan, at, profile):
        for what in ("status", "title"):
            values = self._values(profile, what)
            for site in scan.snap.sites.values():  # by the address, as another page has another title
                self._compare(values, site["url"], site[what], (site["host"], site["port"]), at, what)

    def _compare_certificates(self, scan, at, profile):
        """A new certificate is one change: another issuer, or only another fingerprint."""
        if not scan.snap.tls:
            return
        issuers, prints = self._values(profile, "issuer"), self._values(profile, "fingerprint")
        for key in scan.services:
            if found := scan.snap.tls.get(f"{key[0]}:{key[1]}"):  # no brackets around IPv6
                if self._compare(issuers, key, found["issuer"], key, at, "issuer"):
                    prints[key] = found["sha256"] or prints.get(key)
                else:
                    self._compare(prints, key, found["sha256"], key, at, "fingerprint")

    def _compare_addresses(self, scan, at, profile):
        values = self._values(profile, "ips")
        for host, row in scan.snap.hosts.items():
            old, new = values.get(host), row["ips"]
            if not new or old == new:
                continue
            after = [ip for ip in new if cloud._is_ip(ip)]  # the others are aliases
            if not after:
                continue
            values[host] = new
            before = [ip for ip in old or () if cloud._is_ip(ip)]
            # Shared networks answer with another address each time.
            if before and set(before) != set(after) and not all(map(self.shared, {*before, *after})):
                self.moves.setdefault(host, []).append(
                    {"at": at, "what": "ips", "before": ", ".join(before), "after": ", ".join(after), "sure": True})

    def _compare_software(self, scan, profile):
        # service -> (the names as the scan told them, what is known of each, whether the scan could tell what is missing)
        values = self._values(profile, "software")
        for key, names in scan.software.items():
            old, waiting = values.get(key), self.unsure.get((profile, key))
            if old and old[0] == names and old[2] and not waiting:
                continue  # nearly always
            versions = {}
            for name, version, cpe in sorted(names):
                spelled = _proper(name, cpe)
                versions.setdefault(spelled.lower(), (spelled, set()))[1].update([version] if version else [])
            found = {name: _Software(spelled, ", ".join(sorted(known)), scan) for name, (spelled, known) in versions.items()}
            told = True
            if old:
                found, told = self._software_now(key, old[1], found, waiting or {}, scan)
            values[key] = names, found, told

    def _software_now(self, key, known, found, waiting, scan):
        """({name: _Software}, whether the scan could tell what is missing) after a scan that recognised `found`.
        Logs what is different."""
        now, unsure, told, profile = {}, {}, True, scan.snap.profile
        for name in sorted(known.keys() | found.keys()):  # always in the same order, or the row looks changed
            was, new = known.get(name), found.get(name)
            if not new:
                unread = bool(scan.gap(was.scan.recognised_by(key, name)))
                told = told and not unread
                new = was._replace(version=None)
            else:
                unread = bool(was and was.version and not new.version)  # there, but nobody read its version
            if unread:  # so it stays as it was
                now[name] = was
                if name in waiting:
                    unsure[name] = waiting[name]
                continue
            now[name] = new
            if was:
                # Reading a version for the first time is no change.
                changed = was.version != new.version and (was.version != "" or new.version is None)
            else:
                changed = self._was_missing(key, scan.recognised_by(key, name), profile)
            if changed:
                unsure[name] = self._log(key, scan.snap.at, "software", _shown(was), _shown(new), sure=False)
            elif name in waiting:
                waiting[name]["sure"] = True  # the second scan in a row
        self.unsure[profile, key] = unsure
        return now, told

    def _was_missing(self, key, modules, profile):
        """Whether an earlier scan would have recognised software that none of them did. It may have been there already."""
        return any(key in scan.software and not scan.gap(modules) for scan in self.scans.get(profile, ()))

    # The end

    def told(self):
        return {key: self._about(key) for key in self.last if key[0] and key[1]}

    def _about(self, key):
        first, last = self.first[key], self.last[key]
        changes = self.changes.get(key, [])
        if moves := self.moves.get(key[0]):  # those while the service was there
            changes = changes + [move for move in moves if first < move["at"] <= last]
        changes = sorted(changes, key=lambda change: change["at"], reverse=True)
        seen, why = self.missing.get(key, (HERE, ""))
        shown = self.shown.get(key)
        return {
            "first_seen": first, "last_seen": last, "scan": shown and shown.snap.name, "seen": seen, "seen_why": why,
            "changes": changes[:MOST_CHANGES],
            "changed_at": next((change["at"] for change in changes if change["sure"]), None),
        }  # fmt: skip


def _shown(software):
    """"nginx 1.24.0", or "" for software that is not there."""
    return f"{software.name} {software.version}".strip() if software and software.version is not None else ""
