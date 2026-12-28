"""What became of each service (host and port), and what changed on it: told anew from the saved scans.

A service that a scan does not show may be gone, or the scan could not see it. Only a scan of the same profile that
looked there, with the modules that found the service before, tells the two apart. Everything else is "unseen".
"""
from functools import cached_property
from typing import NamedTuple

from . import cloud, model, view
from .health import broke
from .register import ALWAYS_ON

MOST_CHANGES = 20  # of one service
HERE, UNSEEN, GONE = "here", "unseen", "gone"


def history(runs, shared=lambda address: False):
    """{(host, port): {
      first_seen, last_seen,
      scan: the last one that showed its port, website or software, or None if only findings name it,
      seen: "here", "unseen" or "gone", seen_why: why it is "unseen",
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
    """{(host, port or None): {(name, version)}} of one scan. ports: {address of a page: its port}, to read each once."""
    found, ports = {}, {} if ports is None else ports
    for tech in snap.tech:
        port, url = tech["port"], tech["url"]
        if url and (port := ports.get(url)) is None:
            # The address of the page says the port. Not urlsplit again: an origin with IPv6 has no brackets.
            port = ports[url] = int(model.origin(url).rpartition(":")[2])
        found.setdefault((tech["host"], port), set()).add((tech["name"], tech["version"]))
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
        self.services = self.places | {(row["host"], row["port"]) for row in self.snap.findings}

    def found_by(self, key):
        """The modules that found the port and the website of a service. "" stands for one that nobody wrote down."""
        if key in self.rows:
            return {_module(row["path"]) for row in self.rows[key]}
        return {module for name, _ in self.software[key] for module in self.recognised_by(key, name.lower())}

    def led_by(self, key):
        """The modules that led to a service."""
        steps = {step["module"] for row in self.rows.get(key, ()) for step in row["path"][:-1]}
        return steps.intersection(self.snap.modules)

    def recognised_by(self, key, software):
        """The modules that recognised some software, in lower case, on a service."""
        places = [f"{scheme}://{key[0]}:{key[1]}" for scheme in ("http", "https")]
        paths = [self.snap.tech_paths.get((place, name, version)) for name, version in self.software[key]
                 if name.lower() == software for place in places]
        return {path[-1]["module"] for path in paths if path} or {""}

    @cached_property
    def _busy(self):
        """The modules that found something. BBOT doesn't always list every one that ran."""
        paths = [*(row["path"] for rows in self.rows.values() for row in rows), *self.snap.tech_paths.values()]
        return set(map(_module, paths))

    def gap(self, modules):
        """Why the silence of these modules means nothing, or "" if all of them worked."""
        for module in sorted(modules):
            if module in ("", "SEED"):
                return "No record of what found it"
            if broke(self.run.health, module):
                return f"{module} failed"
            listed = module in self.snap.modules or module in ALWAYS_ON
            if module in self.run.health["skipped"] or not listed and module not in self._busy:
                return f"{module} did not run"
        return ""

    @cached_property
    def hosts(self):
        return view._hosts(self.snap)


def _module(path):
    return path[-1]["module"] if path else ""


class _Software(NamedTuple):
    name: str
    version: str | None  # "" if nobody could read it, None if the software is not there
    scan: _Scan  # the one that says so


class _Story:
    """What is known after the scans so far. Values are compared within a profile, because each looks differently."""

    def __init__(self, shared):
        self.shared = shared
        self.first, self.last = {}, {}  # service -> when a scan saw it
        self.shown = {}  # service -> the last _Scan that showed its port, website or software
        self.holders = {}  # profile -> the services that a scan of it was the last to see
        self.missing = {}  # service -> ("unseen" or "gone", why), as the newest scan that may judge says
        self.away = set()  # services whose changes say that they are gone
        self.changes, self.moves = {}, {}  # service -> its changes, host -> those of its addresses
        self.known = {}  # (profile, what) -> {place: the last value that a scan could read}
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
        self._compare_software(scan, at, profile)

    def _log(self, key, at, what, before, after, sure=True):
        change = {"at": at, "what": what, "before": before, "after": after, "sure": sure}
        changes = self.changes.setdefault(key, [])
        if change not in changes[-1:]:  # http and https on one port say the same
            changes.append(change)
        return change

    # Here or not

    def _judge(self, scan, at, profile):
        for key in self.holders.get(profile, set()) - scan.services:
            why = self._blind(key, scan)
            self.missing[key] = (UNSEEN if why else GONE), why
            if not why and key not in self.away:
                self.away.add(key)
                self._log(key, at, "service", HERE, GONE)
        for key in self.missing.keys() & scan.services:
            del self.missing[key]
        for key in self.away & scan.services:
            self.away.remove(key)
            self._log(key, at, "service", GONE, HERE)
        for held in self.holders.values():
            held -= scan.services
        self.holders.setdefault(profile, set()).update(scan.services)

    def _blind(self, key, scan):
        """Why the scan could not have seen the service, or "" if it would have."""
        if scan.run.left_out.by(key[0]):
            return "Left out as not yours"
        if key not in self.shown:
            return "No scan has seen its port or website"
        shown = self.shown[key]
        if why := scan.gap(shown.found_by(key)):
            return why
        # Without what named the host, nobody got to look at its ports.
        why = scan.gap(shown.led_by(key))
        return why if why and key[0] not in scan.hosts else ""

    # What is different

    def _values(self, profile, what):
        return self.known.setdefault((profile, what), {})

    def _compare(self, values, place, new, key, at, what):
        """One value that a scan read. Whatever it could not read is empty, and that is no change."""
        if new is None or new == "":
            return
        old = values.get(place)
        if old != new:
            values[place] = new
            if old is not None:
                self._log(key, at, what, str(old), str(new))

    def _compare_sites(self, scan, at, profile):
        for what in ("status", "title"):
            values = self._values(profile, what)
            for site in scan.snap.sites.values():  # by the address, as another page has another title
                self._compare(values, site["url"], site[what], (site["host"], site["port"]), at, what)

    def _compare_certificates(self, scan, at, profile):
        if facts := getattr(scan.snap, "tls", None):
            for what, name in (("issuer", "issuer"), ("fingerprint", "sha256")):
                values = self._values(profile, what)
                for key in scan.services:
                    if found := facts.get(f"{key[0]}:{key[1]}"):
                        self._compare(values, key, found.get(name), key, at, what)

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

    def _compare_software(self, scan, at, profile):
        values = self._values(profile, "software")  # service -> (as the scan told it, the scan, what is known of each)
        for key, names in scan.software.items():
            old, waiting = values.get(key), self.unsure.get((profile, key))
            if old and old[0] == names and not waiting:
                values[key] = names, scan, old[2]  # nearly always
                continue
            versions = {}
            for name, version in sorted(names):
                versions.setdefault(name.lower(), (name, []))[1].extend([version] if version else [])
            found = {name: _Software(spelled, ", ".join(known), scan) for name, (spelled, known) in versions.items()}
            if old:
                found = self._software_now(key, old, found, waiting or {}, at, profile)
            values[key] = names, scan, found

    def _software_now(self, key, old, found, waiting, at, profile):
        """{name: _Software} after a scan that recognised `found`. Logs what is different."""
        _, before, known = old
        now, unsure = {}, {}
        for name in sorted(known.keys() | found.keys()):  # always in the same order, or the row looks changed
            was, new = known.get(name), found.get(name)
            if not new and was.version is None:
                new = was  # still not there
            elif not new:
                scan = next(iter(found.values())).scan
                unread = scan.gap(was.scan.recognised_by(key, name))  # then nobody looked
                new = None if unread else _Software(was.name, None, scan)
            elif was and was.version and not new.version:
                new = None  # there, but nobody read its version
            if new is None:
                now[name] = was
                if name in waiting:
                    unsure[name] = waiting[name]
                continue
            now[name] = new
            if was:
                changed = was.version != new.version and was.version != ""  # reading it for the first time is no change
            else:
                changed = not before.gap(new.scan.recognised_by(key, name))  # or it may have been there already
            if changed:
                unsure[name] = self._log(key, at, "software", _shown(was), _shown(new), sure=False)
            elif name in waiting:
                waiting[name]["sure"] = True  # the second scan in a row
        self.unsure[profile, key] = unsure
        return now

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
