"""Start BBOT, watch it, and turn what it wrote into a run the worker can keep.

`scan` is a normal scan. `verify` scans only the place of one issue again, to prove a fix.
Both pass the gate first, and both end BBOT at once when the permission ends: somebody pulled the
emergency stop, the allowed hours are over, or the permission expired.
"""

import asyncio
import dataclasses
import datetime as dt
import functools
import gzip
import json
import os
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from ..recon import KitError, health, model, rules
from ..recon.scope import Scope
from . import PRESETS, bounded, gate, spool, tools

LOOK_EVERY = 0.5  # seconds between looks at the stop file and the clock
KNOCK_SECONDS = 6
GRACE = 15  # seconds BBOT gets to clean up after SIGINT, before SIGKILL
CONTROL = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")
BBOT = [sys.executable, "-m", "easm.scan.bounded"]  # the bbot that belongs to the library the gate asks
MESSAGE = re.compile(r"\[[A-Z]{4}\] ")  # BBOT's own messages; events look like "[FINDING]  ..."
MAX_FOLDERS = 8  # of one address, that a recheck visits
# These guess names in DNS, all with BBOT's one slow helper. It asks public resolvers, tries again up to 20
# times, and keeps the agreed speed. At 1/s, the shortest list took 27 minutes for one domain. At 20/s, the 5,000 names
# of `full` were not done after the hour that BBOT gives a domain, and a scan has dozens of domains.
GUESSING = frozenset({"dnsbrute", "dnsbrute_mutations", "dnscommonsrv"})
GUESSING_RATE = 100  # requests per second; slower scans leave them out
CONSOLE, OUTPUT, ORIGINS = "console.log", "output.json", "origins.json"


@dataclass
class Job:
    """One scan or recheck. Everything it needs is in here."""

    name: str  # of the run: <target>.<profile>.<YYYYMMDD-HHMMSS>
    scope: Scope
    profile: str
    out: Path  # the run gets a folder of its own in here
    interactive: bool = False  # an owner confirmed this very scan
    lab: bool = False  # only tests: private addresses may be scanned
    networks: list = field(default_factory=list)  # approved by the operator. Ports are probed nowhere else
    seeds: list = field(default_factory=list)  # confirmed and verified assets
    origins: dict = field(default_factory=dict)  # how those were found, in earlier scans
    known: list = field(default_factory=list)  # issues on record
    issue: dict | None = None  # the one to check again
    rules: list = field(default_factory=list)  # this customer's own, on top of the common ones
    secrets: list = field(default_factory=list)  # values that must never be shown
    stopped: Callable = lambda: None  # why somebody ended this, or None
    emit: Callable = print

    @property
    def folder(self):
        return Path(self.out) / self.name


def scan(job):
    """Scan a target. The results are in job.folder. Raises KitError if there are none that count."""
    allowed = job.scope
    own_rules = _rules(job)  # a mistake in them should show now, not after hours of scanning
    preset = allowed.as_preset()
    if set(job.seeds) - {t.lower() for t in allowed.targets}:
        preset["seeds"] = list(dict.fromkeys([*allowed.targets, *job.seeds]))
    with tempfile.TemporaryDirectory() as tmp:
        args = _arguments(tmp, job, preset)
        baked = gate.resolve(args)
        unguessed = _too_slow_to_guess(allowed, baked)
        excluded = GUESSING & set(baked.scan_modules) if allowed.strict else set(unguessed)
        if excluded:
            args = _arguments(tmp, job, {**preset, "exclude_modules": sorted(excluded)})
            baked = gate.resolve(args)
        modules = gate.authorize(
            allowed, baked, job.name, job.interactive is True, known=job.seeds, stopped=job.stopped(), lab=job.lab
        )
        job.emit(f"Target:     {', '.join(allowed.targets)}")
        job.emit(f"Excluded:   {', '.join(b for b in allowed.blacklist if b not in gate.NOT_PUBLIC) or 'nothing'}")
        if allowed.excluded:
            hosts, more = [row["host"] for row in allowed.excluded], len(allowed.excluded) - 20
            job.emit(f"Not yours:  {', '.join(hosts[:20])}{f' and {more} more' if more > 0 else ''}")
        job.emit(f"Authorized: {allowed.granted_by}, until {allowed.expires} {allowed.reference}".rstrip())
        if allowed.limits:
            job.emit(f"Limits:     {allowed.limits.summary}")
        job.emit(f"Profile:    {job.profile} ({len(modules)} modules, {gate.intensity(modules)} intensity)")
        if "seeds" in preset:
            job.emit(f"Starts at:  your targets and {len(job.seeds)} known assets")
        if unguessed:
            job.emit(f"Left out:   guessing names in DNS, too slow at {allowed.limits.max_rate} requests/s")
        left_out = unguessed | _bbot(job, args)
    if job.origins:
        spool.write(job.folder / ORIGINS, json.dumps(job.origins))
    active = gate.intensity(modules) != "passive" and allowed.kind != "supplier"
    job.emit("BBOT is done. Running ProjectDiscovery's tools.")
    extra = _add_tools(job)
    job.emit("Running our own checks.")
    _add_checks(job, _ran(baked), active, own_rules, left_out, extra)


def _too_slow_to_guess(allowed, baked):
    """{module: why its results have a gap} for the modules that would hold up this scan for hours.

    Under a strict scope there is no gap: it names every host, so a guessed one would never count.
    """
    rate = allowed.limits.max_rate if allowed.limits else None
    if allowed.strict or not rate or rate >= GUESSING_RATE:
        return {}
    why = f"left out: too slow at the agreed {rate} requests/s"
    return dict.fromkeys(GUESSING & set(baked.scan_modules), why)


def _rules(job):
    return rules.compile([*rules.common(), *job.rules])


def _arguments(tmp, job, scope_preset):
    if Path(job.profile).name != job.profile or not (PRESETS / f"{job.profile}.yml").is_file():
        raise KitError(f"no profile '{job.profile}'")
    path = Path(tmp) / "scope.yml"
    path.write_text(yaml.safe_dump(scope_preset))
    # The scope preset goes last so that no other preset can override it.
    # Everything is in the image already. BBOT's install cache is keyed on the hostname, which Docker
    # randomizes, so without --no-deps it reinstalls every time.
    presets = [str(PRESETS / f"{job.profile}.yml"), str(path)]
    return ["-p", *presets, "-n", job.name, "-o", str(job.out), "--no-deps"]


def _ran(baked):
    return set(baked.scan_modules) | set(baked.internal_modules)


def _read(job):
    """What the scan saw, as a Snapshot."""
    try:
        with (job.folder / OUTPUT).open(encoding="utf-8", errors="replace") as lines:
            return model.read(job.name, model.events(lines))
    except FileNotFoundError:
        return model.read(job.name, [])


def _logs(job):
    """{file: text} of BBOT's messages."""
    found = {}
    for path in sorted(job.folder.glob("*.log*")):
        if path.name.split(".log")[0] in ("console", "scan", "error"):
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as text:
                found[path.name] = text.read()
    return found


# Running BBOT


def _bbot(job, args):
    """Run BBOT to the end. Raises KitError if it does not finish, and makes sure nobody counts that scan.

    Returns {module: why its results have a gap} for the port probes that were left out, see bounded.
    """
    messages, left_out = [], {}
    code = why = None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            order, skipped = Path(tmp) / "bounds.json", Path(tmp) / "skipped"
            order.write_text(json.dumps({"networks": job.networks, "skipped": str(skipped)}))
            code, why = _watch(job, [str(order), *args], messages)
            if skipped.is_file():
                left_out = _left_out(skipped.read_text(encoding="utf-8"))
            else:  # nothing shows that the limits were in force
                code = code or 3
    finally:
        if job.folder.is_dir():
            spool.write(job.folder / CONSOLE, "".join(f"{line}\n" for line in messages))
            if code != 0 or why:
                _discard(job)
    if why:
        raise KitError(f"The scan was ended early: {why}")
    if code or not _read(job).finished:
        last = next((m for m in reversed(messages) if m.startswith(("[ERRR]", "[CRIT]"))), "")
        text = f"The scan did not finish (BBOT exit code {code}), so it does not count."
        raise KitError(f"{text} {last[7:200]}".strip())
    return left_out


def _left_out(text):
    places = {}
    for module, place in map(json.loads, text.splitlines()):
        places.setdefault(module, []).append(place)
    return {module: f"{len(found)} not probed, such as {found[0]}: the operator has not approved the network"
            for module, found in places.items()}


def _watch(job, args, messages):
    """(exit code, why we ended it or None). Whatever happens, no BBOT process is left behind."""
    gate.in_force(job.scope, stopped=job.stopped())
    # The gate used BBOT inside this process, which leaves these markers. With them, a new
    # BBOT believes that logging is set up already, and writes empty log files.
    env = {k: v for k, v in os.environ.items() if not k.startswith("_BBOT_")} | {"NO_COLOR": "1"}
    process = subprocess.Popen(
        [*BBOT, *args],
        # Nobody is there to answer BBOT's own "press enter" prompt. --yes would also skip it, but it
        # trusts custom modules too.
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,  # a signal reaches only us, and we end BBOT in order
    )
    lines = queue.Queue()
    reader = threading.Thread(target=lambda: [lines.put(line) for line in process.stdout], daemon=True)
    reader.start()

    def handle(line):
        line = _clean(line, job.secrets)
        if MESSAGE.match(line):
            messages.append(line)
        job.emit(line)

    why, look, deadline = None, 0, None
    try:
        while process.poll() is None:
            now = time.monotonic()
            if why is None and now >= look:
                look = now + LOOK_EVERY
                why = _reason_to_stop(job)
                if why:
                    job.emit(f"Ending the scan: {why}")
                    process.send_signal(signal.SIGINT)
                    deadline = now + GRACE
            if deadline and now >= deadline:
                break
            try:
                handle(lines.get(timeout=0.1))
            except queue.Empty:
                pass
    except BaseException:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(GRACE)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        # Tools that BBOT started, such as nuclei, must not outlive it.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        process.wait()
        reader.join(2)
    while not lines.empty():
        handle(lines.get())
    return process.returncode, why


def _clean(line, secrets=()):
    """One line of BBOT's output without colors, control characters and secrets."""
    for secret in secrets:
        line = line.replace(secret, "***")
    fields = CONTROL.sub("", line.rstrip()).split("\t")  # an event's text ends at a tab, not at the end of the line
    return "\t".join(field if model.mask(field) == field.strip() else model.mask(field) for field in fields)


def _reason_to_stop(job):
    try:
        gate.in_force(job.scope, stopped=job.stopped())
    except KitError as e:
        return str(e)
    return None


def _discard(job):
    """Mark an interrupted scan as such, in the way BBOT does. Everyone reads the last status."""
    path = job.folder / OUTPUT
    if path.is_file() and _read(job).finished:
        with path.open("a", encoding="utf-8") as out:
            out.write(json.dumps({"type": "SCAN", "data_json": {"status": "ABORTED"}}) + "\n")


# After a scan


def _add_tools(job):
    """Run the tools that BBOT does not have. What they found that is new goes behind BBOT's events."""
    with (job.folder / OUTPUT).open(encoding="utf-8", errors="replace") as lines:
        events = [event for event in model.events(lines) if event]
    found = tools.run(
        job.scope, events, job.name, job.profile, networks=job.networks, emit=job.emit,
        may_continue=functools.partial(_reason_to_stop, job),
    )  # fmt: skip
    with (job.folder / OUTPUT).open("a", encoding="utf-8") as out:
        out.writelines(json.dumps(event) + "\n" for event in found["events"])
    return found


def _no_website(snap, modules):
    """{module: why its results have a gap}, if there are web servers and not one of them answered.

    BBOT doesn't mention that. When the network gives way under a scan, it ends well and finds no website.
    """
    servers = [place for place in snap.ports.values() if place["port"] in (80, 443)]
    if "http" not in modules or snap.sites or not servers:
        return {}
    return {"http": f"none of {len(servers)} web servers answered, so the network may have failed"}


def _add_checks(job, modules, active, own_rules, left_out, extra):
    from . import checks

    may_continue = functools.partial(_reason_to_stop, job)
    snap = _read(job)
    found = checks.run(job.scope, snap, active, known=job.known, may_continue=may_continue)
    ran = modules | set(extra["ran"]) | set(found["ran"]) | set(own_rules)
    kit = {"modules": sorted(ran), "failed": _no_website(snap, modules) | left_out | extra["failed"] | found["failed"]}
    kit["findings"] = found["findings"] + rules.findings(own_rules, snap)
    kit["silent"] = found.get("silent", [])
    kit["certificates"] = found.get("certificates", [])
    # Not read yet: kept now, because no later scan can bring them back.
    kit["tls"] = found.get("tls", [])
    kit["tools"] = extra["facts"]
    kit["rules"] = rules.versions(own_rules)
    spool.write(job.folder / model.EXTRA, json.dumps(kit, indent=1))


# Proof of a fix


def verify(job):
    """Look at the place of one issue again. Returns (result, detail), and leaves a run if BBOT was needed."""
    from . import checks

    issue = job.issue
    if issue["module"] in checks.CHECKS:
        answer = _verify_check(job, issue)
    elif "rule" in issue and not issue["url"]:
        answer = _verify_port(job, issue)
    else:
        answer = _verify_scan(job, issue)
    job.emit(f"Result: {answer[0]}. {answer[1]}")
    return answer


def _verify_check(job, issue):
    """Issues found by our own checks: (result, detail)."""
    from . import checks

    host, port, check = issue["host"], issue["port"], issue["module"]
    active = check == "certificate"
    gate.may_recheck(job.scope, host, active=active, stopped=job.stopped())
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    snap = model.Snapshot("", job.scope.name, "", now, finished=True)
    if active:
        addresses = _addresses(host)
        gate.may_recheck(job.scope, host, active=True, addresses=addresses, stopped=job.stopped())
        snap.hosts = {host: {"host": host, "ips": addresses}}
        place = f"https://{_bracketed(host)}:{port or 443}"
        snap.sites = {place: {"url": place, "host": host, "port": port or 443}}
    job.emit(_clean(f"Checking again: {issue['name']} ({issue['place']})", job.secrets))
    only_this = dataclasses.replace(job.scope, targets=[host])
    may_continue = functools.partial(_reason_to_stop, job)
    found = checks.run(only_this, snap, active, known=[issue], may_continue=may_continue)
    if any(_same(issue, f) for f in found["findings"]):
        return "still-there", "The check found it again."
    problem = found["failed"].get(check)
    if problem:
        return "unreachable" if "no answer" in problem else "inconclusive", f"The check said: {problem}."
    if check not in found["ran"]:
        return "inconclusive", f"The {check} check did not run."
    if active and found.get("silent"):  # there is only one place
        return "unreachable", f"No certificate could be read at {found['silent'][0]}."
    return "gone", "The check ran again and found nothing."


def _verify_port(job, issue):
    """A rule about an open port: (result, detail). One connection per address says it all."""
    host, port = issue["host"], issue["port"]
    gate.may_recheck(job.scope, host, active=True, stopped=job.stopped())
    addresses = _addresses(host)
    gate.may_recheck(job.scope, host, active=True, addresses=addresses, stopped=job.stopped())
    if refused := _not_approved(job, addresses):
        return refused
    job.emit(_clean(f"Checking again: {issue['name']} ({issue['place']})", job.secrets))

    async def knock(address):
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), KNOCK_SECONDS)
        except ConnectionRefusedError:
            return "closed"
        except (OSError, asyncio.TimeoutError):
            return "silent"
        writer.close()
        return "open"

    async def everywhere():
        return set(await asyncio.gather(*map(knock, addresses)))

    answers = asyncio.run(everywhere())
    if "open" in answers:
        return "still-there", f"Port {port} still accepts connections."
    if answers == {"closed"}:
        return "gone", f"The server answered that port {port} is closed."
    text = "A firewall may block it now, or the server is down. If you blocked it, close the issue."
    return "unreachable", f"Port {port} did not answer. {text}"


def _not_approved(job, addresses):
    """The answer if a port would be probed at an address that may belong to a stranger, or None."""
    for address in addresses:
        if not bounded.covers(job.networks, address):
            text = "is in no network that the operator approved, so its ports were not probed. If you know that it"
            return "inconclusive", f"{address} {text} is fixed, close the issue."
    return None


def _addresses(host):
    """Where the name points right now. An address from an old scan may belong to someone else by now."""
    from . import checks

    if ":" in host or host.replace(".", "").isdigit():
        return [host]

    async def ask():
        lookup = checks._resolver()
        return await asyncio.gather(lookup(host, "A"), lookup(host, "AAAA"))

    try:
        found = sorted({address for answer in asyncio.run(ask()) for address in answer})
    except checks.NoAnswer:
        raise KitError(f"no DNS answer for {host}. Try again later.") from None
    if not found:
        raise KitError(f"{host} no longer resolves to an address. If it was shut down on purpose, close the issue.")
    return found


def _verify_scan(job, issue):
    """Issues found by BBOT: (result, detail)."""
    allowed = job.scope
    host, seeds = _place(issue)
    gate.may_recheck(allowed, host, stopped=job.stopped())
    if issue["port"] and not issue["url"]:  # a service, not a website
        if refused := _not_approved(job, _addresses(host)):
            return refused
    own_rules = rules.RuleSet()
    profile, finder = job.profile, issue["module"]
    if "rule" in issue:  # judged by us, from what BBOT sees on the website
        rule = _rules(job).get(finder)
        if not rule or rule["mark"] != issue["rule"]:
            raise KitError("the rule behind this issue has changed. Run a normal scan instead.")
        own_rules[finder] = rule
        finder = "http"
    if not (PRESETS / f"{profile}.yml").is_file():
        raise KitError(f"no profile '{profile}'")
    original = gate.resolve(["-p", str(PRESETS / f"{profile}.yml")])
    if finder not in _ran(original):
        raise KitError(
            f"the profile '{profile}' no longer uses {finder}, which found this issue. Run a normal scan instead."
        )
    if own_rules and (lost := set(issue["needs"]) - _ran(original) - set(tools.TOOLS)):  # BBOT visits the place itself
        raise KitError(f"the profile '{profile}' no longer uses {', '.join(sorted(lost))}. Run a normal scan instead.")
    trail = {step.get("module") for step in issue["path"]}
    preset = dataclasses.replace(allowed, targets=[host], strict=True).as_preset() | {
        "seeds": seeds,
        "exclude_modules": [
            m for m, flags in gate.module_flags(original).items() if not _needed(m, flags, finder, trail)
        ],
    }
    if issue["port"] and not issue["url"] and "http" in original.scan_modules:
        preset["modules"] = ["fingerprintx"]  # tells a service that is up and fixed from one that is down
    with tempfile.TemporaryDirectory() as tmp:
        args = _arguments(tmp, job, preset)
        baked = gate.resolve(args)
        modules = gate.authorize_recheck(
            allowed, host, seeds, baked, job.name, job.interactive is True, stopped=job.stopped(), lab=job.lab
        )
        job.emit(_clean(f"Checking again: {issue['name']} ({issue['place']})", job.secrets))
        job.emit(f"Only {host}, with {len(modules)} modules of '{profile}' ({gate.intensity(modules)} intensity)")
        try:
            left_out = _bbot(job, args)
        except KitError as e:
            return "inconclusive", str(e)
    found = rules.findings(own_rules, _read(job))
    kit = {"modules": sorted(_ran(baked) | set(own_rules)), "findings": found, "failed": left_out}
    spool.write(job.folder / model.EXTRA, json.dumps(kit))
    return _conclude(job, issue, host, _ran(baked), trail)


def _place(issue):
    """(host, where to start) for a recheck. All of it came from a scan, so the gate judges it again."""
    host, port = str(issue["host"]).lower(), issue["port"]
    try:
        parts = urlsplit(issue["url"])
        if parts.scheme in ("http", "https") and parts.hostname:
            # Without user names or odd characters, so that BBOT can't read another host in it.
            if re.search(r"[\s\\\x00-\x1f]", issue["url"]):
                raise ValueError
            host = parts.hostname
            usual = {"http": 80, "https": 443}[parts.scheme]
            port = "" if parts.port in (None, usual) else f":{parts.port}"
            root = f"{parts.scheme}://{_bracketed(host)}{port}"
            path = re.sub("/+", "/", parts.path or "/")
            folders = path.split("/")[1:-1][:MAX_FOLDERS]
            paths = ["/" + "".join(f"{f}/" for f in folders[:n]) for n in range(len(folders) + 1)]
            page = path + (f"?{parts.query}" if parts.query else "")
            return host, [root + path for path in dict.fromkeys([*paths, page])]
    except ValueError:
        raise KitError(
            "the address of this issue is damaged, so it can't be checked again. Run a normal scan."
        ) from None
    return host, [f"{_bracketed(host)}:{port}" if port else host]


def _bracketed(host):
    return f"[{host}]" if ":" in host else host


def _needed(module, flags, finder, trail):
    """Leave out what only searches for more hosts, and loud modules that had no part in finding the issue."""
    if module == finder:
        return True
    if flags & {"subdomain-enum", "portscan"} and "web" not in flags:
        return False
    return module in trail or not flags & {"loud", "invasive"}


def _same(issue, finding):
    """Same problem, same place. Other text still counts: a page can leak a new secret instead of the old one."""
    return finding["id"] == issue["id"] or all(
        str(finding[key]).lower() == str(issue[key]).lower() for key in ("module", "name", "place")
    )


def _conclude(job, issue, host, ran, trail):
    """(result, detail). Only "gone" claims something, so everything that could fake it comes first."""
    from ..recon import register

    extra = json.loads((job.folder / model.EXTRA).read_text(encoding="utf-8"))
    if any(_same(issue, f) for f in [*_read(job).findings, *extra["findings"]]):
        return "still-there", f"{issue['module']} found it again."
    logs = _logs(job)
    state = health.report(logs, extra["failed"])
    problems = {**health.errors(logs), **state["skipped"], **state["failed"]}
    if health.ALL in state["failed"]:  # without its messages nobody knows how it went
        return "inconclusive", f"BBOT did not work properly: {state['failed'][health.ALL]}"
    # In a recheck, `failed` holds the port probes that were left out.
    for module in [issue["module"], "http", *sorted(trail & ran), *extra["failed"], ""]:
        if module in problems and (module in ran or not module):
            return "inconclusive", f"{module or 'BBOT'} did not work properly: {problems[module]}"
    if issue["url"] and "http" not in ran:
        return "inconclusive", "This profile does not visit websites, so it can't show that the page changed."
    answers = _answers(job, issue, host)
    if issue["url"] and not any(urlsplit(url).path == "/" for _, url in answers):
        answers = []  # the front page is always asked, and answers unless a firewall steps in
    if not answers:
        return "unreachable", f"{issue['place']} did not answer. If it was shut down on purpose, close the issue."
    for status, url in answers:
        if register.turned_away(status, url):
            text = "which hides the problem but may not fix it. If you know it is fixed, close the issue."
            return "inconclusive", f"The site answered with status {status}, {text}"
    return "gone", f"{issue['place']} was checked again and the problem was not there."


def _answers(job, issue, host):
    """Signs that the place itself answered: [(HTTP status or 0, url or "")].

    A port that BBOT only heard about from us is no sign, so OPEN_TCP_PORT does not count.
    """
    found = []
    with (job.folder / OUTPUT).open(encoding="utf-8", errors="replace") as lines:
        for event in map(json.loads, filter(str.strip, lines)):
            kind, port = event.get("type"), event.get("port")
            if str(event.get("host") or "").lower() != host:
                continue
            status = next((int(t[7:]) for t in event.get("tags") or [] if re.fullmatch(r"status-\d+", t)), 0)
            url = event["data_json"]["url"] if kind == "URL" else ""
            if issue["url"]:
                answered = url and model.origin(url) == model.origin(issue["url"])
            elif issue["port"]:
                answered = kind in ("URL", "PROTOCOL") and port == issue["port"]
            else:
                answered = kind in ("URL", "PROTOCOL") or (kind == "DNS_NAME" and event.get("resolved_hosts"))
            if answered:
                found.append((status, url))
    return found
