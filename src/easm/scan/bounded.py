"""BBOT's command line, with its port probes held to networks the operator approved.

A proof for example.com says nothing about the servers its names point at: whoever owns the name can point it at a
stranger. Visiting such a website is what every browser does, but probing the ports of the address is not. BBOT's
portscan takes the addresses of every name in scope, and fingerprintx asks DNS again. So both are wrapped here:

    portscan       only gets addresses inside the approved networks. For other hosts BBOT assumes ports 80 and 443,
                   as it does without a port scan, so their websites are still found
    fingerprintx   gets the address that was checked instead of the name

    shodan_idb     stays as it is. BBOT marks it as a port scan, but it only asks Shodan which ports are known. That holds
                   for the code we read, so any other code is refused

What was left out goes to a file, because "not looked at" must never read as "nothing there". If BBOT's modules don't
look the way this file expects, there is no scan.

    python -m easm.scan.bounded <file with {"networks": [...], "skipped": path}> <arguments of bbot>
"""
import functools
import hashlib
import inspect
import ipaddress
import json
import sys
from pathlib import Path

WRAPPED = ("portscan", "fingerprintx")
OTHER_PROBES = ("legba", "medusa")  # they log in to services, and no profile of ours has them
# Modules that look ports up and send the host nothing, by the SHA-256 of their class. Read a new version before
# changing it here.
LOOKUPS = {"shodan_idb": "7459291f8c873fae0af69f8c43080306a5aa8b932487bf7b8c0229e0b19bad6a"}


class Changed(Exception):
    """BBOT is not the version this was written for."""


def covers(networks, address):
    """Is this address or network inside one of the approved ones?"""
    net = ipaddress.ip_network(address, strict=False)
    return any(net.version == n.version and net.subnet_of(n) for n in map(ipaddress.ip_network, networks))


class Bounds:
    def __init__(self, networks, skipped):
        self.networks = [ipaddress.ip_network(n) for n in networks]
        self.file, self.seen = Path(skipped), set()
        self.file.touch()

    def covers(self, address):
        return covers(self.networks, address)

    def skip(self, module, what):
        if (module, str(what)) not in self.seen:
            self.seen.add((module, str(what)))
            with self.file.open("a", encoding="utf-8") as out:
                out.write(json.dumps([module, str(what)]) + "\n")

    def addresses(self, event):
        """Where the host of an event is, as BBOT resolved it."""
        found = []
        for text in (event.host, *(event.resolved_hosts or ())):
            try:
                found.append(ipaddress.ip_network(str(text), strict=False))
            except ValueError:
                continue  # a name
        return found


def _method(cls, name, *parameters, kind=inspect.isfunction):
    """The module's own function, if it still takes what we expect."""
    found = cls.__dict__.get(name)
    if not kind(found) or tuple(inspect.signature(found).parameters) != ("self", *parameters):
        raise Changed(f"{cls.__name__}.{name} has another shape")
    return found


def portscan(cls, bounds):
    make_targets = _method(cls, "make_targets", "events", "scanned_tracker", kind=inspect.iscoroutinefunction)
    would_skip = _method(cls, "would_skip", "event")
    _method(cls, "masscan", "targets", "correlator", "ping", kind=inspect.isasyncgenfunction)

    @functools.wraps(would_skip)
    def skip(self, event):  # `speculate` asks this too, and then assumes the usual web ports
        outside = [a for a in bounds.addresses(event) if not bounds.covers(a)]
        for address in outside:
            bounds.skip("portscan", address)
        return bool(outside) or would_skip(self, event)

    @functools.wraps(make_targets)
    async def targets(self, events, scanned_tracker):  # the last word on what masscan gets
        answer = await make_targets(self, events, scanned_tracker)
        if not (isinstance(answer, tuple) and len(answer) == 2 and isinstance(answer[0], set)):
            raise Changed("portscan.make_targets returns something else")
        kept = {t for t in answer[0] if bounds.covers(t)}
        for address in answer[0] - kept:
            bounds.skip("portscan", address)
        return kept, answer[1]

    cls.would_skip, cls.make_targets = skip, targets


def fingerprintx(cls, bounds):
    filter_event = _method(cls, "filter_event", "event", kind=inspect.iscoroutinefunction)
    source = inspect.getsource(cls.__dict__.get("handle_batch", object))
    if "self.run_process_live(command, input=list(_input)" not in source or source.count("run_process") != 1:
        raise Changed("fingerprintx.handle_batch works in another way")

    @functools.wraps(filter_event)
    async def allowed(self, event):
        found = bounds.addresses(event)
        if not found or not all(map(bounds.covers, found)):
            bounds.skip("fingerprintx", f"{event.host}:{event.port}")
            return False, "its network was not approved for port probes"
        checked = self.__dict__.setdefault("_checked", {})
        checked[str(event.data)] = (str(event.host), found[0].network_address, event.port)
        return await filter_event(self, event)

    async def run_process_live(self, command, input=(), **options):
        """The tool gets checked addresses. In its answers they turn back into the names BBOT asked about."""
        asked = {}
        for place in input:
            host, address, port = self._checked[place]  # nothing gets here without `allowed`
            asked.setdefault((str(address), int(port)), []).append(host)
        places = [f"[{a}]:{p}" if ":" in a else f"{a}:{p}" for a, p in asked]
        async for line in super(cls, self).run_process_live(command, input=places, **options):
            try:
                answer = json.loads(line)
                hosts = asked[str(ipaddress.ip_address(answer["ip"])), int(answer["port"])]
            except (ValueError, KeyError, TypeError):
                continue
            for host in hosts:
                yield json.dumps({**answer, "host": host})

    cls.filter_event, cls.run_process_live = allowed, run_process_live


def bind(name, cls, bounds):
    """The class of a module that was just loaded, within bounds."""
    if name in LOOKUPS:
        if hashlib.sha256(inspect.getsource(cls).encode()).hexdigest() != LOOKUPS[name]:
            raise Changed(f"{name} is not the version that was read, and it may probe ports now")
        return cls
    if name in OTHER_PROBES or ("portscan" in getattr(cls, "flags", ()) and name != "portscan"):
        raise Changed(f"{name} probes ports, and nobody limits it")
    if name in WRAPPED:
        {"portscan": portscan, "fingerprintx": fingerprintx}[name](cls, bounds)
    return cls


def install(bounds):
    """From now on, BBOT loads its modules through `bind`."""
    from bbot.core.modules import MODULE_LOADER, ModuleLoader

    load = _method(ModuleLoader, "load_module", "module_name")

    @functools.wraps(load)
    def load_module(self, module_name):
        return bind(module_name, load(self, module_name), bounds)

    ModuleLoader.load_module = load_module
    MODULE_LOADER.preload()
    for name in WRAPPED:  # now, not hours into the scan
        MODULE_LOADER.load_module(name)


def main():
    order, *arguments = sys.argv[1:]
    about = json.loads(Path(order).read_text(encoding="utf-8"))
    try:
        install(Bounds(about["networks"], about["skipped"]))
    except Exception as error:
        print(f"[CRIT] The limits for port probes could not be set, so nothing was scanned: {error}", flush=True)
        return 3
    from bbot.cli import main as bbot

    sys.argv = ["bbot", *arguments]
    return bbot()


if __name__ == "__main__":
    sys.exit(main())
