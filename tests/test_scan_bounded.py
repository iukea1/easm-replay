"""Port probes stay in approved networks. BBOT's own modules, with made-up events; nothing is sent."""
import asyncio
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

if not importlib.util.find_spec("bbot"):
    raise unittest.SkipTest("needs BBOT: runs in the scanner image")

from bbot.core.modules import MODULE_LOADER, ModuleLoader

from easm.scan import bounded, gate

PRESETS = Path(bounded.__file__).parent / "presets"


class Event(SimpleNamespace):
    """As much of an event as these modules look at."""

    __hash__ = object.__hash__


def event(host, *resolved, kind="DNS_NAME", port=None):
    return Event(type=kind, host=host, resolved_hosts=set(resolved), port=port, tags=set(),
                 data=f"{host}:{port}" if port else host)


class Tracker:
    def __init__(self):
        self.known = set()

    def get(self, key):
        return key in self.known

    def add(self, key):
        self.known.add(key)


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "skipped"
        self.bounds = bounded.Bounds(["203.0.113.0/24", "2001:db8:5::/48"], self.file)
        MODULE_LOADER.preload()

    def module(self, name, **values):
        """An instance of BBOT's class within bounds, without a scan around it."""
        cls = bounded.bind(name, MODULE_LOADER.load_module(name), self.bounds)
        made = object.__new__(cls)
        made.__dict__.update(values)
        for quiet in ("debug", "info", "warning"):
            patch = mock.patch.object(cls, quiet, lambda *a, **k: None)
            patch.start()
            self.addCleanup(patch.stop)
        return made

    def skipped(self):
        return {tuple(json.loads(line)) for line in self.file.read_text().splitlines()}


class Portscan(Case):
    def setUp(self):
        super().setUp()
        self.scan = self.module("portscan", ipv6_support=True, open_port_cache={}, skip_tags=set())

    def targets(self, *events):
        found, _ = asyncio.run(self.scan.make_targets(events, Tracker()))
        return {str(t) for t in found}

    def test_a_name_that_points_at_a_stranger(self):
        self.assertEqual(self.targets(event("www.acme.com", "203.0.113.7", "8.8.8.8"), event("cdn.acme.com", "1.1.1.1"),
                                      event("6.acme.com", "2001:db8:5::1", "2001:db8:6::1")),
                         {"203.0.113.7/32", "2001:db8:5::1/128"})
        self.assertEqual(self.skipped(), {("portscan", a) for a in ("8.8.8.8/32", "1.1.1.1/32", "2001:db8:6::1/128")})

    def test_addresses_and_ranges(self):
        self.assertEqual(self.targets(event("203.0.113.9", kind="IP_ADDRESS"), event("9.9.9.9", kind="IP_ADDRESS"),
                                      event("203.0.113.128/25", kind="IP_RANGE"),
                                      event("203.0.112.0/23", kind="IP_RANGE")),
                         {"203.0.113.9/32", "203.0.113.128/25"})
        self.assertEqual({a for _, a in self.skipped()}, {"9.9.9.9/32", "203.0.112.0/23"})

    def test_nothing_approved_means_nothing_probed(self):
        self.bounds.networks.clear()
        self.assertEqual(self.targets(event("www.acme.com", "203.0.113.7")), set())

    def test_websites_of_other_hosts_are_still_looked_for(self):
        """`speculate` assumes ports 80 and 443 for what the port scan would skip."""
        self.assertIs(self.scan.would_skip(event("www.acme.com", "203.0.113.7")), False)
        self.assertIs(self.scan.would_skip(event("www.acme.com", "203.0.113.7", "8.8.8.8")), True)
        self.assertIs(self.scan.would_skip(event("gone.acme.com")), False)
        self.assertEqual(self.skipped(), {("portscan", "8.8.8.8/32")})
        speculate = MODULE_LOADER.load_module("speculate")
        made = object.__new__(speculate)
        made.__dict__.update(open_port_consumers=True, _always_emit_open_ports=False, portscanner=self.scan)
        self.assertTrue(made._should_emit_open_ports(event("cdn.acme.com", "8.8.8.8")))


class Fingerprints(Case):
    def test_it_gets_the_checked_address_and_not_the_name(self):
        tool = self.module("fingerprintx", skip_common_web=True)
        good = event("db.acme.com", "203.0.113.7", kind="OPEN_TCP_PORT", port=5432)
        plain = event("203.0.113.8", kind="OPEN_TCP_PORT", port=22)
        for other in (event("x.acme.com", "8.8.8.8", kind="OPEN_TCP_PORT", port=22),
                      event("y.acme.com", "8.8.8.8", "203.0.113.7", kind="OPEN_TCP_PORT", port=22),
                      event("z.acme.com", kind="OPEN_TCP_PORT", port=22)):
            self.assertIs(asyncio.run(tool.filter_event(other))[0], False)
        self.assertEqual({a for _, a in self.skipped()}, {"x.acme.com:22", "y.acme.com:22", "z.acme.com:22"})
        self.assertIs(asyncio.run(tool.filter_event(good)), True)
        self.assertIs(asyncio.run(tool.filter_event(plain)), True)
        given, emitted = [], []

        async def run_live(command, input=(), **_):
            given.extend(input)
            yield json.dumps({"ip": "203.0.113.7", "host": "203.0.113.7", "port": 5432, "protocol": "postgres"})
            yield json.dumps({"ip": "203.0.113.99", "port": 1, "protocol": "x"})  # nobody asked
            yield "not json"
            yield json.dumps({"ip": "203.0.113.8", "port": 22, "protocol": "ssh"})

        async def emit(data, kind, **more):
            emitted.append((data["host"], data["port"], data["protocol"], more["parent"]))

        helpers = SimpleNamespace(run_live=run_live, make_netloc=lambda host, port: f"{host}:{port}")
        tool.emit_event, tool._proc_tracker = emit, set()
        with mock.patch.object(type(tool), "helpers", helpers):
            asyncio.run(tool.handle_batch(good, plain))
        self.assertEqual(given, ["203.0.113.7:5432", "203.0.113.8:22"])
        self.assertEqual(emitted, [("db.acme.com", "5432", "POSTGRES", good), ("203.0.113.8", "22", "SSH", plain)])


class FailClosed(Case):
    def test_a_bbot_that_changed(self):
        async def make_targets(self, events):
            pass

        for name, change in (("portscan", {"make_targets": make_targets}), ("portscan", {"make_targets": lambda *a: 1}),
                             ("portscan", {"would_skip": None}), ("fingerprintx", {"filter_event": None}),
                             ("fingerprintx", {"handle_batch": make_targets})):
            cls = MODULE_LOADER.load_module(name)
            for key, value in change.items():
                setattr(cls, key, value)
            with self.subTest(change), self.assertRaises(bounded.Changed):
                bounded.bind(name, cls, self.bounds)

    def test_an_answer_of_another_shape(self):
        cls = MODULE_LOADER.load_module("portscan")

        async def make_targets(self, events, scanned_tracker):
            return ["8.8.8.8"]

        cls.make_targets = make_targets
        bounded.bind("portscan", cls, self.bounds)
        with self.assertRaises(bounded.Changed):
            asyncio.run(object.__new__(cls).make_targets([], Tracker()))

    def test_a_lookup_in_a_database_is_no_probe(self):
        """BBOT gives shodan_idb the flag `portscan`, but it only asks Shodan what is known about an address."""
        cls = MODULE_LOADER.load_module("shodan_idb")
        self.assertIn("portscan", cls.flags)
        self.assertIs(bounded.bind("shodan_idb", cls, self.bounds), cls)

    def test_a_lookup_that_changed_is_refused(self):
        class shodan_idb(MODULE_LOADER.load_module("shodan_idb")):
            async def handle_event(self, event):
                await self.run_process(["masscan", event.host])

        with self.assertRaises(bounded.Changed):
            bounded.bind("shodan_idb", shodan_idb, self.bounds)

    def test_every_module_of_our_profiles_loads(self):
        """A module that is refused ends the scan, so a profile with one never works."""
        for profile in ("passive", "standard", "full"):
            with self.subTest(profile):
                preset = gate.resolve(["-p", str(PRESETS / f"{profile}.yml"), "--no-deps"])
                self.assertIn("shodan_idb", preset.modules)
                for name in preset.modules:
                    bounded.bind(name, MODULE_LOADER.load_module(name), self.bounds)

    def test_other_modules_that_probe_ports(self):
        for name in ("legba", "medusa"):
            with self.subTest(name), self.assertRaises(bounded.Changed):
                bounded.bind(name, type("x", (), {}), self.bounds)
        with self.assertRaises(bounded.Changed):
            bounded.bind("new", type("new", (), {"flags": ["active", "portscan"]}), self.bounds)

    def test_bbot_loads_its_modules_through_us(self):
        with mock.patch.object(ModuleLoader, "load_module", ModuleLoader.load_module):
            bounded.install(self.bounds)
            for name in bounded.WRAPPED:
                self.assertIn("easm", MODULE_LOADER.load_module(name).__dict__[
                    "make_targets" if name == "portscan" else "filter_event"].__code__.co_filename)

    def test_without_the_limits_bbot_does_not_start(self):
        order = self.file.with_name("order")
        order.write_text(json.dumps({"networks": [], "skipped": str(self.file)}))
        with mock.patch.object(bounded, "install", side_effect=bounded.Changed("x")), \
                mock.patch("sys.argv", ["bounded", str(order), "-t", "x"]), mock.patch("builtins.print") as said, \
                mock.patch("bbot.cli.main") as bbot:
            self.assertEqual(bounded.main(), 3)
        bbot.assert_not_called()
        self.assertTrue(said.call_args[0][0].startswith("[CRIT] "))


if __name__ == "__main__":
    unittest.main()
