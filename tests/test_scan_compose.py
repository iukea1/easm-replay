"""What compose.yaml promises about the containers. tests/lab.sh asks the running ones."""
import unittest
from importlib import resources
from pathlib import Path

import yaml

FILE = Path(__file__).resolve().parents[1] / "compose.yaml"


@unittest.skipUnless(FILE.is_file(), "no compose.yaml here")
class Compose(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all = yaml.safe_load(FILE.read_text())
        cls.services = cls.all["services"]

    def test_the_scanner_shares_nothing_but_the_spool(self):
        scanner = self.services["scanner"]
        self.assertEqual(scanner["volumes"], ["spool:/spool"])
        self.assertEqual(scanner["environment"], {"EASM_SPOOL": "/spool"})
        self.assertEqual(scanner["networks"], ["scan"])
        self.assertFalse({"env_file", "privileged", "devices", "pid", "ipc", "network_mode", "ports", "links",
                          "extra_hosts", "secrets", "depends_on", "group_add"} & set(scanner))
        others = [name for name, about in self.services.items() if "scan" in about.get("networks", [])]
        self.assertEqual(others, ["scanner"])

    def test_the_scanner_has_few_rights(self):
        scanner = self.services["scanner"]
        self.assertEqual((scanner["cap_drop"], scanner["cap_add"]), (["ALL"], ["NET_ADMIN", "SETPCAP", "SETGID", "NET_RAW"]))
        self.assertEqual(scanner["security_opt"], ["no-new-privileges:true"])
        self.assertIs(scanner["read_only"], True)
        self.assertFalse({"entrypoint", "command"} & set(scanner))  # the fence comes first
        self.assertEqual(scanner["restart"], "always")  # it exits after each job
        self.assertIn("max-size", scanner["logging"]["options"])  # a hostile tool can write to the log without end

    def test_only_worker_and_scanner_share_the_group_of_the_spool(self):
        self.assertEqual(self.services["worker"]["user"], "10001:10001")
        self.assertEqual(self.services["scanner"]["user"], "0:10001")
        self.assertEqual([n for n, about in self.services.items() if "spool:/spool" in about.get("volumes", [])],
                         ["worker", "scanner"])

    def test_nobody_gets_the_docker_socket(self):
        self.assertNotIn("docker.sock", FILE.read_text())

    def test_each_service_has_only_its_own_secrets(self):
        def holders(name):
            return {s for s, about in self.services.items() if name in str(about.get("environment"))}

        self.assertEqual(holders("EASM_SECRET_KEY"), {"web", "worker"})
        self.assertEqual(holders("user=easm_worker"), {"worker"})
        self.assertEqual(holders("user=easm_auth"), {"web"})
        self.assertNotIn("worker", holders("user=easm "))
        self.assertNotIn("web", holders("user=easm "))

    def test_the_web_service_cannot_change_evidence(self):
        self.assertEqual(self.services["web"]["volumes"], ["evidence:/data/evidence:ro"])

    def test_the_versions_of_bbot_agree(self):
        used = self.services["worker"]["environment"]["EASM_SCANNER_IMAGE"]
        dockerfile = FILE.with_name("collector") / "scanner.Dockerfile"
        if dockerfile.is_file():
            self.assertIn(f"FROM {used}\n", dockerfile.read_text())


@unittest.skipUnless(FILE.with_name("compose.test.yaml").is_file(), "no compose.test.yaml here")
class TestServer(unittest.TestCase):
    """It may lose everything at any time, so it must never be the one with real data."""

    def test_shared_database_probes_slow_down_after_startup(self):
        server = yaml.safe_load(FILE.with_name("compose.test.yaml").read_text())["services"]["db"]
        health = server["healthcheck"]
        self.assertEqual(health["start_interval"], "200ms")
        self.assertEqual(health["start_period"], "30s")
        self.assertEqual((health["interval"], health["retries"]), ("20s", 3))

    def test_it_is_the_same_postgres_and_shares_nothing(self):
        ours, tests = (yaml.safe_load(path.read_text()) for path in (FILE, FILE.with_name("compose.test.yaml")))
        real, throwaway = ours["services"]["postgres"], tests["services"]["db"]
        self.assertEqual(throwaway["image"], real["image"])
        self.assertNotEqual(tests["name"], ours["name"])
        self.assertFalse({"volumes", "networks"} & set(throwaway) | {"volumes", "networks"} & set(tests))
        self.assertIn("fsync=off", throwaway["command"])
        self.assertNotIn("fsync", str(ours))
        self.assertIn("mem_limit", throwaway)

    def test_a_worktree_has_no_server_of_its_own(self):
        text = FILE.with_name("compose.worktree.yaml").read_text()
        self.assertIn("  postgres: !reset null\n", text)
        self.assertIn("  pgdata: !reset null\n", text)
        plain = yaml.safe_load(text.replace("!reset ", ""))
        ours = yaml.safe_load(FILE.read_text())["services"]
        for name, about in ours.items():
            if name == "postgres":
                continue
            with self.subTest(name):
                there = plain["services"][name]
                self.assertTrue(there["image"].startswith("${COMPOSE_PROJECT_NAME}:"))
                # Every address of a database is replaced, or the worktree would use that of the main checkout
                for key, value in about.get("environment", {}).items():
                    if "host=postgres" in str(value):
                        self.assertIn("host=db dbname=${EASM_WORKTREE_DB", there["environment"][key])
        self.assertNotIn("networks", plain["services"]["scanner"])  # it stays away from every database


@unittest.skipUnless(FILE.with_name("collector").is_dir(), "no sources here")
class ScannerImage(unittest.TestCase):
    def test_it_has_every_file_that_the_rules_need(self):
        """It copies single files, so a new kind of data file would be missing there, and only there."""
        text = (FILE.with_name("collector") / "scanner.Dockerfile").read_text()
        for path in (FILE.parent / "src/easm/recon").iterdir():
            if path.is_file():
                with self.subTest(path.name):
                    self.assertIn(f"src/easm/recon/*{path.suffix} ", text)


class PackageData(unittest.TestCase):
    def test_the_installed_package_has_its_files(self):
        package = resources.files("easm")
        for path in ("recon/kinds.yml", "recon/playbooks.yml", "recon/common_rules.yml", "recon/demo_story.yml",
                     "recon/public_suffixes.txt.gz",
                     "scan/presets/passive.yml", "scan/presets/standard.yml", "scan/presets/full.yml",
                     "ui/index.html", "ui/style.css", "ui/app.js"):
            with self.subTest(path):
                self.assertTrue(package.joinpath(path).is_file())


if __name__ == "__main__":
    unittest.main()
