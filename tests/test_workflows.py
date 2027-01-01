"""What GitHub does for us: CI, which has to stay free, and updates.

GitHub charges nothing for its standard runners in a public repository, but larger ones always cost."""
import json
import re
import sys
import tomllib
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ci_reuse  # noqa: E402

FOLDER = Path(__file__).resolve().parents[1] / ".github/workflows"
FREE = re.compile(r"ubuntu-(latest|\d\d\.\d\d)(-arm)?")
AT_ONCE = 20  # jobs of the Free plan, for all runs together. The rest wait


@unittest.skipUnless(FOLDER.is_dir(), "no workflows here")
class Free(unittest.TestCase):
    def test_every_job_uses_a_standard_runner_and_ends(self):
        for path in sorted(FOLDER.glob("*.y*ml")):
            jobs, count = yaml.safe_load(path.read_text())["jobs"], 0
            for name, job in jobs.items():
                with self.subTest(f"{path.name}: {name}"):
                    self.assertRegex(job["runs-on"], rf"\A{FREE.pattern}\Z")
                    self.assertLessEqual(job["timeout-minutes"], 30)
                # A list that a job makes up is as long as the longest one in the file.
                sizes = [len(values) if isinstance(values, list) else
                         max(len(json.loads(one)) for one in re.findall(r"='(\[.*?\])'", path.read_text()))
                         for values in job.get("strategy", {}).get("matrix", {}).values()]
                count += max(1, *sizes) if sizes else 1
            self.assertLessEqual(count, AT_ONCE // 2, f"{path.name}: two runs should fit")


    def test_a_result_is_taken_only_from_jobs_that_exist(self):
        jobs = yaml.safe_load((FOLDER / "ci.yml").read_text())["jobs"]
        self.assertEqual({name.split(" ")[0] for name in ci_reuse.NEEDED}, set(jobs))
        text = (FOLDER / "ci.yml").read_text()
        self.assertIn("name: Tested ${{ github.sha }} for pull request ${{ github.event.pull_request.number || 'none' }}", text)
        newest = json.loads(re.search(r"newest='(.*?)'", text)[1])
        self.assertEqual([f"test ({one})" for one in newest], [name for name in ci_reuse.NEEDED if " " in name])


@unittest.skipUnless(FOLDER.is_dir(), "no settings of GitHub here")
class Updates(unittest.TestCase):
    def test_dependabot_offers_only_what_uv_can_see(self):
        root = FOLDER.parents[1]
        number, unit = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["uv"]["exclude-newer"].split()
        self.assertEqual(unit, "days")
        updates = yaml.safe_load((root / ".github/dependabot.yml").read_text())["updates"]
        cooldown = next(one for one in updates if one["package-ecosystem"] == "uv").get("cooldown", {})
        self.assertGreater(cooldown.get("default-days", 3), int(number))  # 3 is what GitHub takes without one


if __name__ == "__main__":
    unittest.main()
