"""CI has to stay free. GitHub charges nothing for its standard runners in a public repository, but larger ones always cost."""
import re
import unittest
from pathlib import Path

import yaml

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
                sizes = [len(values) for values in job.get("strategy", {}).get("matrix", {}).values()]
                count += max(1, *sizes) if sizes else 1
            self.assertLessEqual(count, AT_ONCE // 2, f"{path.name}: two runs should fit")


if __name__ == "__main__":
    unittest.main()
