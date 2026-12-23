"""Makes demo_state.json.gz: the State that recon-recursion itself builds for its fictional companies.

Run it in a checkout of recon-recursion, with a Python that has its version of BBOT (3.1.1):
  F=.../easm-replay/tests/fixtures; PYTHONPATH=. python $F/make_demo_state.py $F/demo_state.json.gz
It scans nothing and writes only to a temporary folder and the given file. The same input gives the same bytes.
"""
import datetime
import gzip
import json
import sys
import tempfile
from pathlib import Path

import kit
from kit import demo, intel, model, view

NOW = datetime.datetime(2026, 12, 23, 12, 0, tzinfo=datetime.timezone.utc)  # test_demo.py has the same


class Frozen(datetime.datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)


datetime.datetime = Frozen
intel._now = lambda: f"{NOW:%Y-%m-%dT%H:%M:%SZ}"

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    demo.create(root, NOW)
    model.SCANS, model.STATE, kit.TARGETS = root / "scans", root / "state", root / "targets"
    found = {name: view.build(name, demo=True) for name in view.names()}
text = json.dumps(found, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
Path(sys.argv[1]).write_bytes(gzip.compress(text.encode(), 9, mtime=0))
