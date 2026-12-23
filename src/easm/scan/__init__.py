"""Scanning. Runs in the BBOT container, which has no database, no evidence and no secrets of its own.

Only the standard library, PyYAML, bbot and those modules of easm.recon that need nothing else may be
imported here. The worker on the other side of the spool folder (see `spool`) judges everything this
package writes as text from a stranger.
"""

from pathlib import Path

PRESETS = Path(__file__).resolve().parent / "presets"
