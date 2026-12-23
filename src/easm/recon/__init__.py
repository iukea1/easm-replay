"""What recon-recursion makes of a scan: snapshots, issues, scores and advice.

Everything here is pure. Data comes in as arguments and goes out as a result; nothing is kept between calls, so
nothing of one customer can reach another.
"""
import re

TARGET = re.compile(r'[a-z0-9][a-z0-9-]*')


class KitError(Exception):
    """A problem the user can fix, in one line."""
