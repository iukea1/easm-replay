"""What a technology is: its proper spelling, its type and what it does. The knowledge is in technologies.yml.

Only for people to read. Rules and the search for affected hosts go by the name as the scan gave it.
"""
import functools
import re
from pathlib import Path

from . import bundled, intel

FILE = Path(__file__).with_name("technologies.yml")
OTHER = "other"


@functools.cache
def _book():
    """{words of a spelling: entry}. As words, because scanners write next.js, Next.JS and next_js."""
    return {intel.words(name): entry for entry in bundled.read(FILE) for name in (entry["name"], *entry.get("also", ()))}


def about(name, cpe=""):
    """{name, category, text}. What nobody described keeps its name, is of the type "other" and has no text."""
    entry = _find(name, cpe) or {"name": name, "category": OTHER, "text": ""}
    return {key: entry[key] for key in ("name", "category", "text")}


def proper(text):
    """The proper spelling of what a person typed, which may end in a version: "httpd 2.4"."""
    name, version = re.fullmatch(r"(.*?)((?:\s+v?\d\S*)?)", text, re.DOTALL).groups()
    return about(text)["name"] if _find(text) else about(name)["name"] + version


@functools.lru_cache(4096)  # a large target names the same few on every service
def _find(name, cpe=""):
    words = intel.words(name)
    if found := _book().get(words) or _book().get(intel.words(_product(cpe))):
        return found
    # Several only if two products share a spelling. Then nobody knows which one it is.
    others = {entry["name"]: entry for spelling in intel.variants(words) if (entry := _book().get(spelling))}
    return next(iter(others.values())) if len(others) == 1 else None


def _product(cpe):
    """"http_server" of cpe:/a:apache:http_server:2.4 and of cpe:2.3:a:apache:http_server:2.4"""
    parts = re.sub(r"^cpe:(/|2\.3:)", "", cpe).split(":")
    return re.sub(r"\\(.)", r"\1", parts[2]) if len(parts) > 2 else ""
