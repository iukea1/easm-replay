"""What a technology is: its proper spelling, its type and what it does. The knowledge is in technologies.yml.

Only for people to read. Rules and the search for affected hosts go by the name as the scan gave it.
"""
import functools
import itertools
import re
from pathlib import Path

from . import bundled, intel

FILE = Path(__file__).with_name("technologies.yml")
OTHER = "other"


# What may be cut off the end of a name. Not the rest of intel.SUFFIXES: Spring Data is not Spring.
EDITIONS = set("edition editions enterprise community ce ee".split())


def words(text):
    """The words of a name, because scanners write next.js, Next.JS and next_js. A dot in front counts: NET is not .NET."""
    return intel.words(re.sub(r"(?<!\w)\.(?=\w)", "dot ", str(text or "")))


@functools.cache
def _book():
    """{words of a spelling: entry}"""
    return {words(name): entry for entry in bundled.read(FILE) for name in (entry["name"], *entry.get("also", ()))}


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
    name = words(name)
    if found := _book().get(name) or _by_cpe(cpe):
        return found
    if not set(itertools.takewhile(intel.SUFFIXES.__contains__, reversed(name))) <= EDITIONS:
        return None  # a wrong product is worse than none
    # Several only if two products share a spelling. Then nobody knows which one it is.
    others = {entry["name"]: entry for spelling in intel.variants(name) if (entry := _book().get(spelling))}
    return next(iter(others.values())) if len(others) == 1 else None


def _by_cpe(cpe):
    """The entry for cpe:/a:apache:http_server:2.4 or cpe:2.3:a:apache:http_server:2.4, if the maker is the right one."""
    parts = [re.sub(r"\\(.)", r"\1", part) for part in re.sub(r"^cpe:(/|2\.3:)", "", cpe).split(":")]
    if len(parts) < 3 or not (entry := _book().get(words(parts[2]))):
        return None
    maker = words(parts[1].removesuffix("_project"))
    makers = {words(name.removesuffix("_project")) for name in entry.get("maker", ())}
    return entry if maker in makers or _book().get(maker) is entry else None
