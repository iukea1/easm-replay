"""Automatic labels of a service: what it is for, by plain rules that say why. The words and patterns are in labels.yml.

They help people to read the inventory and decide nothing: owner rules and alerts go by people's own tags only.
"""
import fnmatch
import functools
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import bundled, intel
from .scope import registrable

FILE = Path(__file__).with_name("labels.yml")
# In the order in which people see them. Saved with people's answers, so an id never changes.
IDS = ("database", "remote-access", "internal-tool", "test-or-old", "sign-in", "payments", "api", "mail", "files",
       "public-site", "error-page", "empty-page")  # fmt: skip
OFFICE = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
LONGEST = 200  # characters of a title or a redirect that count, and that a reason repeats


# The file


@dataclass(frozen=True)
class Label:
    id: str
    name: str
    every_port: bool = False
    ports: dict = field(default_factory=dict)  # port -> reason
    words: frozenset = frozenset()
    tech: tuple = ()  # as "argo cd", see intel.words
    title: re.Pattern | None = None
    not_title: re.Pattern | None = None
    findings: dict = field(default_factory=dict)  # module, may have a * -> reason


@dataclass(frozen=True)
class Rules:
    labels: tuple
    other_meaning: re.Pattern
    unless_title: dict  # word -> pattern
    login_path: re.Pattern
    blocked: re.Pattern
    welcome: re.Pattern
    parked: re.Pattern


def read(book):
    """The Rules of a file like labels.yml. ValueError, TypeError or KeyError if anything in it is misspelled."""
    book = dict(book)
    known = tuple(map(_label, book.pop("labels")))
    if tuple(label.id for label in known) != IDS:
        raise ValueError(f"the labels must be {', '.join(IDS)}")
    words = [word for label in known for word in label.words]
    if twice := {word for word in words if words.count(word) > 1}:
        raise ValueError(f"words of two labels: {twice}")
    unless = {_word(word): _pattern(text) for word, text in book.pop("unless_title").items()}
    return Rules(labels=known, unless_title=unless, **{key: _pattern(text) for key, text in book.items()})


def _label(entry):
    made = {**entry, "name": _text(entry["name"])}
    if "words" in entry:
        made["words"] = frozenset(map(_word, _text(entry["words"]).split()))
    if "tech" in entry:
        if not isinstance(entry["tech"], list):
            raise ValueError("technologies are a list")
        made["tech"] = tuple(_text(" ".join(intel.words(_text(name)))) for name in entry["tech"])
    if "ports" in entry:
        made["ports"] = {_port(port): _reason(group["why"], port) for group in entry["ports"] for port in group["are"]}
    if "findings" in entry:
        made["findings"] = {_text(module): _text(why) for module, why in entry["findings"].items()}
    return Label(**made | {key: _pattern(entry[key]) for key in ("title", "not_title") if key in entry})


def _text(value):
    """YAML reads some words as something else, such as "no"."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{value!r} is no text")
    return value


def _word(value):
    if not re.fullmatch("[a-z]+", _text(value)):  # `_name` never finds another one
        raise ValueError(f"{value!r} is not one word of small letters")
    return value


def _port(value):
    if type(value) is not int or not 0 < value < 65536:
        raise ValueError(f"{value!r} is no port")
    return value


def _reason(text, port):
    if "{}" not in _text(text):
        raise ValueError(f"{text!r} does not name the port")
    return text.format(port)


def _pattern(texts):
    """One pattern, or a list of which any may fit."""
    texts = list(map(_text, texts if isinstance(texts, list) and texts else [texts]))
    try:
        for text in texts:  # each on its own, as two halves could make a whole
            re.compile(text)
        return re.compile("|".join(texts), re.IGNORECASE)
    except re.error as error:
        raise ValueError(f"{texts} are no patterns: {error}") from None


RULES = read(bundled.read(FILE))  # with the import, so that a broken file stops the program and not a request
WORDS = {label.id: label.words for label in RULES.labels}
KNOWN = frozenset().union(*WORDS.values())


# The rules


def find(row, findings=()):
    """[{id, name, why}] of a row of recon.services.rows, in the order of IDS.

    It may have more than those have: `redirect`, where the page sends people, and `login`, whether one of its pages
    has a password field. `findings` are the issues of this service that are still there. Those found on another server
    say nothing: BBOT asks Microsoft about each domain, and gives what it finds there to our host."""
    host, port, status = row["host"], row["port"], row["status"]
    title, web = " ".join(row["title"][: LONGEST * 5].split())[:LONGEST], bool(row["url"])
    front, words = _name(host)
    words = {word: as_written for word, as_written in words.items()
             if not (word in RULES.unless_title and RULES.unless_title[word].search(title))}
    why = {}  # id -> the first reason, so the clearest ones come first

    def in_name(label):
        if hit := next((as_written for word, as_written in words.items() if word in label.words), None):
            why.setdefault(label.id, f"The name contains “{hit}”")

    for label in RULES.labels:
        if port in label.ports:
            why[label.id] = label.ports[port]
        if label.id == "test-or-old":  # a test system says so in its name, more clearly than anywhere else
            in_name(label)

    # What it shows
    empty = web and _is_empty(title, status)
    if empty:
        why["empty-page"] = f"The page title is “{title}”"
    software = [(tech["name"], [f" {' '.join(intel.words(name))} " for name in (tech["name"], *tech.get("raw", ()))])
                for tech in row["tech"]]
    for label in RULES.labels:
        if hit := next((name for name, spellings in software
                        if any(f" {known} " in spelling for known in label.tech for spelling in spellings)), None):
            why.setdefault(label.id, f"It runs {hit}")
        if web and label.title and label.title.search(title) and not (label.not_title and label.not_title.search(title)):
            why.setdefault(label.id, f"The page title is “{title}”")
    if to := _login_page(row.get("redirect") or "", host):
        why.setdefault("sign-in", f"It sends you to {to}")
    if row.get("login"):
        why.setdefault("sign-in", "One of its pages has a password field")
    modules = {found["module"] for found in findings if _server(found["url"]) == host}
    for label in RULES.labels:
        for module, reason in label.findings.items():
            if fnmatch.filter(modules, module):
                why.setdefault(label.id, reason)

    # What its name and its addresses say. What is there beats the name: an empty page called "shop" sells nothing.
    website = (web or port in (80, 443)) and not empty
    for label in RULES.labels:
        if label.id != "public-site" and (label.every_port or website):
            in_name(label)
    if year := re.search(r"(?<!\d)20\d\d(?!\d)", front):
        if year[0] < row["last_seen"][:4]:  # not the clock, so that the same scans always give the same labels
            why.setdefault("test-or-old", f"The name contains the year {year[0]}")
    ips = [ipaddress.ip_address(ip) for ip in row["ips"]]
    if ips and all(any(ip in net for net in OFFICE) for ip in ips):
        where = "It has an office address" if row["ips"][0] == host else f"It points to {ips[0]}, an office address"
        why.setdefault("internal-tool", where)
    if website and status not in (401, 403) and not {"test-or-old", "internal-tool"} & why.keys():
        in_name(RULES.labels[IDS.index("public-site")])
        if web and host == registrable(host, platforms=False):
            why.setdefault("public-site", "It is the main name of the domain")

    # What it answers
    if web and status == 401 and "api" not in why:
        why.setdefault("sign-in", "It asks for a login first (401)")
    if web and status and not empty and not (status == 429 or RULES.blocked.search(title)):
        quiet = {"api", "files", "mail", "sign-in"} & why.keys()  # an empty front page is normal there
        if status >= 500 or status >= 400 and status not in (401, 407) and not quiet:
            why["error-page"] = "It refuses visitors (403)" if status == 403 else f"It answers with an error ({status})"
    return [{"id": label.id, "name": label.name, "why": why[label.id]} for label in RULES.labels if label.id in why]


@functools.lru_cache(4096)  # rows of a host follow each other, and names repeat from State to State
def _name(host):
    """(what stands before the registered domain, {word: as written there}).

    The domain never counts, or everything of a company called "Test" would be a test system. At a platform such as
    herokuapp.com, people chose the name before it."""
    domain = registrable(host, platforms=False)
    front = host.removesuffix(domain).rstrip(".") if domain else ""
    words = {}
    for as_written in re.split(r"[\s._-]+", RULES.other_meaning.sub(" ", front)):
        word = as_written.strip("0123456789")
        if not word:
            continue
        words.setdefault(word, as_written)
        for cut in range(3, len(word) - 2) if word not in KNOWN else ():
            parts = {word[:cut], word[cut:]}  # "apitest": two known words, one of them for a test system
            if parts <= KNOWN and parts & WORDS["test-or-old"]:
                for part in sorted(parts):
                    words.setdefault(part, as_written)
    return front, words


def _is_empty(title, status):
    """Nobody has put anything there yet, or not any more."""
    if status in (200, 403, None) and RULES.welcome.fullmatch(title):
        return True
    return (status or 200) < 500 and bool(RULES.parked.search(title))


def _server(url):
    try:
        return urlsplit(url or "").hostname
    except ValueError:  # a server may write anything
        return None


def _login_page(redirect, host):
    """Where a redirect leads, if that is a login page, or "". Without the query, which can hold secrets."""
    try:
        parts = urlsplit(redirect[:LONGEST])
        there = parts.hostname or ""
    except ValueError:  # a server may write anything
        return ""
    there = "" if there == host else there
    path = parts.path.partition(";")[0]  # ;jsessionid=…
    if RULES.login_path.search(path):
        return there + path
    return there if there and _name(there)[1].keys() & WORDS["sign-in"] else ""
