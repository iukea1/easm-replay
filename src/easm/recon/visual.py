"""Spot websites that look different from the scan before.

A screenshot is reduced to a small signature: the brightness and the contrast of a 32x32 grid.
The share of the page's content that changed is combined with title, status and page hash, so
that clocks, banners and blocked requests stay quiet. Titles and paths are untrusted.
"""

import re
from collections import Counter
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from . import jpeg
from .diff import VERIFY

GRID = 32
LONGEST_PATH = 500
CLEAR = 45  # percent of the content that must differ; noise measures up to 20, a different page 60 or more
BIG = 75
SHIFT = 4  # rows; a new banner pushes the same page down
SMALLEST_CONTENT = GRID * GRID // 16  # so that one changed line on an almost empty page stays small
REFUSED = {401, 403, 407, 429}  # says something about access, nothing about how the page looks

LOGIN = re.compile(
    r"\b(log[ -]?[io]n|sign[ -]?[io]n|admin|administrat(or|ion) (panel|console|area)|phpmyadmin|webmin|cpanel"
    r"|control panel|management console|authentication|anmeld(en|ung)|connexion|iniciar sesi[oó]n|inloggen|accedi)\b",
    re.I,
)
LOGIN_PATH = re.compile(
    r"/(log-?[io]n|sign-?[io]n|(wp-)?admin(istrator)?|wp-login|auth|sso|phpmyadmin|manager)(/|\.|$)", re.I
)
DEFACED = re.compile(
    r"\bh[a4](ck|x{1,2}|xx?0r)[e3]d by\b|\bstamped by\b|\bh4ck[e3]d\b|\b[p0]wn[e3]d\b|\bdefaced\b"
    r"|\bgr[e3]{2}t[sz] (to|from)\b|\bcyber army\b",
    re.I,
)
BLOCKED = re.compile(
    r"just a moment|attention required|access denied|request (blocked|rejected)|are you (a )?(human|robot)|captcha"
    r"|checking your browser|security check|too many requests",
    re.I,
)
PAUSED = re.compile(r"maintenance|coming soon|under construction|be right back|unavailable|\berror\b|not found", re.I)
WELCOME = re.compile(
    r"welcome to (nginx|openresty|centos|jboss|wildfly|xampp|caddy)\b.*|(apache2? .*)?it works!?"
    r"|(apache2? )?(ubuntu |debian )?(apache2? )?default page(: it works)?"
    r"|(apache )?(http server )?test page( for the| powered by|$).*|(iis ?[\d.]*( windows( server)?)?)"
    r"|(microsoft )?internet information services( [\d.]+)?|apache tomcat(/[\d.]+)?"
    r"|default web ?site page|web server's default page|domain default page|default (parallels )?plesk page",
    re.I,
)
PARKED = re.compile(
    r"[\w-]+\.[a-z]{2,} (is |may be )(for sale|parked)\b"
    r"|\bdomain( name)? (is |may be )?(for sale|parked|parking|expired)\b"
    r"|\bparked (domain|free|page)\b|^parked$|\bbuy this domain\b|\b(sedoparking|hugedomains)\b|^future home of\b"
    r"|\b(account|website|site) (has been |is )?suspended\b",
    re.I,
)
ORDER = ("defaced?", "new-login", "changed")


def shot(snapshot, site):
    """The name of the site's screenshot in its run, or "" if it is no plain path to a picture in there."""
    name = site.get("screenshot")
    if not isinstance(name, str) or not name.isprintable() or len(name) > LONGEST_PATH or "\\" in name:
        return ""
    path = PurePosixPath(name)
    inside = not path.is_absolute() and ".." not in path.parts and path.suffix.lower() in (".jpeg", ".jpg", ".png")
    return path.as_posix() if inside else ""


def signature(data):
    """Brightness and contrast of each grid cell as bytes, or None if the image cannot be read."""
    small = jpeg.thumbnail(data)
    if not small or small[0] < GRID or small[1] < GRID:
        return None
    width, height, grey = small
    light, contrast = bytearray(), bytearray()
    for row in range(GRID):
        lines = range(row * height // GRID, (row + 1) * height // GRID)
        for column in range(GRID):
            left, right = column * width // GRID, (column + 1) * width // GRID
            cell = b"".join(grey[y * width + left : y * width + right] for y in lines)
            if cell.count(cell[0]) == len(cell):  # most of a page is plain
                light.append(cell[0])
                contrast.append(0)
                continue
            mean = sum(cell) // len(cell)
            light.append(mean)
            contrast.append(sum(abs(value - mean) for value in cell) // len(cell))
    return bytes(light + contrast)


def _content(sign):
    """The cells that show more than the page's plain background."""
    cells = GRID * GRID
    background = Counter(sign[:cells]).most_common(1)[0][0]
    return {i for i in range(cells) if abs(sign[i] - background) > 6 or sign[cells + i] > 3}


def distance(old, new):
    """Percent of the content that differs, 0-100. Forgives content that moved up or down a little."""
    if old == new:  # as nearly always from one scan to the next
        return 0
    cells = GRID * GRID
    before, after = _content(old), _content(new)
    best = 100
    for rows in range(-SHIFT, SHIFT + 1):
        moved = rows * GRID
        shared = range(max(0, -moved), min(cells, cells - moved))
        changed = seen = 0
        for i in shared:
            j = i + moved
            seen += i in before or j in after
            faint, strong = old[cells + i], new[cells + j]
            if faint > strong:
                faint, strong = strong, faint
            changed += abs(old[i] - new[j]) > 16 or strong - faint > 12 or (faint <= 1 and strong >= 5)
        best = min(best, 100 * changed // max(seen, SMALLEST_CONTENT))
    return best


def _sign(run, file, picture, cache):
    """(the file is there, its signature or None). A cache keeps both, so that each picture is read once."""
    key = (run, file)
    known = cache.get(key) if cache is not None else None
    if known is None:
        data = picture(run, file) if file else None
        known = (data is not None, signature(data) if data and len(data) <= jpeg.MAX_BYTES else None)
        if cache is not None and file:
            cache[key] = known
    return known


def clean(title, limit=60):
    text = " ".join("".join(c if c.isprintable() else " " for c in str(title or "")).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _is_login(site):
    return bool(LOGIN.search(clean(site["title"], 200)) or LOGIN_PATH.search(urlsplit(site["url"]).path))


def _words(text):
    return set(re.findall(r"[^\W\d_]{3,}", str(text).lower()))


def _new_title(old, new):
    """True if not a single word survived, and the new title does not name the site either."""
    before, after = _words(old["title"]), _words(new["title"])
    host = re.sub(r"[^a-z]", "", str(new["host"]).lower())
    return bool(before and after) and not before & after and not any(word in host for word in after)


def _difference(signs, files):
    """Percent, or None if there are no two readable pictures of the same page."""
    if not all(files):
        return None
    names = [PurePosixPath(file).name for file in files]
    if names[0] != names[1] and all(name.startswith("http") for name in names):
        return None  # gowitness names a file after its URL, so these are two different pages
    return distance(*signs) if all(signs) and all(map(_content, signs)) else None


def _judge(old, new, difference):
    """(kind, summary), or None if there is nothing worth a look."""
    status = new["status"] or 200
    titles = clean(old["title"], 200), clean(new["title"], 200)
    if any(map(BLOCKED.search, titles)) or (old["status"] or 200) >= 400:
        return None  # one of the two is not the real page
    if status < 400 or status in REFUSED:
        if _is_login(new) and not _is_login(old):
            return "new-login", "This page now asks people to log in."
    if status in REFUSED:
        return None
    worded = DEFACED.search(titles[1]) and not DEFACED.search(titles[0])
    if worded and (difference is None or difference >= CLEAR):
        return "defaced?", f"The title now reads “{clean(new['title'])}”. Check it right away."
    # Same page source but another picture is mostly slow loading, so ask for more.
    same_source = old["body_hash"] and old["body_hash"] == new["body_hash"]
    if difference is None or difference < (BIG if same_source else CLEAR):
        return None
    if status >= 400:
        return "changed", f"The page now shows an error ({status})."
    if WELCOME.fullmatch(titles[1]):
        return "changed", "The page was replaced by a web server welcome page."
    if PARKED.search(titles[1]):
        return "changed", "The page was replaced by a parking page."
    if PAUSED.search(titles[1]):
        return "changed", "The page now shows a notice in place of its content."
    if difference >= BIG and _new_title(old, new):
        return "defaced?", "The page and its title changed completely. Check that this was planned."
    return "changed", "The page looks clearly different."


def latest_pair(snaps):
    """The newest finished scan that saw websites, and the one before it with the same profile."""
    newest = None
    for snapshot in sorted(snaps, key=lambda s: (s.stamp, s.name), reverse=True):
        if not snapshot.finished or not snapshot.sites or snapshot.profile.startswith(VERIFY):
            continue
        if newest and snapshot.profile == newest.profile:
            return snapshot, newest
        newest = newest or snapshot
    return None


def compare(snaps, picture, cache=None):
    """Sites that look different now, the most urgent first. picture(run, file): the bytes, or None if not kept.

    `cache`: any dict that belongs to this tenant alone, to read each picture once.
    """
    pair = latest_pair(snaps)
    if not pair:
        return []
    found = []
    for origin in sorted(pair[0].sites.keys() & pair[1].sites.keys()):
        sites = [snapshot.sites[origin] for snapshot in pair]
        files = [shot(snapshot, site) for snapshot, site in zip(pair, sites)]
        signs = [_sign(snapshot.name, file, picture, cache) for snapshot, file in zip(pair, files)]
        files = [file if there else "" for file, (there, _) in zip(files, signs)]
        difference = _difference([sign for _, sign in signs], files)
        verdict = _judge(*sites, difference)
        if verdict:
            before, after = (
                {"scan": snapshot.name, "file": file, "title": clean(site["title"], 200)}
                for snapshot, file, site in zip(pair, files, sites)
            )
            found.append(
                {
                    "url": sites[1]["url"],
                    "host": sites[1]["host"],
                    "kind": verdict[0],
                    "summary": verdict[1],
                    "before": before,
                    "after": after,
                    "difference": difference,
                }
            )
    return sorted(found, key=lambda item: (ORDER.index(item["kind"]), -(item["difference"] or 0), item["url"]))
