"""Who closes what: rules such as "*.shop.example.com belongs to the Payments team".

A name that a person gave to one issue always wins. Then the most precise rule counts:
the exact host, the longest pattern, and last a tag of the asset.
"""

import re

from . import KitError

HOST = re.compile(r"(\*\.)?[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+|[0-9a-f:.]{3,45}")
MOST = 1000


def pattern(text):
    text = "".join(filter(str.isprintable, " ".join(str(text or "").split())))
    if text.lower().startswith("tag:") and text[4:].strip():
        return f"tag:{text[4:].strip()[:60]}"
    text = text.lower().rstrip(".")
    if not HOST.fullmatch(text):
        raise KitError(f"'{text[:80]}' is not a host. Use shop.example.com, *.shop.example.com or tag:Berlin")
    return text


def save(record, what, owner):
    """The record, {pattern: owner}, with one rule added or changed. Without an owner, the rule is removed."""
    what, rules = pattern(what), dict(record)
    owner = "".join(filter(str.isprintable, " ".join(str(owner or "").split())))[:100]
    if owner:
        rules[what] = owner
    elif rules.pop(what, None) is None:
        raise KitError(f"there is no owner for '{what}'")
    if len(rules) > MOST:
        raise KitError(f"at most {MOST} owners can be entered. Use patterns such as *.example.com")
    return rules


def find(rules, host, tags=()):
    """(owner, the rule that says so), or two empty texts."""
    if host in rules:
        return rules[host], host
    fits = [p for p in rules if p.startswith("*.") and host.endswith(p[1:])]
    if fits:
        best = max(fits, key=len)
        return rules[best], best
    tagged = {tag.lower() for tag in tags}
    best = next((p for p in sorted(rules) if p.startswith("tag:") and p[4:].lower() in tagged), "")
    return (rules[best], best) if best else ("", "")


def assign(rules, issues, assets):
    """Fill in `owner` where nobody was named, and `owner_rule` with the reason. Changes the issues in place."""
    tags = {a["host"]: a["mine"]["tags"] for a in assets}
    for issue in issues:
        issue["owner_rule"] = ""
        if not issue["owner"]:
            issue["owner"], issue["owner_rule"] = find(rules, issue["host"], tags.get(issue["host"], ()))
    rows = sorted(rules.items(), key=lambda row: (row[1].lower(), row[0]))
    return [{"what": what, "owner": owner} for what, owner in rows]
