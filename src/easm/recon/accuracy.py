"""How good the automatic answers to "is this ours?" are, measured with labels: what people say is true.

The scoring is asked again without anything that people answered. Otherwise it would repeat their answers, and look
perfect. Then its answers are compared with the labels, in two groups that are never mixed into one rate:

  asserted  from a file of labels, which somebody wrote down without being asked by the app
  answered  given in the app, which mostly asks about assets that the scoring was unsure of

A report names hosts of one customer. It belongs to that customer, and never into a public repository.
"""

import dataclasses
import json
import math

from . import KitError, assets, view
from .family import registered

FORMAT = 1  # of a saved report
ENOUGH = 30  # labels behind a rate. With fewer, only the counts are shown. A convention, not a proof
MAX_SOURCE = 200
GROUPS = {"asserted": "Asserted, from the file of labels", "answered": "Answered in the app"}
RATES = {
    "precision": "Right when it says verified",
    "found": "Of the company's own, verified automatically",
    "left": "Left for a person",
}
VERIFIED, HUMAN = "verified", ("confirmed", "rejected")


# Labels


def _once(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key appears twice")
    return found


def read_labels(text):
    """[{host, answer, source}] of a file with one JSON object in each line. KitError names the first bad line.

    Messages never repeat what the file says, because it may be another customer's."""
    lines = text.split("\n")
    if not lines[-1].strip():  # the end of the last line
        lines.pop()
    found, seen = [], {}
    for number, line in enumerate(lines, 1):

        def refuse(why, number=number):
            raise KitError(f"line {number} of the labels: {why}") from None

        try:
            row = json.loads(line, object_pairs_hook=_once)
        except (ValueError, RecursionError):
            refuse("this is not a JSON object")
        if not isinstance(row, dict) or row.keys() != {"host", "answer", "source"}:
            refuse('it needs "host", "answer" and "source", and nothing else')
        host, answer, source = row["host"], row["answer"], row["source"]
        if answer not in ("yes", "no"):
            refuse('"answer" must be "yes" or "no"')
        if not isinstance(source, str) or not source.strip() or not source.isprintable() or len(source) > MAX_SOURCE:
            refuse(f'"source" must say where the answer comes from, in one line of at most {MAX_SOURCE} characters')
        try:
            host = assets._host(host if isinstance(host, str) else "")
        except KitError:
            refuse('"host" is not a host name or IP address')
        if host not in seen:
            seen[host] = number, answer
            found.append({"host": host, "answer": answer, "source": source})
        elif seen[host][1] != answer:
            refuse(f"it contradicts line {seen[host][0]}")
    return found


def merge(record, given):
    """({host: {answer, source, group}}, [hosts with contradicting answers]). `record`: the target's `assets`."""
    labels = {row["host"]: {**row, "group": "asserted"} for row in given}
    contradicted = []
    for host, row in record.items():
        answer = row.get("mine")
        if answer not in ("yes", "no"):
            continue
        if host not in labels:
            labels[host] = {"host": host, "answer": answer, "source": "the app", "group": "answered"}
        elif labels[host]["answer"] != answer:
            contradicted.append(host)
    for host in contradicted:
        del labels[host]
    return labels, sorted(contradicted)


# Asking again, without the answers


def blind(ws, hosts):
    """`view.body` of the Workspace as if nobody had answered anything. `hosts`: those that need a judgement.

    Tags are left out, too: "Vendor" is an answer. So is a suggested domain that somebody rejected."""
    records = dict(ws.records)
    old = records.get("assets") or {}
    at = view.iso(ws.now)
    records["assets"] = {h: {"mine": "", "tags": [], "at": old.get(h, {}).get("at", at)} for h in sorted(hosts)}
    if records.get("family"):
        records["family"] = {**records["family"], "not_ours": []}
    return view.body(dataclasses.replace(ws, records=records, picture=lambda run, file: None, signs=None))


# The numbers


def rate(count, of):
    """{count, of, rate, low, high}. low to high: the 95% Wilson score interval, for labels picked at random."""
    if of < ENOUGH:
        return {"count": count, "of": of, "rate": None, "low": None, "high": None}
    z, p = 1.96, count / of
    middle, width = p + z * z / (2 * of), z * math.sqrt(p * (1 - p) / of + z * z / (4 * of * of))
    low, high = ((middle + side) / (1 + z * z / of) for side in (-width, width))
    return {"count": count, "of": of, "rate": round(p, 3), "low": round(max(0, low), 3), "high": round(min(1, high), 3)}


def _group(rows):
    yours = [row for row in rows if row["answer"] == "yes"]
    sure = [row for row in rows if row["state"] == VERIFIED]
    right = sum(row["answer"] == "yes" for row in sure)
    states = {}
    for row in rows:
        states.setdefault(row["state"], {"yes": 0, "no": 0})[row["answer"]] += 1
    return {
        "labels": len(rows), "yours": len(yours), "not_yours": len(rows) - len(yours),
        "precision": rate(right, len(sure)), "found": rate(right, len(yours)),
        "left": rate(len(rows) - len(sure), len(rows)), "states": states,
    }  # fmt: skip


def _known(asset, related):
    """Whether there is evidence about the asset: a scan saw it, or its domain is one of the related ones."""
    seen = any(asset.get(key) for key in ("last_seen", "ips", "ports", "sites", "tech"))
    return seen or (registered(asset["host"]) or asset["host"]) in related


def measure(judged, labels, contradicted=(), related=(), entered=()):
    """{groups, wrong, assets, not_measured}. `judged`: assets with a `mine` that knows no answers of people.

    `labels` and `contradicted` come from `merge`. `related`: domains with evidence that they belong to the company.
    `entered`: domains that a person named as the company's; a label "yes" for one says the same thing twice."""
    by_host = {asset["host"]: asset for asset in judged}
    rows, wrong, missed = [], [], {"unseen": 0, "entered": 0, "contradicted": list(contradicted)}
    for host, label in sorted(labels.items()):
        asset = by_host.get(host)
        if host in entered:
            missed["entered"] += 1
            continue
        if not asset or not _known(asset, related):
            missed["unseen"] += 1
            continue
        mine = asset["mine"]
        if mine["state"] in HUMAN:
            raise KitError("these assets were judged with people's answers, so they can't be measured with them")
        row = {**label, "state": mine["state"], "score": mine["score"]}
        rows.append(row)
        if row["state"] == VERIFIED and row["answer"] == "no":
            wrong.append({"host": host, "score": mine["score"], "why": list(mine["why"]),
                          "scope": mine.get("scope", ""), "seed": bool(mine.get("seed")), "group": label["group"], "source": label["source"]})
    groups = {name: _group([row for row in rows if row["group"] == name]) for name in GROUPS}
    return {"groups": groups, "wrong": wrong, "assets": rows, "not_measured": missed}


def report(ws, given):
    """How the scoring of today does on one target. `ws`: its view.Workspace. `given`: from `read_labels`, or []."""
    labels, contradicted = merge(ws.records.get("assets") or {}, given)
    body = blind(ws, labels)
    family = ws.records.get("family") or {}
    entered = {domain for company in family.get("entered") or () for domain in company["domains"]}
    related = {domain["domain"] for domain in body["family"]["domains"]}
    scans = body["scans"]
    return {
        "format": FORMAT, "tenant": ws.tenant, "target": ws.target,
        "scoring": str(getattr(assets, "SCORING", "unversioned")),
        "evidence": {"scans": len(scans), "last_scan": scans[0]["at"] if scans else None,
                     "day": ws.now.date().isoformat()},
        **measure(body["assets"], labels, contradicted, related, entered),
    }  # fmt: skip


# Comparing with a saved report


def load(text):
    """A report that was saved as JSON."""
    try:
        found = json.loads(text)
        if found["format"] != FORMAT:
            raise KitError(f"the baseline has another format than {FORMAT}. Save it again")
        rows, hosts = found["assets"], {row["host"] for row in found["assets"]}
        good = (
            all(isinstance(found[key], str) for key in ("tenant", "target", "scoring"))
            and isinstance(found["evidence"], dict)
            and isinstance(rows, list)
            and len(hosts) == len(rows)
            and all(isinstance(row[key], str) for row in rows for key in ("host", "state"))
            and all(row["answer"] in ("yes", "no") for row in rows)
        )
    except (ValueError, LookupError, TypeError, RecursionError):
        good = False
    if not good:
        raise KitError("the baseline is not a report that was saved as JSON")
    return found


def compare(old, new):
    """{worse, labels, before, after, new, notes}: the wrong automatic answers of two reports, on the same labels.

    Worse means more of them. A label that only one report has says nothing about the scoring, so it is left out."""
    if (old["tenant"], old["target"]) != (new["tenant"], new["target"]):
        raise KitError("the baseline is about another target")
    before, after = ({row["host"]: row for row in report["assets"]} for report in (old, new))
    same = {h for h in before.keys() & after.keys() if before[h]["answer"] == after[h]["answer"]}
    if not same:
        raise KitError("the baseline has no label in common with this report, so nothing can be compared")

    def verified(rows, answer):
        return {h for h in same if rows[h]["state"] == VERIFIED and rows[h]["answer"] == answer}

    notes = []
    if only := len((before.keys() | after.keys()) - same):
        notes.append(f"Left out: {_many(only, 'label')} that only one of the reports has, or that changed")
    if old["evidence"] != new["evidence"]:
        notes.append("The evidence or the day differs too, so the scoring may not be the cause")
    was, now = len(verified(before, "yes")), len(verified(after, "yes"))
    if now < was:
        notes.append(f"It verifies less of what is the company's: from {was} to {now}. People have to answer those")
    wrong = verified(before, "no"), verified(after, "no")
    fresh = wrong[1] - wrong[0]
    return {
        "worse": len(wrong[1]) > len(wrong[0]), "labels": len(same), "before": len(wrong[0]), "after": len(wrong[1]),
        "scoring": [old["scoring"], new["scoring"]], "new": [row for row in new["wrong"] if row["host"] in fresh],
        "notes": notes,
    }  # fmt: skip


# In words


def _plain(value):
    """Without control characters, because names come from other people's servers."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def _many(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def _wrong(rows):
    for row in rows:
        seed = ", and the next scan would start there" if row["seed"] else ""
        yield f"  {_plain(row['host'])} ({row['score']} points{seed})"
        yield from (f"    {_plain(why)}" for why in row["why"])
        yield f"    Label from: {_plain(row['source'])}"


def _shown(row):
    counts = f"{row['count']} of {row['of']}"
    if row["rate"] is None:
        return f"{counts}, not enough labels for a rate (at least {ENOUGH})"
    return f"{counts}, {row['rate']:.1%} (95% range {row['low']:.1%} to {row['high']:.1%})"


def text(found):
    """The report for people."""
    evidence, missed = found["evidence"], found["not_measured"]
    scans = f"{_many(evidence['scans'], 'scan')}, the last one {evidence['last_scan'] or 'never'}"
    lines = [f"Automatic ownership answers for {_plain(found['tenant'])}, {_plain(found['target'])}",
             f"Scoring {_plain(found['scoring'])}, {scans}",
             "Judged again without the answers and tags that people gave"]  # fmt: skip
    for name, title in GROUPS.items():
        group = found["groups"][name]
        lines += ["", f"{title}: {_many(group['labels'], 'label')}, {group['yours']} yes and {group['not_yours']} no"]
        if group["labels"]:
            lines += [f"  {words + ':':<46}{_shown(group[key])}" for key, words in RATES.items()]
    if found["groups"]["answered"]["labels"]:
        lines += ["  People were mostly asked about assets it was unsure of, and speak up about the others",
                  "  when something is wrong. So these rates look worse than all assets would."]  # fmt: skip
    wrong = found["wrong"]
    lines += ["", f"Verified automatically, but not the company's: {len(wrong)}", *_wrong(wrong)]
    if wrong:
        lines.append('  A label "no" counts as a wrong answer of the scoring. Check the label, too.')
    if missed["unseen"]:
        unseen = _many(missed["unseen"], "label")
        lines += ["", f"Not measured: {unseen} for hosts that this target has no evidence about"]
    if missed["entered"]:
        lines += ["", f"Not measured: {_many(missed['entered'], 'domain')} that somebody entered as the company's"]
    if missed["contradicted"]:
        lines += ["", "Not measured, because the file and the app contradict each other:",
                  *(f"  {_plain(host)}" for host in missed["contradicted"])]  # fmt: skip
    return "\n".join(lines) + "\n"


def compared(found):
    """The comparison for people."""
    lines = [f"Compared with the baseline on {_many(found['labels'], 'label')}: {found['before']} wrong before, "
             f"{found['after']} now, {'WORSE' if found['worse'] else 'not worse'}"]  # fmt: skip
    if found["new"]:
        lines += ["Newly wrong:", *_wrong(found["new"])]
    return "\n".join([*lines, *found["notes"]]) + "\n"
