"""Compare what a scan found with what your cloud accounts say you own.

We never get a key to a cloud account. You run a read-only command yourself and upload its
output; only addresses, names, types and ids are kept, and the rest is dropped at once.

An export proves what is in it. It does not prove what is missing: an account, a region or a
permission may be lacking. So "not in your accounts" is said only when the export is recent and
shows things of the same type (and region), and otherwise the answer is "unknown", with the reason.

The record is {source: {at, rows, partial}}, and AZURE holds the customer's own copy of Azure's address list.
"""

import datetime as dt
import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import KitError, model, ranges as lists

NAMES = {"aws": "AWS", "azure": "Azure", "google": "Google Cloud", "cloudflare": "Cloudflare"}
VERDICTS = {
    "yours": "In your accounts",
    "missing": "Not in the accounts you exported",
    "dangling": "DNS records to check",
    "shared": "Behind shared addresses",
    "unknown": "Can't tell",
}
MAX_INPUT = 8 * 2**20
MAX_PARTS, MAX_ROWS = 500, 100_000  # in one record
AZURE = "azure ranges"
FRESH = dt.timedelta(days=7)  # between the export and the scan
MAX_LISTED = 500

# Where a provider's own host names lead, and the type of thing behind them.
ENDPOINTS = [
    (re.compile(pattern), provider, kind)
    for pattern, provider, kind in (
        (r"(?:.+\.)?([a-z]{2}(?:-[a-z]+)+-\d)\.elb\.amazonaws\.com(?:\.cn)?", "aws", "load balancer"),
        (r".+\.elb\.([a-z]{2}(?:-[a-z]+)+-\d)\.amazonaws\.com(?:\.cn)?", "aws", "load balancer"),
        (r".+\.cloudfront\.net", "aws", "CDN"),
        (r"(?:.+\.)?([a-z]{2}(?:-[a-z]+)+-\d)\.elasticbeanstalk\.com", "aws", "app"),
        (r".+\.([a-z]{2}(?:-[a-z]+)+-\d)\.awsapprunner\.com", "aws", "app"),
        (r".+\.execute-api\.([a-z]{2}(?:-[a-z]+)+-\d)\.amazonaws\.com", "aws", "API"),
        (r".+\.([a-z]{2}(?:-[a-z]+)+-\d)\.rds\.amazonaws\.com", "aws", "database"),
        (r".+\.azurewebsites\.net|.+\.azurestaticapps\.net|.+\.azurecontainerapps\.io", "azure", "app"),
        (r".+\.azureedge\.net|.+\.azurefd\.net", "azure", "CDN"),
        (r".+\.trafficmanager\.net", "azure", "load balancer"),
        (r".+\.cloudapp\.azure\.com", "azure", "address"),
        (r".+\.(?:blob|web|z\d+\.web)\.core\.windows\.net", "azure", "storage"),
        (r".+\.run\.app", "google", "app"),
    )
]


# Reading an export


def _dig(value, path):
    """Every value at "a.b.c", through lists. Keys match in any spelling, as providers mix them."""
    found = [value]
    for key in path.split("."):
        found = [item for v in found for item in (v if isinstance(v, list) else [v]) if isinstance(item, dict)]
        found = [v for item in found for k, v in item.items() if k.lower() == key and v is not None]
    return [item for v in found for item in (v if isinstance(v, list) else [v])]


def _ips(row, *paths):
    found = set()
    for value in (v for path in paths for v in _dig(row, path)):
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if not address.is_private or address in DOCUMENTATION:
            found.add(str(address))
    return sorted(found)


class _Documentation:
    """Example addresses count as public: the demo and the tests use them."""

    nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

    def __contains__(self, address):
        return any(address in net for net in self.nets if net.version == address.version)


DOCUMENTATION = _Documentation()


def _name(value):
    text = str(value).strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    text = text.rstrip(".").removeprefix("dualstack.").replace("\\052", "*")
    return text if re.fullmatch(r"[a-z0-9*_.-]{1,253}", text) and "." in text else ""


def _names(row, *paths):
    return sorted({n for path in paths for v in _dig(row, path) if isinstance(v, str) and (n := _name(v))})


def _text(value):
    return "".join(filter(str.isprintable, model.mask(str(value or ""))))[:300]


def _item(provider, kind, key, account, region, ips=(), names=(), public=True, moving=False):
    """`moving`: the address changes or belongs to something else in the list, so it is not missed if unseen."""
    return {
        "provider": provider, "kind": kind, "id": _text(key), "account": _text(account), "region": _text(region),
        "ips": list(ips), "names": list(names), "public": bool(public), "moving": bool(moving),
    }  # fmt: skip


def _first(row, *paths):
    return next((v for path in paths for v in _dig(row, path)), "")


def _arn(row, *paths):
    """(account, region) from an ARN."""
    parts = str(_first(row, *paths)).split(":")
    return (parts[4], parts[3]) if len(parts) > 5 else ("", "")


CONFIG_KINDS = {
    "AWS::EC2::NetworkInterface": "address",
    "AWS::EC2::EIP": "address",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "load balancer",
    "AWS::ElasticLoadBalancing::LoadBalancer": "load balancer",
    "AWS::GlobalAccelerator::Accelerator": "load balancer",
    "AWS::CloudFront::Distribution": "CDN",
    "AWS::RDS::DBInstance": "database",
    "AWS::ApiGateway::RestApi": "API",
    "AWS::ApiGateway::DomainName": "API",
    "AWS::ApiGatewayV2::Api": "API",
    "AWS::ElasticBeanstalk::Environment": "app",
    "AWS::AppRunner::Service": "app",
}


def _aws_config(doc):
    for text in doc["Results"]:
        row = json.loads(text) if isinstance(text, str) else text
        kind = CONFIG_KINDS.get(row.get("resourceType"))
        if not kind:
            continue
        about = row.get("configuration") or {}
        ips = _ips(about, "association.publicip", "privateipaddresses.association.publicip",
                   "ipv6addresses.ipv6address",
                   "publicip", "ipaddresses")  # fmt: skip
        names = _names(about, "dnsname", "distributionconfig.aliases.items", "domainname", "regionaldomainname",
                       "distributiondomainname", "endpoint.address", "apiendpoint", "cname", "serviceurl")  # fmt: skip
        hidden = "internal" in _dig(about, "scheme") or False in _dig(about, "publiclyaccessible")
        yield _item("aws", kind, row.get("arn") or row.get("resourceId"), row.get("accountId"), row.get("awsRegion"),
                    ips, names, not hidden, True in _dig(about, "requestermanaged"))  # fmt: skip


def _aws_interfaces(doc):
    for row in doc["NetworkInterfaces"]:
        region = re.sub(r"[a-z]$", "", str(row.get("AvailabilityZone") or ""))
        ips = _ips(row, "association.publicip", "privateipaddresses.association.publicip",
                   "ipv6addresses.ipv6address")
        yield _item("aws", "address", row.get("NetworkInterfaceId"), row.get("OwnerId"), region, ips,
                    _names(row, "association.publicdnsname"), True, row.get("RequesterManaged"))  # fmt: skip


def _aws_addresses(doc):
    for row in doc["Addresses"]:
        account = row.get("NetworkInterfaceOwnerId") or ""
        yield _item("aws", "address", row.get("AllocationId") or row.get("PublicIp"), account,
                    row.get("NetworkBorderGroup"), _ips(row, "publicip"))  # fmt: skip


def _aws_balancers(doc):
    for row in doc.get("LoadBalancers") or doc.get("LoadBalancerDescriptions") or []:
        name = _names(row, "dnsname", "canonicalhostedzonename")
        account, region = _arn(row, "loadbalancerarn")
        if not region and name and (found := _endpoint(name[0])):
            region = found[2]
        yield _item("aws", "load balancer", row.get("LoadBalancerArn") or row.get("LoadBalancerName"), account, region,
                    (), name, row.get("Scheme") != "internal")  # fmt: skip


def _aws_distributions(doc):
    for row in (doc["DistributionList"] or {}).get("Items") or []:
        account, _ = _arn(row, "arn")
        yield _item("aws", "CDN", row.get("ARN") or row.get("Id"), account, "", (),
                    _names(row, "domainname", "aliases.items"))  # fmt: skip


def _aws_databases(doc):
    for row in doc["DBInstances"]:
        account, region = _arn(row, "dbinstancearn")
        yield _item("aws", "database", row.get("DBInstanceIdentifier"), account, region, (),
                    _names(row, "endpoint.address"), row.get("PubliclyAccessible"))  # fmt: skip


AZURE_KINDS = {
    "microsoft.network/publicipaddresses": "address",
    "microsoft.network/trafficmanagerprofiles": "load balancer",
    "microsoft.web/sites": "app",
    "microsoft.web/staticsites": "app",
    "microsoft.app/containerapps": "app",
    "microsoft.cdn/profiles/afdendpoints": "CDN",
    "microsoft.cdn/profiles/endpoints": "CDN",
    "microsoft.storage/storageaccounts": "storage",
    "microsoft.sql/servers": "database",
    "microsoft.dbforpostgresql/flexibleservers": "database",
    "microsoft.dbformysql/flexibleservers": "database",
    "microsoft.apimanagement/service": "API",
}


def _azure(doc):
    for row in doc["data"]:
        kind = AZURE_KINDS.get(str(row.get("type")).lower())
        if kind:
            names = _names(row, "fqdn", "host", "hosts", "endpoint", "tm", "sql", "app", "blob", "web")
            closed = str(row.get("pna")).lower() == "disabled"
            yield _item("azure", kind, row.get("id"), row.get("subscriptionId"), row.get("location"), _ips(row, "ip"),
                        names, not closed and kind != "storage")  # fmt: skip


GOOGLE_KINDS = {
    "compute.googleapis.com/Instance": "address",
    "compute.googleapis.com/Address": "address",
    "compute.googleapis.com/GlobalAddress": "address",
    "compute.googleapis.com/ForwardingRule": "load balancer",
    "compute.googleapis.com/GlobalForwardingRule": "load balancer",
    "run.googleapis.com/Service": "app",
    "sqladmin.googleapis.com/Instance": "database",
}


def _google(doc):
    for row in doc:
        data = (row.get("resource") or {}).get("data") or {}
        account = next(iter(row.get("ancestors") or []), "").removeprefix("projects/")
        kind = GOOGLE_KINDS.get(row["assetType"])
        if row["assetType"] == "dns.googleapis.com/ResourceRecordSet":
            yield _record("google", data.get("name"), data.get("type"), data.get("rrdatas") or [], account)
        elif kind:
            hidden = str(data.get("loadBalancingScheme") or "EXTERNAL").startswith("INTERNAL")
            hidden = hidden or data.get("addressType") == "INTERNAL"
            ips = _ips(data, "networkinterfaces.accessconfigs.natip",
                       "networkinterfaces.ipv6accessconfigs.externalipv6",
                       "address", "ipaddress", "ipaddresses.ipaddress")  # fmt: skip
            region = (row.get("resource") or {}).get("location")
            yield _item("google", kind, row["name"], account, region, ips, _names(data, "uri", "urls", "status.url"),
                        not hidden)  # fmt: skip


def _record(provider, name, kind, values, account="", proxied=False):
    """One DNS record. None for the types that point nowhere, as TXT records can hold secrets."""
    kind = str(kind).upper()
    if kind not in ("A", "AAAA", "CNAME") or not _name(name or ""):
        return None
    ips = [ip for v in values for ip in _ips({"v": v}, "v")]
    names = [] if kind != "CNAME" and ips else [n for v in values if (n := _name(v))]
    if not ips and not names:
        return None
    return {"provider": provider, "record": _name(name), "ips": ips, "names": names, "account": _text(account),
            "proxied": bool(proxied)}  # fmt: skip


def _aws_records(doc):
    for row in doc["ResourceRecordSets"]:
        values = [r.get("Value") for r in row.get("ResourceRecords") or []]
        values += _dig(row, "aliastarget.dnsname")
        yield _record("aws", row.get("Name"), row.get("Type"), values)


def _cloudflare(doc):
    for row in doc["result"]:
        if "content" in row:
            yield _record("cloudflare", row.get("name"), row.get("type"), [row["content"]], proxied=row.get("proxied"))


def _azure_records(doc):
    for row in doc:
        values = _ips(row, "arecords.ipv4address", "aaaarecords.ipv6address") + _dig(row, "cnamerecord.cname")
        yield _record("azure", row.get("fqdn"), row["type"].rpartition("/")[2], values)


FORMS = {
    "NetworkInterfaces": ("aws network interfaces", _aws_interfaces),
    "Addresses": ("aws addresses", _aws_addresses),
    "LoadBalancers": ("aws load balancers", _aws_balancers),
    "LoadBalancerDescriptions": ("aws classic load balancers", _aws_balancers),
    "DistributionList": ("aws distributions", _aws_distributions),
    "DBInstances": ("aws databases", _aws_databases),
    "ResourceRecordSets": ("aws dns", _aws_records),
}


def read(doc):
    """(source, items and records, why it is incomplete or ""), or None for an unknown document."""
    if isinstance(doc, list) and doc and isinstance(doc[0], dict):
        if str(doc[0].get("name", "")).startswith("//") and "assetType" in doc[0]:
            return "google assets", list(_google(doc)), ""
        if str(doc[0].get("type", "")).lower().startswith("microsoft.network/dnszones/"):
            return "azure dns", list(_azure_records(doc)), ""
    if not isinstance(doc, dict):
        return None
    if "Results" in doc and "QueryInfo" in doc:
        return "aws config", list(_aws_config(doc)), "it has more pages" if doc.get("NextToken") else ""
    if isinstance(doc.get("data"), list) and ("total_records" in doc or "totalRecords" in doc):
        total = doc.get("total_records", doc.get("totalRecords")) or 0
        more = doc.get("skip_token") or doc.get("$skipToken") or total > len(doc["data"])
        return "azure resources", list(_azure(doc)), "it has more pages" if more else ""
    if isinstance(doc.get("result"), list) and "success" in doc:
        pages = (doc.get("result_info") or {}).get("total_pages") or 1
        return "cloudflare dns", list(_cloudflare(doc)), "it has more pages" if pages > 1 else ""
    for key, (source, reader) in FORMS.items():
        if key in doc:
            more = doc.get("NextToken") or doc.get("NextMarker")
            return source, list(reader(doc)), "it has more pages" if more else ""
    return None


def documents(text):
    """Several JSON documents in a row, as a loop over regions prints them."""
    decoder, at, found = json.JSONDecoder(), 0, []
    text = text.lstrip("\ufeff")
    while at < len(text):
        if text[at].isspace():
            at += 1
            continue
        try:
            doc, at = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            raise KitError("the input is not JSON. Add --output json (or --format=json) to the cloud command") from None
        found.append(doc)
    return found


# Keeping it


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def add(record, text, now=None, ranges=None):
    """(record, message) after taking in one export. What it says about a source and account replaces what we had.

    `ranges` stays as it is: Azure's address list from an export goes into the customer's own record.
    """
    if len(text) > MAX_INPUT:
        raise KitError(f"the export is too large, at most {MAX_INPUT // 2**20} MB. Upload it in parts")
    now = _iso(now or dt.datetime.now(dt.timezone.utc))
    found, tags = {}, None
    docs = documents(text)
    if not docs:
        raise KitError("nothing came in. Paste or upload the output of a cloud command")
    for doc in docs:
        if isinstance(doc, dict) and isinstance(doc.get("values"), list) and "changeNumber" in doc:
            try:
                tags = lists.table(lists.azure(doc))
            except (KeyError, TypeError, ValueError, AttributeError):
                raise KitError("this list of Azure service tags has an unexpected form") from None
            continue
        try:
            answer = read(doc)
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
            raise KitError(f"this export has an unexpected form ({type(e).__name__})") from None
        if answer:
            source, rows, partial = answer
            for row in filter(None, rows):
                zone = ".".join(row["record"].split(".")[-2:]) if "record" in row else row["account"]
                part = found.setdefault(f"{source} {zone}".strip(), {"at": now, "partial": "", "rows": []})
                part["rows"].append(row)
                part["partial"] = part["partial"] or partial
    if not found and not tags:
        raise KitError("no public addresses, names or DNS records in this export")
    new = {**record, **found} | ({AZURE: {"at": now, "table": tags}} if tags else {})
    if len(new) > MAX_PARTS or sum(len(part["rows"]) for part in _parts(new).values()) > MAX_ROWS:
        raise KitError("too many exports are kept. Remove them and add only the accounts you still use")
    said = [f"Added {len(part['rows'])} from {name}" + (f" (incomplete: {part['partial']})" if part["partial"] else "")
            for name, part in sorted(found.items())]  # fmt: skip
    if tags:
        said.append("Azure address ranges are up to date")
    return new, "; ".join(said)


def _parts(record):
    return {name: part for name, part in record.items() if name != AZURE}


# Comparing


def _endpoint(name):
    """(provider, kind, region) that a provider's own host name leads to, or None."""
    for pattern, provider, kind in ENDPOINTS:
        if match := pattern.fullmatch(name):
            return provider, kind, next(iter(match.groups()), None) or ""
    return None


class Inventory:
    def __init__(self, parts, scanned_at):
        self.parts, self.scanned = parts, _moment(scanned_at)
        rows = [(row, part) for part in parts.values() for row in part["rows"]]
        self.items = [(row, part) for row, part in rows if "record" not in row]
        self.records = {}
        for row, _ in rows:
            if "record" in row:
                self.records.setdefault(row["record"], []).append(row)
        self.by_ip, self.by_name = {}, {}
        for row, _ in self.items:
            for ip in row["ips"]:
                self.by_ip.setdefault(ip, row)
            for name in row["names"]:
                self.by_name.setdefault(name, row)

    def covers(self, provider, kind, region):
        """"" if the export would have shown such a thing, or why it can't tell."""
        name = NAMES[provider]
        near = [(row, part) for row, part in self.items if row["provider"] == provider]
        if not near:
            return f"No {name} account was exported."
        if kind == "address":
            near = [(row, part) for row, part in near if row["kind"] == kind and row["ips"]]
        else:
            near = [(row, part) for row, part in near if row["kind"] == kind]
        what = "addresses" if kind == "address" else f"{kind}s" if kind != "storage" else "storage accounts"
        if not near:
            return f"The {name} export shows no {what}, so it may be incomplete."
        # The plain AWS commands answer for one region at a time.
        if provider == "aws" and region and not any(key.startswith("aws config") for key in self.parts):
            near = [(row, part) for row, part in near if row["region"] == region]
            if not near:
                return f"The {name} export shows no {what} in {region}, so that region may be missing."
        if part := next((part for _, part in near if part["partial"]), None):
            return f"The {name} export is incomplete: {part['partial']}."
        if not any(abs(_moment(part["at"]) - self.scanned) <= FRESH for _, part in near):
            return f"The {name} export and the scan are more than {FRESH.days} days apart."
        return ""


def _moment(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def _place(row):
    account = f" {row['account']}" if row["account"] else ""
    region = f", {row['region']}" if row["region"] and row["region"] not in ("global", "aws-global") else ""
    return f"{NAMES[row['provider']]}{account}{region}"


def _judge(host, ips, cnames, inventory, known):
    """{verdict, text}: yours, missing, dangling, shared or unknown. None: not at a known cloud."""
    records = inventory.records.get(host, [])
    names = {host, *cnames, *(n for r in records for n in r["names"])}
    if any(r["proxied"] for r in records):  # the scan saw Cloudflare; the record knows what is behind it
        ips = []
    ips = {*ips, *(ip for r in records for ip in r["ips"])}
    for key, table in [(n, inventory.by_name) for n in sorted(names)] + [(ip, inventory.by_ip) for ip in sorted(ips)]:
        if row := table.get(key):
            return {"verdict": "yours", "text": f"In your account: {row['kind']} at {_place(row)}", "id": row["id"]}
    for name in sorted(names - {host}):
        if found := _endpoint(name):
            provider, kind, region = found
            why = inventory.covers(provider, kind, region)
            if why:
                return {"verdict": "unknown", "text": why, "id": ""}
            text = f"Check this DNS record. It points to {name}, which is not in the {NAMES[provider]} accounts" \
                " you exported."
            return {"verdict": "dangling", "text": text, "id": ""}
    owners = [(ip, found) for ip in sorted(ips) if (found := known.owner(ip))]
    single = [(ip, found) for ip, found in owners if not found["shared"]]
    if not owners:
        return None
    if not single:
        name = NAMES[owners[0][1]["provider"]]
        return {"verdict": "shared", "text": f"Behind {name} addresses that many customers share.", "id": ""}
    ip, found = single[0]
    if why := inventory.covers(found["provider"], "address", found["region"]):
        return {"verdict": "unknown", "text": why, "id": ""}
    text = f"Runs at {NAMES[found['provider']]} ({ip}), but not in the accounts you exported."
    return {"verdict": "missing", "text": text, "id": ""}


def with_own(record, ranges):
    """The address lists, with the customer's own copy of Azure's if there is one."""
    return ranges.with_own({"azure": record[AZURE]["table"]}) if AZURE in record else ranges


def compare(record, assets, domains, scanned_at, ranges):
    """{at, sources, hosts: {host: judgement}, unseen: [what the scan did not find]}, or None without an export."""
    parts = _parts(record)
    if not parts or not scanned_at:
        return None
    ranges = with_own(record, ranges)
    inventory = Inventory(parts, scanned_at)
    hosts = {}
    for asset in assets:
        # A port event on a bare address has no DNS results. Match the address itself in the export.
        places = [asset["host"]] if _is_ip(asset["host"]) else asset["ips"]
        ips = [v for v in places if _is_ip(v)]
        names = [_name(v) for v in places if not _is_ip(v)]
        if judged := _judge(asset["host"], ips, names, inventory, ranges):
            hosts[asset["host"]] = judged
    return {
        "at": min(part["at"] for part in parts.values()),
        "sources": [{"name": name, "at": part["at"], "count": len(part["rows"])}
                    for name, part in sorted(parts.items())],
        "hosts": hosts,
        "no_list": [NAMES[p] for p in ranges.missing()],
        "unseen": _unseen(inventory, assets, domains)[:MAX_LISTED],
    }


def _is_ip(value):
    try:
        return bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def _unseen(inventory, assets, domains):
    """Public things in the export that the scan did not find. Never scanned from here: an export is no permission."""
    seen = {a["host"] for a in assets} | {_name(v) or v for a in assets for v in a["ips"]}

    def ours(name):
        return any(name == d or name.endswith(f".{d}") for d in domains)

    found = {}
    for name, rows in inventory.records.items():
        if name not in seen and "*" not in name and "_" not in name:
            place = f"DNS at {NAMES[rows[0]['provider']]}"
            found.setdefault(name, {"name": name, "kind": "DNS record", "where": place, "in_scope": ours(name)})
    pointed = {v for rows in inventory.records.values() for r in rows for v in (*r["ips"], *r["names"])}
    for row, _ in inventory.items:
        if not row["public"] or row["moving"] or not {*row["ips"], *row["names"]}.isdisjoint(seen | pointed):
            continue
        own = [n for n in row["names"] if not _endpoint(n)]
        if row["names"] and not own and not row["ips"] and not inventory.records:
            continue  # only DNS records could tell which of our names leads here
        name = next(iter([n for n in own if ours(n)] + own + row["ips"] + row["names"]), None)
        if name:
            inside = ours(name) or name in domains
            found.setdefault(name, {"name": name, "kind": row["kind"], "where": _place(row), "in_scope": inside})
    return sorted(found.values(), key=lambda r: (not r["in_scope"], r["kind"], r["name"]))
