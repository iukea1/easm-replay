"""Deterministic, offline normalization of a small documented scanner event subset."""
import hashlib, json, ipaddress
from datetime import datetime, timezone

# 1.4.0: certificates, aliases in order, redirects, networks and versions of TLS.
#        A name of software with a colon ("re:guest") stays whole.
# 1.3.0: a source that did not answer is a blind spot, also when its module went on.
# 1.2.0: a snapshot of every run (easm.recon.model), from which issues and assets are judged.
# 1.1.0: native BBOT 3.x events (epoch timestamps, resolved_hosts, scope_distance),
#        underscores allowed in DNS labels, uninterpreted BBOT types kept as observations.
VERSION = '1.4.0'

# Native BBOT events are recognized by the scan ID BBOT stamps on every event.
# Types this version does not turn into assets are recorded as observations without
# assets: the raw evidence is retained, so a later pipeline version can replay them.
def is_bbot(raw):
    return isinstance(raw.get('scan'), str) and raw['scan'].startswith('SCAN:')

def stable(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':'), sort_keys=True).encode()).hexdigest()

def hostname(s):
    if not isinstance(s,str): raise ValueError('hostname must be string')
    s = s.rstrip('.').encode('idna').decode().lower()
    if not s or any(not x or len(x)>63 or x.startswith('-') or x.endswith('-') or not all(c.isalnum() or c in '-_' for c in x) for x in s.split('.')) or len(s)>253:
        raise ValueError('invalid hostname')
    return s

def timestamp(s):
    if isinstance(s, (int, float)) and not isinstance(s, bool):
        return datetime.fromtimestamp(s, timezone.utc).isoformat()
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('timestamp must include offset')
    return d.astimezone(timezone.utc).isoformat()

def ip(s):
    return str(ipaddress.ip_address(s))

def resolved_ips(raw):
    # BBOT lists A/AAAA results and CNAME targets together; only IPs become edges.
    out = []
    for h in raw.get('resolved_hosts') or []:
        try: out.append(ip(h))
        except ValueError: continue
    return sorted(set(out))

def interpret(raw, kind, value):
    if kind in ('DNS_NAME','DNS_NAME_UNRESOLVED'):
        if is_bbot(raw) and raw.get('scope_distance', 0) != 0: return [], []
        domain = ('domain', hostname(value))
        ips = [('ip', a) for a in resolved_ips(raw)] if is_bbot(raw) else []
        return [domain, *ips], [(domain, 'resolves_to', a) for a in ips]
    if kind=='IP_ADDRESS':
        if is_bbot(raw) and raw.get('scope_distance', 0) > 1: return [], []
        return [('ip', ip(value))], []
    if kind=='DNS_RESOLUTION':
        assets=[('domain',hostname(value['name'])),('ip',ip(value['ip']))]
        return assets, [(assets[0],'resolves_to',assets[1])]
    if is_bbot(raw): return [], []
    raise ValueError(f'unsupported event type: {kind}')

def normalize(raw, object_id, seq):
    # BBOT subset plus a neutral DNS record envelope. Unsupported events are retained in quarantine.
    kind=raw['type']; observed=timestamp(raw['timestamp'])
    value=raw['data_json'] if 'data_json' in raw else raw['data']
    assets, edges = interpret(raw, kind, value)
    return {'id':stable(object_id,seq),'observed_at':observed,'assets':assets,'edges':edges,'source':str(raw.get('module','unknown'))}

def asset_id(asset): return stable(*asset)

def assessment(asset, confirmed):
    # No inferred ownership from shared IP or DNS adjacency. Human decision is authoritative.
    return {'label':confirmed or 'unreviewed','score':1.0 if confirmed=='owned' else 0.0 if confirmed=='not_owned' else None}
