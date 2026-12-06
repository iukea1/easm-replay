"""Deterministic, offline normalization of a small documented scanner event subset."""
import hashlib, json, ipaddress
from datetime import datetime, timezone

VERSION = '1.0.0'
def stable(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':'), sort_keys=True).encode()).hexdigest()

def hostname(s):
    if not isinstance(s,str): raise ValueError('hostname must be string')
    s = s.rstrip('.').encode('idna').decode().lower()
    if not s or any(not x or len(x)>63 or x.startswith('-') or x.endswith('-') or not all(c.isalnum() or c=='-' for c in x) for x in s.split('.')) or len(s)>253:
        raise ValueError('invalid hostname')
    return s

def timestamp(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('timestamp must include offset')
    return d.astimezone(timezone.utc).isoformat()

def normalize(raw, object_id, seq):
    # BBOT subset plus a neutral DNS record envelope. Unsupported events are retained in quarantine.
    kind=raw['type']; value=raw['data']; observed=timestamp(raw['timestamp'])
    if kind in ('DNS_NAME','DNS_NAME_UNRESOLVED'):
        assets=[('domain',hostname(value))]; edges=[]
    elif kind=='IP_ADDRESS':
        assets=[('ip',str(ipaddress.ip_address(value)))]; edges=[]
    elif kind=='DNS_RESOLUTION':
        assets=[('domain',hostname(value['name'])),('ip',str(ipaddress.ip_address(value['ip'])))]; edges=[(assets[0],'resolves_to',assets[1])]
    else: raise ValueError(f'unsupported event type: {kind}')
    return {'id':stable(object_id,seq),'observed_at':observed,'assets':assets,'edges':edges,'source':str(raw.get('module','unknown'))}

def asset_id(asset): return stable(*asset)

def assessment(asset, confirmed):
    # No inferred ownership from shared IP or DNS adjacency. Human decision is authoritative.
    return {'label':confirmed or 'unreviewed','score':1.0 if confirmed=='owned' else 0.0 if confirmed=='not_owned' else None}
