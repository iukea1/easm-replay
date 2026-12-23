"""Read immutable, catalogued gzip JSONL evidence; never contact scan targets."""
import copy, gzip, hashlib, json, io
from pathlib import Path
from .db import tenant_id

MAX_LINE = 8 * 1024 * 1024

def encode(records):
    return gzip.compress(b''.join(json.dumps(r, sort_keys=True, separators=(',', ':')).encode()+b'\n' for r in records), mtime=0)

def digest(data):
    return hashlib.sha256(data).hexdigest()

class LocalEvidence:
    def __init__(self, root): self.root = self.folder = Path(root).resolve()
    def path(self, key):
        p = (self.root / key).resolve()  # follows symlinks, so one that leads out of the folder is refused as well
        if not p.is_relative_to(self.folder): raise ValueError('invalid evidence key')
        return p
    def read(self, key, version=None): return self.path(key).read_bytes()
    def put(self, key, data):
        p = self.path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            with p.open('xb') as f: f.write(data)
        except FileExistsError:
            if p.read_bytes() != data: raise ValueError('immutable key collision')
        return None

class S3Evidence:
    def __init__(self, bucket, client=None):
        if client is None:
            import boto3
            client = boto3.client('s3')
        self.client, self.bucket = client, bucket
    def read(self, key, version=None):
        if not version or version == 'null': raise ValueError('S3 version ID required')
        with self.client.get_object(Bucket=self.bucket, Key=key, VersionId=version)['Body'] as body:
            return body.read()
    def put(self, key, data):
        response = self.client.put_object(Bucket=self.bucket, Key=key, Body=data, IfNoneMatch='*', ContentType='application/gzip')
        version = response.get('VersionId')
        if not version or version == 'null': raise ValueError('enable bucket versioning before ingestion')
        return version

def check_key(tenant, key):
    """The key, if it is a plain path below the tenant's folder. Otherwise ValueError."""
    prefix = f'tenants/{tenant_id(tenant)}/'
    if (not isinstance(key, str) or not key.startswith(prefix) or '\\' in key or '\0' in key
            or any(part in ('', '.', '..') for part in key.split('/'))):
        raise ValueError(f'invalid evidence key: it must be a plain path below {prefix}')
    return key

class TenantEvidence:
    """A store that can only reach one tenant's folder."""
    def __init__(self, store, tenant): self.store, self.tenant = store, tenant_id(tenant)
    def read(self, key, version=None): return self.store.read(check_key(self.tenant, key), version)
    def put(self, key, data): return self.store.put(check_key(self.tenant, key), data)

def for_tenant(store, tenant):
    """The store, limited to the keys and, on disk, the real folder of one tenant."""
    if isinstance(store, LocalEvidence):
        store = copy.copy(store)
        store.folder = store.root / 'tenants' / tenant_id(tenant)
    return TenantEvidence(store, tenant)

def records(data, expected_sha, expected_count):
    if digest(data) != expected_sha: raise ValueError('checksum mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        n = 0
        while line := stream.readline(MAX_LINE+1):
            n += 1
            if n > expected_count: raise ValueError('record count mismatch')
            if len(line)>MAX_LINE:
                while line and not line.endswith(b'\n'): line = stream.readline(MAX_LINE+1)
                yield n, None, 'record exceeds size limit'
                continue
            try:
                value = json.loads(line)
                if not isinstance(value, dict): raise ValueError('record is not an object')
                yield n, value, None
            except (ValueError, RecursionError) as e:
                yield n, None, str(e)
        if n != expected_count: raise ValueError('record count mismatch')
