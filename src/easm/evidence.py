"""Read immutable, catalogued gzip JSONL evidence; never contact scan targets."""
import gzip, hashlib, json, io
from pathlib import Path

MAX_LINE = 8 * 1024 * 1024

def encode(records):
    return gzip.compress(b''.join(json.dumps(r, sort_keys=True, separators=(',', ':')).encode()+b'\n' for r in records), mtime=0)

def digest(data):
    return hashlib.sha256(data).hexdigest()

class LocalEvidence:
    def __init__(self, root): self.root = Path(root).resolve()
    def read(self, key, version=None):
        p = (self.root / key).resolve()
        if not p.is_relative_to(self.root): raise ValueError('invalid evidence key')
        return p.read_bytes()
    def put(self, key, data):
        p = (self.root / key).resolve()
        if not p.is_relative_to(self.root): raise ValueError('invalid evidence key')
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

def records(data, expected_sha, expected_count):
    if digest(data) != expected_sha: raise ValueError('checksum mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        n = 0
        while line := stream.readline(MAX_LINE+1):
            if len(line)>MAX_LINE: raise ValueError('record exceeds size limit')
            n += 1
            try:
                value = json.loads(line)
                if not isinstance(value, dict): raise ValueError('record is not an object')
                yield n, value, None
            except (ValueError, UnicodeError) as e:
                yield n, None, str(e)
        if n != expected_count: raise ValueError('record count mismatch')
