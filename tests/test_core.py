import io, unittest, tempfile
from pathlib import Path
from easm.evidence import encode,digest,records,for_tenant,LocalEvidence,S3Evidence
from easm.pipeline import normalize,asset_id,assessment

class Core(unittest.TestCase):
    def setUp(self): self.raw={'type':'DNS_RESOLUTION','data':{'name':'EXAMPLE.test.','ip':'192.0.2.1'},'timestamp':'2026-11-01T01:00:00+01:00'}
    def test_determinism(self):
        a=normalize(self.raw,1,1); self.assertEqual(a,normalize(self.raw,1,1)); self.assertEqual(a['assets'][0],('domain','example.test')); self.assertEqual(a['observed_at'],'2026-11-01T00:00:00+00:00'); self.assertNotEqual(a['id'],normalize(self.raw,1,2)['id'])
    def test_integrity(self):
        b=encode([self.raw]); self.assertEqual(b,encode([self.raw])); self.assertEqual(list(records(b,digest(b),1))[0][1],self.raw)
        with self.assertRaises(ValueError): list(records(b,'bad',1))
        with self.assertRaises(ValueError): list(records(b,digest(b),2))
    def test_immutable(self):
        with tempfile.TemporaryDirectory() as d:
            s=LocalEvidence(d); s.put('a/b',b'x'); s.put('a/b',b'x'); self.assertEqual(s.read('a/b'),b'x')
            with self.assertRaises(ValueError): s.put('a/b',b'y')
            with self.assertRaises(ValueError): s.read('../escape')
    def test_no_inferred_ownership(self): self.assertIsNone(assessment(('ip','192.0.2.1'),None)['score'])
    def test_invalid_host(self):
        self.raw['data']['name']='invalid host'
        with self.assertRaises(ValueError): normalize(self.raw,1,1)

class FakeS3:
    """Keys are plain names to S3: nothing resolves '..', and nothing refuses it either."""
    def __init__(self): self.objects={}
    def put_object(self,Bucket,Key,Body,**_): self.objects[Key]=Body; return {'VersionId':'v1'}
    def get_object(self,Bucket,Key,VersionId): return {'Body':io.BytesIO(self.objects[Key])}

class TenantEvidence(unittest.TestCase):
    OUTSIDE=['tenants/b/x','tenants/a/../b/x','tenants/a/./x','tenants/a//x','tenants/a/','tenants/a','tenants/a/..','tenants/a/x/','tenants/ab/x',
             'tenants/A/x','/tenants/a/x','tenants/a/..\\b\\x','tenants/a/x\0','x','',None]
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.root=Path(d.name)
        self.local=LocalEvidence(d.name); self.local.put('tenants/b/x',b'secret of b')
    def test_own_folder_works_as_before(self):
        for store,version in ((self.local,None),(S3Evidence('bucket',FakeS3()),'v1')):
            mine=for_tenant(store,'a'); self.assertEqual(mine.put('tenants/a/runs/1.gz',b'x'),version)
            self.assertEqual(mine.read('tenants/a/runs/1.gz',version),b'x'); self.assertEqual(store.read('tenants/a/runs/1.gz',version),b'x')
        with self.assertRaisesRegex(ValueError,'collision'): for_tenant(self.local,'a').put('tenants/a/runs/1.gz',b'y')
    def test_other_folders_are_refused(self):
        fake=FakeS3()
        for store in (self.local,S3Evidence('bucket',fake)):
            mine=for_tenant(store,'a')
            for key in self.OUTSIDE:
                with self.subTest(store=type(store).__name__,key=key):
                    with self.assertRaisesRegex(ValueError,'evidence key'): mine.read(key,'v1')
                    with self.assertRaisesRegex(ValueError,'evidence key'): mine.put(key,b'overwritten')
        self.assertEqual(fake.objects,{})
        self.assertEqual([p.relative_to(self.root).as_posix() for p in self.root.rglob('*') if p.is_file()],['tenants/b/x'])
        self.assertEqual(self.local.read('tenants/b/x'),b'secret of b')
    def test_symlinks_to_another_tenant_are_refused(self):
        (self.root/'tenants/a').mkdir(); (self.root/'tenants/a/file').symlink_to(self.root/'tenants/b/x'); (self.root/'tenants/a/dir').symlink_to(self.root/'tenants/b')
        (self.root/'tenants/c').symlink_to(self.root/'tenants/b')
        for tenant,key in (('a','tenants/a/file'),('a','tenants/a/dir/x'),('a','tenants/a/dir/new'),('c','tenants/c/x')):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError,'evidence key'): for_tenant(self.local,tenant).read(key)
                with self.assertRaisesRegex(ValueError,'evidence key'): for_tenant(self.local,tenant).put(key,b'y')
        self.assertFalse((self.root/'tenants/b/new').exists())
    def test_tenant_must_be_an_id(self):
        for bad in ('','..','a/b','A',None):
            with self.subTest(tenant=bad), self.assertRaises(ValueError): for_tenant(self.local,bad)
    def test_wrapping_twice_never_widens(self):
        self.local.put('tenants/a/x',b'x'); mine=for_tenant(self.local,'a')
        self.assertEqual(for_tenant(mine,'a').read('tenants/a/x'),b'x')
        with self.assertRaisesRegex(ValueError,'evidence key'): for_tenant(mine,'b').read('tenants/b/x')


class DamagedChunks(unittest.TestCase):
    def test_an_oversized_line_is_one_bad_record(self):
        import gzip
        from unittest import mock
        with mock.patch('easm.evidence.MAX_LINE',20):
            b=gzip.compress(b'{"a":1}\n'+b'x'*95+b'\n{"a":2}\n')
            self.assertEqual([(n,v) for n,v,_ in records(b,digest(b),3)],[(1,{'a':1}),(2,None),(3,{'a':2})])

    def test_more_records_than_catalogued_stop_at_once(self):
        import gzip
        b=gzip.compress(b'\n'*100000); seen=0
        with self.assertRaisesRegex(ValueError,'count'):
            for _ in records(b,digest(b),1): seen+=1
        self.assertEqual(seen,1)


if __name__=='__main__': unittest.main()
