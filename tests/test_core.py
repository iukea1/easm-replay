import unittest, tempfile
from easm.evidence import encode,digest,records,LocalEvidence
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
if __name__=='__main__': unittest.main()
