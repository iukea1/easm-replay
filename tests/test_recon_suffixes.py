"""The Public Suffix List: which names strangers share, so that nobody can prove a parent they only have a name below.

Also runs in BBOT's image, like test_recon_scope.py.
"""
import gzip
import subprocess
import sys
import time
import unittest
from pathlib import Path

from easm.recon import KitError, scope

DATA = Path(scope.__file__).with_name('public_suffixes.txt.gz')


def permission(target):
    return {'authorization': {'granted_by': 'Jane', 'expires': '2030-01-01'}, 'targets': [target]}


class SuffixTest(unittest.TestCase):
    def table(self, table, **options):
        for host, domain in table.items():
            with self.subTest(host):
                self.assertEqual(scope.registrable(host, **options), domain)

    def test_names_that_strangers_share_are_nobodys_domain(self):
        for parent in ('dnsdojo.com', 'freemyip.com', 'dy.fi', 'nsupdate.info', 'dpdns.org', 'mooo.com'):
            self.table({parent: '', f'shop.{parent}': f'shop.{parent}', f'www.shop.{parent}': f'shop.{parent}'})
            with self.assertRaisesRegex(KitError, 'anybody can register'):
                scope.parse('t', permission(parent))
            self.assertEqual(scope.parse('t', permission(f'shop.{parent}')).targets, [f'shop.{parent}'])

    def test_the_official_examples(self):
        # From https://github.com/publicsuffix/list/blob/main/tests/test_psl.txt
        self.table({
            None: '', 'COM': '', 'example.COM': 'example.com', 'WwW.example.COM': 'example.com',
            '.com': '', '.example': '', '.example.com': '',
            'example': '', 'example.example': 'example.example', 'a.b.example.example': 'example.example',
            'biz': '', 'domain.biz': 'domain.biz', 'a.b.domain.biz': 'domain.biz',
            'uk.com': '', 'example.uk.com': 'example.uk.com', 'a.b.example.uk.com': 'example.uk.com',
            'test.ac': 'test.ac', 'mm': '', 'c.mm': '', 'b.c.mm': 'b.c.mm', 'a.b.c.mm': 'b.c.mm',
            'jp': '', 'test.jp': 'test.jp', 'ac.jp': '', 'www.test.ac.jp': 'test.ac.jp', 'kyoto.jp': '',
            'test.kyoto.jp': 'test.kyoto.jp', 'ide.kyoto.jp': '', 'a.b.ide.kyoto.jp': 'b.ide.kyoto.jp',
            'c.kobe.jp': '', 'a.b.c.kobe.jp': 'b.c.kobe.jp', 'city.kobe.jp': 'city.kobe.jp',
            'www.city.kobe.jp': 'city.kobe.jp', 'city.kawasaki.jp': 'city.kawasaki.jp',
            'ck': '', 'test.ck': '', 'b.test.ck': 'b.test.ck', 'a.b.test.ck': 'b.test.ck',
            'www.ck': 'www.ck', 'www.www.ck': 'www.ck',
            'us': '', 'test.us': 'test.us', 'ak.us': '', 'www.test.ak.us': 'test.ak.us',
            'k12.ak.us': '', 'www.test.k12.ak.us': 'test.k12.ak.us',
            '食狮.com.cn': 'xn--85x722f.com.cn', '食狮.公司.cn': 'xn--85x722f.xn--55qx5d.cn',
            'www.食狮.公司.cn': 'xn--85x722f.xn--55qx5d.cn', '公司.cn': '', '食狮.中国': 'xn--85x722f.xn--fiqs8s',
            'xn--85x722f.xn--55qx5d.cn': 'xn--85x722f.xn--55qx5d.cn', 'xn--55qx5d.cn': '', 'xn--fiqs8s': '',
        })

    def test_spelling(self):
        self.table({
            'www.Example.CO.UK.': 'example.co.uk', 'CO.UK.': '', 'example.co.uk': 'example.co.uk',
            '*.shop.dnsdojo.com': 'shop.dnsdojo.com', 'DnsDojo.com.': '', '192.0.2.1': '', '2001:db8::1': '',
        })

    def test_a_platform_can_be_a_domain_of_its_own(self):
        self.table({'a.b.dnsdojo.com': 'dnsdojo.com', 'dnsdojo.com': 'dnsdojo.com', 'a.ide.kyoto.jp': 'a.ide.kyoto.jp',
                    'www.ck': 'www.ck', 'a.b.ck': 'a.b.ck'}, platforms=False)

    def test_a_name_that_holds_shared_names_is_shared_too(self):
        # "*.compute.estate": the list has no rule for the parent, but nobody below it may prove it.
        self.table({'compute.estate': '', 'a.compute.estate': '', 'b.a.compute.estate': 'b.a.compute.estate'})
        for parent in ('awsapprunner.com', 'azurecontainer.io', 'code.run', 'digitaloceanspaces.com',
                       'linodeobjects.com', 'platformsh.site', 'replit.dev', 'run.app'):
            self.table({parent: '', f'a.{parent}': '', f'c.b.a.{parent}': f'b.a.{parent}'})

    def test_our_own_lists_still_count(self):
        exceptions = scope._suffixes()[True][2]
        self.assertFalse(exceptions & (scope.PLATFORMS | scope.ENDINGS))
        for name in scope.PLATFORMS | scope.ENDINGS:
            self.assertEqual(scope.registrable(name), '', name)

    def test_the_file_is_the_whole_list_with_its_licence(self):
        text = gzip.decompress(DATA.read_bytes()).decode()
        for part in ('Mozilla Public', '// VERSION: ', '// COMMIT: ', '===BEGIN ICANN', '===END ICANN',
                     '===BEGIN PRIVATE', '===END PRIVATE'):
            self.assertIn(part, text)

    def test_it_needs_the_standard_library_only_and_loads_late(self):
        code = ('import sys; from easm.recon import scope; assert scope._suffixes.cache_info().currsize == 0;'
                'assert scope.registrable("a.dy.fi") == "a.dy.fi";'
                'assert not {"yaml", "dns", "idna"} & set(sys.modules)')
        subprocess.run([sys.executable, '-c', code], check=True, env={'PYTHONPATH': str(DATA.parents[2])}, timeout=60)

    def test_many_names_are_fast(self):
        scope.registrable('example.com')
        start = time.perf_counter()
        for n in range(100_000):
            scope.registrable(f'host-{n}.shop.example.co.uk')
        self.assertLess(time.perf_counter() - start, 10)  # about one second


if __name__ == '__main__':
    unittest.main()
