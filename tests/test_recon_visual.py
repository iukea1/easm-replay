"""Screenshots that changed between two scans, the JPEG reader behind that, and assets that can probably go."""
import datetime as dt
import random
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from easm.recon import jpeg, model, retire, visual

# a gowitness screenshot of the lab: one line of text on white
REAL = (Path(__file__).parent / 'fixtures/shots/page.jpeg').read_bytes()
WIDE, HIGH = 160, 96  # test pictures, in blocks of 8 pixels


def picture(shade, colour=False, restart=0, wide=WIDE, high=HIGH):
    """A small baseline JPEG in which block (x, y) has brightness shade(x, y). `colour` stores colour at half size."""
    bits, pieces, last, group = [], [], [128, 128, 128], 2 if colour else 1
    groups = [(x, y) for y in range(0, high, group) for x in range(0, wide, group)]

    def block(part, value):
        change, last[part] = value - last[part], value
        size = abs(change).bit_length()
        stored = change if change > 0 else change + (1 << size) - 1
        bits.append(f"{size:04b}" + (f"{stored:0{size}b}" if size else "") + "0")

    def flush():
        text = "".join(bits)
        text += "1" * (-len(text) % 8)
        pieces.append(int(text, 2).to_bytes(len(text) // 8, "big").replace(b"\xff", b"\xff\x00"))
        bits.clear()
        last[:] = [128, 128, 128]

    for number, (x, y) in enumerate(groups, 1):
        for down in range(group):
            for across in range(group):
                block(0, shade(x + across, y + down))
        if colour:
            block(1, 60)
            block(2, 200)
        if number == len(groups) or restart and number % restart == 0:
            flush()
    data = b"".join(b + (bytes([255, 0xD0 + i % 8]) if i < len(pieces) - 1 else b"") for i, b in enumerate(pieces))

    def segment(marker, body):
        return bytes([255, marker]) + (len(body) + 2).to_bytes(2, "big") + bytes(body)

    parts = [(1, 0x22), (2, 0x11), (3, 0x11)] if colour else [(1, 0x11)]
    size = (high * 8).to_bytes(2, "big") + (wide * 8).to_bytes(2, "big")
    return b"".join(
        [
            b"\xff\xd8",
            segment(0xDB, [0] + [8] * 64),
            segment(0xC0, [8, *size, len(parts), *[n for name, factors in parts for n in (name, factors, 0)]]),
            segment(0xC4, [0, 0, 0, 0, 12, *[0] * 12, *range(12)]),
            segment(0xC4, [0x10, 1, *[0] * 15, 0]),
            segment(0xDD, restart.to_bytes(2, "big")) if restart else b"",
            segment(0xDA, [len(parts), *[n for name, _ in parts for n in (name, 0)], 0, 63, 0]),
            data,
            b"\xff\xd9",
        ]
    )


def shop(x, y):
    """A page with a dark header, a picture and columns of text."""
    if y < 8:
        return 30
    if y < 40:
        return 90
    return 255 if x % 40 < 6 else (150, 240, 200)[(x * 7 + y * 3) % 3]


def clock(x, y):
    return 220 if y < 5 and x > 145 else shop(x, y)


def banner(x, y):
    return 200 if y < 6 else shop(x, y - 6)


def black(x, y):
    return 180 if 40 < y < 50 and 40 < x < 120 and (x + y) % 2 else 0


def form(x, y):
    return (90, 200)[(x + y) % 2] if 30 < y < 60 and 60 < x < 100 else 255


OLD, NEW = 'a.standard.20260101-000000', 'a.standard.20260108-000000'


class Scans:
    """Snapshots of made-up scans, and the pictures that belong to them."""

    def __init__(self):
        self.snaps, self.files, self.read = [], {}, []

    def write(self, name, *pages, status='FINISHED'):
        """pages: dicts with url, title, status, hash, shade (or data for raw bytes, or path)."""
        events = []
        for number, page in enumerate(pages):
            url = page.get('url', 'http://shop.a.test/')
            common = {'host': url.split('/')[2], 'port': 80, 'scope_distance': 0}
            data = {'url': url, 'http_title': page.get('title', ''), 'hash': {'body_mmh3': page.get('hash', name)}}
            events.append({'type': 'URL', 'data_json': data, 'tags': [f"status-{page.get('status', 200)}"], **common})
            path = page.get('path', f'shots/{number}.jpeg')
            if 'shade' in page or 'data' in page:
                self.files[name, path] = page.get('data') or picture(page['shade'])
            if 'shade' in page or 'data' in page or 'path' in page:
                events.append({'type': 'WEBSCREENSHOT', 'data_json': {'url': url, 'path': path}, **common})
        self.snaps.append(model.read(name, [*events, {'type': 'SCAN', 'data_json': {'status': status}}]))

    def picture(self, run, file):
        self.read.append((run, file))
        return self.files.get((run, file))

    def compare(self, cache=None):
        return visual.compare(self.snaps, self.picture, cache)


def compare(before, after):
    scans = Scans()
    scans.write(OLD, before)
    scans.write(NEW, after)
    return scans.compare()


class JpegTest(unittest.TestCase):
    def test_a_picture_survives(self):
        for colour, restart in ((False, 0), (False, 1), (False, 7), (True, 0), (True, 3)):
            with self.subTest(colour=colour, restart=restart):
                wide, high, grey = jpeg.thumbnail(picture(shop, colour, restart))
                self.assertEqual((wide, high), (WIDE, HIGH))
                self.assertEqual(list(grey), [shop(x, y) for y in range(HIGH) for x in range(WIDE)])

    def test_a_real_screenshot(self):
        wide, high, grey = jpeg.thumbnail(REAL)
        self.assertEqual((wide, high), (180, 95))
        self.assertLess(min(grey[2 * wide:5 * wide]), 160)  # the heading
        self.assertGreater(min(grey[8 * wide:]), 250)  # the empty rest

    def test_unsupported_files_give_none(self):
        good = picture(shop)
        self.assertIsNone(jpeg.thumbnail(good.replace(b'\xff\xc0', b'\xff\xc2', 1)))  # progressive
        size = (HIGH * 8).to_bytes(2, 'big') + (WIDE * 8).to_bytes(2, 'big')
        huge = good.replace(size, b'\xff\xff\xff\xff', 1)
        for data in (b'', b'\xff\xd8', b'\x89PNG\r\n\x1a\n' + bytes(99), good[:-300], huge,
                     good + bytes(jpeg.MAX_BYTES)):
            self.assertIsNone(jpeg.thumbnail(data))

    def test_many_small_pieces_take_no_longer(self):
        whole, pieces = (picture(shop, restart=restart, wide=400, high=400) for restart in (0, 1))
        spent = []
        for data in (whole, pieces):
            started = time.process_time()
            self.assertIsNotNone(jpeg.thumbnail(data))
            spent.append(time.process_time() - started)
        self.assertLess(spent[1], 10 * spent[0] + 0.5)

    def test_damaged_files_never_raise_or_hang(self):
        chance = random.Random(1)
        started = time.monotonic()
        for good in (REAL, picture(form, True, 5, 32, 32)):
            for _ in range(300):
                data = bytearray(good)
                for _ in range(chance.randint(1, 6)):
                    data[chance.randrange(700 if chance.random() < 0.7 else len(data))] = chance.randrange(256)
                result = jpeg.thumbnail(data[:chance.choice((len(data), chance.randrange(len(data))))])
                self.assertTrue(result is None or len(result[2]) == result[0] * result[1])
        self.assertLess(time.monotonic() - started, 30)


class VisualTest(unittest.TestCase):
    def test_noise_is_ignored(self):
        plain = visual.signature(picture(shop))
        for noise in (shop, clock, banner):
            self.assertLess(visual.distance(plain, visual.signature(picture(noise))), visual.CLEAR / 2)
        self.assertGreater(visual.distance(plain, visual.signature(picture(form))), visual.BIG)
        self.assertEqual(compare({'title': 'Shop', 'shade': shop}, {'title': 'Shop', 'shade': clock}), [])

    def test_a_clear_change(self):
        [found] = compare({'title': 'Shop', 'shade': shop}, {'title': 'Shop - Winter', 'shade': form})
        self.assertGreaterEqual(found['difference'], visual.CLEAR)
        self.assertEqual((found['kind'], found['url'], found['host']), ('changed', 'http://shop.a.test/',
            'shop.a.test'))
        self.assertEqual(found['before'], {'scan': OLD, 'file': 'shots/0.jpeg', 'title': 'Shop'})
        self.assertEqual(found['after'], {'scan': NEW, 'file': 'shots/0.jpeg', 'title': 'Shop - Winter'})

    def test_verdicts(self):
        shown = {'title': 'Shop', 'shade': shop}
        for before, after, kind in (
            ({'title': 'Reports'}, {'title': 'Sign in · Reports'}, 'new-login'),  # needs no screenshot
            ({'title': 'Reports'}, {'title': 'Reports', 'url': 'http://shop.a.test/admin/'}, 'new-login'),
            ({'title': 'Log in'}, {'title': 'Login'}, None),  # it was one before
            ({'title': 'Bad Gateway', 'status': 502}, {'title': 'Login'}, None),  # only back again
            ({'title': 'Blog'}, {'title': 'Public administration news'}, None),
            (shown, {'title': 'Hacked By Someone', 'shade': black}, 'defaced?'),
            ({'title': 'Shop'}, {'title': 'HaCkeD by Someone'}, 'defaced?'),  # no pictures to argue against it
            (shown, {'title': 'How sites get hacked by bots', 'shade': clock}, None),
            (shown, {'title': 'Zzz qqq', 'shade': black}, 'defaced?'),
            # The new title names the site, so it is probably a redesign.
            ({'title': 'Best prices', 'shade': shop}, {'title': 'The new Shop', 'shade': form}, 'changed'),
            (shown, {'title': 'Welcome to nginx!', 'shade': form}, 'changed'),
            (shown, {'title': 'Down for maintenance', 'shade': form}, 'changed'),
            (shown, {'title': 'Oops', 'status': 503, 'shade': form}, 'changed'),
            (shown, {'title': 'Just a moment...', 'status': 403, 'shade': form}, None),
            (shown, {'title': 'Shop', 'status': 403, 'shade': form}, None),
            (shown, {'title': 'Shop', 'shade': lambda x, y: 255}, None),  # not loaded yet
            ({'title': 'Shop'}, {'title': 'Something else'}, None),
            (shown, {'title': 'Shop', 'data': b'broken'}, None),
        ):
            with self.subTest(after['title'], kind=kind):
                found = compare(before, after)
                self.assertEqual([item['kind'] for item in found], [kind] if kind else [])
                for item in found:
                    self.assertTrue(item['summary'].endswith('.') and len(item['summary']) < 120)

    def test_only_the_same_profile_and_finished_scans(self):
        scans = Scans()
        self.assertEqual(scans.compare(), [])
        scans.write('a.passive.20260109-000000')  # sees no websites, so it must not hide the change
        scans.write('a.verify-standard.20260104-000000', {'title': 'Login'})
        scans.write('a.standard.20260103-000000', {'title': 'Login'}, status='ABORTED')
        scans.write('a.full.20260102-000000', {'title': 'Login'})
        scans.write(OLD, {'title': 'Reports'})
        self.assertEqual(scans.compare(), [])
        scans.write(NEW, {'title': 'Login'})
        [found] = scans.compare()
        self.assertEqual((found['before']['scan'], found['after']['scan']), (OLD, NEW))

    def test_paths_that_leave_the_run_are_never_asked_for(self):
        for path in ('../../secret.jpeg', 'shots/../../secret.jpeg', '/etc/secret.jpeg', 'shots', 'kit.json', 'a\0b',
                     'a\nb.jpeg', '..\\secret.jpeg', 'x' * 5000 + '.jpeg'):
            with self.subTest(path[:30]):
                scans = Scans()
                scans.write(OLD, {'title': 'Shop', 'path': path})
                scans.write(NEW, {'title': 'Login', 'shade': shop})
                [found] = scans.compare()
                self.assertEqual((found['before']['file'], found['difference']), ('', None))
                self.assertEqual(scans.read, [(NEW, 'shots/0.jpeg')])

    def test_a_picture_that_was_not_kept_is_not_offered(self):
        [found] = compare({'title': 'Shop', 'path': 'shots/gone.jpeg'}, {'title': 'Login', 'shade': shop})
        self.assertEqual((found['before']['file'], found['after']['file']), ('', 'shots/0.jpeg'))

    def test_two_different_pages_are_not_compared(self):
        self.assertEqual(compare(
            {'title': 'Shop', 'shade': shop, 'path': 'shots/http---shop.a.test-80-.jpeg'},
            {'title': 'Shop', 'shade': form, 'path': 'shots/http---shop.a.test-80-basket.jpeg'}), [])

    def test_a_cache_reads_each_picture_once(self):
        scans, cache = Scans(), {}
        scans.write(OLD, {'title': 'Shop', 'shade': shop})
        scans.write(NEW, {'title': 'Shop', 'shade': form})
        first = scans.compare(cache)
        self.assertEqual(sorted(scans.read), [(OLD, 'shots/0.jpeg'), (NEW, 'shots/0.jpeg')])
        with mock.patch.object(jpeg, 'thumbnail', side_effect=AssertionError('read again')):
            self.assertEqual(scans.compare(cache), first)
        self.assertEqual(len(scans.read), 2)


START = dt.datetime(2026, 1, 1)


def site(url, title='', status=200, body='same'):
    return {'url': url, 'title': title, 'status': status, 'hash': body}


def name(host, ips=('192.0.2.1',), tags=('a-record',)):
    return {'host': host, 'ips': ips, 'tags': tags}


class RetireTest(unittest.TestCase):
    def setUp(self):
        self.snaps, self.targets = [], None

    def write(self, day, *items, profile='standard', status='FINISHED'):
        events = []
        for item in items:
            if 'url' in item:
                url = item['url']
                host, _, port = url.split('/')[2].partition(':')
                data = {'url': url, 'http_title': item['title'], 'hash': {'body_mmh3': item['hash']}}
                port = int(port or (443 if url.startswith('https') else 80))
                events.append({'type': 'URL', 'data_json': data, 'host': host, 'port': port,
                               'tags': [f"status-{item['status']}"]})
            else:
                host = item['host']
                events.append({'type': 'DNS_NAME', 'data': host, 'host': host, 'tags': list(item['tags']),
                               'resolved_hosts': list(item['ips'])})
        run = f'a.{profile}.{START + dt.timedelta(days=day):%Y%m%d-%H%M%S}'
        self.snaps.append(model.read(run, [*events, {'type': 'SCAN', 'data_json': {'status': status}}]))
        return run

    def always(self, days, *items):
        for day in days:
            self.write(day, *items)

    def candidates(self):
        return retire.candidates(self.snaps, {}, self.targets and SimpleNamespace(targets=self.targets))

    def kinds(self):
        return {entry['host']: entry['kind'] for entry in self.candidates()}

    def test_titles(self):
        for title, status, kind in (
            ('Welcome to nginx!', 200, 'default-page'), ('Welcome to nginx on Debian!', 200, 'default-page'),
            ('Test Page for the Nginx HTTP Server on Fedora', 200, 'default-page'),
            ('Apache2 Ubuntu Default Page: It works', 200, 'default-page'),
            ('Apache HTTP Server Test Page powered by CentOS', 403, 'default-page'),
            ('HTTP Server Test Page powered by: Rocky Linux', 200, 'default-page'),
            ('IIS Windows Server', 200, 'default-page'), ('Apache Tomcat/9.0.30', 200, 'default-page'),
            ('shop.example.com is for sale', 200, 'parked'), ('shop.example.com is parked', 200, 'parked'),
            ('Domain parked', 200, 'parked'), ('Account Suspended', 200, 'parked'),
            ('Apache Tomcat/9.0.30 - Error report', 404, None), ('Houses for sale in Oslo', 200, None),
            ('How to read the nginx default page', 200, None), ('Coming soon', 200, None),
            ('Domain name services', 200, None), ('', 200, None),
        ):
            with self.subTest(title):
                self.snaps = []
                self.write(0, site('http://shop.example.com/', title, status))
                self.assertEqual(self.kinds(), {'shop.example.com': kind} if kind else {})

    def test_an_entry(self):
        self.assertEqual(self.candidates(), [])
        self.write(0, site('http://shop.example.com:8080/', 'It works!'))
        last = self.write(9, site('http://shop.example.com:8080/', 'It works!'))
        self.assertEqual(self.candidates(), [{
            'host': 'shop.example.com', 'url': 'http://shop.example.com:8080/',
            'reason': 'Only shows the web server welcome page on port 8080.', 'kind': 'default-page',
            'since': '2026-01-01T00:00:00Z', 'screenshot': '', 'scan': last}])

    def test_a_server_that_is_just_being_set_up_is_left_alone(self):
        self.write(0, site('http://b.example.com/', 'Shop'))
        self.write(1, site('http://b.example.com/', 'Shop'), site('http://new.example.com/', 'Welcome to nginx!'))
        self.assertEqual(self.kinds(), {})

    def test_the_main_site_is_never_suggested(self):
        hosts = ('example.com', 'example.co.uk', 'sub.example.net')
        items = [site(f'http://{www}{host}/', 'Welcome to nginx!') for host in hosts for www in ('', 'www.')]
        self.write(0, *items, name('sub.example.net', tags=('a-record', 'target')), name('www.example.org', ()))
        self.assertEqual(self.kinds(), {})

    def test_names_from_the_permission_are_never_suggested(self):
        self.write(0, *[site(f'http://{host}.example.com/', 'Welcome to nginx!') for host in ('shop', 'b')])
        self.assertEqual(set(self.kinds()), {'shop.example.com', 'b.example.com'})
        self.targets = ['shop.example.com', '192.0.2.0/24']
        self.assertEqual(self.kinds(), {'b.example.com': 'default-page'})

    def test_a_host_in_use_is_left_alone(self):
        self.write(
            0,
            site('http://app.example.com/', 'Welcome to nginx!'), site('https://app.example.com/', 'Customer app'),
            site('http://two.example.com/', 'Moved', 301), site('https://two.example.com/', 'Welcome to nginx!'),
            site('http://api.example.com/', 'Welcome to nginx!'),  # the service may live below the front page
            site('https://extra.example.com/', 'Customer app'),
            site('http://extra.example.com:8080/', 'Apache Tomcat/9.0.30'))
        self.assertEqual(self.kinds(), {'two.example.com': 'default-page', 'extra.example.com': 'default-page'})

    def test_broken_needs_time_and_no_recovery(self):
        url = 'http://shop.example.com/'
        self.write(0, site(url, 'Shop'))
        self.write(1, site(url, '', 503))
        self.write(2, site(url, '', 502))
        self.assertEqual(self.kinds(), {})
        self.write(3, site(url, '', 503))
        self.assertEqual(self.kinds(), {})  # three scans, but only two days
        self.write(8, site(url, '', 503))
        [entry] = self.candidates()
        self.assertEqual((entry['kind'], entry['since'], entry['reason']),
                         ('broken', '2026-01-02T00:00:00Z', 'Has shown an error (503) for 7 days.'))
        self.write(9, site(url, 'Shop'))
        self.assertEqual(self.kinds(), {})

    def test_a_blocked_scanner_is_not_a_broken_site(self):
        self.always((0, 10, 20), site('http://shop.example.com/', 'Just a moment...', 503))
        self.assertEqual(self.kinds(), {})

    def test_stale(self):
        same = [site(f'https://{host}.example.com/', 'Old shop')
                for host in ('staging', 'old-shop2', 'latest', 'contest', 'shop')]
        self.always((0, 40, 80), *same)
        self.assertEqual(self.kinds(), {})
        self.write(95, *same)
        self.assertEqual(self.kinds(), {'old-shop2.example.com': 'stale', 'staging.example.com': 'stale'})
        self.assertEqual(self.candidates()[0]['reason'], 'Looks like a leftover. Nothing changed in 95 days.')
        self.write(100, site('https://staging.example.com/', 'Old shop', body='new'), same[1])
        self.assertEqual(self.kinds(), {'old-shop2.example.com': 'stale'})

    def test_stale_ignores_the_domain_itself_and_login_walls(self):
        self.always((0, 50, 100), site('http://shop.test.com/', 'Shop'), site('http://dev.example.com/', 'Denied', 401))
        self.assertEqual(self.kinds(), {})

    def test_names_with_a_past_year_count_as_old(self):
        hosts = ('fair2024', 'fair-2025', 'fair2026', 'id920251')
        self.always((0, 50, 100), *[site(f'http://{host}.example.com/', 'Fair') for host in hosts])
        self.assertEqual(self.kinds(), {'fair2024.example.com': 'stale', 'fair-2025.example.com': 'stale'})

    def test_a_broken_test_service_is_suggested(self):
        self.always((0, 5, 10), *[site(f'http://{host}.example.com/', '', 500) for host in ('api', 'test-api')])
        self.assertEqual(self.kinds(), {'test-api.example.com': 'broken'})

    def test_dead_names(self):
        self.write(
            0,
            name('gone.example.com', (), ()), name('tagged.example.com', (), ('unresolved',)),
            name('alias.example.com', ('old-app.cloud.example',), ('cname-record',)),
            name('mail.example.com', (), ('mx-record',)), name('_dmarc.example.com', (), ('unresolved',)),
            name('flaky.example.com', (), ('a-error',)), name('fine.example.com'), name('example.com', (), ()),
            site('http://served.example.com/', 'App'), name('served.example.com', (), ()))
        self.assertEqual({entry['host']: entry['reason'] for entry in self.candidates()}, {
            'alias.example.com': 'Points to old-app.cloud.example, which has no address.',
            'gone.example.com': 'This name points nowhere.',
            'tagged.example.com': 'This name points nowhere.'})

    def test_one_failed_lookup_is_not_enough(self):
        self.write(0, name('app.example.com'))
        self.write(1, name('app.example.com', (), ()), profile='passive')
        self.assertEqual(self.kinds(), {})
        self.write(2, name('app.example.com', (), ()), profile='passive')
        self.assertEqual(self.kinds(), {'app.example.com': 'dead-dns'})

    def test_a_passive_or_verify_scan_does_not_hide_websites(self):
        seen = self.write(0, site('http://shop.example.com/', 'Welcome to nginx!'))
        self.write(1, name('shop.example.com'), profile='passive')
        self.write(2, site('http://shop.example.com/', 'Shop'), status='ABORTED')
        self.write(3, site('http://shop.example.com/', 'Shop'), profile='verify-standard')
        [entry] = self.candidates()
        self.assertEqual(entry['scan'], seen)

    def test_one_entry_per_host_with_the_strongest_kind(self):
        self.write(0, site('http://old.example.com/', 'It works!'), site('https://old.example.com/', 'Domain parked'))
        self.assertEqual(self.kinds(), {'old.example.com': 'parked'})

    def test_daily_scans_are_thinned_out(self):
        self.always(range(120), site('https://staging.example.com/', 'Old shop'))
        random.Random(1).shuffle(self.snaps)  # any order will do
        self.assertEqual(self.kinds(), {'staging.example.com': 'stale'})
        kept = [snap.stamp for snap in retire._snapshots(self.snaps)]
        self.assertLessEqual(len(kept), retire.MOST)
        self.assertEqual((kept, kept[-1]), (sorted(kept), '20260430-000000'))


if __name__ == '__main__':
    unittest.main()
