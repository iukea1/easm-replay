"""The browser code has no build step, so these tests catch what a compiler would."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import easm
from easm.recon import bundled, labels, technology

UI = Path(easm.__path__[0]) / 'ui'
SCRIPTS = sorted(UI.glob('*.js'))
SOURCE = {path.name: path.read_text() for path in SCRIPTS}
CODE = '\n'.join(SOURCE.values())
PAGE = (UI / 'index.html').read_text()
STYLE = (UI / 'style.css').read_text()
# Example addresses in forms, and the one provider whose command has an address in it. Nothing opens them.
SHOWN = re.compile(r'https://([\w-]+\.)*(example\.com|atlassian\.net|service-now\.com|hooks\.slack\.com|slack\.com'
                   r'|api\.cloudflare\.com)\b')
CALL = re.compile(r'\b(get|post|put|patch|del|openStream)\(\s*'
                  r'(`(?:[^`$]|\$\{(?:[^{}`]|`[^`]*`|\{[^{}]*\})*\})*`|"[^"]*"|X\(\w+\))')


def calls(text):
    """(method, address) of every request in a script. What is filled in later is '~'."""
    for name, address in CALL.findall(text):
        address = f'${{{address}}}' if address.startswith('X(') else address[1:-1]
        address = re.sub(r'^\$\{T\(\)\}', '/api/tenants/~', address)
        address = re.sub(r'^\$\{X\([^)]*(?:\([^)]*\))?[^)]*\)\}', '/api/tenants/~/targets/~', address)
        address = re.sub(r'\$\{(?:[^{}`]|`[^`]*`|\{[^{}]*\})*\}', '~', address)
        yield {'del': 'DELETE', 'openStream': 'POST'}.get(name, name.upper()), address.partition('?')[0]


class Page(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_pending_ownership_survives_read_receipts_until_a_decision(self):
        script = """
import assert from 'node:assert/strict';
globalThis.addEventListener = () => {};
globalThis.document = {addEventListener};
globalThis.ResizeObserver = class {};
const {inboxCount} = await import(process.argv[2]);
const {setRole} = await import(process.argv[3]);
const state = {preferences: {}, watches: {inbox: [{id: 1}]}, assets: [
  {host: 'cdn.example', mine: {state: 'vendor', review: true}},
  {host: 'web.example', mine: {state: 'unsure', review: true}},
  {host: 'app.example', mine: {state: 'verified', review: false}},
]};
assert.equal(inboxCount(null), 0);
setRole('viewer');
assert.equal(inboxCount(state), 1);
setRole('analyst');
assert.equal(inboxCount(state), 3);
state.preferences.read_through = 1;
assert.equal(inboxCount(state), 2);
state.assets[0].mine = {state: 'rejected', review: false};
assert.equal(inboxCount(state), 1);
state.assets[1].mine = {state: 'confirmed', review: false};
assert.equal(inboxCount(state), 0);
"""
        done = subprocess.run(['node', '--input-type=module', '-', (UI / 'operations.js').as_uri(),
                               (UI / 'place.js').as_uri()], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_the_list_of_services_asks_for_what_was_chosen(self):
        script = """
import assert from 'node:assert/strict';
globalThis.addEventListener = () => {};
globalThis.document = {addEventListener, getElementById: () => ({replaceChildren() {}})};
globalThis.ResizeObserver = class {};
const {enter} = await import(process.argv[3]);
const {arrived, change, ends, hostsOf, keep, load, ofServices, query, say, showOnly} = await import(process.argv[2]);
const text = (state) => query(state).toString();

// Nobody chose the first two. An empty value is chosen, and means "has none".
assert.equal(text({q: '  ', filters: {status: [], tag: undefined, title: ['']}}), 'title=');
assert.equal(text({q: ' port:443 ', filters: {cloud: ['missing', 'dangling'], new: ['yes']}, sort: 'last', way: 'up'}),
             'q=port%3A443&cloud=missing&cloud=dangling&new=yes&sort=last&way=up');
assert.equal(text({filters: {}, offset: 0}), '');
assert.equal(text({filters: {}, offset: 50, limit: 50}), 'offset=50&limit=50');

// So many days back, by the date, so that a saved view stays true and two requests on one day are equal
const day = new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10);
assert.equal(text({filters: {first_since: ['7']}}), `first_since=${day}`);
assert.equal(text({filters: {first_since: ['2026-01-31']}}), 'first_since=2026-01-31');
assert.equal(text({filters: {changed_since: ['7'], seen_since: ['7']}}), `changed_since=${day}&seen_since=${day}`);
assert.deepEqual([say('first_since', ['7']), say('changed_since', ['30']), say('seen_since', ['90']), say('seen_since', ['2026-01-31'])],
                 ['First seen in 7 days', 'Changed in 30 days', 'Last seen in 90 days', 'Last seen since 2026-01-31']);
assert.deepEqual([say('gone', ['yes']), say('gone', ['no']), say('gone', ['yes', 'no'])],
                 ['Only gone services', 'Without gone services', 'With gone services']);

// A marking is for hosts, though services are selected
const three = [{host: 'a.test', port: 80}, {host: 'b.test', port: 443}, {host: 'a.test', port: 443}];
assert.deepEqual(hostsOf(three), {hosts: ['a.test', 'b.test'], text: '3 services on 2 hosts'});
assert.deepEqual(hostsOf(three.slice(1, 2)), {hosts: ['b.test'], text: '1 service on 1 host'});

// Exposures and services share the saved views. Only those of services hold lists.
assert.deepEqual([{tech: ['nginx']}, {tag: 'x', filter: 'open'}, {}].map(ofServices), [true, false, false]);

// A link sets its filter and nothing else, also for a target that is not open yet.
arrived('one');
change({q: 'nginx', filters: {web: ['no']}, sort: 'host', way: 'up'});
showOnly({mine: ['unsure']});
arrived('two');
assert.equal(text(keep), 'mine=unsure&sort=priority&way=down');
arrived('two');
assert.equal(text(keep), 'mine=unsure&sort=priority&way=down');
arrived('one');
assert.equal(text(keep), 'sort=priority&way=down');

// What the service is asked, and in which order it answers
const asked = [], waiting = [];
let total = 60, hold = false;
globalThis.fetch = async (url) => {
  const p = new URL(url, 'http://x').searchParams, from = Number(p.get('offset') || 0), limit = Number(p.get('limit'));
  asked.push(p);
  const rows = Array.from({length: Math.max(0, Math.min(limit, total - from))}, (_, n) => ({host: `h${from + n}`, port: 1}));
  if (hold) await new Promise((go) => waiting.push(go));
  return {ok: true, json: async () => ({rows, total, hosts: total, scanned: null})};
};
enter('acme');
assert.equal((await load('one')).rows.length, 50);
assert.equal((await load('one', {from: 50})).rows.length, 10);
assert.equal(asked.at(-1).get('offset'), '50');
change({filters: {web: ['no']}});
await load('one');
assert.deepEqual([asked.at(-1).has('offset'), asked.at(-1).get('web')], [false, 'no']);

// The list became shorter meanwhile: back to its first page
total = 20;
const first = await load('one', {from: 50});
assert.deepEqual([first.from, first.rows.length, first.total], [0, 20, 20]);

// After a refresh as many rows as before, though the service gives 200 at once
total = 1000;
const many = await load('one', {most: 450});
assert.deepEqual([many.rows.length, many.rows.at(-1).host], [450, 'h449']);
assert.ok(asked.every((p) => Number(p.get('limit')) <= 200));

// Only the newest request counts, whichever is answered last
hold = true;
const old = load('one'), latest = load('one');
waiting[1]();
assert.equal((await latest).rows.length, 50);
waiting[0]();
assert.equal(await Promise.race([old, new Promise((go) => setTimeout(go, 20, 'dropped'))]), 'dropped');

// The end of a certificate. The 30 days are those of the filter `cert=soon`.
const now = new Date(2026, 5, 15, 12), at = (...date) => ({tls: {state: 'read', at: new Date(2026, 5, 10).toISOString(), not_after: new Date(2026, ...date).toISOString()}});
const unread = (state, why) => ({tls: {state, why, at: null}});
const said = [
  [at(5, 15, 9), 'Ended today', 'hot'], [at(5, 14, 23), 'Ended yesterday', 'hot'], [at(5, 5), 'Ended 10 days ago', 'hot'],
  [at(5, 15, 20), 'Ends today', 'warn'], [at(5, 16, 1), '1 day left', 'warn'], [at(6, 15, 11), '30 days left', 'warn'],
  [at(6, 15, 13), '30 days left', ''], [at(7, 24), '70 days left', ''],
  [unread('none', ''), 'Not encrypted', 'soft'], [unread('silent', 'no_certificate'), 'Not read', 'soft'],
  [unread('unknown', 'no_scan'), 'Not read', 'soft', 'No scan yet'], [unread('unknown', 'failed'), 'Not read', 'soft', 'The check failed'],
  [unread('unknown', 'old_scan'), 'Not read', 'soft', 'Older scan'], [unread('unknown', 'no_website'), 'Not read', 'soft', 'No website seen'],
  [unread('unknown', 'not_since'), 'Not read', 'soft', 'Not looked since'], [at(6, 15, 12), '30 days left', 'warn'],
  [unread('unknown', 'unreadable'), 'Not read', 'soft', 'Not readable'],
];
for (const [row, text, tone, about = ''] of said) assert.deepEqual(ends(row, now), {text, tone, about});
// When it was read, if that was more than a week ago
const readOn = (day) => ends({tls: {...at(7, 24).tls, at: new Date(2026, 5, day, 9).toISOString()}}, now);
assert.deepEqual([readOn(8), readOn(6)], [{text: '70 days left', tone: '', about: ''}, {text: '70 days left', tone: '', about: 'Read 9 days ago'}]);
"""
        done = subprocess.run(['node', '--input-type=module', '-', (UI / 'search.js').as_uri(),
                               (UI / 'place.js').as_uri()], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_experimental_interface(self):
        done = subprocess.run(['node', str(Path(__file__).with_name('experimental_page.js')), UI.as_uri()],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_the_page_of_services_as_a_person_uses_it(self):
        done = subprocess.run(['node', str(Path(__file__).with_name('services_page.js')), UI.as_uri()],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_one_service_the_pictures_and_the_hosts_without_a_port(self):
        done = subprocess.run(['node', str(Path(__file__).with_name('assets_page.js')), UI.as_uri()],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_every_type_of_technology_has_an_icon_and_plain_words(self):
        script = """
import assert from 'node:assert/strict';
const [dom, ui, types, labels] = process.argv.slice(2);
await import(dom);
const {techIcon} = await import(`${ui}/tech.js`);
const {FIELDS, words} = await import(`${ui}/search.js`);
const {labelName} = await import(`${ui}/labels.js`);
const drawn = JSON.parse(types).map((type) => techIcon(type).querySelector('path').getAttribute('d'));
assert.equal(new Set(drawn).size, drawn.length);
assert.deepEqual(Object.keys(FIELDS.category.values).sort(), JSON.parse(types).sort());
assert.equal(techIcon('of a newer version').querySelector('path').getAttribute('d'), techIcon('other').querySelector('path').getAttribute('d'));
assert.equal(words('category', 'library'), 'Code library');
for (const [id, name] of Object.entries(JSON.parse(labels))) assert.equal(labelName(id), name);
assert.equal(labelName('of-an-old-version'), 'of-an-old-version');
"""
        types = sorted({entry['category'] for entry in bundled.read(technology.FILE)} | {technology.OTHER})
        self.assertEqual(len(types), 16)
        names = {label.id: label.name for label in labels.RULES.labels}
        done = subprocess.run(['node', '--input-type=module', '-', Path(__file__).with_name('fake_dom.js').as_uri(), UI.as_uri(),
                               json.dumps(types), json.dumps(names)], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_names_of_labels_are_written_once(self):
        """A name may change, an id may not. So the pages have the names in one place, for the filter too."""
        elsewhere = {name: re.findall(r'"Sign-in"', text) for name, text in SOURCE.items() if name != 'labels.js'}
        self.assertEqual(elsewhere.pop('search.js'), ['"Sign-in"'])  # the type of a technology
        self.assertEqual([name for name, found in elsewhere.items() if found], [])

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_the_audit_log_names_hidden_labels(self):
        script = """
import assert from 'node:assert/strict';
await import(process.argv[2]);
const {said} = await import(process.argv[3]);
const marked = (detail) => said({action: 'assets_marked', actor: 'x', detail: {target: 'corp', hosts: ['a.test'], ...detail}});
assert.equal(marked({add: ['Berlin'], hide: null, show: null}), 'marked assets of corp');
assert.equal(marked({hide: ['sign-in', 'api']}), 'marked assets of corp: hid the labels Sign-in, API');
assert.equal(marked({hide: ['mail'], show: ['gone-by-now']}), 'marked assets of corp: hid the label Mail, brought back the label gone-by-now');
"""
        done = subprocess.run(['node', '--input-type=module', '-', Path(__file__).with_name('fake_dom.js').as_uri(),
                               (UI / 'settings.js').as_uri()], input=script, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_scan_text_can_never_become_html(self):
        unsafe = (r'innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write'
                  r'|\beval\(|new Function|srcdoc|DOMParser|javascript:')
        self.assertIsNone(re.search(unsafe, CODE))

    def test_nothing_the_content_policy_blocks(self):
        self.assertIsNone(re.search(r'\son\w+=|style=|<style|<script(?![^>]*src=)', PAGE))
        # In h(), `vars` sets custom properties one by one. A style attribute would be blocked, and so would a handler
        # that is a text.
        self.assertIsNone(re.search(r'[{,]\s*style:|setAttribute\("(style|on\w+)"|\bon[a-z]+: ["`]', CODE))

    def test_nothing_is_loaded_from_elsewhere(self):
        outside = {url for url in re.findall(r'https?://[^\s"\'`)]+', PAGE + STYLE + CODE) if not SHOWN.match(url)}
        self.assertLessEqual(outside, {'http://www.w3.org/2000/svg'})
        for name in re.findall(r'(?:src|href)="/?([^"#]+)"', PAGE) + re.findall(r'url\(/([^)]+)\)', STYLE):
            self.assertTrue((UI / name).is_file(), name)

    def test_imports_exist(self):
        found = 0
        for name, text in SOURCE.items():
            imports = re.findall(r'^import .* from "([^"]+)";', text, re.M)
            named = re.findall(r'^import \{([^}]+)\} from "\./(\w+\.js)";', text, re.M)
            self.assertEqual(len(imports), len(named), f'{name} has an import this test cannot read')
            for names, source in named:
                self.assertIn(source, SOURCE, name)
                for wanted in names.split(','):
                    found += 1
                    exported = rf'^export (async )?(const|let|function\*?|class) {wanted.strip()}\b'
                    self.assertRegex(SOURCE[source], re.compile(exported, re.M), f'{name}: {wanted} from {source}')
        self.assertGreater(found, 50)

    def test_imports_are_used(self):
        for name, text in SOURCE.items():
            body = re.sub(r'^import .*$', '', text, flags=re.M)
            for names in re.findall(r'^import \{([^}]+)\}', text, re.M):
                for wanted in map(str.strip, names.split(',')):
                    self.assertRegex(body, rf'\b{wanted}\b', f'{name} imports {wanted} and never uses it')

    def test_icons_exist(self):
        drawn = set(re.findall(r'^  (\w+): "[Mm]', SOURCE['ui.js'], re.M))
        self.assertEqual(set(re.findall(r'icon\("(\w+)"', CODE)), drawn)

    def test_every_color_is_set_in_both_themes(self):
        blocks = re.findall(r'color-scheme: (light|dark);([^}]+)', STYLE)
        colors = [(scheme, dict(re.findall(r'--([\w-]+): ([^;]+);', block))) for scheme, block in blocks]
        self.assertEqual([scheme for scheme, _ in colors], ['light', 'dark', 'dark'])
        self.assertEqual(colors[1][1], colors[2][1])  # chosen by hand, and by the system
        self.assertLessEqual(set(colors[1][1]), set(colors[0][1]))
        known = set(colors[0][1]) | set(re.findall(r'"--(\w+)":', CODE)) | set(re.findall(r'--([\w-]+):', STYLE))
        self.assertLessEqual(set(re.findall(r'var\(--([\w-]+)\)', STYLE + CODE)), known)

    def test_all_motion_respects_the_system_setting(self):
        self.assertEqual([name for name, text in SOURCE.items() if '.animate(' in text], ['motion.js'])
        calm = STYLE.split('prefers-reduced-motion: reduce')[1]
        self.assertIn('animation: none !important', calm)
        self.assertIn('transition: none !important', calm)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_syntax(self):
        for name, text in SOURCE.items():
            done = subprocess.run(['node', '--input-type=module', '--check'], input=text, capture_output=True,
                                  text=True)
            self.assertEqual(done.returncode, 0, f'{name}: {done.stderr}')


class AuditLog(unittest.TestCase):
    def test_every_action_has_a_sentence(self):
        """An action the page doesn't know would read as "operator scan limit set"."""
        code = ''.join(path.read_text() for path in UI.parent.glob('*.py'))
        # audit(conn, t, 'x', ...), _audit(conn, 'x', ...), 'operator','x' in SQL, and *_who(member), 'x' in api.py.
        names = r"""['"]([a-z]+(?:_[a-z]+)+)['"]"""
        found = set(re.findall(rf'audit\(conn, (?:[\w.]+, )?{names}', code))
        found |= set(re.findall(rf"""'operator', ?{names}""", code))
        found |= set(re.findall(rf'_who\(member\), {names}', code))
        found |= set(re.findall(rf'request, member, target, \'\w+\', {names}', code))
        found |= set(re.findall(rf"""audit\(conn, t, {names} if \w+ else {names}""", code).pop())
        # These belong to an account or to the whole service, so no customer's log has them.
        elsewhere = {'login_refused', 'password_changed', 'password_reset', 'account_disabled', 'account_enabled',
                     'platform_stopped', 'platform_resumed'}
        said = set(re.findall(r'\b([a-z_]+): "', SOURCE['settings.js'].split('const DID = {')[1].split('};')[0]))
        self.assertGreater(len(found), 25)
        self.assertEqual(found - elsewhere - said, set())


class Customers(unittest.TestCase):
    """Nothing of one customer may be shown at another, or to the next person."""

    def test_only_one_module_talks_to_the_service(self):
        network = re.compile(r'\bfetch\(|XMLHttp|EventSource|sendBeacon|WebSocket')
        self.assertEqual([name for name, text in SOURCE.items() if network.search(text)], ['api.js'])

    def test_what_a_module_remembers_is_dropped_on_leaving(self):
        for name, text in SOURCE.items():
            # A Map, Set or list that lives as long as the page, and something that isn't a constant.
            kept = re.search(r'^(const|let) \w+ = (new (Map|Set)\(\)|\[\]|\{\})|^let ', text, re.M)
            if kept and name not in ('place.js', 'api.js', 'motion.js'):
                self.assertIn('onLeave(', text, f'{name} keeps {kept[0]!r}')
        self.assertIn('onLeave(() => spots.clear())', SOURCE['motion.js'])

    def test_the_browser_stores_only_appearance_choices(self):
        for name, text in SOURCE.items():
            for key in re.findall(r'localStorage\.\w+Item\(([^,)]+)', text):
                if name == 'experiment.js':
                    self.assertEqual(key, '`experimental/${person}`')
                else:
                    self.assertEqual(key, '"theme"', name)
        self.assertNotIn('sessionStorage', CODE)
        self.assertIsNone(re.search(r'indexedDB|document\.cookie|caches\.', CODE))


class Addresses(unittest.TestCase):
    """Every address the page uses is one the service has."""

    @classmethod
    def setUpClass(cls):
        try:
            from easm import web
        except ImportError as e:
            raise unittest.SkipTest(f'needs the web extra: {e}') from None
        cls.routes = [(method, route.path) for router in (web.session_routes, web.tenant_routes)
                      for route in router.routes for method in route.methods]
        cls.exports = set(web.api.EXPORTS)
        cls.packaged = web.packaged(UI)

    def exists(self, method, address):
        for there, path in self.routes:
            parts = [re.escape(p) for p in re.split(r'\{[^}]+\}', path)]
            if there == method and re.fullmatch('[^/]+'.join(parts), address):
                return True
        return False

    def test_every_request_has_a_route(self):
        used = {(method, address, name) for name, text in SOURCE.items() if name != 'api.js'
                for method, address in calls(text)}
        self.assertGreater(len(used), 40)
        for method, address, name in sorted(used):
            self.assertTrue(address.startswith('/api/'), f'{name}: {address}')
            self.assertTrue(self.exists(method, address), f'{name}: {method} {address}')

    def test_no_request_is_missed(self):
        """Requests whose address isn't written out would go unchecked."""
        for name, text in SOURCE.items():
            if name == 'api.js':
                continue
            text = re.sub(r'^import .*$', '', text, flags=re.M)
            every = re.findall(r'(?<![.\w])(?:get|post|put|patch|del|openStream)\(', text)
            self.assertEqual(len(every), len(CALL.findall(text)), name)

    def test_exports_exist(self):
        links = SOURCE['views.js'].split('exportLinks = ')[1].split('.map')[0]
        used = set(re.findall(r'\["([\w.]+)", "[^"]+"\]', links))
        self.assertEqual(used, self.exports)

    def test_the_service_hands_out_every_file(self):
        for path in UI.rglob('*'):
            if path.is_file() and path.name not in ('index.html', 'LICENSE'):
                self.assertIn('/' + path.relative_to(UI).as_posix(), self.packaged)
        self.assertIn('/', self.packaged)


if __name__ == '__main__':
    unittest.main()
