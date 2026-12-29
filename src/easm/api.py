"""One customer's targets, issues, scans and integrations: the routes that the page uses besides those in web.py.

They all hang on `tenant_routes`, so a stranger gets 404 before anything here runs. What a person changes is one
transaction. Building the State of a target can take seconds, and DNS, a ticket system or a model even longer, so
none of that happens while a database connection is held.
"""
import asyncio
import gzip
import json
import logging
import re
import threading
import time
from typing import Annotated, Any, Literal

from fastapi import Path, Query, Request, Response
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from . import (coverage, db, executive, history, integrations, inventory, jobs, operations, runs, services, state,
               targets, watches)
from .accounts import allows
from .evidence import for_tenant
from .recon import KitError, affected, analyst, assets, cloud, exports, family, labels, owners, report, rules, view
from .web import (BIGINT, NOT_FOUND, STREAM, UPLOAD_LIMIT, Admin, Analyst, Body, Viewer, _inventory, accepts_gzip,
                  limited, refuse, tenant_routes)

log = logging.getLogger('easm.web')
# A model needs a whole computer, so few questions at once, one per customer, and none for ever.
ASK_PLACES, ASK_SECONDS = 4, 300
# The report is one file with its style inside. It has no scripts, and none may run.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'"
CSV = 'text/csv; charset=utf-8'
EXPORTS = {'issues.csv': (exports.issues_csv, CSV), 'assets.csv': (exports.assets_csv, CSV),
           'evidence.csv': (exports.evidence_csv, CSV), 'issues.json': (exports.issues_json, 'application/json'),
           'results.sarif': (exports.sarif, 'application/json'),
           'report.html': (report.html, 'text/html; charset=utf-8')}
# HTML or SVG from a scan would be someone else's code on our page, whatever its name says.
PICTURES = {b'\xff\xd8\xff': 'image/jpeg', b'\x89PNG\r\n\x1a\n': 'image/png'}
DECISIONS = {'accept': ('until', 'reason'), 'reopen': (), 'assign': ('owner',), 'note': ('text',),
             'close': ('reason',)}


# What they send

class NewTarget(Body):
    id: limited(63)
    description: limited(2000) = ''
    kind: limited(20) = 'owned'
    permission: dict[str, Any] | None = None


class Permission(Body):
    permission: dict[str, Any]


Remark = limited(2000) | None


class Action(Body):
    action: limited(20)
    until: Remark = None
    reason: Remark = None
    owner: Remark = None
    text: Remark = None
    index: int | None = None
    done: bool | None = None


class Selection(Action):
    issues: list[limited(200)]


Value = limited(services.LONGEST)
VIEW_SIZE = 10_000  # characters of one saved view


class Preference(Body):
    name: limited(64) = ''
    filters: dict[limited(20), Value | list[Value]] | None = None  # lists for services, single texts for exposures
    bookmark: limited(10) | None = None
    baseline: limited(200) | None = None
    read_through: int | None = None


class Review(Body):
    before: limited(200)
    after: limited(200)
    key: limited(64)
    status: limited(20)


class Confirmation(Body):
    confirm: limited(100) | None = None


class Marks(Body):
    hosts: list[limited(300)]
    mine: limited(10) | None = None
    tags: list[limited(300)] | None = None  # all that they have from now on
    add: list[limited(300)] | None = None
    drop: list[limited(300)] | None = None
    hide: list[limited(300)] | None = None  # ids of automatic labels that are not right
    show: list[limited(300)] | None = None
    forget: bool = False


class Addition(Body):
    host: limited(300)


class Domain(Body):
    domain: limited(253)
    ours: bool


class Company(Body):
    action: limited(20)
    name: limited(1000) = ''
    domains: limited(20000) = ''
    since: limited(100) = ''
    until: limited(100) = ''
    owner: limited(1000) = ''
    was: limited(1000) = ''
    list: limited(64 * 1024) = ''
    company: limited(200) = ''


class Owner(Body):
    what: limited(300)
    owner: limited(300)


class CloudExport(Body):
    export: limited(UPLOAD_LIMIT)


class Question(Body):
    question: limited(analyst.LONGEST)
    issue: limited(200) | None = None
    earlier: list[list[limited(20000)]] = []


class Scan(Body):
    profile: limited(100)
    confirm: limited(100) | None = None


class Schedule(Body):
    profile: limited(100) = ''
    every_hours: int | None


class RuleText(Body):
    text: limited(64 * 1024)


class ProofOf(Body):
    value: limited(300)


class Settings(Body):
    fields: dict[str, Any]


class Where(Body):
    target: limited(63) | None = None


Target = Annotated[str, Path(max_length=63)]
Issue = Annotated[str, Path(max_length=200)]
Kind = Annotated[str, Path(max_length=20)]


# Doing it

def _scoped(request, member):
    """What opens a transaction in the member's tenant, for work that must not hold one all the time."""
    return lambda: db.scope(request.app.state.app_pool, tenant=member.tenant)


def _found(work, *args):
    """The result of work that opens its own transactions. A LookupError is a 404, as in `_inventory`."""
    try:
        return work(*args)
    except (KeyError, IndexError):
        raise
    except LookupError:
        raise refuse(404, 'not_found', NOT_FOUND) from None


def _state(request, member, target):
    return _found(state.fresh, _scoped(request, member), request.app.state.store, member.tenant, target)


def _send(request, body, kind='application/json', headers=None):
    """A large answer, compressed. Never for one that repeats what the request said: next to something secret, the
    size would give it away."""
    data = body.encode() if isinstance(body, str) else json.dumps(body, default=str).encode()
    headers = {'Vary': 'Accept-Encoding', **(headers or {})}
    if len(data) > 1024 and accepts_gzip(request):
        data, headers['Content-Encoding'] = gzip.compress(data, 5), 'gzip'
    return Response(data, headers={'Content-Type': kind, **headers})


def _who(member):
    return member.user.email, member.user.id


def _record(request, member, target, kind, action, detail, change):
    """Change one of the target's records in a transaction of its own."""
    with _inventory(request, member) as conn:
        return state.change_record(conn, member.tenant, target, kind, change, *_who(member), action, detail)


# Reading

def _about(conn, member, target):
    t = member.tenant
    targets.get(conn, t, target)
    now = targets.current(conn, t, target)
    history, proofs = targets.history(conn, t, target), targets.proofs(conn, t)
    if not allows(member.role, 'admin'):  # as in GET /proofs: only they need what to publish
        proofs = [{**proof, 'token': None, 'record': None} for proof in proofs]
    return {'permission': history[0]['permission'] if history else None, 'history': history,
            'proposed': targets.proposed(conn, t, target), 'proofs': proofs,
            'unproven': targets.unproven(conn, t, now[1]) if now else [],
            'schedule': next((s for s in jobs.schedules(conn, t) if s['target'] == target), None)}


@tenant_routes.get('/targets')
def list_targets(member: Viewer, request: Request):
    found = state.fresh_overview(_scoped(request, member), request.app.state.store, member.tenant)
    with _inventory(request, member) as conn:
        job = jobs.latest(conn, member.tenant)
    return _send(request, {'targets': found, 'profiles': jobs.profiles(), 'job': job, 'demo': False,
                           'role': member.role})


@tenant_routes.get('/executive')
def show_executive(member: Viewer, request: Request):
    result = executive.shown(_scoped(request, member), request.app.state.store, member.tenant)
    with _inventory(request, member) as conn:
        result['deadlines'] = operations.deadlines(conn, member.tenant)
    return _send(request, result)


@tenant_routes.post('/executive/visit')
def visit_executive(member: Viewer, request: Request):
    """Remember that this member looked at it now. A bookmark of their own, so it isn't in the audit log."""
    with db.scope(request.app.state.app_pool, tenant=member.tenant, user=member.user.id) as conn:
        return {'since': executive.visit(conn, member.tenant, member.user.id)}


@tenant_routes.get('/targets/{target}')
def show_target(member: Viewer, target: Target, request: Request):
    with _inventory(request, member) as conn:
        return _about(conn, member, target)


@tenant_routes.get('/targets/{target}/state')
def show_state(member: Viewer, target: Target, request: Request):
    shown = _state(request, member, target)
    with _inventory(request, member) as conn:
        preferences = state.workspace_record(conn, member.tenant, target, str(member.user.id))
        limits = operations.deadlines(conn, member.tenant)
        campaigns = operations.record(conn, member.tenant, target, 'campaigns')
        notifications = watches.public(operations.record(conn, member.tenant, target, 'watches'))
    return _send(request, {**shown, 'preferences': preferences, 'deadlines': limits, 'watches': notifications,
                           'campaigns': operations.progress(campaigns, shown['issues'], shown['generated'][:10])})


@tenant_routes.get('/targets/{target}/affected')
def show_affected(member: Viewer, target: Target, request: Request, q: Annotated[str, Query(max_length=200)] = ''):
    if not q.strip():
        raise KitError('Type a CVE number or a product name.')
    ws = _found(state.fresh_workspace, _scoped(request, member), request.app.state.store, member.tenant, target)
    return affected.search(ws, q.strip())


@tenant_routes.get('/targets/{target}/export/{file}')
def export(member: Viewer, target: Target, file: Annotated[str, Path(max_length=50)], request: Request):
    if file not in EXPORTS:
        raise refuse(404, 'not_found', 'There is no such export.')
    write, kind = EXPORTS[file]
    body = write(_state(request, member, target))  # so the target exists, and its name is safe in a header
    shown = 'inline' if file == 'report.html' else 'attachment'
    headers = {'Content-Disposition': f'{shown}; filename="{target}-{file}"'}
    if file == 'report.html':
        headers['Content-Security-Policy'] = REPORT_CSP
    return _send(request, body, kind, headers)


def _ready(request, member, target):
    """The table of services is up to date afterwards. So the target exists, and its name is safe in a header."""
    _found(state.ready, _scoped(request, member), request.app.state.store, member.tenant, target)


def _filters(request, *own):
    """{name: [values]} of what was asked for, without the route's `own` parameters. `services` refuses other names."""
    asked = request.query_params
    return {name: asked.getlist(name) for name in asked if name not in own}


def _host_text(asset):
    return ' '.join(filter(None, [asset['host'], *asset['ips'], *asset['mine']['tags'],
                                  *(t['name'] for t in asset['tech']), *(s['title'] for s in asset['sites'])]))


def _host_section(shown, section):
    """Rows and searchable text of the sections below the service list, including names with no port."""
    if section == 'unseen':
        for row in (shown['cloud'] or {}).get('unseen', []):
            yield row, f"{row['name']} {row['kind']} {row['where']}"
    elif section == 'retire':
        hosts = {a['host']: a for a in shown['assets']}
        for row in shown['retire']:
            asset = hosts.get(row['host'])
            if not asset or asset['mine']['state'] != 'rejected':
                yield row, f"{_host_text(asset) if asset else row['host']} {row['reason']}"
    else:
        for asset in shown['assets']:
            rejected = asset['mine']['state'] == 'rejected'
            if (section == 'all' or (section == 'rejected' and rejected)
                    or (section == 'review' and not rejected and asset['mine']['review'])
                    or (section == 'portless' and not rejected and not asset['listed'])):
                yield asset, _host_text(asset)


@tenant_routes.get('/targets/{target}/assets')
def target_assets(member: Viewer, target: Target, request: Request,
                  section: Literal['all', 'review', 'portless', 'rejected', 'unseen', 'retire'] = 'all',
                  q: Annotated[str, Query(max_length=services.LONGEST)] = '',
                  offset: Annotated[int, Query(ge=0, le=BIGINT)] = 0,
                  limit: Annotated[int, Query(ge=1, le=services.MOST_ROWS)] = 50):
    if _filters(request, 'section', 'q', 'offset', 'limit'):
        raise KitError('choose section, q, offset or limit for hosts')
    # As in search.js, host sections search one text. Service-only keys stay part of the word.
    keys = {'host', 'domain', 'ip', 'tag', 'label', 'tech', 'technology', 'title'}
    words = [(bool(minus), ('' if not key or key.lower() in keys else key.lower() + ':') + value.replace('"', '').lower())
             for minus, key, value in re.findall(r'(-?)(?:([a-z]+):)?("[^"]*"?|\S+)', q, re.IGNORECASE)]
    if len(words) > services.MOST_WORDS:
        raise KitError(f'a search has at most {services.MOST_WORDS} words')
    shown = _state(request, member, target)
    rows, total = [], 0
    for row, text in _host_section(shown, section):
        text = text.lower()
        if all((word in text) != minus for minus, word in words):
            if offset <= total < offset + limit:
                rows.append(row)
            total += 1
    return _send(request, {'rows': rows, 'total': total, 'scanned': shown['target']['last_scan']})


@tenant_routes.get('/targets/{target}/services')
def list_services(member: Viewer, target: Target, request: Request, sort: str = 'priority', way: str | None = None,
                  offset: Annotated[int, Query(ge=0, le=BIGINT)] = 0,
                  limit: Annotated[int, Query(ge=1, le=services.MOST_ROWS)] = 50):
    filters = _filters(request, 'sort', 'way', 'offset', 'limit')
    _ready(request, member, target)
    with _inventory(request, member) as conn:
        found = services.search(conn, member.tenant, target, filters, sort, way, offset, limit)
        found['scanned'] = state.last_scan(conn, member.tenant, target)
    return _send(request, found)


@tenant_routes.get('/targets/{target}/services/groups')
def group_services(member: Viewer, target: Target, request: Request, by: str = '',
                   chosen: Annotated[list[str], Query()] = ()):
    """`chosen` are values of this group that a person chose. They come back in its spelling, and don't filter."""
    filters = _filters(request, 'by', 'chosen')
    _ready(request, member, target)
    with _inventory(request, member) as conn:
        found = services.groups(conn, member.tenant, target, filters, by)
    return {'groups': found, 'chosen': services.spelled(by, list(chosen))}  # not `_send`: it repeats what was asked


@tenant_routes.get('/targets/{target}/services/known')
def known_services(member: Viewer, target: Target, request: Request, options: bool = False):
    """What there is to filter and group by, whatever is chosen."""
    _ready(request, member, target)
    with _inventory(request, member) as conn:
        found = services.known(conn, member.tenant, target)
    if options:
        found['options'] = {
            'filters': list(services.FILTERS), 'search': list(services.KEYS), 'groups': list(services.GROUPS),
            'sort': {key: way for key, (_, way) in services.SORTS.items()}, 'ways': list(services.WAYS),
            'max_rows': services.MOST_ROWS, 'max_groups': services.MOST_GROUPS,
            'labels': [{'id': label.id, 'name': label.name} for label in labels.RULES.labels],
        }
    return found


@tenant_routes.get('/targets/{target}/services/changes')
def service_changes(member: Viewer, target: Target, request: Request,
                    offset: Annotated[int, Query(ge=0, le=BIGINT)] = 0,
                    limit: Annotated[int, Query(ge=1, le=services.MOST_ROWS)] = 50):
    filters = _filters(request, 'offset', 'limit')
    _ready(request, member, target)
    with _inventory(request, member) as conn:
        found = services.changes(conn, member.tenant, target, filters, offset, limit)
        found['scanned'] = state.last_scan(conn, member.tenant, target)
    return _send(request, found)


@tenant_routes.get('/targets/{target}/services.csv')
def export_services(member: Viewer, target: Target, request: Request, sort: str = 'priority', way: str | None = None):
    filters = _filters(request, 'sort', 'way')
    _ready(request, member, target)
    with _inventory(request, member) as conn:  # until the text is complete, never while somebody downloads it
        body = exports.services_csv(services.every(conn, member.tenant, target, filters, sort, way))
    return _send(request, body, CSV, {'Content-Disposition': f'attachment; filename="{target}-services.csv"'})


@tenant_routes.get('/targets/{target}/services/{host}/{port}')
def show_service(member: Viewer, target: Target, host: Annotated[str, Path(max_length=300)],
                 port: Annotated[int, Path(ge=1, le=65535)], request: Request, context: bool = False):
    shown = _state(request, member, target) if context else None
    if shown is None:
        _ready(request, member, target)
    with _inventory(request, member) as conn:
        row = services.one(conn, member.tenant, target, host, port)
    if row is None:
        raise refuse(404, 'not_found', 'There is no such service.')
    if shown is not None:
        name = row['host']
        asset = next((a for a in shown['assets'] if a['host'] == name), None)
        issues = [i for i in shown['issues'] if i['host'] == name and i['status'] in view.UNRESOLVED]
        ports = set(asset['ports'] if asset else ()) | {i['port'] for i in issues}
        row['context'] = {
            'asset': asset, 'issues': issues, 'other_ports': sorted(p for p in ports if p and p != port),
            'retire': next((r for r in shown['retire'] if r['host'] == name), None),
            'targets': shown['target']['targets'], 'kind': shown['target']['kind'],
        }
        return _send(request, row)
    return row


@tenant_routes.get('/targets/{target}/shots/{run}/{file:path}')
def picture(member: Viewer, target: Target, run: Annotated[str, Path(max_length=200)],
            file: Annotated[str, Path(max_length=1000)], request: Request):
    t = member.tenant
    with _inventory(request, member) as conn:
        targets.get(conn, t, target)
        # By its name in the catalogue. What was asked for never becomes a path on a disk.
        found = conn.execute(
            'SELECT e.object_key, e.version_id, e.sha256 FROM evidence_objects e '
            "JOIN scan_runs r ON r.tenant=e.tenant AND r.id=e.run WHERE e.tenant=%s AND e.run=%s AND e.path=%s "
            "AND e.kind='file' AND r.target=%s", (t, run, file, target)).fetchone()
    if not found or not file.startswith(f'{runs.SHOTS}/'):
        raise refuse(404, 'not_found', 'There is no such picture.')
    # Kept by the browser, but shown only after we were asked again: people lose access.
    headers = {'ETag': f'"{found[2][:32]}"', 'Cache-Control': 'private, no-cache'}
    if request.headers.get('if-none-match', '').removeprefix('W/') == headers['ETag']:
        return Response(status_code=304, headers=headers)
    try:  # the connection is back in the pool, because the store can be slow
        data = runs._fetch(for_tenant(request.app.state.store, t), *found)
    except runs.Unreadable as problem:
        log.error('tenant %s: a picture of %s cannot be read: %s', t, run, problem)
        raise refuse(503, 'unavailable', 'The picture cannot be read right now.') from None
    kind = next((kind for start, kind in PICTURES.items() if data.startswith(start)), None)
    if not kind:
        raise refuse(404, 'not_found', 'There is no such picture.')
    return Response(data, media_type=kind, headers=headers)


@tenant_routes.get('/jobs')
def show_job(member: Viewer, request: Request, target: Annotated[str | None, Query(max_length=63)] = None):
    with _inventory(request, member) as conn:
        if target is not None:
            targets.get(conn, member.tenant, target)
        return {'job': jobs.latest(conn, member.tenant, target)}


# What an analyst decides

def _issue(found, issue):
    row = next((i for i in found['issues'] if i['id'] == issue), None)
    if not row:
        raise refuse(404, 'not_found', 'There is no such issue.')
    return row


@tenant_routes.post('/targets/{target}/issues/{issue}')
def decide_issue(member: Analyst, target: Target, issue: Issue, body: Action, request: Request):
    if body.action == 'step':
        fields = {'index': body.index, 'text': body.text, 'done': body.done}
    elif body.action not in DECISIONS:
        raise KitError('unknown action')
    else:
        fields = {name: getattr(body, name) or '' for name in DECISIONS[body.action]}
    with _inventory(request, member) as conn:
        state.act(conn, member.tenant, target, issue, body.action, fields, *_who(member))
    # The same shape as in State, so that the page can swap it in.
    return _issue(_state(request, member, target), issue)


@tenant_routes.post('/targets/{target}/issues/{issue}/verify', status_code=202)
def verify_issue(member: Analyst, target: Target, issue: Issue, request: Request, body: Confirmation = Confirmation()):
    row = _issue(_state(request, member, target), issue)  # this also stores the State that `jobs` looks it up in
    with _inventory(request, member) as conn:
        return jobs.start(conn, member.tenant, target, 'verify', row['profile'], issue, body.confirm, *_who(member),
                          member.role)


@tenant_routes.post('/targets/{target}/issues/{issue}/ticket')
def ticket_issue(member: Analyst, target: Target, issue: Issue, request: Request):
    """Open a ticket, or tell the one there is what happened since."""
    found = _state(request, member, target)
    integrations.ticket(_scoped(request, member), member.tenant, target, _issue(found, issue), *_who(member),
                        demo=found['demo'])
    return _issue(_state(request, member, target), issue)['ticket']


def _allowed(conn, t, target):
    """The permission. Without one, nobody has said what is ours."""
    targets.get(conn, t, target)
    now = targets.current(conn, t, target)
    if not now:
        raise KitError(f"'{target}' has no permission yet. An admin has to enter it first")
    return now[1]


@tenant_routes.post('/targets/{target}/assets')
def mark_assets(member: Analyst, target: Target, body: Marks, request: Request):
    """Tags, wrong labels, and whether assets are ours. This never changes the permission and starts no scan."""
    if body.tags is not None and (body.add is not None or body.drop is not None):
        raise KitError('send either all tags, or those to add and to drop')
    if body.forget and (body.hide is not None or body.show is not None):
        raise KitError('send either forget, or the labels to hide and to show')  # the log would tell of both
    t, today = member.tenant, state._utc(None)
    detail = body.model_dump()  # history.py replays it
    with _inventory(request, member) as conn:
        allowed = _allowed(conn, t, target)
        state.change_record(
            conn, t, target, 'assets', lambda record: assets.forget(record, body.hosts) if body.forget else
            assets.mark(record, allowed, body.hosts, mine=body.mine, tags=body.tags, add=body.add or (),
                        drop=body.drop or (), hide=body.hide or (), show=body.show or (), today=today),
            *_who(member), 'assets_marked', detail)
    named = set(map(assets._host, body.hosts))
    return {a['host']: a['mine'] for a in _state(request, member, target)['assets'] if a['host'] in named}


@tenant_routes.post('/targets/{target}/domains')
def decide_domain(member: Analyst, target: Target, body: Domain, request: Request):
    """A suggested domain is not ours, or is after all. This never changes the permission."""
    t, today, domain = member.tenant, state._utc(None), body.domain.strip().rstrip('.').lower()
    detail = {'domain': domain, 'ours': body.ours}

    def mark(record):  # both lists must tell the same story
        if not assets.is_tracked(record, domain):
            return record
        return assets.mark(record, allowed, [domain], mine='' if body.ours else 'no', today=today)

    with _inventory(request, member) as conn:
        allowed = _allowed(conn, t, target)
        state.change_record(conn, t, target, 'family', lambda r: family.decide(r, domain, body.ours),
                            *_who(member), 'domain_decided', detail)
        state.change_record(conn, t, target, 'assets', mark, *_who(member), 'assets_marked', detail)
    return _state(request, member, target)['family']


@tenant_routes.post('/targets/{target}/companies')
def change_companies(member: Analyst, target: Target, body: Company, request: Request):
    """What a person knows about their companies. This never changes the permission."""
    if body.action == 'look_up':
        return _look_up_companies(member, target, body.company.strip(), request)
    row = {name: getattr(body, name) for name in ('name', 'domains', 'since', 'until', 'owner')}
    changes = {'enter': lambda record: family.enter(record, [row], body.was),
               'remove': lambda record: family.remove(record, body.name),
               'import': lambda record: family.enter(record, family.read_list(body.list))}
    if body.action not in changes:
        raise KitError('unknown action')
    detail = {'change': body.action, **({'name': body.name} if body.name else {})}
    _record(request, member, target, 'family', 'companies_changed', detail, changes[body.action])
    return _state(request, member, target)['family']


def _look_up_companies(member, target, company, request):
    """What a company owns, by the public list that the worker keeps. Without `company`, the same one as last time."""
    with _inventory(request, member) as conn:
        if targets.get(conn, member.tenant, target)['demo']:
            raise KitError('the companies of a demo target are made up, so no public list has them')
        graph = state.companies(conn)
    graph.by_domain  # made once from the whole list, which takes a moment
    _record(request, member, target, 'family', 'companies_looked_up', {'company': company} if company else {},
            lambda record: family.look_up(record, company, graph))
    return _state(request, member, target)['family']


@tenant_routes.post('/targets/{target}/owners')
def change_owner(member: Analyst, target: Target, body: Owner, request: Request):
    """Who closes what is found on a host, below a domain or on assets with a tag."""
    _record(request, member, target, 'owners', 'owner_changed', {'what': body.what, 'owner': body.owner},
            lambda record: owners.save(record, body.what, body.owner))
    return _state(request, member, target)['owners']


@tenant_routes.post('/targets/{target}/cloud')
def add_cloud_export(member: Analyst, target: Target, body: CloudExport, request: Request):
    with _inventory(request, member) as conn:
        targets.get(conn, member.tenant, target)
    new, message = cloud.add({}, body.export)  # megabytes, so without a connection

    def add(record):  # what the export says about an account replaces what we had, as in cloud.add
        record = {**record, **new}
        rows = sum(len(part['rows']) for part in cloud._parts(record).values())
        if len(record) > cloud.MAX_PARTS or rows > cloud.MAX_ROWS:
            raise KitError('too many exports are kept. Remove them and add only the accounts you still use')
        return record

    _record(request, member, target, 'cloud', 'cloud_export_added', {'size': len(body.export)}, add)
    return {'message': message, 'cloud': _state(request, member, target)['cloud']}


# Questions to the model

class Places:
    """At most `most` at once, and one per key. A place that nobody gives back is free again after its time."""

    def __init__(self, most):
        self.most, self.lock, self.taken = most, threading.Lock(), {}  # key -> until when

    def take(self, key, seconds):
        """A ticket for `give`, or None."""
        now = time.monotonic()
        with self.lock:
            self.taken = {k: until for k, until in self.taken.items() if until > now}
            if key in self.taken or len(self.taken) >= self.most:
                return None
            self.taken[key] = now + seconds
            return key, now + seconds

    def give(self, ticket):
        key, until = ticket
        with self.lock:
            if self.taken.get(key) == until:
                del self.taken[key]


def _line(value):
    return json.dumps(value).encode() + b'\n'


class Answer(StreamingResponse):
    """The model's words, one JSON line each. However it ends, the model is stopped and its place is free."""

    def __init__(self, about, pieces, doubts, end):
        super().__init__(self.lines(about, pieces, doubts), media_type=STREAM)
        self.end = end

    async def lines(self, about, pieces, doubts):
        said, until = '', time.monotonic() + ASK_SECONDS
        yield _line(about)
        try:
            while (piece := await run_in_threadpool(next, pieces, None)) is not None:
                if time.monotonic() > until:
                    raise KitError('The answer took too long, so it was ended here.')
                said += piece
                yield _line({'text': piece})  # also an empty one: that is how we notice a closed page
            yield _line({'done': True, 'doubts': await run_in_threadpool(doubts, said)})
        except KitError as exc:
            yield _line({'error': str(exc)})

    async def __call__(self, scope, receive, send):
        try:
            async with asyncio.timeout(ASK_SECONDS + 30):  # also when the reader stops reading
                await super().__call__(scope, receive, send)
        except TimeoutError:
            log.warning('nobody read an answer of the model to its end, so it was cut off')
        finally:
            self.end()


@tenant_routes.post('/targets/{target}/ask')
def ask(member: Analyst, target: Target, body: Question, request: Request):
    """Answer line by line, while the model writes. This holds no turn and no connection."""
    if len(body.earlier) > 20 or any(len(turn) != 2 for turn in body.earlier):
        raise KitError('send earlier questions with their answers')
    found, places = _state(request, member, target), request.app.state.asking
    place = places.take(member.tenant, ASK_SECONDS + 60)
    if not place:
        raise refuse(409, 'busy', 'The model is still busy with another question.')
    try:
        about, pieces = analyst.ask(found, body.question, body.issue, body.earlier, found['demo'])
    except BaseException:
        places.give(place)
        raise

    def end():
        try:
            pieces.close()
        finally:
            places.give(place)

    return Answer(about, pieces, lambda said: analyst.doubts(found, body.question, said), end)


# What an admin sets up

@tenant_routes.post('/targets', status_code=201)
def create_target(member: Admin, body: NewTarget, request: Request):
    t = member.tenant
    with _inventory(request, member) as conn:
        targets.create(conn, t, body.id, body.description, body.kind, *_who(member))
        if body.permission is not None:
            targets.grant(conn, t, body.id, body.permission, *_who(member))
        return _about(conn, member, body.id)


@tenant_routes.put('/targets/{target}/permission')
def grant_permission(member: Admin, target: Target, body: Permission, request: Request):
    with _inventory(request, member) as conn:
        targets.grant(conn, member.tenant, target, body.permission, *_who(member))
        return _about(conn, member, target)


@tenant_routes.post('/targets/{target}/additions')
def extend_permission(member: Admin, target: Target, body: Addition, request: Request):
    """The last step of a confirmed asset on its way to a scan. `targets` wants the answer and the proof first."""
    with _inventory(request, member) as conn:
        targets.extend(conn, member.tenant, target, assets._host(body.host), *_who(member))
        return _about(conn, member, target)


@tenant_routes.delete('/targets/{target}')
def archive_target(member: Admin, target: Target, request: Request):
    with _inventory(request, member) as conn:
        targets.archive(conn, member.tenant, target, *_who(member))
    return {}


@tenant_routes.post('/targets/{target}/scan', status_code=202)
def start_scan(member: Admin, target: Target, body: Scan, request: Request):
    """`jobs` refuses a loud scan unless an owner typed the target's name."""
    with _inventory(request, member) as conn:
        return jobs.start(conn, member.tenant, target, 'scan', body.profile, None, body.confirm, *_who(member),
                          member.role)


@tenant_routes.post('/targets/{target}/schedule')
def set_schedule(member: Admin, target: Target, body: Schedule, request: Request):
    t = member.tenant
    with _inventory(request, member) as conn:
        targets.get(conn, t, target)
        if body.every_hours is None:
            jobs.unschedule(conn, t, target, *_who(member))
        else:
            jobs.schedule(conn, t, target, body.profile, body.every_hours, *_who(member), member.role)
        return {'schedule': _about(conn, member, target)['schedule']}


def _rules(conn, t, target):
    targets.get(conn, t, target)
    row = conn.execute("SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='rules'",
                       (t, target)).fetchone()
    return {'text': (row[0] if row else {}).get('text', ''),
            'common': [{name: rule[name] for name in ('id', 'title', 'severity')} for rule in rules.common()]}


@tenant_routes.get('/targets/{target}/rules')
def show_rules(member: Admin, target: Target, request: Request):
    with _inventory(request, member) as conn:
        return _rules(conn, member.tenant, target)


@tenant_routes.post('/targets/{target}/rules')
def change_rules(member: Admin, target: Target, body: RuleText, request: Request):
    own = rules.parse(body.text)
    rules.compile(rules.common() + own)
    with _inventory(request, member) as conn:
        state.change_record(conn, member.tenant, target, 'rules', lambda record: {'text': body.text}, *_who(member),
                            'rules_changed', {'rules': [rule['id'] for rule in own][:100]})
        return _rules(conn, member.tenant, target)


@tenant_routes.get('/proofs')
def list_proofs(member: Admin, request: Request):
    with _inventory(request, member) as conn:
        return {'proofs': targets.proofs(conn, member.tenant)}


@tenant_routes.post('/proofs')
def ask_for_proof(member: Admin, body: ProofOf, request: Request):
    with _inventory(request, member) as conn:
        return targets.ask_proof(conn, member.tenant, body.value)


@tenant_routes.post('/proofs/check')
def check_proof(member: Admin, body: ProofOf, request: Request):
    with _inventory(request, member) as conn:  # only for a proof somebody asked for: this is no DNS service
        known = {proof['value'] for proof in targets.proofs(conn, member.tenant)}
    answer = targets.look_up(body.value) if targets._domain(body.value) in known else targets.txt
    with _inventory(request, member) as conn:
        return targets.check_proof(conn, member.tenant, body.value, answer)


def _integrations(conn, t):
    return {'integrations': integrations.shown(conn, t), 'available': integrations.available()}


@tenant_routes.get('/integrations')
def list_integrations(member: Admin, request: Request):
    with _inventory(request, member) as conn:
        return _integrations(conn, member.tenant)


@tenant_routes.put('/integrations/{kind}')
def save_integration(member: Admin, kind: Kind, body: Settings, request: Request):
    with _inventory(request, member) as conn:
        integrations.save(conn, member.tenant, kind, body.fields, *_who(member))
        return _integrations(conn, member.tenant)


@tenant_routes.delete('/integrations/{kind}')
def delete_integration(member: Admin, kind: Kind, request: Request):
    with _inventory(request, member) as conn:
        integrations.delete(conn, member.tenant, kind, *_who(member))
        return _integrations(conn, member.tenant)


@tenant_routes.post('/stop')
def stop_scans(member: Analyst, request: Request, body: Where = Where()):
    with _inventory(request, member) as conn:
        return {'stopped': targets.stop(conn, member.tenant, body.target, *_who(member))}


@tenant_routes.post('/resume')
def resume_scans(member: Admin, request: Request, body: Where = Where()):
    with _inventory(request, member) as conn:
        return {'stopped': targets.resume(conn, member.tenant, body.target, *_who(member))}


@tenant_routes.get('/targets/{target}/issues/{issue}/history')
def issue_history(member: Viewer, target: Target, issue: Issue, request: Request):
    return _found(state.issue_history, _scoped(request, member), member.tenant, target, issue)


@tenant_routes.post('/targets/{target}/triage')
def triage(member: Analyst, target: Target, body: Selection, request: Request):
    fields = {key: getattr(body, key) or '' for key in DECISIONS.get(body.action, ())}
    _found(state.bulk, _scoped(request, member), request.app.state.store, member.tenant, target,
           body.issues, body.action, fields, *_who(member))
    return {'updated': len(body.issues)}


def _of_services(view):
    """Whether a saved view belongs to the list of services. Those of the exposures hold one text per filter."""
    return any(isinstance(value, list) for value in view.values())


@tenant_routes.post('/targets/{target}/preferences')
def preference(member: Viewer, target: Target, body: Preference, request: Request):
    person = str(member.user.id)
    if body.baseline and not any(s['name'] == body.baseline for s in _state(request, member, target)['scans']):
        raise KitError('choose a finished scan of this target')

    def change(record):
        own = record.setdefault(person, {})
        if body.read_through is not None:
            if not 0 <= body.read_through <= 2**53:
                raise KitError('choose a notification')
            own['read_through'] = max(own.get('read_through', 0), body.read_through)
        elif body.bookmark is not None:
            day = operations.date(body.bookmark)
            marks = own.setdefault('bookmarks', {})
            if body.name.strip():
                if len(marks) >= 100 and day not in marks:
                    raise KitError('remove a bookmark first')
                marks[day] = body.name.strip()
            else:
                marks.pop(day, None)
        elif body.baseline is not None:
            own['baseline'] = body.baseline
        else:
            name = body.name.strip()
            if not name:
                raise KitError('name the saved view')
            views = own.setdefault('views', {})
            if body.filters is None:
                views.pop(name, None)
            else:
                if body.filters.keys() - services.FILTERS.keys() - {'filter', 'owner', 'severity', 'tag', 'age', 'due',
                                                                    'query', 'layout', 'group'}:
                    raise KitError('unknown filter')
                if len(json.dumps(body.filters, ensure_ascii=False)) > VIEW_SIZE:
                    raise KitError('the search and filters are too long to save')
                if name in views and _of_services(views[name]) != _of_services(body.filters):
                    raise KitError('a view of another page has this name already')
                views[name] = body.filters
                if len(views) > 30:
                    raise KitError('remove an older view first. You can save 30 per target')
        return record

    return _record(request, member, target, 'workspace', 'preferences_changed', {}, change)[person]


def _comparison(request, member, target, before, after):
    return _found(state.comparison, _scoped(request, member), request.app.state.store,
                  member.tenant, target, before, after)


@tenant_routes.get('/targets/{target}/compare')
def compare(member: Viewer, target: Target, request: Request, before: Annotated[str, Query(max_length=200)] = '',
            after: Annotated[str, Query(max_length=200)] = ''):
    return _send(request, _comparison(request, member, target, before, after))


@tenant_routes.post('/targets/{target}/reviews')
def review(member: Analyst, target: Target, body: Review, request: Request):
    if body.status not in ('', 'expected', 'reviewed', 'investigate') or not body.before or not body.after:
        raise KitError('choose a review status and two scans')
    compared = _comparison(request, member, target, body.before, body.after)
    if not any(row['key'] == body.key for row in compared['rows']):
        raise KitError('choose a change in this comparison')
    entry = {'status': body.status, 'actor': member.user.email}

    def change(record):
        reviews = record.setdefault('reviews', {})
        if body.status:
            reviews[body.key] = entry
        else:
            reviews.pop(body.key, None)
        return record

    _record(request, member, target, 'workspace', 'change_reviewed', body.model_dump(), change)
    return entry


class Deadlines(Body):
    critical: int
    high: int


class Reference(Body):
    text: limited(UPLOAD_LIMIT) = ''
    clear: bool = False


class Milestone(Body):
    name: limited(150)
    due: limited(10)


class Campaign(Body):
    action: limited(20) = 'save'
    id: limited(50) = ''
    version: int = 0
    name: limited(120) = ''
    owner: limited(100) = ''
    due: limited(10) = ''
    issues: list[limited(200)] = []
    milestones: list[Milestone] = []
    index: int = -1
    done: bool = False


class Watch(Body):
    kind: limited(20) = ''
    value: limited(150) = ''
    frequency: limited(12) = 'instant'
    channel: limited(10) = 'app'
    remove: limited(50) = ''


@tenant_routes.post('/deadlines')
def change_deadlines(member: Admin, body: Deadlines, request: Request):
    if not 1 <= body.critical <= body.high <= 3650:
        raise KitError('choose 1 to 3650 days. Critical work must be due no later than high priority work')
    with _inventory(request, member) as conn:
        conn.execute('UPDATE tenants SET critical_days=%s, high_days=%s WHERE id=%s',
                     (body.critical, body.high, member.tenant))
        inventory.audit(conn, member.tenant, 'deadlines_changed', body.model_dump(), *_who(member))
    return body.model_dump()


@tenant_routes.get('/targets/{target}/timeline')
def timeline(member: Viewer, target: Target, request: Request, day: Annotated[str, Query(max_length=10)] = ''):
    return _send(request, _found(history.report, _scoped(request, member), member.tenant, target, day))


@tenant_routes.get('/targets/{target}/durability')
def durability(member: Viewer, target: Target, request: Request):
    return _send(request, _found(history.report, _scoped(request, member), member.tenant, target, None))


@tenant_routes.get('/targets/{target}/coverage')
def show_coverage(member: Viewer, target: Target, request: Request, run: Annotated[str, Query(max_length=200)] = ''):
    return _send(request, _found(operations.coverage_report, _scoped(request, member), request.app.state.store,
                                 member.tenant, target, run))


@tenant_routes.post('/targets/{target}/coverage')
def set_reference(member: Analyst, target: Target, body: Reference, request: Request):
    known = {} if body.clear else coverage.read_inventory(body.text)
    _record(request, member, target, 'reference', 'reference_changed', {'count': len(known)}, lambda _: known)
    return {'count': len(known)}


@tenant_routes.post('/targets/{target}/campaigns')
def edit_campaign(member: Analyst, target: Target, body: Campaign, request: Request):
    shown = _state(request, member, target)
    ids = {i['id'] for i in shown['issues']}
    detail = {'action': body.action, 'id': body.id, 'name': body.name}

    def change(old):
        return operations.change_campaign(old, body, ids, member.user.email)

    result = _record(request, member, target, 'campaigns', 'campaign_changed', detail, change)
    return operations.progress(result, shown['issues'], shown['generated'][:10])


@tenant_routes.post('/targets/{target}/watches')
def edit_watch(member: Analyst, target: Target, body: Watch, request: Request):
    shown = _state(request, member, target)
    admin = allows(member.role, 'admin')
    with _inventory(request, member) as conn:
        if body.channel == 'slack' and not body.remove:
            if not admin or shown['demo'] or not integrations.load(conn, member.tenant, 'slack'):
                raise KitError('Slack watches require an admin and a configured webhook on a real target')
        lists, limits, failed_at = watches.settings(conn, member.tenant, target)
        shown = {**shown, 'failed_at': failed_at}

        def change(old):
            return watches.change(old, body, admin, shown, state._utc(None), lists, limits)

        result = state.change_record(conn, member.tenant, target, 'watches', change, *_who(member),
                                     'watch_changed', body.model_dump())
    return watches.public(result)
