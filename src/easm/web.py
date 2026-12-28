"""The web service: the page, accounts and one customer's inventory. api.py adds targets, issues and scans.

Every address below /api/tenants/{tenant} belongs to `tenant_routes`, whose router-level dependency answers 404
unless the person is a member. An endpoint asks for more with its `member` argument: Viewer, Analyst or Admin.
Endpoints are plain functions, and finish their transaction before they return: an answer means it is committed.
"""
import asyncio, gzip, logging, os, re, sys, time, traceback
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path as File
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, ConfigDict, StringConstraints
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException as FrameworkError

from . import db, integrations, inventory, replay
from .accounts import AccountError, Accounts, Member, User, allows
from .evidence import LocalEvidence, S3Evidence, digest
from .recon import KitError

log = logging.getLogger('easm.web')
BODY_LIMIT = 64 * 1024
UPLOAD_LIMIT, UPLOAD_SECONDS = 8 * 1024 * 1024, 60  # an inventory export, only from someone signed in
UPLOAD = re.compile(r'/api/tenants/[^/]+/targets/[^/]+/(?:cloud|coverage)')
TENANT_PATH = re.compile(r'/api/tenants/([^/]+)')
PICTURES = re.compile(r'/api/tenants/[^/]+/targets/[^/]+/shots/.+')
STREAM = 'application/x-ndjson'
SESSION_SECONDS = 7 * 24 * 3600
BODY_SECONDS, TURN_SECONDS, TURNS = 10, 10, 4
TENANT_TURNS = 6  # of all people of one tenant together, less than there are database connections
SEEN, SEEN_SECONDS = 10_000, 60  # callers whose turns we know without asking the database
# These hash a password, which takes a processor and 64 MiB.
HASHING = ('/api/auth/login', '/api/auth/password', '/api/auth/invitations/accept')
LOCAL = ('127.0.0.1', 'localhost', '[::1]')
UI = File(__file__).with_name('ui')
KINDS = {'.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
         '.js': 'text/javascript; charset=utf-8', '.woff2': 'font/woff2', '.png': 'image/png', '.ico': 'image/x-icon'}
API_CSP = "default-src 'none'; frame-ancestors 'none'"
PAGE_CSP = ("default-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'")
HOST = re.compile(r'(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(:[0-9]*)?')
NOT_FOUND = 'There is nothing here, or you have no access to it.'


# Errors: always {error, message}, and never a part of the request

def refuse(status, code, message):
    """The exception that answers with this error."""
    return HTTPException(status, {'error': code, 'message': message})


def _answer(status, code, message, headers=None):
    return JSONResponse({'error': code, 'message': message}, status, headers)


def _too_large(limit):
    return _answer(413, 'too_large', f'The body may have at most {limit // 1024} KiB.')


def _http_error(request, exc):
    if isinstance(exc.detail, dict):
        return JSONResponse(exc.detail, exc.status_code, exc.headers)
    code, message = {404: ('not_found', NOT_FOUND), 405: ('method_not_allowed', 'This address does not support that.')
                     }.get(exc.status_code, ('bad_request', 'The request could not be read.'))
    return _answer(exc.status_code, code, message, exc.headers)


def _invalid(request, exc):
    """Name the fields only. An unknown field's name is input too, and may be a mistyped password."""
    errors = exc.errors()
    if any(e['type'] == 'json_invalid' for e in errors):
        return _answer(422, 'invalid', 'The body is not valid JSON.')
    # ('body', field, ...): what follows the field can be a key somebody sent.
    names = sorted({str(e['loc'][:2][-1]) for e in errors if e['type'] != 'extra_forbidden'})
    parts = ['Check: ' + ', '.join(names) + '.'] if names else []
    if any(e['type'] == 'extra_forbidden' for e in errors):
        parts.append('There are unknown fields.')
    return _answer(422, 'invalid', ' '.join(parts))


def _refused(request, exc):
    """What a person can fix, in one line. It may name a host or a rule they sent, so never a raw piece of it."""
    message = ''.join(c if c.isprintable() else ' ' for c in str(exc))
    return _answer(400, 'refused', message if len(message) <= 1000 else message[:999] + '…')


def _unavailable(request, exc):
    log.error('database: %s %s', type(exc).__name__, exc.sqlstate or '')
    return _answer(503, 'unavailable', 'The service is busy or its database is away. Try again shortly.',
                   {'Retry-After': '5'})


ERRORS = {
    FrameworkError: _http_error,
    RequestValidationError: _invalid,
    KitError: _refused,
    AccountError: lambda request, exc: _answer(exc.status, exc.code, str(exc)),
    psycopg.OperationalError: _unavailable,  # PoolTimeout is one
    # Text that PostgreSQL cannot hold, such as a NUL character.
    psycopg.DataError: lambda request, exc: _answer(422, 'invalid', 'The request has a value that cannot be used.'),
}


# What applies to every request

@dataclass(frozen=True)
class Site:
    """Where browsers reach the service. Origin, Host and cookie follow from it."""
    origin: str
    host: str
    secure: bool

    @classmethod
    def parse(cls, url):
        try:
            parts = urlsplit(url.strip().lower())
            port = parts.port
        except ValueError:
            parts, port = urlsplit(''), None
        host = f'[{parts.hostname}]' if ':' in (parts.hostname or '') else parts.hostname or ''
        if (parts.scheme not in ('http', 'https') or not HOST.fullmatch(host) or parts.username is not None
                or parts.path not in ('', '/') or parts.query or parts.fragment):
            raise db.Misconfigured('EASM_PUBLIC_URL must be like https://easm.example.com, without a path')
        secure = parts.scheme == 'https'
        if port == (443 if secure else 80):
            port = None
        return cls(f'{parts.scheme}://{host}' + (f':{port}' if port is not None else ''), host, secure)

    @property
    def cookie(self):
        return '__Host-easm' if self.secure else 'easm'

    def cookie_options(self):
        return {'key': self.cookie, 'path': '/', 'secure': self.secure, 'httponly': True, 'samesite': 'lax'}


class Turns:
    """Lets only a few requests per key work at once. The others wait here, where they hold no thread or connection."""

    def __init__(self):
        self.open = {}  # key -> [semaphore, how many use or await it]

    async def take(self, key, most=TURNS):
        """Whether it was our turn in time. If so, `give` it back."""
        entry = self.open.setdefault(key, [asyncio.Semaphore(most), 0])
        entry[1] += 1
        try:
            async with asyncio.timeout(TURN_SECONDS):
                await entry[0].acquire()
            return True
        except TimeoutError:
            self._leave(key)
            return False
        except BaseException:
            self._leave(key)
            raise

    def give(self, key):
        self.open[key][0].release()
        self._leave(key)

    def _leave(self, key):
        self.open[key][1] -= 1
        if not self.open[key][1]:
            del self.open[key]


class Guard:
    """Refuses foreign hosts, cross-site changes and large bodies; adds the security headers; hides crashes.

    Plain ASGI, because it has to see a body while it arrives.
    """

    def __init__(self, app, site, page=()):
        self.app, self.site, self.page, self.turns = app, site, frozenset(page), Turns()
        self.uploading = set()  # users
        self.seen = {}  # (session, tenant) -> (user or None, is a member, until when). Only to share turns
        self.headers = {'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
                        'X-Frame-Options': 'DENY', 'Cross-Origin-Resource-Policy': 'same-origin',
                        'Cross-Origin-Opener-Policy': 'same-origin'}
        # The page and the report bring their own.
        self.defaults = {'Cache-Control': 'no-store', 'Content-Security-Policy': API_CSP}
        if site.secure:
            self.headers['Strict-Transport-Security'] = 'max-age=31536000'

    def refusal(self, scope, headers):
        hosts = [HOST.fullmatch(h.lower()) for h in headers.getlist('host')]
        host = hosts[0].group(1) if len(hosts) == 1 and hosts[0] else None
        if host != self.site.host and not (scope['path'] == '/healthz' and host in LOCAL):
            return _answer(400, 'bad_host', 'Use the address in EASM_PUBLIC_URL.')
        if scope['method'] not in ('GET', 'HEAD', 'OPTIONS'):
            if (any(o != self.site.origin for o in headers.getlist('origin'))
                    or 'cross-site' in headers.getlist('sec-fetch-site')):
                return _answer(403, 'cross_site', 'This request came from another site.')
            # Also without a body: a form on another site cannot send this header.
            if headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/json':
                return _answer(415, 'not_json', 'Send Content-Type: application/json, also without a body.')
        return None

    async def uploader(self, scope, headers):
        """Who sends a large body, if they are signed in. Nobody else may fill our memory."""
        if scope['method'] != 'POST' or not UPLOAD.fullmatch(scope['path']) or not headers.get('cookie'):
            return None
        request = Request(scope)
        token = session_token(request)
        user = await run_in_threadpool(accounts(request).session, token) if token else None
        return user and user.id

    async def caller(self, scope, token, tenant):
        """(user, is a member of the tenant). Can be a minute old, so it decides nothing but who waits for whom."""
        key, now = (token, tenant), time.monotonic()
        if (known := self.seen.get(key)) and known[2] > now:
            return known[:2]

        def look():
            people = accounts(Request(scope))
            user = people.session(token)
            return user.id if user else None, bool(user and tenant and people.member(user, tenant))

        found = await run_in_threadpool(look)
        if found[0]:  # made-up sessions must not push out real ones
            while len(self.seen) >= SEEN:
                del self.seen[next(iter(self.seen))]
            self.seen[key] = (*found, now + SEEN_SECONDS)
        return found

    async def keys(self, scope, headers):
        """[(with whom this request has to share its turns, how many there are)]"""
        if scope['path'] in HASHING:
            return [('hashing', TURNS)]
        if not headers.get('cookie') or scope['path'] in self.page:
            return []
        # The session, not the header: another cookie beside it must not bring more turns.
        cookie = Request(scope).cookies.get(self.site.cookie, headers['cookie'])
        # A page shows many pictures at once. They wait for each other, and not for a slow answer.
        kind = 'pictures' if PICTURES.fullmatch(scope['path']) else 'answers'
        tenant = TENANT_PATH.match(scope['path'])
        tenant = tenant and tenant[1]
        user, member = await self.caller(scope, cookie, tenant) if len(cookie) <= 200 else (None, False)
        # The person, because anyone can sign in many times. A stranger can't use up a tenant's turns.
        shared = [(f'{kind} of tenant {tenant}', TENANT_TURNS)] if member else []
        return [(f'{kind} of user {user}' if user else f'{kind} of cookie {cookie}', TURNS), *shared]

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        started, turns, user = False, [], None

        def give():
            while turns:
                self.turns.give(turns.pop())

        async def guarded_send(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                started = True
                sent = MutableHeaders(scope=message)
                sent.update(self.headers)
                for name, value in self.defaults.items():
                    sent.setdefault(name, value)
                if sent.get('content-type') == STREAM:
                    give()  # it takes minutes and has a limit of its own
            await send(message)

        async def answer(*refusal):
            await _answer(*refusal)(scope, receive, guarded_send)

        try:
            headers = Headers(scope=scope)
            if refusal := self.refusal(scope, headers):
                return await refusal(scope, receive, guarded_send)
            limit, seconds = BODY_LIMIT, BODY_SECONDS
            length = headers.get('content-length', '')
            length = int(length[:20]) if length.isdigit() else None
            if (length is None or length > limit) and (sender := await self.uploader(scope, headers)):
                if sender in self.uploading:
                    return await answer(503, 'busy', 'Your last upload is still being read.', {'Retry-After': '5'})
                user, limit, seconds = sender, UPLOAD_LIMIT, UPLOAD_SECONDS
                self.uploading.add(user)
            if length is not None and length > limit:
                return await _too_large(limit)(scope, receive, guarded_send)
            # All of it before taking a turn. Otherwise slow senders could keep everyone else waiting.
            body = bytearray()
            try:
                async with asyncio.timeout(seconds):
                    more = True
                    while more:
                        message = await receive()
                        if message['type'] == 'http.disconnect':
                            return None
                        body += message.get('body') or b''
                        if len(body) > limit:
                            return await _too_large(limit)(scope, receive, guarded_send)
                        more = message.get('more_body', False)
            except TimeoutError:
                return await answer(408, 'too_slow', 'The request took too long to arrive.', {'Connection': 'close'})

            async def replay_body():
                nonlocal body
                if body is None:
                    return await receive()
                message, body = {'type': 'http.request', 'body': bytes(body), 'more_body': False}, None
                return message

            for key, most in await self.keys(scope, headers):
                if not await self.turns.take(key, most):
                    return await answer(503, 'busy', 'Too many requests at once. Try again shortly.',
                                        {'Retry-After': '5'})
                turns.append(key)
            await self.app(scope, replay_body, guarded_send)
        except Exception as exc:
            # Without the message: database errors quote rows, and with them addresses and hashes.
            log.error('%s %s failed: %s %s\n%s', scope['method'], scope['path'], type(exc).__name__,
                      getattr(exc, 'sqlstate', None) or '', ''.join(traceback.format_tb(exc.__traceback__)))
            if started:
                raise
            if isinstance(exc, psycopg.OperationalError):  # while looking up who asks
                return await _unavailable(None, exc)(scope, receive, guarded_send)
            await _answer(500, 'internal', 'Something went wrong on our side.')(scope, receive, guarded_send)
        finally:
            give()
            self.uploading.discard(user)


# Who is asking

def accounts(request: Request) -> Accounts:
    return request.app.state.accounts


def session_token(request: Request) -> str | None:
    token = request.cookies.get(request.app.state.site.cookie)
    return token if token and len(token) <= 200 else None


Users = Annotated[Accounts, Depends(accounts)]
Token = Annotated[str | None, Depends(session_token)]


def signed_in(users: Users, token: Token) -> User:
    user = users.session(token) if token else None
    if user is None:
        raise refuse(401, 'signed_out', 'Sign in first.')
    return user


SignedIn = Annotated[User, Depends(signed_in)]


def membership(tenant: str, user: SignedIn, users: Users) -> Member:
    """The person's membership of the tenant in the address, read again for every request."""
    member = users.member(user, tenant)
    if member is None:
        raise refuse(404, 'not_found', NOT_FOUND)
    return member


def needs(role):
    """A dependency: the Member, if they have at least this role."""
    def check(member: Annotated[Member, Depends(membership)]) -> Member:
        if not allows(member.role, role):
            raise refuse(403, 'forbidden', f'This needs the role {role}.')
        return member
    check.role = role
    return check


Viewer = Annotated[Member, Depends(needs('viewer'))]
Analyst = Annotated[Member, Depends(needs('analyst'))]
Admin = Annotated[Member, Depends(needs('admin'))]


# What they send

def limited(length):
    return Annotated[str, StringConstraints(max_length=length)]


class Body(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Login(Body):
    email: limited(254)
    password: limited(1024)


class PasswordChange(Body):
    current: limited(1024)
    new: limited(1024)


class Acceptance(Body):
    token: limited(200)
    name: limited(200) | None = None
    password: limited(1024) | None = None


class Role(Body):
    role: limited(20)


class Invitation(Body):
    email: limited(254)
    role: limited(20)


class Promotion(Body):
    allow_quarantine: bool = False


class Decision(Body):
    label: limited(20)
    reason: limited(2000)


BIGINT = 2**63 - 1
ProjectionId = Annotated[int, Path(ge=1, le=BIGINT)]
AssetId = Annotated[str, Path(max_length=200)]
ProjectionChoice = Annotated[int | None, Query(ge=1, le=BIGINT)]
Cursor = Annotated[str | None, Query(max_length=2000)]
Filter = Annotated[str | None, Query(max_length=300)]


# Signing in

session_routes = APIRouter(prefix='/api/auth', redirect_slashes=False)


def _start_session(request, response, token):
    response.set_cookie(value=token, max_age=SESSION_SECONDS, **request.app.state.site.cookie_options())


def _profile(users, user):
    return {'user': {'id': user.id, 'email': user.email, 'name': user.name}, 'tenants': users.tenants(user)}


@session_routes.post('/login')
def login(body: Login, request: Request, response: Response, users: Users, old: Token):
    user, token = users.login(body.email, body.password, request.client and request.client.host)
    if old:
        users.logout(old)
    _start_session(request, response, token)
    return _profile(users, user)


@session_routes.post('/logout')
def logout(request: Request, response: Response, users: Users, token: Token):
    if token:
        users.logout(token)
    response.delete_cookie(**request.app.state.site.cookie_options())
    return {}


@session_routes.get('/me')
def me(user: SignedIn, users: Users):
    return _profile(users, user)


@session_routes.post('/password')
def change_password(body: PasswordChange, user: SignedIn, users: Users, token: Token):
    users.change_password(user, body.current, body.new, token)
    return {}


@session_routes.post('/invitations/accept')
def accept_invitation(body: Acceptance, request: Request, response: Response, users: Users, old: Token):
    user = users.session(old) if old else None
    user, token = users.accept(body.token, user=user, name=body.name, password=body.password)
    if token:
        _start_session(request, response, token)
    return _profile(users, user)


# One tenant

tenant_routes = APIRouter(prefix='/api/tenants/{tenant}', dependencies=[Depends(membership)], redirect_slashes=False)


@contextmanager
def _inventory(request, member, refused=(422, 'invalid')):
    """The member's tenant in the database. Turns what the inventory refuses into an answer."""
    try:
        with db.scope(request.app.state.app_pool, tenant=member.tenant) as conn:
            yield conn
    except (KeyError, IndexError):
        raise  # LookupErrors too, but bugs
    except LookupError:
        raise refuse(404, 'not_found', NOT_FOUND) from None
    except ValueError as exc:
        raise refuse(*refused, str(exc)) from None


@tenant_routes.get('')
def tenant_overview(member: Viewer, request: Request):
    with _inventory(request, member) as conn:
        return {**inventory.tenant(conn, member.tenant), 'role': member.role}


@tenant_routes.get('/members')
def list_members(member: Viewer, users: Users):
    return {'members': users.members(member.tenant)}


@tenant_routes.patch('/members/{user}')
def change_role(member: Admin, user: UUID, body: Role, users: Users):
    users.set_role(member, user, body.role)
    return {'id': user, 'role': body.role}


@tenant_routes.delete('/members/{user}')
def remove_member(member: Viewer, user: UUID, users: Users):
    # Accounts refuses it unless they are an admin or remove themself.
    users.remove_member(member, user)
    return {}


@tenant_routes.get('/invitations')
def list_invitations(member: Admin, users: Users):
    return {'invitations': users.invitations(member.tenant)}


@tenant_routes.post('/invitations', status_code=201)
def invite(member: Admin, body: Invitation, request: Request, users: Users):
    made = users.invite(member, body.email, body.role)
    # After the #, so that the token stays in the browser and out of every access log.
    return {**made, 'url': f"{request.app.state.site.origin}/#/invite/{made['token']}"}


@tenant_routes.delete('/invitations/{invitation}')
def revoke_invitation(member: Admin, invitation: UUID, users: Users):
    users.revoke_invitation(member, invitation)
    return {}


@tenant_routes.get('/audit')
def audit_log(member: Admin, request: Request, before: Cursor = None, limit: int = 100):
    with _inventory(request, member) as conn:
        return inventory.audit_entries(conn, member.tenant, before=before, limit=limit)


@tenant_routes.get('/projections')
def list_projections(member: Viewer, request: Request):
    with _inventory(request, member) as conn:
        return {'projections': inventory.projections(conn, member.tenant)}


@tenant_routes.get('/projections/{projection}/compare')
def compare_projection(member: Viewer, projection: ProjectionId, request: Request):
    with _inventory(request, member) as conn:
        return replay.compare(conn, member.tenant, projection)


@tenant_routes.get('/projections/{projection}/quarantine')
def list_quarantine(member: Viewer, projection: ProjectionId, request: Request, after: Cursor = None, limit: int = 100):
    with _inventory(request, member) as conn:
        return inventory.quarantine(conn, member.tenant, projection, after=after, limit=limit)


@tenant_routes.post('/projections/{projection}/promote')
def promote_projection(member: Admin, projection: ProjectionId, request: Request, body: Promotion = Promotion()):
    with _inventory(request, member, refused=(409, 'not_promotable')) as conn:
        if not inventory.exists(conn, member.tenant, projection):
            raise LookupError
        replay.promote(conn, member.tenant, projection, allow_quarantine=body.allow_quarantine,
                       actor=member.user.email, actor_id=member.user.id)
    return {'active_projection': projection}


@tenant_routes.get('/assets')
def list_assets(member: Viewer, request: Request, projection: ProjectionChoice = None, kind: Filter = None,
                q: Filter = None, after: Cursor = None, limit: int = 100):
    with _inventory(request, member) as conn:
        return inventory.assets(conn, member.tenant, projection=projection, kind=kind, q=q, after=after, limit=limit)


@tenant_routes.get('/assets/{asset}')
def show_asset(member: Viewer, asset: AssetId, request: Request, projection: ProjectionChoice = None):
    with _inventory(request, member) as conn:
        found = inventory.asset(conn, member.tenant, asset, projection=projection)
        if found is None:
            raise LookupError
        return found


@tenant_routes.post('/assets/{asset}/decision')
def decide_ownership(member: Analyst, asset: AssetId, body: Decision, request: Request):
    with _inventory(request, member) as conn:
        return inventory.decide(conn, member.tenant, asset, body.label, body.reason,
                                actor_id=member.user.id, actor=member.user.email)


# The page

def packaged(folder):
    """{address: Response headers and bodies} of the page's files. Nothing else can be asked for."""
    found = {}
    for path in sorted(folder.rglob('*')):
        name = path.relative_to(folder).as_posix()
        if path.suffix not in KINDS or path.is_symlink() or not path.is_file() or '/.' in f'/{name}':
            continue
        body = path.read_bytes()
        packed = gzip.compress(body, mtime=0) if path.suffix in ('.html', '.css', '.js', '.svg') else None
        found['/' if name == 'index.html' else f'/{name}'] = {
            'body': body, 'packed': packed, 'headers': {
                'Content-Type': KINDS[path.suffix], 'Cache-Control': 'no-cache', 'ETag': f'"{digest(body)[:32]}"',
                'Content-Security-Policy': PAGE_CSP, 'Vary': 'Accept-Encoding'}}
    return found


def accepts_gzip(request):
    offers = (offer.partition(';') for offer in request.headers.get('accept-encoding', '').lower().split(','))
    return any(name.strip() == 'gzip' and q.replace(' ', '') not in ('q=0', 'q=0.0', 'q=0.00', 'q=0.000')
               for name, _, q in offers)


def _page_route(file):
    async def page(request: Request):
        headers = file['headers']
        if request.headers.get('if-none-match', '').removeprefix('W/') == headers['ETag']:
            return Response(status_code=304, headers={k: v for k, v in headers.items() if k != 'Content-Type'})
        if file['packed'] and accepts_gzip(request):
            return Response(file['packed'], headers={**headers, 'Content-Encoding': 'gzip'})
        return Response(file['body'], headers=headers)
    return page


# Starting up

def evidence_store():
    """Where the scans' files are, from the environment."""
    bucket = os.getenv('EVIDENCE_BUCKET')
    return S3Evidence(bucket) if bucket else LocalEvidence(os.getenv('EASM_EVIDENCE') or './evidence')


def check(variable, dsn, table):
    """Raise Misconfigured, naming the variable, if this connection string cannot do its part. Never quotes it."""
    try:
        conn = psycopg.connect(dsn, connect_timeout=10)
    except psycopg.OperationalError as exc:
        reason = ' '.join(str(exc).split())
        raise db.Misconfigured(f'cannot connect with {variable}: {reason}') from None
    except psycopg.Error:
        raise db.Misconfigured(f'{variable} is not a valid connection string') from None
    with conn:
        db.restricted(conn)
        try:
            ready = conn.execute("SELECT has_table_privilege(to_regclass(%s), 'SELECT')", (table,)).fetchone()[0]
        except psycopg.Error:
            ready = False
    if not ready:
        raise db.Misconfigured(f'the user in {variable} cannot read {table}. Run `easm-admin migrate`, and use '
                               'easm_app for DATABASE_URL and easm_auth for EASM_AUTH_DATABASE_URL')


def _check_both(app_dsn, auth_dsn):
    check('DATABASE_URL', app_dsn, 'easm.assets')
    check('EASM_AUTH_DATABASE_URL', auth_dsn, 'easm.users')


def create_app(*, app_dsn, auth_dsn, public_url='http://127.0.0.1:8080', store=None) -> FastAPI:
    """The service. It connects when it starts, not here. `store` holds the evidence; it is only read."""
    site, page = Site.parse(public_url), packaged(UI)
    integrations.available()  # a broken EASM_SECRET_KEY would otherwise show with the first request

    @asynccontextmanager
    async def lifespan(app):
        _check_both(app_dsn, auth_dsn)
        options = {'check': ConnectionPool.check_connection}  # survive a restart of the database
        with (db.pool(app_dsn, name='easm-app', **options) as app_pool,
              db.pool(auth_dsn, name='easm-auth', **options) as auth_pool):
            app.state.app_pool, app.state.accounts = app_pool, Accounts(auth_pool)
            yield

    app = FastAPI(title='easm', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False, exception_handlers=ERRORS)
    app.state.site, app.state.store = site, store or evidence_store()
    app.state.asking = api.Places(api.ASK_PLACES)
    app.add_middleware(Guard, site=site, page=page)
    app.include_router(session_routes)
    app.include_router(tenant_routes)

    @app.get('/healthz')
    async def healthz():
        return {'status': 'ok'}

    for address, file in page.items():
        app.add_api_route(address, _page_route(file), methods=['GET', 'HEAD'])
    return app


def main():
    """`easm-web`: serve with the settings from the environment."""
    import uvicorn

    try:
        missing = [name for name in ('DATABASE_URL', 'EASM_AUTH_DATABASE_URL') if not os.getenv(name)]
        if missing:
            raise db.Misconfigured('set ' + ' and '.join(missing))
        app_dsn, auth_dsn = os.environ['DATABASE_URL'], os.environ['EASM_AUTH_DATABASE_URL']
        port = os.getenv('EASM_WEB_PORT') or '8080'
        if not port.isdecimal() or not 0 < int(port) < 65536:
            raise db.Misconfigured('EASM_WEB_PORT must be a port number')
        app = create_app(app_dsn=app_dsn, auth_dsn=auth_dsn,
                         public_url=os.getenv('EASM_PUBLIC_URL') or f'http://127.0.0.1:{port}')
        _check_both(app_dsn, auth_dsn)
    except db.Misconfigured as exc:
        print(f'easm-web: {exc}', file=sys.stderr)
        return 1
    site = app.state.site
    if not site.secure and site.host not in LOCAL:
        print(f'easm-web: WARNING: {site.origin} is not https. Passwords and sessions can be read on the way. '
              'Put the service behind HTTPS and change EASM_PUBLIC_URL', file=sys.stderr)
    proxies = (os.getenv('EASM_TRUSTED_PROXIES') or '').strip()
    uvicorn.run(app, host=os.getenv('EASM_WEB_HOST') or '127.0.0.1', port=int(port), server_header=False,
                proxy_headers=bool(proxies), forwarded_allow_ips=proxies)
    return 0


from . import api  # noqa: E402  adds its routes to tenant_routes, so it needs everything above

if __name__ == '__main__':
    from easm.web import main  # the module that api.py knows, and not this second copy of it
    sys.exit(main())
