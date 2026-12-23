"""The web service: accounts and one customer's inventory as a JSON API.

Every address below /api/tenants/{tenant} belongs to `tenant_routes`, whose router-level dependency answers 404
unless the person is a member. An endpoint asks for more with its `member` argument: Viewer, Analyst or Admin.
Endpoints are plain functions, and finish their transaction before they return: an answer means it is committed.
"""
import asyncio, logging, os, re, sys, traceback
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, ConfigDict, StringConstraints
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException as FrameworkError

from . import db, inventory, replay
from .accounts import AccountError, Accounts, Member, User, allows

log = logging.getLogger('easm.web')
BODY_LIMIT = 64 * 1024
SESSION_SECONDS = 7 * 24 * 3600
BODY_SECONDS, TURN_SECONDS, TURNS = 10, 10, 4
# These hash a password, which takes a processor and 64 MiB.
HASHING = ('/api/auth/login', '/api/auth/password', '/api/auth/invitations/accept')
LOCAL = ('127.0.0.1', 'localhost', '[::1]')
HOST = re.compile(r'(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(:[0-9]*)?')
TOO_LARGE = (413, 'too_large', f'The body may have at most {BODY_LIMIT // 1024} KiB.')
NOT_FOUND = 'There is nothing here, or you have no access to it.'


# Errors: always {error, message}, and never a part of the request

def refuse(status, code, message):
    """The exception that answers with this error."""
    return HTTPException(status, {'error': code, 'message': message})


def _answer(status, code, message, headers=None):
    return JSONResponse({'error': code, 'message': message}, status, headers)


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
    names = sorted({str(e['loc'][-1]) for e in errors if e['type'] != 'extra_forbidden'})
    parts = ['Check: ' + ', '.join(names) + '.'] if names else []
    if any(e['type'] == 'extra_forbidden' for e in errors):
        parts.append('There are unknown fields.')
    return _answer(422, 'invalid', ' '.join(parts))


def _unavailable(request, exc):
    log.error('database: %s %s', type(exc).__name__, exc.sqlstate or '')
    return _answer(503, 'unavailable', 'The service is busy or its database is away. Try again shortly.',
                   {'Retry-After': '5'})


ERRORS = {
    FrameworkError: _http_error,
    RequestValidationError: _invalid,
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

    async def take(self, key):
        """Whether it was our turn in time. If so, `give` it back."""
        entry = self.open.setdefault(key, [asyncio.Semaphore(TURNS), 0])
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

    def __init__(self, app, site):
        self.app, self.site, self.turns = app, site, Turns()
        self.headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                        'Referrer-Policy': 'no-referrer',
                        'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"}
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
        length = headers.get('content-length', '')
        if length.isdigit() and int(length[:20]) > BODY_LIMIT:
            return _answer(*TOO_LARGE)
        return None

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        started = False

        async def guarded_send(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                started = True
                MutableHeaders(scope=message).update(self.headers)
            await send(message)

        async def answer(*refusal):
            await _answer(*refusal)(scope, receive, guarded_send)

        try:
            headers = Headers(scope=scope)
            if refusal := self.refusal(scope, headers):
                return await refusal(scope, receive, guarded_send)
            # All of it before taking a turn. Otherwise slow senders could keep everyone else waiting.
            body = b''
            try:
                async with asyncio.timeout(BODY_SECONDS):
                    more = True
                    while more:
                        message = await receive()
                        if message['type'] == 'http.disconnect':
                            return None
                        body += message.get('body') or b''
                        if len(body) > BODY_LIMIT:
                            return await answer(*TOO_LARGE)
                        more = message.get('more_body', False)
            except TimeoutError:
                return await answer(408, 'too_slow', 'The request took too long to arrive.', {'Connection': 'close'})

            async def replay_body():
                nonlocal body
                if body is None:
                    return await receive()
                message, body = {'type': 'http.request', 'body': body, 'more_body': False}, None
                return message

            if scope['path'] in HASHING:
                key = 'hashing'
            elif headers.get('cookie'):
                key = 'cookie ' + headers['cookie']
            else:
                return await self.app(scope, replay_body, guarded_send)
            if not await self.turns.take(key):
                return await answer(503, 'busy', 'Too many requests at once. Try again shortly.', {'Retry-After': '5'})
            try:
                await self.app(scope, replay_body, guarded_send)
            finally:
                self.turns.give(key)
        except Exception as exc:
            # Without the message: database errors quote rows, and with them addresses and hashes.
            log.error('%s %s failed: %s %s\n%s', scope['method'], scope['path'], type(exc).__name__,
                      getattr(exc, 'sqlstate', None) or '', ''.join(traceback.format_tb(exc.__traceback__)))
            if started:
                raise
            await _answer(500, 'internal', 'Something went wrong on our side.')(scope, receive, guarded_send)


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

def text(length):
    return Annotated[str, StringConstraints(max_length=length)]


class Body(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Login(Body):
    email: text(254)
    password: text(1024)


class PasswordChange(Body):
    current: text(1024)
    new: text(1024)


class Acceptance(Body):
    token: text(200)
    name: text(200) | None = None
    password: text(1024) | None = None


class Role(Body):
    role: text(20)


class Invitation(Body):
    email: text(254)
    role: text(20)


class Promotion(Body):
    allow_quarantine: bool = False


class Decision(Body):
    label: text(20)
    reason: text(2000)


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


# Starting up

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


def create_app(*, app_dsn, auth_dsn, public_url='http://127.0.0.1:8080') -> FastAPI:
    """The service. It connects when it starts, not here."""
    site = Site.parse(public_url)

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
    app.state.site = site
    app.add_middleware(Guard, site=site)
    app.include_router(session_routes)
    app.include_router(tenant_routes)

    @app.get('/healthz')
    async def healthz():
        return {'status': 'ok'}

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


if __name__ == '__main__':
    sys.exit(main())
