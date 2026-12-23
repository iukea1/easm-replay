"""People, their sessions, and their roles in each tenant. See docs/accounts-and-isolation.md.

`Accounts` works through the easm_auth role, which cannot see any inventory. The `operator_*` functions are
for `easm-admin` and run as the owner of the tables, where row-level security does not apply.
"""
import hashlib, ipaddress, random, re, secrets, threading, unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from psycopg.types.json import Jsonb

from . import db

ROLES = ('viewer', 'analyst', 'admin', 'owner')  # each includes the ones before
EMAIL = re.compile(r'[!-?A-~]+@[!-?A-~]+')  # printable ASCII around one @
EMAIL_ATTEMPTS, IP_ATTEMPTS = 10, 50  # failures allowed within WINDOW
WINDOW, IDLE, LIFETIME, INVITATION = '15 minutes', '12 hours', '7 days', '7 days'
CLEAN_UP = 0.01  # share of sign-ins that also delete what has expired

hasher = PasswordHasher()  # tests replace it with a cheap one
_hashing = threading.BoundedSemaphore(4)  # every hash takes 64 MiB


class AccountError(Exception):
    """A refusal to pass on: `code` for programs, `status` for HTTP, the text for people."""

    def __init__(self, code, status, message):
        super().__init__(message)
        self.code, self.status = code, status


@dataclass(frozen=True)
class User:
    id: UUID
    email: str
    name: str


@dataclass(frozen=True)
class Member:
    """The acting person in one tenant. The role can be out of date, so changes read it again."""
    user: User
    tenant: str
    role: str


def allows(role, needed):
    """Does `role` include everything `needed` can do?"""
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


def _refused():
    return AccountError('bad_credentials', 401, 'The email or password is wrong.')


def _forbidden(message='Your role does not allow this.'):
    return AccountError('forbidden', 403, message)


def _bad_invitation():
    return AccountError('bad_invitation', 404, 'This invitation is not valid any more. Ask for a new one.')


def _sign_in_first():
    return AccountError('sign_in_first', 409, 'This email already has an account. Sign in, then open the link again.')


def _email(text):
    """The one form in which an email is stored and compared."""
    text = text.strip() if isinstance(text, str) else ''
    if len(text) > 254 or not EMAIL.fullmatch(text):
        raise AccountError('bad_email', 422, 'This is not a valid email address.')
    return text.lower()


def _role(text):
    if text not in ROLES:
        raise AccountError('bad_role', 422, f"The role must be one of {', '.join(ROLES)}.")
    return text


def _unprintable(text):
    """Control characters, and halves of characters that UTF-8 cannot carry."""
    return any(unicodedata.category(c) in ('Cc', 'Cs') for c in text)


def _name(text):
    text = text.strip() if isinstance(text, str) else '' if text is None else '\0'
    if len(text) > 200 or _unprintable(text):
        raise AccountError('bad_name', 422, 'A name has at most 200 characters, without control characters.')
    return text


def _new_password(text):
    if not isinstance(text, str) or not 12 <= len(text) <= 256 or _unprintable(text):
        raise AccountError('weak_password', 422, 'A password has 12 to 256 characters, without control characters.')
    return text


def _uuid(value):
    try:
        return UUID(str(value))
    except ValueError:
        return None


def _address(ip):
    """(address, what to count), or (None, None). One customer gets a whole /64 of IPv6, so that counts as one."""
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return None, None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.version == 4:
        return str(address), str(address)
    address = ipaddress.IPv6Address(int(address))  # without a zone such as %eth0
    return str(address), str(ipaddress.ip_network((int(address), 64), strict=False))


def _digest(token):
    """Only this is stored, so a copy of the database does not contain usable tokens."""
    return hashlib.sha256(token.encode(errors='replace')).digest() if isinstance(token, str) and token else None


def _hash(password):
    with _hashing:
        return hasher.hash(password)


def _verify(stored, password):
    """Is it the password? Takes as long for text that can never be one."""
    usable = isinstance(password, str) and len(password) <= 256 and not _unprintable(password)
    with _hashing:
        try:
            return hasher.verify(stored, password if usable else '') and usable
        except VerifyMismatchError:
            return False


def _audit(conn, action, actor, actor_id=None, tenant=None, **detail):
    conn.execute('INSERT INTO audit_log(tenant, actor_id, actor, action, detail) VALUES(%s,%s,%s,%s,%s)',
                 (tenant, actor_id, actor, action, Jsonb(detail)))


def _lock(conn, what):
    """Wait for other transactions that hold the same lock. Ends with the transaction."""
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))', (f'easm.{what}',))


def _new_session(conn, user_id):
    token = secrets.token_urlsafe(32)
    conn.execute('INSERT INTO sessions(token_hash, user_id, expires_at) VALUES(%s,%s,now() + %s::interval)',
                 (_digest(token), user_id, LIFETIME))
    return token


def _invite(conn, tenant, email, role, actor, actor_id, limit):
    """Store an invitation in place of the open ones for that email. `limit` is the inviting person's role."""
    if conn.execute('SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant=%s AND u.email=%s',
                    (tenant, email)).fetchone():
        raise AccountError('already_member', 409, 'This person is already a member.')
    replaced = conn.execute(
        'UPDATE invitations SET revoked_at=now() WHERE tenant=%s AND email=%s AND accepted_at IS NULL '
        'AND revoked_at IS NULL AND expires_at > now() RETURNING id, role', (tenant, email)).fetchall()
    if not all(allows(limit, r) for r in (role, *(old for _, old in replaced))):
        raise _forbidden('You cannot invite someone to a role above your own, or replace such an invitation.')
    for old, _ in replaced:
        _audit(conn, 'invitation_revoked', actor, actor_id, tenant, invitation=str(old), email=email, replaced=True)
    token = secrets.token_urlsafe(32)
    new, expires = conn.execute(
        'INSERT INTO invitations(tenant, email, role, token_hash, invited_by, expires_at) '
        'VALUES(%s,%s,%s,%s,%s,now() + %s::interval) RETURNING id, expires_at',
        (tenant, email, role, _digest(token), actor, INVITATION)).fetchone()
    _audit(conn, 'member_invited', actor, actor_id, tenant, invitation=str(new), email=email, role=role)
    return {'id': new, 'token': token, 'expires_at': expires}


class Accounts:
    def __init__(self, pool):
        self.pool = pool
        self._nobody = _hash(secrets.token_urlsafe(32))  # verified when there is no such account

    # Signing in

    def _attempt(self, email, network):
        """Count this attempt as a failure, or refuse it.

        It is recorded before the password is checked and removed on success. Otherwise a hundred simultaneous
        guesses would all see the same low count. The lock makes the limit per email exact.
        """
        with db.scope(self.pool) as conn:
            _lock(conn, f'login:{email}')
            by_email, by_ip = conn.execute(
                'SELECT count(*) FILTER (WHERE email=%(email)s), count(*) FILTER (WHERE ip=%(ip)s::inet) '
                'FROM login_attempts WHERE (email=%(email)s OR ip=%(ip)s::inet) AND at > now() - %(window)s::interval',
                {'email': email, 'ip': network, 'window': WINDOW}).fetchone()
            if by_email >= EMAIL_ATTEMPTS or by_ip >= IP_ATTEMPTS:
                raise AccountError('too_many_attempts', 429, 'Too many failed attempts. Try again in 15 minutes.')
            conn.execute('INSERT INTO login_attempts(email, ip) VALUES(%s,%s::inet)', (email, network))
        if random.random() < CLEAN_UP:
            self._clean_up()

    def _clean_up(self):
        with db.scope(self.pool) as conn:
            conn.execute("DELETE FROM login_attempts WHERE at < now() - interval '1 day'")
            conn.execute('DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM sessions '
                         'WHERE expires_at < now() OR last_seen_at < now() - %s::interval FOR UPDATE SKIP LOCKED)',
                         (IDLE,))

    @staticmethod
    def _forget_attempts(conn, email):
        conn.execute('DELETE FROM login_attempts WHERE email=%s AND at > now() - %s::interval', (email, WINDOW))

    def login(self, email, password, ip=None):
        """(user, new session token)."""
        try:
            email = _email(email)
        except AccountError:
            raise _refused() from None
        address, network = _address(ip)
        self._attempt(email, network)
        for _ in range(3):  # again if the stored hash changes while we compare
            with db.scope(self.pool) as conn:
                row = conn.execute('SELECT id, name, password_hash, disabled_at IS NULL FROM users WHERE email=%s',
                                   (email,)).fetchone()
            user_id, name, stored, enabled = row or (None, None, self._nobody, False)
            if not _verify(stored, password) or not enabled:
                break
            newer = _hash(password) if hasher.check_needs_rehash(stored) else stored
            with db.scope(self.pool, user=user_id) as conn:
                if not conn.execute('UPDATE users SET password_hash=%s WHERE id=%s AND password_hash=%s '
                                    'AND disabled_at IS NULL RETURNING id', (newer, user_id, stored)).fetchone():
                    continue
                self._forget_attempts(conn, email)
                token = _new_session(conn, user_id)
                _audit(conn, 'login', email, user_id, ip=address)
            return User(user_id, email, name), token
        with db.scope(self.pool) as conn:
            _audit(conn, 'login_refused', email, ip=address)
        raise _refused()

    def session(self, token):
        """The user this token belongs to, or None. Using a session keeps it alive."""
        digest = _digest(token)
        if not digest:
            return None
        with db.scope(self.pool) as conn:
            row = conn.execute(
                "SELECT u.id, u.email, u.name, s.last_seen_at < now() - interval '1 minute' FROM sessions s "
                'JOIN users u ON u.id = s.user_id WHERE s.token_hash=%s AND s.expires_at > now() '
                'AND s.last_seen_at > now() - %s::interval AND u.disabled_at IS NULL', (digest, IDLE)).fetchone()
            if not row:
                return None
            if row[3]:
                conn.execute('UPDATE sessions SET last_seen_at=now() WHERE token_hash=%s', (digest,))
        return User(*row[:3])

    def logout(self, token):
        with db.scope(self.pool) as conn:
            conn.execute('DELETE FROM sessions WHERE token_hash=%s', (_digest(token),))

    def change_password(self, user, current, new, keep_token):
        """Set a new password and end every session but this one. Counts guesses like `login` does."""
        _new_password(new)
        refused = AccountError('bad_credentials', 403, 'The current password is wrong.')
        self._attempt(user.email, None)
        with db.scope(self.pool, user=user.id) as conn:
            row = conn.execute('SELECT password_hash FROM users WHERE id=%s AND disabled_at IS NULL',
                               (user.id,)).fetchone()
        if not _verify(row[0] if row else self._nobody, current) or not row:
            with db.scope(self.pool, user=user.id) as conn:
                _audit(conn, 'login_refused', user.email, user.id, during='password_change')
            raise refused
        newer = _hash(new)
        with db.scope(self.pool, user=user.id) as conn:
            if not conn.execute('UPDATE users SET password_hash=%s WHERE id=%s AND password_hash=%s '
                                'AND disabled_at IS NULL RETURNING id', (newer, user.id, row[0])).fetchone():
                raise refused
            conn.execute('DELETE FROM sessions WHERE user_id=%s AND token_hash IS DISTINCT FROM %s::bytea',
                         (user.id, _digest(keep_token)))
            self._forget_attempts(conn, user.email)
            _audit(conn, 'password_changed', user.email, user.id)

    # Members

    def tenants(self, user):
        with db.scope(self.pool, user=user.id) as conn:
            rows = conn.execute('SELECT t.id, t.name, m.role FROM memberships m JOIN tenants t ON t.id = m.tenant '
                                'WHERE m.user_id=%s ORDER BY lower(t.name), t.id', (user.id,)).fetchall()
        return [dict(zip(('id', 'name', 'role'), row)) for row in rows]

    def member(self, user, tenant):
        """The user as a member of the tenant. None if they are not, whether or not the tenant exists."""
        try:
            db.tenant_id(tenant)
        except ValueError:
            return None
        with db.scope(self.pool, tenant=tenant, user=user.id) as conn:
            role = self._current_role(conn, tenant, user.id)
        return Member(user, tenant, role) if role else None

    @staticmethod
    def _current_role(conn, tenant, user_id):
        row = conn.execute('SELECT m.role FROM memberships m JOIN users u ON u.id = m.user_id '
                           'WHERE m.tenant=%s AND m.user_id=%s AND u.disabled_at IS NULL', (tenant, user_id)).fetchone()
        return row and row[0]

    def members(self, tenant):
        with db.scope(self.pool, tenant=tenant) as conn:
            rows = conn.execute('SELECT u.id, u.email, u.name, m.role, m.created_at FROM memberships m '
                                'JOIN users u ON u.id = m.user_id WHERE m.tenant=%s ORDER BY u.email',
                                (tenant,)).fetchall()
        return [dict(zip(('id', 'email', 'name', 'role', 'since'), row)) for row in rows]

    @contextmanager
    def _changing_members(self, actor):
        """(connection, the actor's role now). One change at a time per tenant, so the checks stay true."""
        with db.scope(self.pool, tenant=actor.tenant, user=actor.user.id) as conn:
            _lock(conn, f'members:{actor.tenant}')
            yield conn, self._current_role(conn, actor.tenant, actor.user.id)

    @staticmethod
    def _target(conn, tenant, user_id):
        row = conn.execute('SELECT u.id, u.email, m.role FROM memberships m JOIN users u ON u.id = m.user_id '
                           'WHERE m.tenant=%s AND m.user_id=%s', (tenant, _uuid(user_id))).fetchone()
        if not row:
            raise AccountError('not_found', 404, 'There is no such member.')
        return row

    @staticmethod
    def _keep_an_owner(conn, tenant, leaving):
        """Refuse if nobody else who can sign in owns the tenant."""
        if not conn.execute("SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant=%s "
                            "AND m.role='owner' AND m.user_id<>%s AND u.disabled_at IS NULL LIMIT 1",
                            (tenant, leaving)).fetchone():
            raise AccountError('last_owner', 409, 'A customer needs at least one owner. Make someone else owner first.')

    @staticmethod
    def _revoke_from(conn, actor, email, role):
        """Withdraw the open invitations someone could not send any more with this role. They may have kept a link."""
        lost = [r for r in ROLES if not (allows(role, 'admin') and allows(role, r))]
        for invitation, invited in conn.execute(
                'UPDATE invitations SET revoked_at=now() WHERE tenant=%s AND invited_by=%s AND role=ANY(%s) '
                'AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING id, email',
                (actor.tenant, email, lost)).fetchall():
            _audit(conn, 'invitation_revoked', actor.user.email, actor.user.id, actor.tenant,
                   invitation=str(invitation), email=invited, inviter=email)

    def set_role(self, actor, user_id, role):
        _role(role)
        with self._changing_members(actor) as (conn, own):
            if not allows(own, 'admin'):
                raise _forbidden()
            target, email, old = self._target(conn, actor.tenant, user_id)
            if not (allows(own, old) and allows(own, role)):
                raise _forbidden('Only an owner can change an owner or make someone one.')
            if old == role:
                return
            if old == 'owner':
                self._keep_an_owner(conn, actor.tenant, target)
            conn.execute('UPDATE memberships SET role=%s WHERE tenant=%s AND user_id=%s', (role, actor.tenant, target))
            self._revoke_from(conn, actor, email, role)
            _audit(conn, 'member_role_changed', actor.user.email, actor.user.id, actor.tenant,
                   user=str(target), email=email, old=old, new=role)

    def remove_member(self, actor, user_id):
        with self._changing_members(actor) as (conn, own):
            leaving = _uuid(user_id) == actor.user.id
            if not own or not (leaving or allows(own, 'admin')):
                raise _forbidden()
            target, email, old = self._target(conn, actor.tenant, user_id)
            if not allows(own, old):
                raise _forbidden('Only an owner can remove an owner.')
            if old == 'owner':
                self._keep_an_owner(conn, actor.tenant, target)
            conn.execute('DELETE FROM memberships WHERE tenant=%s AND user_id=%s', (actor.tenant, target))
            self._revoke_from(conn, actor, email, None)
            _audit(conn, 'member_removed', actor.user.email, actor.user.id, actor.tenant,
                   user=str(target), email=email, role=old)

    # Invitations

    def invitations(self, tenant):
        """The open ones."""
        with db.scope(self.pool, tenant=tenant) as conn:
            rows = conn.execute(
                'SELECT id, email, role, invited_by, created_at, expires_at FROM invitations WHERE tenant=%s '
                'AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at, id',
                (tenant,)).fetchall()
        return [dict(zip(('id', 'email', 'role', 'invited_by', 'created_at', 'expires_at'), row)) for row in rows]

    def invite(self, actor, email, role):
        """{id, token, expires_at}. The token is not stored, so this is the only time it can be shown."""
        email, role = _email(email), _role(role)
        with self._changing_members(actor) as (conn, own):
            if not allows(own, 'admin'):
                raise _forbidden()
            return _invite(conn, actor.tenant, email, role, actor.user.email, actor.user.id, own)

    def revoke_invitation(self, actor, invitation_id):
        with self._changing_members(actor) as (conn, own):
            if not allows(own, 'admin'):
                raise _forbidden()
            row = conn.execute(
                'UPDATE invitations SET revoked_at=now() WHERE tenant=%s AND id=%s AND accepted_at IS NULL '
                'AND revoked_at IS NULL AND expires_at > now() RETURNING id, email, role',
                (actor.tenant, _uuid(invitation_id))).fetchone()
            if not row:
                raise AccountError('not_found', 404, 'There is no such open invitation.')
            if not allows(own, row[2]):
                raise _forbidden("Only an owner can revoke an owner's invitation.")
            _audit(conn, 'invitation_revoked', actor.user.email, actor.user.id, actor.tenant,
                   invitation=str(row[0]), email=row[1])

    def accept(self, token, user=None, name=None, password=None):
        """Join a tenant: as the signed-in `user`, or with a new account. (user, new session token or None)."""
        digest = _digest(token)
        if not digest:
            raise _bad_invitation()
        hashed = None
        if user is None:
            # A look ahead, because the password must be hashed before the transaction that decides.
            with db.scope(self.pool, invitation=digest) as conn:
                row = conn.execute(
                    'SELECT EXISTS (SELECT 1 FROM users u WHERE u.email = i.email) FROM invitations i '
                    'WHERE i.token_hash=%s AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now()',
                    (digest,)).fetchone()
            if not row:
                raise _bad_invitation()
            if row[0]:
                raise _sign_in_first()
            name = _name(name)
            hashed = _hash(_new_password(password))
        with db.scope(self.pool, user=user.id if user else None, invitation=digest) as conn:
            row = conn.execute('SELECT tenant FROM invitations WHERE token_hash=%s', (digest,)).fetchone()
            if not row:
                raise _bad_invitation()
            tenant, = row
            conn.execute("SELECT set_config('easm.tenant',%s,true)", (tenant,))
            _lock(conn, f'members:{tenant}')
            # Only one transaction can get this row. Every refusal below gives the invitation back.
            row = conn.execute(
                'UPDATE invitations SET accepted_at=now() WHERE tenant=%s AND token_hash=%s AND accepted_at IS NULL '
                'AND revoked_at IS NULL AND expires_at > now() RETURNING id, email, role', (tenant, digest)).fetchone()
            if not row:
                raise _bad_invitation()
            invitation, email, role = row
            if user:
                row = conn.execute('SELECT id, email, name FROM users WHERE id=%s AND email=%s AND disabled_at IS NULL',
                                   (user.id, email)).fetchone()
                if not row:
                    raise AccountError('wrong_account', 403, 'This invitation is for another email address.')
            else:
                row = conn.execute('INSERT INTO users(email, name, password_hash) VALUES(%s,%s,%s) '
                                   'ON CONFLICT DO NOTHING RETURNING id, email, name', (email, name, hashed)).fetchone()
                if not row:
                    raise _sign_in_first()
            joined = User(*row)
            if not conn.execute('INSERT INTO memberships(tenant, user_id, role) VALUES(%s,%s,%s) '
                                'ON CONFLICT DO NOTHING RETURNING role', (tenant, joined.id, role)).fetchone():
                raise AccountError('already_member', 409, 'You are already a member.')
            _audit(conn, 'member_joined', email, joined.id, tenant, invitation=str(invitation), role=role)
            return joined, None if user else _new_session(conn, joined.id)


# For `easm-admin`, on a connection of the tables' owner

@contextmanager
def _operating(conn):
    with conn.transaction():
        conn.execute('SET LOCAL search_path=easm,public')
        yield


def _no_account():
    return AccountError('not_found', 404, 'There is no account with this email.')


def operator_invite(conn, tenant, email, role='owner'):
    """Like `Accounts.invite`. This is how the first owner of a tenant gets in."""
    email, role = _email(email), _role(role)
    try:
        db.tenant_id(tenant)
    except ValueError as e:
        raise AccountError('not_found', 404, f'There is no such tenant: {e}.') from None
    with _operating(conn):
        if not conn.execute('SELECT 1 FROM tenants WHERE id=%s', (tenant,)).fetchone():
            raise AccountError('not_found', 404, f"There is no tenant '{tenant}'.")
        _lock(conn, f'members:{tenant}')
        return _invite(conn, tenant, email, role, 'operator', None, 'owner')


def operator_reset_password(conn, email):
    """Replace the password, end all sessions and lift the sign-in limit. Returns the temporary password."""
    email, password = _email(email), secrets.token_urlsafe(18)
    hashed = _hash(password)
    with _operating(conn):
        row = conn.execute('UPDATE users SET password_hash=%s WHERE email=%s RETURNING id', (hashed, email)).fetchone()
        if not row:
            raise _no_account()
        conn.execute('DELETE FROM sessions WHERE user_id=%s', row)
        Accounts._forget_attempts(conn, email)
        _audit(conn, 'password_reset', 'operator', user=str(row[0]), email=email)
    return password


def operator_set_disabled(conn, email, disabled):
    """Close or reopen an account. Memberships stay, sessions do not."""
    email = _email(email)
    with _operating(conn):
        row = conn.execute('UPDATE users SET disabled_at=CASE WHEN %s THEN coalesce(disabled_at, now()) END '
                           'WHERE email=%s RETURNING id', (bool(disabled), email)).fetchone()
        if not row:
            raise _no_account()
        conn.execute('DELETE FROM sessions WHERE user_id=%s', row)
        _audit(conn, 'account_disabled' if disabled else 'account_enabled', 'operator', user=str(row[0]), email=email)
