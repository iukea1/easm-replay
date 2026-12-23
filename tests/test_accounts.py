"""Accounts, sessions, members and invitations against a real PostgreSQL (see support.py)."""
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from support import database, needs_postgres, new_tenant

try:
    from argon2 import PasswordHasher
except ImportError as e:  # the collector image does without it
    raise unittest.SkipTest(f"needs the web extra: {e}")

from easm import accounts, db
from easm.accounts import AccountError, Member, User, allows

PASSWORD = "correct horse battery"
OTHER = "another long password"
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


class Roles(unittest.TestCase):
    def test_each_role_includes_the_ones_before(self):
        self.assertTrue(allows("owner", "admin"))
        self.assertTrue(allows("viewer", "viewer"))
        self.assertFalse(allows("analyst", "admin"))
        self.assertFalse(allows(None, "viewer"))
        self.assertFalse(allows("root", "viewer"))

    def test_addresses(self):
        self.assertEqual(accounts._address("203.0.113.7"), ("203.0.113.7", "203.0.113.7"))
        self.assertEqual(accounts._address("::ffff:203.0.113.7"), ("203.0.113.7", "203.0.113.7"))
        self.assertEqual(accounts._address("2001:db8::5"), ("2001:db8::5", "2001:db8::/64"))
        self.assertEqual(accounts._address("fe80::1%eth0"), ("fe80::1", "fe80::/64"))
        for bad in (None, "", "testclient", "1.2.3.4, 5.6.7.8", "\0", 7.5):
            self.assertEqual(accounts._address(bad), (None, None))


@needs_postgres
class AccountsCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.enterClassContext(mock.patch.object(accounts, "hasher", CHEAP))
        cls.enterClassContext(mock.patch.object(accounts, "CLEAN_UP", 0))
        cls.admin = cls.enterClassContext(psycopg.connect(database()["admin"], autocommit=True))
        cls.admin.execute("SET search_path=easm,public")
        cls.pool = cls.enterClassContext(db.pool(database()["auth"]))
        cls.accounts = accounts.Accounts(cls.pool)

    def refuses(self, code, status, call, *args, **kwargs):
        with self.assertRaises(AccountError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.code, caught.exception.status), (code, status))
        return str(caught.exception)

    def one(self, query, *values):
        row = self.admin.execute(query, values).fetchone()
        return row[0] if row and len(row) == 1 else row

    def email(self):
        return f"p{uuid.uuid4().hex[:12]}@example.com"

    def join(self, tenant, role="viewer", user=None):
        """A member of the tenant with that role, as `Member`."""
        email = user.email if user else self.email()
        token = accounts.operator_invite(self.admin, tenant, email, role)["token"]
        joined, _ = self.accounts.accept(token, user=user, name="Pat", password=PASSWORD)
        return self.accounts.member(joined, tenant)

    def actions(self, tenant):
        return [a for a, in self.admin.execute("SELECT action FROM audit_log WHERE tenant=%s ORDER BY id", (tenant,))]

    def person_actions(self, email):
        return [a for a, in self.admin.execute(
            "SELECT action FROM audit_log WHERE tenant IS NULL AND (actor=%s OR detail->>'email'=%s) ORDER BY id",
            (email, email))]

    def attempts(self, email):
        return self.one("SELECT count(*) FROM login_attempts WHERE email=%s", email)

    def role(self, member):
        now = self.accounts.member(member.user, member.tenant)
        return now and now.role

    def together(self, *calls):
        """Run the calls at the same moment; returns 'ok' or the error code of each."""
        barrier = threading.Barrier(len(calls))

        def run(call):
            barrier.wait()
            try:
                call()
                return "ok"
            except AccountError as e:
                return e.code

        with ThreadPoolExecutor(len(calls)) as threads:
            return sorted(threads.map(run, calls))


class SigningIn(AccountsCase):
    def setUp(self):
        self.tenant = new_tenant()
        self.user = self.join(self.tenant).user

    def test_login_session_logout(self):
        user, token = self.accounts.login(f"  {self.user.email.upper()} ", PASSWORD, "203.0.113.1")
        self.assertEqual(user, self.user)
        self.assertEqual(self.accounts.session(token), user)
        self.accounts.logout(token)
        self.assertIsNone(self.accounts.session(token))
        self.assertIn("login", self.person_actions(user.email))

    def test_only_digests_are_stored(self):
        _, token = self.accounts.login(self.user.email, PASSWORD)
        dump = "".join(str(self.admin.execute(f"SELECT t::text FROM {t} t").fetchall())
                       for t in ("sessions", "users", "invitations", "audit_log", "login_attempts"))
        self.assertNotIn(token, dump)
        self.assertNotIn(token.encode().hex(), dump)
        self.assertNotIn(PASSWORD, dump)
        self.assertTrue(self.one("SELECT password_hash FROM users WHERE id=%s", self.user.id).startswith("$argon2id$"))

    def test_unknown_disabled_and_wrong_password_look_the_same(self):
        disabled = self.join(self.tenant).user
        accounts.operator_set_disabled(self.admin, disabled.email, True)
        texts = set()
        with mock.patch.object(accounts, "_verify", wraps=accounts._verify) as verify:
            for email, password in ((self.user.email, OTHER), (self.email(), PASSWORD), (disabled.email, PASSWORD)):
                texts.add(self.refuses("bad_credentials", 401, self.accounts.login, email, password))
                self.assertEqual(self.attempts(email), 1)
                self.assertEqual(self.person_actions(email)[-1], "login_refused")
        self.assertEqual(len(texts), 1)
        self.assertEqual(verify.call_count, 3)

    def test_odd_input_is_refused(self):
        for email in ("", "x", "a@b@c", "a\0@example.com", "\ud800@example.com", None, 7, "é@b.cd",
                      "a" * 250 + "@b.cd"):
            self.refuses("bad_credentials", 401, self.accounts.login, email, PASSWORD)
        for password in ("", None, 7, "\0", "\ud800", "x" * 10_000):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, password, "nonsense")
        for token in ("", None, 7, "\0", "\ud800", "x" * 10_000):
            self.assertIsNone(self.accounts.session(token))
            self.accounts.logout(token)
            self.refuses("bad_invitation", 404, self.accounts.accept, token)

    def test_no_connection_is_held_while_hashing(self):
        real, used = accounts._hash, []
        email = self.email()
        token = accounts.operator_invite(self.admin, self.tenant, email)["token"]
        with db.pool(database()["auth"], max_size=1, timeout=2) as single:
            def needs_one(call):
                def wrapped(*args):
                    with single.connection():  # PoolTimeout if the caller still has the only one
                        used.append(call)
                    return call(*args)
                return wrapped

            service = accounts.Accounts(single)
            with mock.patch.multiple(accounts, _hash=needs_one(real), _verify=needs_one(accounts._verify)):
                user, session = service.accept(token, password=PASSWORD)
                service.change_password(user, PASSWORD, OTHER, session)
                service.login(email, OTHER)
        self.assertEqual(len(used), 4)

    def test_ten_failures_block_the_email_until_the_window_passes(self):
        for _ in range(10):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, OTHER)
        with mock.patch.object(accounts, "_verify") as verify:
            self.refuses("too_many_attempts", 429, self.accounts.login, self.user.email, PASSWORD)
            verify.assert_not_called()
        self.assertEqual(self.attempts(self.user.email), 10)  # refusals do not extend the window
        self.admin.execute("UPDATE login_attempts SET at=at - interval '16 minutes' WHERE email=%s", (self.user.email,))
        self.accounts.login(self.user.email, PASSWORD)

    def test_success_clears_the_failures(self):
        for _ in range(9):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, OTHER)
        self.accounts.login(self.user.email, PASSWORD)
        self.assertEqual(self.attempts(self.user.email), 0)

    def test_fifty_failures_block_the_address(self):
        for ip, near, far in (("198.51.100.9", "198.51.100.9", "198.51.100.10"),
                              ("2001:db8:1:1::1", "2001:db8:1:1::2", "2001:db8:1:2::1")):
            self.admin.execute("INSERT INTO login_attempts(email, ip) SELECT 'x' || n || '@example.com', %s::inet "
                               "FROM generate_series(1,50) n", (accounts._address(ip)[1],))
            self.refuses("too_many_attempts", 429, self.accounts.login, self.user.email, PASSWORD, near)
            self.accounts.login(self.user.email, PASSWORD, far)

    def test_simultaneous_guesses_stay_within_the_limit(self):
        for _ in range(5):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, OTHER)
        with ThreadPoolExecutor(1) as background:
            with self.admin.transaction():  # reading stays possible, so without a lock all would count 5 and go on
                self.admin.execute("LOCK TABLE login_attempts IN SHARE MODE")
                results = background.submit(
                    self.together, *[lambda: self.accounts.login(self.user.email, OTHER)] * 25)
                time.sleep(0.3)
            self.assertEqual(results.result(), ["bad_credentials"] * 5 + ["too_many_attempts"] * 20)

    def test_at_most_four_hashes_at_once(self):
        running, most, lock = 0, 0, threading.Lock()

        def slow(password):
            nonlocal running, most
            with lock:
                running += 1
                most = max(most, running)
            time.sleep(0.02)
            with lock:
                running -= 1

        with mock.patch.object(accounts, "hasher", mock.Mock(hash=slow)):
            self.together(*[lambda: accounts._hash(PASSWORD)] * 12)
        self.assertEqual(most, 4)

    def test_old_rows_are_cleaned_up(self):
        _, idle = self.accounts.login(self.user.email, PASSWORD)
        _, fresh = self.accounts.login(self.user.email, PASSWORD)
        self.admin.execute("UPDATE sessions SET last_seen_at=now() - interval '13 hours' WHERE token_hash=%s",
                           (accounts._digest(idle),))
        self.admin.execute("INSERT INTO login_attempts(email, at) VALUES(%s, now() - interval '25 hours')",
                           (self.user.email,))
        with mock.patch.object(accounts, "CLEAN_UP", 1):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, OTHER)
        self.assertEqual(self.attempts(self.user.email), 1)
        self.assertIsNone(self.one("SELECT 1 FROM sessions WHERE token_hash=%s", accounts._digest(idle)))
        self.assertEqual(self.accounts.session(fresh), self.user)

    def test_sessions_expire(self):
        for change in ("last_seen_at=now() - interval '12 hours 1 second'", "expires_at=now()"):
            _, token = self.accounts.login(self.user.email, PASSWORD)
            self.admin.execute(f"UPDATE sessions SET {change} WHERE token_hash=%s", (accounts._digest(token),))
            self.assertIsNone(self.accounts.session(token))
        self.accounts.login(self.user.email, PASSWORD)
        self.assertTrue(self.one("SELECT bool_and(expires_at = created_at + interval '7 days') FROM sessions "
                                 "WHERE user_id=%s AND expires_at > now()", self.user.id))

    def test_use_is_noted_once_a_minute(self):
        _, token = self.accounts.login(self.user.email, PASSWORD)
        digest = accounts._digest(token)
        for age, refreshed in (("30 seconds", False), ("11 hours", True)):
            self.admin.execute("UPDATE sessions SET last_seen_at=now() - %s::interval WHERE token_hash=%s",
                               (age, digest))
            self.assertEqual(self.accounts.session(token), self.user)
            self.assertEqual(self.one("SELECT last_seen_at > now() - interval '10 seconds' FROM sessions "
                                      "WHERE token_hash=%s", digest), refreshed)

    def test_rehash_at_login(self):
        old = PasswordHasher(time_cost=2, memory_cost=8, parallelism=1).hash(PASSWORD)
        self.admin.execute("UPDATE users SET password_hash=%s WHERE id=%s", (old, self.user.id))
        self.accounts.login(self.user.email, PASSWORD)
        stored = self.one("SELECT password_hash FROM users WHERE id=%s", self.user.id)
        self.assertFalse(CHEAP.check_needs_rehash(stored))
        self.accounts.login(self.user.email, PASSWORD)

    def test_password_reset_during_login_wins(self):
        real = accounts._verify

        def verify(stored, password):
            answer = real(stored, password)
            if answer:
                accounts.operator_reset_password(self.admin, self.user.email)
            return answer

        with mock.patch.object(accounts, "_verify", verify):
            self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, PASSWORD)
        self.assertEqual(self.one("SELECT count(*) FROM sessions WHERE user_id=%s", self.user.id), 0)

    def test_change_password(self):
        _, here = self.accounts.login(self.user.email, PASSWORD)
        _, elsewhere = self.accounts.login(self.user.email, PASSWORD)
        change = self.accounts.change_password
        self.refuses("bad_credentials", 403, change, self.user, OTHER, OTHER, here)
        for weak in ("x" * 11, "x" * 257, None, "x" * 12 + "\0", "\ud800" * 12):
            self.refuses("weak_password", 422, change, self.user, PASSWORD, weak, here)
        self.assertEqual(self.accounts.session(elsewhere), self.user)
        change(self.user, PASSWORD, OTHER, here)
        self.assertEqual(self.accounts.session(here), self.user)
        self.assertIsNone(self.accounts.session(elsewhere))
        self.refuses("bad_credentials", 401, self.accounts.login, self.user.email, PASSWORD)
        self.accounts.login(self.user.email, OTHER)
        self.assertIn("password_changed", self.person_actions(self.user.email))

    def test_a_stolen_session_cannot_guess_the_password(self):
        for _ in range(10):
            self.refuses("bad_credentials", 403, self.accounts.change_password, self.user, OTHER, OTHER, None)
        self.refuses("too_many_attempts", 429, self.accounts.change_password, self.user, PASSWORD, OTHER, None)


class Members(AccountsCase):
    def setUp(self):
        self.tenant = new_tenant()
        self.owner, self.admin_, self.viewer = (self.join(self.tenant, r) for r in ("owner", "admin", "viewer"))

    def test_member_and_tenants(self):
        second = new_tenant("another")
        self.join(second, "analyst", self.owner.user)
        self.assertEqual([(t["id"], t["role"]) for t in self.accounts.tenants(self.owner.user)],
                         [(second, "analyst"), (self.tenant, "owner")])
        self.assertIsNone(self.accounts.member(self.viewer.user, second))
        for bad in ("no-such-tenant", "", None, 7, "UPPER", "a\0", "../x", "x" * 64):
            self.assertIsNone(self.accounts.member(self.viewer.user, bad))
        listed = self.accounts.members(self.tenant)
        self.assertEqual({(m["id"], m["role"]) for m in listed},
                         {(m.user.id, m.role) for m in (self.owner, self.admin_, self.viewer)})
        self.assertEqual(set(listed[0]), {"id", "email", "name", "role", "since"})

    def test_who_may_change_whom(self):
        change = self.accounts.set_role
        second = self.join(self.tenant, "admin")
        for actor, target, role in ((self.viewer, self.viewer, "admin"), (self.viewer, self.admin_, "viewer"),
                                    (self.admin_, self.viewer, "owner"), (self.admin_, self.admin_, "owner"),
                                    (self.admin_, self.owner, "viewer")):
            self.refuses("forbidden", 403, change, actor, target.user.id, role)
        self.refuses("bad_role", 422, change, self.owner, self.viewer.user.id, "root")
        for unknown in (uuid.uuid4(), "nonsense", None, "\0"):
            self.refuses("not_found", 404, change, self.owner, unknown, "viewer")
            self.refuses("not_found", 404, self.accounts.remove_member, self.owner, unknown)
        change(self.admin_, str(second.user.id), "analyst")
        self.assertEqual(self.role(second), "analyst")
        change(self.owner, self.viewer.user.id, "owner")
        self.assertEqual(self.role(self.viewer), "owner")
        self.assertEqual(self.actions(self.tenant).count("member_role_changed"), 2)

    def test_other_tenants_are_out_of_reach(self):
        stranger = self.join(new_tenant(), "owner")
        self.refuses("not_found", 404, self.accounts.set_role, stranger, self.viewer.user.id, "admin")
        self.refuses("not_found", 404, self.accounts.remove_member, stranger, self.viewer.user.id)
        forged = Member(stranger.user, self.tenant, "owner")
        self.refuses("forbidden", 403, self.accounts.set_role, forged, self.viewer.user.id, "admin")
        self.refuses("forbidden", 403, self.accounts.remove_member, forged, stranger.user.id)
        self.refuses("forbidden", 403, self.accounts.invite, forged, self.email(), "viewer")

    def test_removing(self):
        remove = self.accounts.remove_member
        self.refuses("forbidden", 403, remove, self.viewer, self.admin_.user.id)
        self.refuses("forbidden", 403, remove, self.admin_, self.owner.user.id)
        remove(self.viewer, self.viewer.user.id)
        self.assertIsNone(self.role(self.viewer))
        remove(self.owner, self.admin_.user.id)
        self.assertIsNone(self.role(self.admin_))
        self.assertEqual(self.actions(self.tenant).count("member_removed"), 2)

    def test_the_role_is_read_again(self):
        self.accounts.set_role(self.owner, self.admin_.user.id, "viewer")
        self.assertEqual(self.admin_.role, "admin")  # stale
        self.refuses("forbidden", 403, self.accounts.set_role, self.admin_, self.viewer.user.id, "analyst")
        self.refuses("forbidden", 403, self.accounts.invite, self.admin_, self.email(), "viewer")
        accounts.operator_set_disabled(self.admin, self.owner.user.email, True)
        self.refuses("forbidden", 403, self.accounts.set_role, self.owner, self.viewer.user.id, "analyst")

    def test_an_owner_must_stay(self):
        me = self.owner.user.id
        self.refuses("last_owner", 409, self.accounts.set_role, self.owner, me, "admin")
        self.refuses("last_owner", 409, self.accounts.remove_member, self.owner, me)
        second = self.join(self.tenant, "owner")
        accounts.operator_set_disabled(self.admin, second.user.email, True)
        self.refuses("last_owner", 409, self.accounts.remove_member, self.owner, me)  # the other cannot sign in
        accounts.operator_set_disabled(self.admin, second.user.email, False)
        self.accounts.remove_member(self.owner, me)
        self.assertEqual(self.role(second), "owner")

    def test_two_owners_leaving_at_once(self):
        for _ in range(5):
            tenant = new_tenant()
            a, b = self.join(tenant, "owner"), self.join(tenant, "owner")
            results = self.together(lambda: self.accounts.remove_member(a, a.user.id),
                                    lambda: self.accounts.set_role(b, b.user.id, "viewer"))
            self.assertEqual(results, ["last_owner", "ok"])
            self.assertEqual([m["role"] for m in self.accounts.members(tenant)].count("owner"), 1)


class Invitations(AccountsCase):
    def setUp(self):
        self.tenant = new_tenant()
        self.owner, self.admin_, self.viewer = (self.join(self.tenant, r) for r in ("owner", "admin", "viewer"))

    def test_invite_and_create_an_account(self):
        email = self.email()
        made = self.accounts.invite(self.admin_, f" {email.upper()}", "analyst")
        self.assertEqual(set(made), {"id", "token", "expires_at"})
        [listed] = self.accounts.invitations(self.tenant)
        self.assertEqual((listed["id"], listed["email"], listed["role"], listed["invited_by"]),
                         (made["id"], email, "analyst", self.admin_.user.email))
        self.assertNotIn("token", listed)
        accept = self.accounts.accept
        self.refuses("weak_password", 422, accept, made["token"], name="Sam", password="short")
        self.refuses("bad_name", 422, accept, made["token"], name="S\0m", password=PASSWORD)
        self.refuses("bad_name", 422, accept, made["token"], name=7, password=PASSWORD)
        user, session = accept(made["token"], name=" Sam ", password=PASSWORD)
        self.assertEqual((user.email, user.name), (email, "Sam"))
        self.assertEqual(self.accounts.session(session), user)
        self.assertEqual(self.accounts.member(user, self.tenant).role, "analyst")
        self.assertEqual(self.accounts.invitations(self.tenant), [])
        self.refuses("bad_invitation", 404, accept, made["token"], name="Eve", password=PASSWORD)
        self.refuses("bad_invitation", 404, accept, made["token"], user=user)
        self.assertEqual(self.actions(self.tenant)[-2:], ["member_invited", "member_joined"])

    def test_an_existing_account_must_be_signed_in(self):
        user = self.join(new_tenant()).user
        token = self.accounts.invite(self.admin_, user.email, "viewer")["token"]
        self.refuses("sign_in_first", 409, self.accounts.accept, token, name="Eve", password=OTHER)
        self.refuses("wrong_account", 403, self.accounts.accept, token, user=self.viewer.user)
        lying = User(self.viewer.user.id, user.email, "")
        self.refuses("wrong_account", 403, self.accounts.accept, token, user=lying)
        self.assertIsNone(self.accounts.member(user, self.tenant))
        self.assertEqual(self.accounts.accept(token, user=user), (user, None))
        self.assertEqual(self.accounts.member(user, self.tenant).role, "viewer")
        self.accounts.login(user.email, PASSWORD)  # the account itself is unchanged

    def test_who_may_invite(self):
        invite = self.accounts.invite
        self.refuses("forbidden", 403, invite, self.viewer, self.email(), "viewer")
        self.refuses("forbidden", 403, invite, self.admin_, self.email(), "owner")
        self.refuses("already_member", 409, invite, self.admin_, self.viewer.user.email.upper(), "admin")
        for bad in ("", "x", "a@b\0", None, "a b@c.de", "a" * 250 + "@b.cd"):
            self.refuses("bad_email", 422, invite, self.admin_, bad, "viewer")
        for bad in ("root", None, ["viewer"]):
            self.refuses("bad_role", 422, invite, self.admin_, self.email(), bad)

    def test_a_new_invitation_replaces_the_old(self):
        email = self.email()
        old = self.accounts.invite(self.admin_, email, "admin")["token"]
        new = self.accounts.invite(self.admin_, email, "viewer")["token"]
        self.assertEqual([i["role"] for i in self.accounts.invitations(self.tenant)], ["viewer"])
        self.refuses("bad_invitation", 404, self.accounts.accept, old, name="", password=PASSWORD)
        self.accounts.accept(new, password=PASSWORD)

    def test_an_admin_cannot_touch_an_owners_invitation(self):
        email = self.email()
        made = self.accounts.invite(self.owner, email, "owner")
        self.refuses("forbidden", 403, self.accounts.invite, self.admin_, email, "viewer")
        self.refuses("forbidden", 403, self.accounts.revoke_invitation, self.admin_, made["id"])
        self.assertEqual([i["id"] for i in self.accounts.invitations(self.tenant)], [made["id"]])

    def test_revoked_and_expired(self):
        made = self.accounts.invite(self.admin_, self.email(), "viewer")
        self.refuses("forbidden", 403, self.accounts.revoke_invitation, self.viewer, made["id"])
        stranger = self.join(new_tenant(), "owner")
        for actor, which in ((stranger, made["id"]), (self.admin_, uuid.uuid4()), (self.admin_, "nonsense")):
            self.refuses("not_found", 404, self.accounts.revoke_invitation, actor, which)
        self.accounts.revoke_invitation(self.admin_, str(made["id"]))
        self.refuses("not_found", 404, self.accounts.revoke_invitation, self.admin_, made["id"])
        self.refuses("bad_invitation", 404, self.accounts.accept, made["token"], password=PASSWORD)
        self.assertEqual(self.actions(self.tenant)[-1], "invitation_revoked")
        made = self.accounts.invite(self.admin_, self.viewer.user.email.replace("@", "+x@"), "viewer")
        self.admin.execute("UPDATE invitations SET expires_at=now() WHERE id=%s", (made["id"],))
        self.refuses("bad_invitation", 404, self.accounts.accept, made["token"], password=PASSWORD)
        self.assertEqual(self.accounts.invitations(self.tenant), [])

    def test_accepting_never_changes_an_existing_role(self):
        digest = accounts._digest("spare")
        self.admin.execute("INSERT INTO invitations(tenant, email, role, token_hash, invited_by, expires_at) "
                           "VALUES(%s,%s,'owner',%s,'x',now() + interval '1 day')",
                           (self.tenant, self.viewer.user.email, digest))
        self.refuses("already_member", 409, self.accounts.accept, "spare", user=self.viewer.user)
        self.assertEqual(self.role(self.viewer), "viewer")

    def test_open_invitations_end_with_the_inviters_role(self):
        mine = self.accounts.invite(self.owner, self.email(), "analyst")["token"]
        for lose in (lambda: self.accounts.set_role(self.owner, self.admin_.user.id, "analyst"),
                     lambda: self.accounts.remove_member(self.owner, self.admin_.user.id)):
            self.accounts.set_role(self.owner, self.admin_.user.id, "admin")
            token = self.accounts.invite(self.admin_, self.email(), "admin")["token"]
            lose()
            with self.assertRaises(accounts.AccountError) as refused:
                self.accounts.accept(token, password=PASSWORD)
            self.assertEqual(refused.exception.code, "bad_invitation")
        self.accounts.accept(mine, password=PASSWORD)  # the owner's still works

    def test_two_people_accepting_at_once(self):
        for _ in range(5):
            token = self.accounts.invite(self.admin_, self.email(), "viewer")["token"]
            results = self.together(*[lambda: self.accounts.accept(token, password=PASSWORD)] * 4)
            self.assertEqual(results.count("ok"), 1)
            self.assertLessEqual(set(results), {"ok", "bad_invitation", "sign_in_first"})
        user = self.join(new_tenant()).user
        token = self.accounts.invite(self.admin_, user.email, "viewer")["token"]
        self.assertEqual(self.together(*[lambda: self.accounts.accept(token, user=user)] * 4),
                         ["bad_invitation"] * 3 + ["ok"])

    def test_one_new_person_accepting_for_two_tenants_at_once(self):
        email, second = self.email(), new_tenant()
        tokens = [accounts.operator_invite(self.admin, t, email)["token"] for t in (self.tenant, second)]
        results = self.together(*[lambda t=t: self.accounts.accept(t, password=PASSWORD) for t in tokens])
        self.assertEqual(results, ["ok", "sign_in_first"])


class Operator(AccountsCase):
    def test_invite(self):
        tenant, email = new_tenant(), self.email()
        self.refuses("not_found", 404, accounts.operator_invite, self.admin, "no-such-tenant", email)
        self.refuses("not_found", 404, accounts.operator_invite, self.admin, "\0", email)
        self.refuses("bad_role", 422, accounts.operator_invite, self.admin, tenant, email, "root")
        token = accounts.operator_invite(self.admin, tenant, email)["token"]
        self.assertEqual(self.accounts.invitations(tenant)[0]["invited_by"], "operator")
        user, _ = self.accounts.accept(token, password=PASSWORD)
        self.assertEqual(self.accounts.member(user, tenant).role, "owner")
        self.refuses("already_member", 409, accounts.operator_invite, self.admin, tenant, email)

    def test_works_without_a_search_path(self):
        import psycopg

        with psycopg.connect(database()["admin"], autocommit=True) as conn:
            accounts.operator_invite(conn, new_tenant(), self.email())
            self.assertNotIn("easm", conn.execute("SHOW search_path").fetchone()[0])

    def test_reset_password(self):
        user = self.join(new_tenant()).user
        _, token = self.accounts.login(user.email, PASSWORD)
        for _ in range(10):
            self.refuses("bad_credentials", 401, self.accounts.login, user.email, OTHER)
        temporary = accounts.operator_reset_password(self.admin, user.email.upper())
        self.assertIsNone(self.accounts.session(token))
        self.refuses("bad_credentials", 401, self.accounts.login, user.email, PASSWORD)
        _, token = self.accounts.login(user.email, temporary)
        self.accounts.change_password(user, temporary, OTHER, token)
        self.assertIn("password_reset", self.person_actions(user.email))
        self.refuses("not_found", 404, accounts.operator_reset_password, self.admin, self.email())

    def test_disable_and_enable(self):
        tenant = new_tenant()
        user = self.join(tenant).user
        _, token = self.accounts.login(user.email, PASSWORD)
        accounts.operator_set_disabled(self.admin, user.email, True)
        self.assertIsNone(self.accounts.session(token))
        self.assertIsNone(self.accounts.member(user, tenant))
        invitation = accounts.operator_invite(self.admin, new_tenant(), user.email)["token"]
        self.refuses("wrong_account", 403, self.accounts.accept, invitation, user=user)
        accounts.operator_set_disabled(self.admin, user.email, False)
        self.assertIsNone(self.accounts.session(token))
        self.accounts.login(user.email, PASSWORD)
        self.assertEqual([a for a in self.person_actions(user.email) if a.startswith("account_")],
                         ["account_disabled", "account_enabled"])
        self.refuses("not_found", 404, accounts.operator_set_disabled, self.admin, self.email(), True)


class Isolation(AccountsCase):
    def test_the_accounts_role_cannot_read_inventory(self):
        import psycopg

        tenant = new_tenant()
        for table in ("assets", "evidence_objects", "observations", "ownership_decisions"):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.scope(self.pool, tenant=tenant) as conn:
                conn.execute(f"SELECT 1 FROM {table}")

    def test_without_a_setting_no_tenant_rows_are_visible(self):
        member = self.join(new_tenant(), "owner")
        self.accounts.invite(member, self.email(), "viewer")
        with db.scope(self.pool) as conn:
            for table in ("memberships", "invitations", "audit_log"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        with db.scope(self.pool, tenant=new_tenant()) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM memberships").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
