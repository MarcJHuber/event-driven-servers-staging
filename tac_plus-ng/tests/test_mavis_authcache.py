"""MAVIS: "mavis authcache" keeps the password of a back-end answer with PASSWORD_ONESHOT for "mavis cache timeout".

The stub back-end answers AUTH and CHPW with PASSWORD_ONESHOT (a "script
out" of its module), as ldapmavis-mt and the LDAP, PAM and RADIUS
back-ends do. Its journal counts the requests that get to the back-end.
"""

from tactest import DaemonTestCase, Stub, needs_loopback_net
from test_mavis import BACKEND, PERMIT
from test_radius import DICTIONARY, NAS, SECRET

ONESHOT = """
		script out {
			if ($$TACTYPE == AUTH || $$TACTYPE == CHPW) { set $$PASSWORD_ONESHOT = 1 }
		}
"""
INFO_ONESHOT = """
		script out {
			if ($$TACTYPE == INFO) { set $$PASSWORD_ONESHOT = 1 }
		}
"""
CHAL_ONESHOT = """
		script out {
			if ($$TACTYPE == CHAL || $$TACTYPE == AUTH) { set $$PASSWORD_ONESHOT = 1 }
		}
"""


class AuthCache(DaemonTestCase):
    CONFIG = None

    def start(self, top="", dev=None, script=ONESHOT, user=None):
        """The default realm with the stub and top; with dev, also realm "dev" (listener "dev") with these settings."""
        body = "\tmavis cache timeout = 120\n" + top + Stub.module(childs=(1, 1), script=script) + BACKEND + PERMIT
        kw = {}
        if dev is not None:
            body += "\trealm dev {\n" + dev + "\t}\n"
            kw["listen"] = {"dev": "realm = dev"}
        d = self.start_daemon(body, **kw)
        stub = Stub(d)
        stub.set(users={"alice": user or {"password": "apw"}})
        return d, stub

    def assert_pap(self, d, logins, listener=None):
        for password, status in logins:
            with self.subTest(listener=listener, password=password), d.connect(listener=listener) as c:
                self.assertEqual(c.pap("alice", password).status_name, status)

    def assert_cached(self, d, stub, listener=None):
        """Only the first login gets to the back-end; a wrong password fails in the daemon."""
        before = stub.count()
        self.assert_pap(d, [("apw", "PASS"), ("apw", "PASS"), ("wrong", "FAIL")], listener)
        self.assertEqual([e["type"] for e in stub.requests()[before:]], ["AUTH"])

    def assert_not_cached(self, d, stub, listener=None):
        """Each login gets to the back-end."""
        before = stub.count()
        self.assert_pap(d, [("apw", "PASS"), ("apw", "PASS"), ("wrong", "FAIL")], listener)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()[before:]],
                         [("AUTH", "ACK"), ("AUTH", "ACK"), ("AUTH", "NAK")])

    def test_authcache_keeps_the_password(self):
        d, stub = self.start("\tmavis authcache\n")
        self.assert_cached(d, stub)

    def test_authcache_password_change_in_the_back_end(self):
        """The back-end changes the password: the old password logs in from the cache, the new one fails."""
        d, stub = self.start("\tmavis authcache\n")
        self.assert_pap(d, [("apw", "PASS")])
        stub.set(users={"alice": {"password": "new"}})
        self.assert_pap(d, [("apw", "PASS"), ("new", "FAIL")])
        self.assertEqual([e["type"] for e in stub.requests()], ["AUTH"])

    def test_cache_hit_needs_the_same_login_type(self):
        """The daemon keeps the password for the type of the login (PAP or ASCII) that sent it."""
        d, stub = self.start("\tmavis authcache\n")
        for login in ("pap", "pap", "ascii_login", "ascii_login"):
            with self.subTest(login=login), d.connect() as c:
                self.assertEqual(getattr(c, login)("alice", "apw").status_name, "PASS")
        self.assertEqual([e["type"] for e in stub.requests()], ["AUTH", "AUTH"])

    def test_static_user_is_not_cached(self):
        """A static user with "password login = mavis" is not a user from the back-end: each login sends AUTH."""
        d, stub = self.start("\tmavis authcache\n\tuser alice { password login = mavis }\n")
        for _ in range(2):
            with d.connect() as c:
                self.assertEqual(c.ascii_login("alice", "apw").status_name, "PASS")
        self.assertEqual([e["type"] for e in stub.requests()], ["AUTH", "AUTH"])

    def test_default_keeps_no_password(self):
        """The control: without "mavis authcache" each login gets to the back-end."""
        d, stub = self.start()
        self.assert_not_cached(d, stub)

    def test_child_realm_takes_authcache_of_the_parent(self):
        d, stub = self.start("\tmavis authcache\n", dev="")
        self.assert_cached(d, stub, listener="dev")
        self.assertEqual({e["realm"] for e in stub.requests()}, {"dev"})

    def test_child_realm_with_noauthcache(self):
        d, stub = self.start("\tmavis authcache\n", dev="\t\tmavis noauthcache\n")
        self.assert_not_cached(d, stub, listener="dev")
        self.assert_cached(d, stub)

    def test_child_realm_with_authcache(self):
        d, stub = self.start(dev="\t\tmavis authcache\n")
        self.assert_cached(d, stub, listener="dev")
        self.assert_not_cached(d, stub)

    def test_authcache_after_noauthcache(self):
        """The last of the two keywords in a realm decides."""
        d, stub = self.start("\tmavis noauthcache\n\tmavis authcache\n")
        self.assert_cached(d, stub)

    def test_noauthcache_after_authcache(self):
        d, stub = self.start("\tmavis authcache\n\tmavis noauthcache\n")
        self.assert_not_cached(d, stub)

    def test_challenge_response_is_not_cached(self):
        d, stub = self.start("\tmavis authcache\n\tlogin backend = mavis chalresp\n",
                             user={"password": "apw", "challenge": "otp 1"})
        with d.connect() as c:
            self.assertEqual(c.ascii_login("alice", "apw").status_name, "PASS")
        stub.set(users={"alice": {"password": "new", "challenge": "otp 2"}})
        for password, status in (("apw", "FAIL"), ("new", "PASS")):
            with self.subTest(password=password), d.connect() as c:
                s = c.session()
                prompt = s.start(user="alice")
                self.assertEqual(prompt.status_name, "GETPASS")
                self.assertIn("otp 2", prompt.server_msg)
                self.assertEqual(s.cont(password).status_name, status)
        self.assertEqual([e["type"] for e in stub.requests()], ["CHAL", "AUTH"] * 3)

    def test_challenge_without_text_with_oneshot_is_not_cached(self):
        """A CHAL answer with PASSWORD_ONESHOT and without a challenge text: each login of that dialog gets to the back-end."""
        d, stub = self.start("\tmavis authcache\n\tlogin backend = mavis chalresp\n", script=CHAL_ONESHOT)
        with d.connect() as c:
            self.assertEqual(c.ascii_login("alice", "apw").status_name, "PASS")
        stub.set(users={"alice": {"password": "new"}})
        for password, status in (("apw", "FAIL"), ("new", "PASS")):
            with self.subTest(password=password), d.connect() as c:
                self.assertEqual(c.ascii_login("alice", password).status_name, status)
        self.assertEqual([e["type"] for e in stub.requests()].count("AUTH"), 3)

    def test_password_that_must_change_is_not_cached(self):
        d, stub = self.start("\tmavis authcache\n", user={"password": "apw", "mustchange": True})
        for _ in range(2):
            with d.connect() as c:
                s = c.session()
                self.assertEqual(s.start(user="alice").status_name, "GETPASS")
                self.assertEqual(s.cont("apw").status_name, "GETDATA", "no password change dialog")
                s.cont(abort=True)
        self.assertEqual([e["type"] for e in stub.requests()], ["AUTH", "AUTH"])

    def empty_password_after_a_login(self, top):
        """An ASCII login of alice, then an ASCII login with an empty password; the daemon and the second reply."""
        d, _ = self.start(top + "\tlogin backend = mavis chpass\n", user={"password": "apw", "new_password": "new"})
        with d.connect() as c:
            self.assertEqual(c.ascii_login("alice", "apw").status_name, "PASS")
        with d.connect() as c:
            return d, c.ascii_login("alice", "", data=["apw", "new", "new"])

    def test_empty_password_starts_the_change_dialog(self):
        """With "mavis authcache" the cached user has no PASSWORD_ONESHOT: an empty password starts the dialog.

        The CHPW answer has PASSWORD_ONESHOT too: the daemon keeps the new password, the back-end gets no more requests.
        """
        d, r = self.empty_password_after_a_login("\tmavis authcache\n")
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        stub = Stub(d)
        stub.set(users={})
        for password, status in (("new", "PASS"), ("apw", "FAIL")):
            with self.subTest(password=password), d.connect() as c:
                self.assertEqual(c.ascii_login("alice", password).status_name, status)
        self.assertEqual([e["type"] for e in stub.requests()], ["AUTH", "CHPW"])

    def test_empty_password_without_authcache(self):
        """The control: the cached user has PASSWORD_ONESHOT, the empty password goes to the back-end."""
        _, r = self.empty_password_after_a_login("")
        self.assertEqual(r.statuses, ["GETPASS", "FAIL"], r)

    def test_info_answer_keeps_its_oneshot(self):
        """"mavis authcache" does not apply to INFO: the prefetched user keeps PASSWORD_ONESHOT, no change dialog."""
        d, stub = self.start("\tmavis authcache\n\tlogin backend = mavis prefetch chpass\n", script=INFO_ONESHOT,
                             user={"password": "apw", "new_password": "new"})
        with d.connect() as c:
            r = c.ascii_login("alice", "", data=["apw", "new", "new"])
        self.assertEqual(r.statuses, ["GETPASS", "FAIL"], r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("INFO", "ACK"), ("AUTH", "NAK")])


class RefusedAuthAfterACachedHash(DaemonTestCase):
    """After a password hash is in the cache, a login of another type sends AUTH: only an ACK answer permits it.

    The hash of a PAP login also answered an ASCII login (and the reverse) that the back-end answered NOTFOUND.
    """

    CONFIG = None

    def start(self, top="", script="", listen=None):
        body = "\tmavis cache timeout = 120\n" + top + Stub.module(childs=(1, 1), script=script) + BACKEND + PERMIT
        d = self.start_daemon(body, **({"listen": listen} if listen else {}))
        stub = Stub(d)
        stub.set(users={"alice": {"password": "apw"}})
        return d, stub

    def assert_refused_after(self, d, stub, first, second):
        with d.connect() as c:
            self.assertEqual(getattr(c, first)("alice", "apw").status_name, "PASS")
        stub.set(users={}, result={"AUTH": "NOTFOUND"})
        with d.connect() as c:
            self.assertEqual(getattr(c, second)("alice", "apw").status_name, "FAIL")
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK"), ("AUTH", "NOTFOUND")])

    def test_ascii_login_after_pap(self):
        d, stub = self.start()
        self.assert_refused_after(d, stub, "pap", "ascii_login")

    def test_pap_after_ascii_login(self):
        d, stub = self.start()
        self.assert_refused_after(d, stub, "ascii_login", "pap")

    def test_ascii_login_after_pap_with_authcache(self):
        """The same with "mavis authcache" and a back-end that sends PASSWORD_ONESHOT."""
        d, stub = self.start("\tmavis authcache\n", ONESHOT)
        self.assert_refused_after(d, stub, "pap", "ascii_login")

    def test_ascii_login_after_pap_with_a_nak(self):
        """The control: a NAK answer already failed the login."""
        d, stub = self.start()
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "apw").status_name, "PASS")
        stub.set(users={"alice": {"password": "new"}})
        with d.connect() as c:
            self.assertEqual(c.ascii_login("alice", "apw").status_name, "FAIL")

    @needs_loopback_net
    def test_radius_pap_after_tacacs_pap(self):
        """RADIUS PAP checks the login password, so it sends AUTH after a TACACS+ PAP login."""
        d, stub = self.start(f'\tinclude = "{DICTIONARY}"\n\tdevice radius-nas {{ address = {NAS} radius.key = {SECRET} }}\n',
                             listen={"radius": "realm = default protocol = UDP"})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "apw").status_name, "PASS")
        stub.set(users={}, result={"AUTH": "NOTFOUND"})
        with d.radius(SECRET, listener="radius", source=NAS) as client:
            reply = client.access_request("alice", "apw", message_authenticator=True)
        self.assertEqual(reply.code, 3, reply)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK"), ("AUTH", "NOTFOUND")])



class CacheTimeoutBelowEleven(DaemonTestCase):
    """A "mavis cache timeout" below 11 keeps the user for the session only (manual), also in the default realm.

    Before, only a realm with a parent changed such a value to 0. In the default realm a value from 1 to 10 was
    a short cache period, and a negative value stayed. In a child realm a negative value took the value of the parent.
    """

    CONFIG = None

    def logins(self, default, dev=None):
        """The back-end requests of two PAP logins, in the default realm, or in realm "dev" with dev."""
        body = "\tmavis cache timeout = %s\n" % default + Stub.module(childs=(1, 1)) + BACKEND + PERMIT
        kw = {}
        if dev is not None:
            body += "\trealm dev {\n\t\tmavis cache timeout = %s\n\t}\n" % dev
            kw["listen"] = {"dev": "realm = dev"}
        d = self.start_daemon(body, **kw)
        stub = Stub(d)
        stub.set(users={"alice": {"password": "apw"}})
        for _ in range(2):
            with d.connect(listener="dev" if dev is not None else None) as c:
                self.assertEqual(c.pap("alice", "apw").status_name, "PASS")
        return [e["type"] for e in stub.requests()]

    def test_default_realm(self):
        for value, types in (("5", ["AUTH", "AUTH"]), ("-5", ["AUTH", "AUTH"]), ("0", ["AUTH", "AUTH"]), ("11", ["AUTH"])):
            with self.subTest(value=value):
                self.assertEqual(self.logins(value), types)

    def test_child_realm(self):
        for value, types in (("5", ["AUTH", "AUTH"]), ("-5", ["AUTH", "AUTH"]), ("11", ["AUTH"])):
            with self.subTest(value=value):
                self.assertEqual(self.logins("120", value), types)
