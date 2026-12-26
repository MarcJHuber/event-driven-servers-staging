"""A MAVIS request that the module cannot send gets no answer: the daemon goes on without one.

mavis_send() gives MAVIS_IGNORE when the module does not send the request:
a "remote" module without a server, or a sendto() that fails (a broadcast
address without SO_BROADCAST). mavis_lookup(), mavis_ctx_lookup() and
mavis_dacl_lookup() then waited for an answer that never came: the login
got no reply and no log line, the connection from a device with
"mavis backend = yes" got no reply either. Now a login goes on as for a
module that passes the request on, but a user lookup that is not sent
does not count as "user not found" ("permit if-authenticated", the enable
password of the device). The connection of the device is refused.
"""

import ssl

from tactest import Closed, DaemonTestCase, needs_loopback_net
from test_radius import DACLS, DICTIONARY, NAS, POLICY, SECRET, DaclName
from test_tls import TLS_REALM, TlsTestCase

# the two causes, as "mavis module" blocks
NO_SERVER = """
	mavis module = remote {
		timeout = 1
		tries = 1
	}
"""
# a request that is sent after all gets no answer before the client gives up (5 s)
SENDTO_FAILS = """
	mavis module = remote {
		server { address = 255.255.255.255 port = 9 }
		timeout = 30
		tries = 1
	}
"""
HOST_DEVICE = "127.0.0.7"
# devices that decide for a user that the backend does not know
AUTHZ_DEVICE = "127.0.0.71"
AUTHZ_FALLBACK_DEVICE = "127.0.0.72"
ENABLE_DEVICE = "127.0.0.73"


def config(module):
    """The policy around a "mavis module" block."""
    return module + f"""
	include = "{DICTIONARY}"
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
	}}
	device host-lookup {{
		address = {HOST_DEVICE}
		key = tactest
		mavis backend = yes
	}}
	device authz {{
		address = {AUTHZ_DEVICE}
		key = tactest
		permit if-authenticated = yes
	}}
	device authz-fallback {{
		address = {AUTHZ_FALLBACK_DEVICE}
		key = tactest
		permit if-authenticated = yes
		authentication fallback = permit
	}}
	device enable {{
		address = {ENABLE_DEVICE}
		key = tactest
		enable 15 = clear devicepw
	}}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	user alice {{
		password login = clear alicepw
		password pap = login
		mfa = yes
	}}
	user carol {{
		password login = clear carolpw
		password pap = login
	}}
	log result {{
		destination = "$tmp/result.log"
		authentication format = "$${{user}} $${{result}}"
		authorization format = "$${{user}} $${{result}}"
		radius.access format = "$${{user}} $${{result}}"
	}}
	log connection {{
		destination = "$tmp/connection.log"
		connection format = "$${{msgid}} $${{hint}}"
	}}
	connection log = connection
	authentication log = result
	authorization log = result
	radius.access log = result
	# a placeholder user name of enable requests, like the names of the default enable user acl
	acl placeholder {{ if (user =~ ^demo$$) permit deny }}
	enable user acl = placeholder
	ruleset {{ rule {{ script {{ permit }} }} }}
"""


@needs_loopback_net
class EnableUserAclLabel(DaemonTestCase):
    """do_enable() evaluates "enable user acl" before the device script only: a label of the script stays."""

    CONFIG = f"""
	device enable {{
		address = {ENABLE_DEVICE}
		key = tactest
		enable 15 = clear devicepw
		script {{ label = restricted }}
	}}
	acl placeholder {{ label = normal if (user =~ ^demo$$) permit deny }}
	enable user acl = placeholder
	ruleset {{ rule {{ script {{ if ("$${{label}}" == restricted) deny permit }} }} }}
"""

    def test_label_of_the_device_script(self):
        r = self.connect(source=ENABLE_DEVICE).enable("devicepw", user="bob")
        self.assertEqual(r.statuses, ["GETPASS", "FAIL"], r)


class UnsentRequests:
    """Logins that need a MAVIS request; DaemonTestCase mixin."""

    UDP = True

    def logged(self, offset, user, result=None):
        """The login has a log line, with the result if one is given."""
        self.daemon.wait_log("result", f"{user} {result}\n" if result else f"{user} ", offset=offset)

    def test_local_user(self):
        """carol has a local password: her login needs no MAVIS request and passes."""
        offset = self.daemon.log_size("result")
        self.assertEqual(self.connect().pap("carol", "carolpw").status_name, "PASS")
        self.logged(offset, "carol", "permit")

    def test_auth(self):
        """bob is a user of the backend: TACACS+ PAP and ASCII login send AUTH."""
        for kind in ("pap", "ascii_login"):
            with self.subTest(kind=kind):
                offset = self.daemon.log_size("result")
                self.assertEqual(getattr(self.connect(), kind)("bob", "bobpw").status_name, "FAIL")
                self.logged(offset, "bob", "deny")

    @needs_loopback_net
    def test_radius_auth(self):
        offset = self.daemon.log_size("result")
        r = self.radius(SECRET, source=NAS).access_request("bob", "bobpw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Reject", r)
        self.logged(offset, "bob", "deny")

    def test_info(self):
        """Authorization for a user of the backend sends INFO."""
        offset = self.daemon.log_size("result")
        self.assertEqual(self.connect().author("bob", ["service=shell", "cmd="]).status_name, "FAIL")
        self.logged(offset, "bob", "deny")

    @needs_loopback_net
    def test_info_permit_if_authenticated(self):
        """"permit if-authenticated" is for a user that the backend does not know, not for a lookup that is not sent."""
        for source in (AUTHZ_DEVICE, AUTHZ_FALLBACK_DEVICE):
            with self.subTest(source=source):
                offset = self.daemon.log_size("result")
                self.assertEqual(self.connect(source=source).author("bob", ["service=shell", "cmd="]).status_name, "FAIL")
                self.logged(offset, "bob", "deny")

    @needs_loopback_net
    def test_enable_with_the_device_password(self):
        """The enable password of the device is for a user that the backend does not know."""
        offset = self.daemon.log_size("result")
        self.assertEqual(self.connect(source=ENABLE_DEVICE).enable("devicepw", user="bob").status_name, "FAIL")
        self.logged(offset, "bob", "deny")

    @needs_loopback_net
    def test_enable_without_a_user_name(self):
        """Without a user name, or with a placeholder name, there is no user to find: the enable password of the device decides."""
        for user in ("", "demo"):
            for password, status in (("devicepw", "PASS"), ("wrong", "FAIL")):
                with self.subTest(user=user, password=password):
                    r = self.connect(source=ENABLE_DEVICE).enable(password, user=user)
                    self.assertEqual(r.statuses, ["GETPASS", status], r)

    @needs_loopback_net
    def test_mfa(self):
        """alice has a local password and MFA: the MFA request gets no answer."""
        for kind in ("pap", "ascii_login", "radius"):
            with self.subTest(kind=kind):
                offset = self.daemon.log_size("result")
                if kind == "radius":
                    r = self.radius(SECRET, source=NAS).access_request("alice", "alicepw", message_authenticator=True)
                    self.assertEqual(r.code_name, "Access-Reject", r)
                else:
                    self.assertEqual(getattr(self.connect(), kind)("alice", "alicepw").status_name, "FAIL")
                # the result of a missing MFA answer: see test_mfa.py
                self.logged(offset, "alice")

    @needs_loopback_net
    def test_host_lookup(self):
        """A device with "mavis backend = yes": a host lookup that is not sent refuses the connection."""
        offset = self.daemon.log_size("connection")
        self.assertRejected(source=HOST_DEVICE)
        self.daemon.wait_log("connection", "CONN-REJECT by MAVIS backend\n", offset=offset)


class NoServer(UnsentRequests, DaemonTestCase):
    CONFIG = config(NO_SERVER)


class SendtoFails(UnsentRequests, DaemonTestCase):
    CONFIG = config(SENDTO_FAILS)


class CachedPassword(DaemonTestCase):
    """A password in the MAVIS cache does not decide a login whose AUTH request is not sent."""

    # the script answers AUTH from NAC address 10.1.1.1 at once; the other requests go to a module without a server
    CONFIG = """
	mavis module = remote {
		script in {
			if ($$TACTYPE == AUTH && $$IPADDR == "10.1.1.1") {
				set $$RESULT = ACK
				return
			}
		}
		timeout = 1
		tries = 1
	}
	mavis cache timeout = 60
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset { rule { script { permit } } }
"""

    def test_ascii_login_after_pap(self):
        # PAP puts the password of bob in the cache; ASCII login still asks the backend
        self.assertEqual(self.connect().pap("bob", "bobpw", rem_addr="10.1.1.1").status_name, "PASS")
        # the cache answers PAP from another address: the module without a server is not asked
        self.assertEqual(self.connect().pap("bob", "bobpw").status_name, "PASS")
        self.assertEqual(self.connect().ascii_login("bob", "bobpw").status_name, "FAIL")


@needs_loopback_net
class DaclNameUnsent(DaclName, DaemonTestCase):
    """The dACL request cannot go to the backend: the static dACL is used, as without a MAVIS module."""

    CONFIG = NO_SERVER + POLICY + DACLS + "\tuser backend = mavis\n"


@needs_loopback_net
class HostLookupAfterAPermit(TlsTestCase):
    """A TLS connection has a second host lookup, with the client certificate: a permit of the first does not apply."""

    LISTEN = {"tls": "tls = yes"}
    # the script answers the address lookup (no certificate yet) at once; from PERMITTED also the second lookup
    BODY = TLS_REALM + """
	mavis module = remote {
		script in {
			if ($$TACTYPE == HOST && (undef($$CERTSUBJ) || $$USER == "127.0.0.75")) {
				set $$RESULT = ACK
				return
			}
		}
		timeout = 1
		tries = 1
	}
	device unsent {
		address = 127.0.0.74
		address = 127.0.0.75
		key = tactest
		mavis backend = yes
	}
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid} $${hint}"
	}
	connection log = connection
	user alice {
		password pap = clear alicepw
	}
	ruleset { rule { script { permit } } }
"""
    PERMITTED, UNSENT = "127.0.0.75", "127.0.0.74"

    def test_second_lookup_not_sent(self):
        self.assertEqual(self.connect_tls(client="nobody", source=self.PERMITTED).pap("alice", "alicepw").status_name,
                         "PASS")
        offset = self.daemon.log_size("connection")
        # the handshake ends, so the address lookup permitted; the daemon refuses after the second lookup
        c = self.connect_tls(client="nobody", source=self.UNSENT)
        with self.assertRaises((Closed, ssl.SSLError, ConnectionError)):
            c.pap("alice", "alicepw")
        self.daemon.wait_log("connection", "CONN-REJECT by MAVIS backend\n", offset=offset)
