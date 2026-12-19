"""RADIUS PAP requests rejected by the MAVIS backend."""

from tactest import DaemonTestCase, Stub, needs_loopback_net, radius
from test_radius import DICTIONARY, NAS, SECRET


class MavisPapRejection(DaemonTestCase):
    CONFIG = Stub.module() + f"""
	include = "{DICTIONARY}"
	user backend = mavis
	login backend = mavis
	ruleset {{ rule {{ script {{ permit }} }} }}
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
	}}
"""

    @needs_loopback_net
    def test_rejects_uncached_backend_user(self):
        stub = Stub(self.daemon)
        stub.set(users={"backend-only": {"password": "correct-password"}})
        reply = self.radius(SECRET, source=NAS, tcp=True).access_request(
            "backend-only", "rejected-sample-password", message_authenticator=True
        )
        self.assertEqual(reply.code_name, "Access-Reject")
        self.assertEqual([entry["result"] for entry in stub.requests("AUTH", "backend-only")], ["NAK"])


class MavisPapUserNameWithNul(DaemonTestCase):
    """MAVIS and the cache use a User-Name up to its first NUL, so the session must use that name too."""

    CONFIG = "\tmavis cache timeout = 120\n" + MavisPapRejection.CONFIG

    @needs_loopback_net
    def test_second_request_uses_the_cached_user(self):
        stub = Stub(self.daemon)
        stub.set(users={"alice": {"password": "apw"}})
        for _ in range(2):
            reply = self.radius(SECRET, source=NAS, tcp=True).access_request("alice\x00x", "apw", message_authenticator=True)
            self.assertEqual(reply.code_name, "Access-Accept")
        self.assertEqual([entry["user"] for entry in stub.requests("AUTH")], ["alice"])


class MavisZeroLengthUserName(DaemonTestCase):
    """RFC 2865 5.1: a User-Name has at least one octet. A zero-length User-Name is as a missing one."""

    CONFIG = MavisPapRejection.CONFIG

    @needs_loopback_net
    def test_zero_length_user_name_gets_the_answer_of_a_missing_one(self):
        stub = Stub(self.daemon)
        stub.set(users={"": {"password": "pw"}})
        c = self.radius(SECRET, source=NAS, tcp=True)
        for name, user in (("missing", ()), ("zero length", ((radius.USER_NAME, b""),))):
            with self.subTest(user_name=name):
                req = radius.Packet(radius.ACCESS_REQUEST)
                req.attributes = [*user, (radius.USER_PASSWORD, radius.encrypt_password("pw", c.secret, req.authenticator))]
                self.assertEqual(c.exchange(req, message_authenticator=True).code_name, "Access-Reject")
        with self.subTest(user_name="zero length, CHAP"):
            self.assertEqual(c.chap_request("", "pw", message_authenticator=True).code_name, "Access-Reject")
        self.assertEqual(stub.requests(), [])
