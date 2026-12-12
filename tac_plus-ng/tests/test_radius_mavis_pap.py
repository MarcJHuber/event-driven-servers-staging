"""RADIUS PAP requests rejected by the MAVIS backend."""

from tactest import DaemonTestCase, Stub, needs_loopback_net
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
