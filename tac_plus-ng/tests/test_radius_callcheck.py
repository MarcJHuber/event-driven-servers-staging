"""RADIUS: Access-Request with Service-Type = Call-Check (10).

A NAS sends Call-Check for MAC authentication bypass (MAB) and for
caller ID checks. The daemon handles these requests as other PAP
requests: it checks User-Name and User-Password against the user, and it
does not need a Calling-Station-Id.
"""

import struct

from tactest import DaemonTestCase, Stub, needs_loopback_net, radius
from test_radius import DICTIONARY, NAS, SECRET

SERVICE_TYPE = 6
CALL_CHECK = struct.pack("!I", 10)
CALLING_STATION_ID = 31
MAB_USER = "112233445566"

DEVICE = f"""
	include = "{DICTIONARY}"
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
	}}
"""

POLICY = """
	profile radius {
		script {
			if (aaa.protocol == radius) {
				set radius[Reply-Message] = "welcome"
				permit
			}
			if (service == shell) permit
		}
	}
	ruleset {
		rule { script { profile = radius permit } }
	}
"""


def call_check(client, user, password, calling_station_id=None):
    attributes = [(SERVICE_TYPE, CALL_CHECK)]
    if calling_station_id is not None:
        attributes.append((CALLING_STATION_ID, calling_station_id))
    return client.access_request(user, password, attributes=attributes, message_authenticator=True)


@needs_loopback_net
class LocalUsers(DaemonTestCase):
    CONFIG = DEVICE + f"""
	user alice {{
		password login = clear alicepw
		password pap = login
	}}
	user {MAB_USER} {{
		password login = clear {MAB_USER}
		password pap = login
	}}
""" + POLICY

    def radius(self, secret, **kw):
        kw.setdefault("source", NAS)
        kw.setdefault("tcp", True)
        return super().radius(secret, **kw)

    def test_call_check_without_calling_station_id(self):
        """A Call-Check request without a Calling-Station-Id gets the reply of the PAP check.

        The worker must stay alive. The harness checks the worker after the test.
        """
        r = call_check(self.radius(SECRET), "alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])
        r = call_check(self.radius(SECRET), "alice", "wrong")
        self.assertEqual(r.code_name, "Access-Reject", r)

    def test_mab_user_configured_as_user(self):
        """MAB for a MAC that is configured as a user gets Access-Accept.

        The NAS sends User-Name = User-Password = the MAC address, and the
        MAC address in the Cisco format in Calling-Station-Id.
        """
        r = call_check(self.radius(SECRET), MAB_USER, MAB_USER, "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])

    def test_call_check_with_a_telephone_number(self):
        """A Call-Check request with a telephone number in Calling-Station-Id gets the reply of the PAP check."""
        r = call_check(self.radius(SECRET), "alice", "alicepw", "+1 555 0100")
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = call_check(self.radius(SECRET), "alice", "wrong", "+1 555 0100")
        self.assertEqual(r.code_name, "Access-Reject", r)


@needs_loopback_net
class MavisUsers(DaemonTestCase):
    CONFIG = Stub.module() + DEVICE + """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	mavis cache timeout = 60
""" + POLICY

    def radius(self, secret, **kw):
        kw.setdefault("source", NAS)
        kw.setdefault("tcp", True)
        return super().radius(secret, **kw)

    def test_mab_user_in_the_backend(self):
        """MAB for a MAC that the backend knows as a user gets Access-Accept after a backend AUTH request."""
        stub = Stub(self.daemon)
        stub.set(users={MAB_USER: {"password": MAB_USER}})
        r = call_check(self.radius(SECRET), MAB_USER, MAB_USER, "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests(user=MAB_USER)], [("AUTH", "ACK")])

    def test_rejected_call_check_adds_no_cached_user(self):
        """A Call-Check request that the backend rejects adds no user to the cache.

        The backend rejects AUTH and INFO for alice and accepts all other
        requests. A later TACACS+ authorization for alice must ask the
        backend again and fail.
        """
        stub = Stub(self.daemon)
        stub.set(result={"alice:AUTH": "NAK", "alice:INFO": "NOTFOUND", "*": "ACK"})
        r = call_check(self.radius(SECRET), "alice", "alicepw", "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Reject", r)
        before = stub.count(type="INFO", user="alice")
        a = self.connect().author("alice", ["service=shell", "cmd="])
        self.assertEqual(a.status_name, "FAIL", a)
        self.assertEqual(stub.count(type="INFO", user="alice"), before + 1)
