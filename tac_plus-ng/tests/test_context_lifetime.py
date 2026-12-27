"""The end of a context.

A RADIUS client sends its requests in one UDP context. "single-connection may-close = yes" ends the context when it
is unused: not while a request of the context waits for MAVIS.
"""

import time
import unittest

from tactest import DaemonTestCase, Stub, needs_loopback_net, radius
from test_radius import DICTIONARY, NAS, SECRET
from test_radius_udp_queue import access_request, replies, udp_client


def wait_for(condition, timeout):
    """True once condition() holds, False after timeout seconds."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def pap_request(identifier, user, password):
    req = radius.Packet(radius.ACCESS_REQUEST, identifier=identifier)
    req.attributes = [(radius.USER_NAME, user.encode()),
                      (radius.USER_PASSWORD, radius.encrypt_password(password, SECRET.encode(), req.authenticator))]
    return req.encode(SECRET.encode(), message_authenticator=True)


@needs_loopback_net
class MayCloseWhileARequestWaitsForMavis(DaemonTestCase):
    """"single-connection may-close = yes" ended the UDP context after the reply to a later request.

    The earlier request still waited for MAVIS. Its session ended without a reply, and the client had to send it
    again.
    """

    CONFIG = None

    def test_request_that_waits_for_mavis_gets_its_reply(self):
        d = self.start_daemon(Stub.module(childs=(1, 1)) + f"""
	include = "{DICTIONARY}"
	user backend = mavis
	login backend = mavis
	ruleset {{ rule {{ script {{ permit }} }} }}
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
		single-connection may-close = yes
	}}
	user alice {{
		password login = clear alicepw
		password pap = login
	}}
""", udp=True)
        stub = Stub(d)
        stub.set(users={"bob": {"password": "bobpw"}}, hold=1)
        s = udp_client(self, d)
        s.send(pap_request(1, "bob", "bobpw"))
        self.assertTrue(wait_for(lambda: stub.count("AUTH", "bob") == 1, 5.0), stub.requests())
        s.send(access_request(2))       # alice, a local user: the reply comes at once
        self.assertEqual(replies(s, 1, 5.0), {2})
        stub.release(1)
        self.assertEqual(replies(s, 1, 5.0), {1}, d.stderr_tail())


if __name__ == "__main__":
    unittest.main()
