"""A client packet with an even sequence number for a session that still waits for its reply.

A client sends odd sequence numbers only (RFC 8907 4.1). While a session
waits for a back-end answer or a reverse lookup, the next packet that
matches the stored number has an even number. That packet ends the
session without a reply; other sessions on the connection go on.
"""

import socket
import time
import unittest

from tactest import DaemonTestCase, Stub, features, tacacs

BACKEND = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
"""

PERMIT = """
	ruleset {
		rule { script { permit } }
	}
"""


class EvenPacketWhileBackendQueryPending(DaemonTestCase):
    CONFIG = None

    def setUp(self):
        super().setUp()
        self.d = self.start_daemon("\tmavis cache timeout = 120\n" + Stub.module(childs=(1, 1)) + BACKEND + PERMIT)
        self.stub = Stub(self.d)
        self.stub.set(users={"alice": {"password": "apw"}}, hold=1)

    def wait_for_requests(self, count):
        deadline = time.monotonic() + 5
        while self.stub.count() < count and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.stub.count(), count, self.stub.requests())

    def assertSessionEnded(self, c):
        """No reply, also not after the held answer; another session on the connection goes on."""
        self.assertTrue(c.silent(1.0), "a reply to the even packet")
        self.stub.release(1)
        self.assertTrue(c.silent(1.0), "a reply after the back-end answer")
        self.assertEqual(c.pap("alice", "apw").status_name, "PASS")

    def test_authen_continue(self):
        """The CONTINUE with the right password waits for AUTH; the next CONTINUE (4) gave FAIL with number 5."""
        c = self.d.connect(single_connect=True)
        self.addCleanup(c.close)
        s = c.session()
        self.assertEqual(s.start(user="alice").status_name, "GETPASS")
        s.send(tacacs.Packet.authen_continue("apw"))
        self.wait_for_requests(1)
        c.send(tacacs.Packet.authen_continue("other", seq_no=4, session_id=s.session_id))
        self.assertSessionEnded(c)
        with self.d.connect() as other:
            self.assertEqual(other.ascii_login("alice", "other").status_name, "FAIL")

    def test_author_request(self):
        """The request waits for INFO; a second request (2) got FAIL with number 3 at once."""
        c = self.d.connect(single_connect=True)
        self.addCleanup(c.close)
        sid = tacacs.new_session_id()
        c.send(tacacs.Packet.author_request("alice", ["service=shell", "cmd="], session_id=sid))
        self.wait_for_requests(1)
        c.send(tacacs.Packet.author_request("alice", ["service=shell", "cmd=show"], seq_no=2, session_id=sid))
        self.assertSessionEnded(c)


@unittest.skipUnless("ares" in features(), "the reverse lookup needs a build with c-ares")
class EvenPacketWhileReverseLookupPending(DaemonTestCase):
    CONFIG = None

    def test_acct_request(self):
        """The request waits for the reverse lookup; at the timeout do_acct() logged the data of the discarded second packet."""
        dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)     # never answers
        dns.bind(("127.0.0.1", 0))
        self.addCleanup(dns.close)
        d = self.start_daemon("""
	dns servers = "127.0.0.1:%d"
	dns reverse-lookup = yes
	dns timeout = 1
""" % dns.getsockname()[1] + PERMIT)
        c = d.connect(single_connect=True)
        self.addCleanup(c.close)
        sid = tacacs.new_session_id()
        for seq_no in (1, 2):
            c.send(tacacs.Packet.acct_request("alice", ["service=shell", "task_id=%d" % seq_no], rem_addr="192.0.2.7",
                                              seq_no=seq_no, session_id=sid))
        self.assertTrue(c.silent(2.5), "a reply after the lookup timeout")
        self.assertEqual(c.acct("alice", ["service=shell", "task_id=3"]).status_name, "SUCCESS")
