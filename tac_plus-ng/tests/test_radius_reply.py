"""RADIUS: a reply has all configured attributes, or the request fails."""

import os
import time
import unittest

from tactest import DaemonTestCase, Syslog, features, needs_loopback_net, needs_syslog, radius, syslog_outside
from test_radius import DICTIONARY, NAS, SECRET

CLASS = 25
# the attribute bytes of a reply: 4096 bytes less the header and, in a build with OpenSSL, the Message-Authenticator
ROOM = 4096 - 20 - (18 if "openssl" in features() else 0)
# 16 Class attributes of 252 bytes and a last one that ends at ROOM
FULL = ["a" * 250] * 16 + ["b" * (ROOM - 16 * 252 - 2)]


def profile_sets(values):
    return "".join('\t\t\t\tset radius[Class] = "%s"\n' % v for v in values)


POLICY = """
	include = "%s"
	device radius-nas {
		address = 127.0.0.6
		key = tactest
		radius.key = %s
	}
	profile reply {
		script {
			if (user == full) {
%s				permit
			}
			if (user == overfull) {
%s				permit
			}
			if (user == toolong) {
				set radius[Class] = "%s"
				permit
			}
			if (user == many) {
%s				permit
			}
			if (user == octets) {
				set radius[State] = "abc"
				permit
			}
			permit
		}
	}
	user full { password login = clear pw profile = reply }
	user overfull { password login = clear pw profile = reply }
	user toolong { password login = clear pw profile = reply }
	user many { password login = clear pw profile = reply }
	user octets { password login = clear pw profile = reply }
""" % (DICTIONARY, SECRET, profile_sets(FULL), profile_sets(FULL + ["c"]), "d" * 254,
       profile_sets("c%d" % i for i in range(257)))


@needs_loopback_net
class ReplyAttributes(DaemonTestCase):
    """An Access-Accept has all attributes of the profile, or the request gets an Access-Reject.

    rad_attr_add() dropped an attribute that did not fit the reply, or that was longer than 253 bytes,
    without a log line, and the NAS got an Access-Accept without it.
    """

    CONFIG = POLICY
    UDP = True

    def radius(self, secret, **kw):
        kw.setdefault("source", NAS)
        return super().radius(secret, **kw)

    def test_attributes_that_fit_are_sent(self):
        r = self.radius(SECRET).access_request("full", "pw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(CLASS), [v.encode() for v in FULL])
        self.assertEqual(len(r.raw), 4096)

    def test_257_attributes_are_sent(self):
        r = self.radius(SECRET).access_request("many", "pw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(CLASS), [b"c%d" % i for i in range(257)])

    def test_attribute_past_the_end_rejects(self):
        r = self.radius(SECRET).access_request("overfull", "pw", message_authenticator=True)
        self.assertEqual((r.code_name, r.get(CLASS)), ("Access-Reject", []), r)

    def test_attribute_of_254_bytes_rejects(self):
        r = self.radius(SECRET).access_request("toolong", "pw", message_authenticator=True)
        self.assertEqual((r.code_name, r.get(CLASS)), ("Access-Reject", []), r)

    def test_attribute_of_type_octets_rejects(self):
        """rad_attr_add() cannot encode an "octets" or "vsa" value from a profile, and skipped it."""
        r = self.radius(SECRET).access_request("octets", "pw", message_authenticator=True)
        self.assertEqual((r.code_name, r.get(radius.STATE)), ("Access-Reject", []), r)

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_reject_is_logged(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(self.CONFIG, udp=True)
        for user, text in (("overfull", b"user overfull: RADIUS attribute Class (3 bytes) does not fit the reply"),
                           ("toolong", b"user toolong: RADIUS attribute Class (256 bytes) does not fit the reply"),
                           ("octets", b"user octets: RADIUS attribute State has type octets, which a profile cannot set")):
            r = self.radius(SECRET, daemon=d).access_request(user, "pw", message_authenticator=True)
            self.assertEqual(r.code_name, "Access-Reject", r)
            deadline = time.monotonic() + 5
            while not any(text in m for m in log.messages) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(sum(text in m for m in log.messages), 1, log.messages)
