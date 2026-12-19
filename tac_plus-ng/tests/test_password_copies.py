"""After the end of a session, the worker keeps no copy of the password in its memory.

The tests read the memory of the worker through /proc/<pid>/mem. The worker
is a child of the daemon that the test starts, so the read works also with
Yama ptrace_scope 1. The password is long: the allocator writes its free list
pointers over the start of a freed block, so the tests look for the end of
the password.
"""

import re
import time
import unittest

from tactest import LINUX, DaemonTestCase, needs_loopback_net
from test_radius import DICTIONARY, SECRET

PASSWORD = "Qx7mZp2Kd9LwR4tVy8NcB3hJ5gFe1sAa"
# the password above, crypt(3) SHA-512: the configuration holds no copy of it
PASSWORD_CRYPT = "$$6$$tactestsalt$$QlYgLtuidkP12O.p29VeMPevmUZk495Q.I0fbjR4xnrd01n7OqmK6ZKic9L2h0bBlQLdgs.fLd8GNV9KSnmha0"
NEW_PASSWORD = "Dq7Qzy6jjKnNX0CPg4dDUPfLtOYwVm3o"
WRONG_PASSWORD = "Wz3Hq8Lk2Np6Rt9Vx4Bc7Df1Gh5Jm0Ks"
NAS = "127.0.0.6"
SCAN_TIMEOUT = 5.0


def copies(pid, *passwords):
    """[(password, address)] for each copy of the last 16 bytes of a password in the writable memory of pid."""
    needles = {p[-16:].encode(): p for p in passwords}
    pattern = re.compile(b"|".join(re.escape(n) for n in needles))
    found = []
    with open("/proc/%d/maps" % pid) as f:
        maps = f.read().splitlines()
    with open("/proc/%d/mem" % pid, "rb", 0) as mem:
        for line in maps:
            fields = line.split(None, 5)
            path = fields[5] if len(fields) > 5 else ""
            start, end = (int(x, 16) for x in fields[0].split("-"))
            # the heap, the stacks and anonymous memory; not the files, and not the large reserved areas of ASan
            if not fields[1].startswith("rw") or path not in ("", "[heap]", "[stack]") or end - start > 1 << 28:
                continue
            mem.seek(start)
            data = mem.read(end - start)
            # a scan with a gap would find nothing there
            assert len(data) == end - start, line
            found += [(needles[m.group()], hex(start + m.start())) for m in pattern.finditer(data)]
    return found


@unittest.skipUnless(LINUX, "the memory of the worker from /proc")
class PasswordCopiesCase(DaemonTestCase):
    """Login helpers; a subclass has the configuration and the tests."""

    def assert_no_copies(self, d=None, passwords=(PASSWORD, NEW_PASSWORD, WRONG_PASSWORD)):
        """The worker erases each password when the session ends; the end of the session follows the close."""
        (pid,) = (d or self.daemon).workers()
        deadline = time.monotonic() + SCAN_TIMEOUT
        while (found := copies(pid, *passwords)) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(found, [])


class LocalUser(PasswordCopiesCase):
    CONFIG = """
	include = "%s"
	device nas {
		address = %s
		radius.key = %s
	}
	user alice {
		password login = crypt %s
		password pap = login
	}
	password max-attempts = 2
	ruleset { rule { script { permit } } }
""" % (DICTIONARY, NAS, SECRET, PASSWORD_CRYPT)
    UDP = True

    def test_pap(self):
        """The password is in the START packet."""
        with self.connect() as c:
            self.assertEqual(c.pap("alice", PASSWORD).status_name, "PASS")
        with self.connect() as c:
            self.assertEqual(c.pap("alice", WRONG_PASSWORD).status_name, "FAIL")
        self.assert_no_copies()

    def test_ascii_login(self):
        """The password is in a CONTINUE packet; the first password is wrong."""
        with self.connect() as c:
            r = c.ascii_login("alice", [WRONG_PASSWORD, PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assert_no_copies()

    @needs_loopback_net
    def test_radius_pap(self):
        """RADIUS PAP over UDP and TCP: User-Password."""
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                c = self.radius(SECRET, tcp=tcp, source=NAS)
                r = c.access_request("alice", PASSWORD, message_authenticator=True)
                c.close()
                self.assertEqual(r.code_name, "Access-Accept", r)
        self.assert_no_copies()


if __name__ == "__main__":
    unittest.main()
