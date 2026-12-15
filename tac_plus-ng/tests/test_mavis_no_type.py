"""MAVIS modules get a request or an answer without TYPE: they treat it as one of an other type, the worker goes on."""

import os
import socket
import sys
import threading
import unittest

from tactest import DaemonTestCase, prefix

# A plain external backend: it answers ACK with the attributes of the request and TYPE TACPLUS.
BACKEND = r"""
import sys

lines = []
for line in sys.stdin.buffer:
    if line == b"=\n":
        av = dict(line.split(b" ", 1) for line in lines if line)
        av[b"0"], av[b"6"] = b"TACPLUS", b"ACK"
        sys.stdout.buffer.write(b"".join(b"%s %s\n" % kv for kv in av.items()) + b"=0\n")
        sys.stdout.buffer.flush()
        lines = []
    else:
        lines.append(line.rstrip(b"\n"))
"""

POLICY = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {
		rule { script { permit } }
	}
"""

UNSET_TYPE = "\t\tscript in { unset $$TYPE }\n"


def built(module):
    return os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_%s.so" % module))


class WithoutType(DaemonTestCase):
    CONFIG = None

    def login(self, modules, script="", external=True):
        """Start a daemon with the modules above the external module (with the script), log in once, give the status."""
        if external:
            backend = self.scratch_file("backend.py", BACKEND)
            modules += f"""
	mavis module = external {{
{script}		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}"
	}}
"""
        d = self.start_daemon(modules + POLICY)
        with d.connect() as c:
            return c.pap("alice", "pw").status_name

    def module(self, name, body=""):
        return "\tmavis module = %s {\n%s\t}\n" % (name, body)

    # "unset TYPE" in "script out" of the module below takes TYPE from the answer before mavis_recv_out()

    def test_answer_userdb(self):
        self.assertEqual(self.login(self.module("userdb"), UNSET_TYPE.replace(" in ", " out ")), "FAIL")

    def test_answer_cache(self):
        self.assertEqual(self.login(self.module("cache"), UNSET_TYPE.replace(" in ", " out ")), "FAIL")

    # "unset TYPE" in "script in" takes TYPE from the request before mavis_send_in() of the same module; the module
    # gives the request to the backend, and the answer has TYPE again

    def request(self, name, body=""):
        self.assertEqual(self.login(self.module(name, UNSET_TYPE + body)), "PASS")

    def test_request_userdb(self):
        self.request("userdb")

    def test_request_cache(self):
        self.request("cache")

    def test_request_anonftp(self):
        self.request("anonftp", "\t\tuserid = 65534\n\t\tgroupid = 65534\n\t\troot = /\n")

    def test_request_asciiftp(self):
        self.request("asciiftp", '\t\tfile = "%s"\n' % self.scratch_file("passwd", ""))

    def test_request_system(self):
        self.request("system")

    @unittest.skipUnless(built("pam"), "configure builds the PAM module only if it finds PAM")
    def test_request_pam(self):
        self.request("pam")

    def test_request_external(self):
        self.assertEqual(self.login("", UNSET_TYPE), "PASS")

    def test_request_remote(self):
        # a UDP peer in place of mavisd answers as BACKEND does
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.2)
        stop = threading.Event()
        requests = []

        def serve():
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(65536)
                except TimeoutError:
                    continue
                av = dict(line.split(b" ", 1) for line in data.split(b"\n") if b" " in line)
                requests.append(dict(av))
                av[b"0"], av[b"6"] = b"TACPLUS", b"ACK"
                sock.sendto(b"".join(b"%s %s\n" % kv for kv in av.items()), addr)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(sock.close)
        self.addCleanup(thread.join)
        self.addCleanup(stop.set)
        server = "\t\tserver { address = 127.0.0.1 port = %d }\n" % sock.getsockname()[1]
        self.assertEqual(self.login(self.module("remote", UNSET_TYPE + server), external=False), "PASS")
        self.assertTrue(requests)
        self.assertFalse([av for av in requests if b"0" in av])
