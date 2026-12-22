"""A backend answer that libmavis refuses (no TYPE, a TACPLUS answer without USER or TACTYPE) is a backend error.

external, external-mt and remote give the answer to mavis_send() of the top module, and mavis_sanitycheck() refused
it there. The session then got no reply. Now the module answers with the request and RESULT ERR, as for a backend
that does not answer: "authentication fallback = permit" denies alice, and the fallback-only user rescue can log in.
"""

import os
import re
import socket
import sys
import threading
import unittest
from unittest import mock

from tactest import LINUX, DaemonTestCase, prefix
from tactest.daemon import sanitizers
from test_mavis import worker_leaks

# Answers ACK with the attributes of the request, without the attributes in argv[2] (comma-separated numbers), and
# adds a line to the file argv[3] for each answer. argv[1]: "mt" for the framing of external-mt, else "plain".
BACKEND = r"""
import os, struct, sys

drop = [a.encode() for a in sys.argv[2].split(",") if a]

def answer(lines):
    av = dict(line.split(b" ", 1) for line in lines if line)
    av[b"6"] = b"ACK"
    for a in drop:
        av.pop(a, None)
    with open(sys.argv[3], "a") as f:
        f.write("answer\n")
    return b"".join(b"%s %s\n" % kv for kv in av.items())

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

if sys.argv[1] == "mt":
    while True:
        magic, length, _ = struct.unpack("!III", exact(12))
        out = answer(exact(length).split(b"\n"))
        out = struct.pack("!III", magic, len(out), 0) + out
        while out:
            out = out[os.write(1, out):]
else:
    lines = []
    for line in sys.stdin.buffer:
        if line == b"=\n":
            sys.stdout.buffer.write(answer(lines) + b"=0\n")
            sys.stdout.buffer.flush()
            lines = []
        else:
            lines.append(line.rstrip(b"\n"))
"""

POLICY = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	authentication fallback = permit
	user rescue {
		fallback-only
		password pap = clear rescuepw
	}
	ruleset {
		rule { script { permit } }
	}
"""

TYPE, USER, TACTYPE = "0", "4", "49"
UNSET_TYPE = "\t\tscript in { unset $$TYPE }\n"
# userdb handles FTP requests only: the script makes the TACACS+ request one
FTP_WITHOUT_USER = "\t\tscript in {\n\t\t\tset $$TYPE = FTP\n\t\t\tunset $$USER\n\t\t}\n\t\taction error = continue\n"
USERDB = "\tmavis module = userdb {\n\t\tuser = alice { password = clear pw }\n\t}\n"


def built(module):
    return os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_%s.so" % module))


class Peer:
    """A UDP peer in place of mavisd: it answers ACK without the attributes in drop, or not at all."""

    def __init__(self, test, drop=(), answer=True):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.requests = []
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    data, addr = self.sock.recvfrom(65536)
                except TimeoutError:
                    continue
                av = dict(line.split(b" ", 1) for line in data.split(b"\n") if b" " in line)
                self.requests.append(dict(av))
                if not answer:
                    continue
                av[b"6"] = b"ACK"
                for a in drop:
                    av.pop(a.encode(), None)
                self.sock.sendto(b"".join(b"%s %s\n" % kv for kv in av.items()), addr)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        test.addCleanup(self.sock.close)
        test.addCleanup(thread.join)
        test.addCleanup(stop.set)

    def module(self, script=""):
        return """
	mavis module = remote {
%s		timeout = 1
		tries = 2
		server { address = 127.0.0.1 port = %d }
	}
""" % (script, self.sock.getsockname()[1])


class RefusedAnswer(DaemonTestCase):
    CONFIG = None

    answers = None

    def external(self, drop, module="external", script=""):
        backend = self.scratch_file("backend.py", BACKEND)
        self.answers = self.scratch_file("answers", "")
        mode = "mt" if module == "external-mt" else "plain"
        return f"""
	mavis module = {module} {{
{script}		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}" "{mode}" "{",".join(drop)}" "{self.answers}"
	}}
"""

    def logins(self, modules, answers=1, **kw):
        """Start a daemon, log in as alice, then as rescue; give both status names."""
        d = self.start_daemon(modules + POLICY, **kw)
        with d.connect() as c:
            alice = c.pap("alice", "pw").status_name
        with d.connect() as c:
            rescue = c.pap("rescue", "rescuepw").status_name
        if self.answers:
            # the backend answered alice: the ERROR comes from its answer, not from a backend that stopped
            with open(self.answers) as f:
                self.assertEqual(f.read().split(), ["answer"] * answers)
        return alice, rescue

    def assertBackendError(self, modules):
        self.assertEqual(self.logins(modules), ("FAIL", "PASS"))

    def test_external_without_type(self):
        self.assertBackendError(self.external([TYPE]))

    def test_external_without_user(self):
        self.assertBackendError(self.external([USER]))

    def test_external_without_tactype(self):
        self.assertBackendError(self.external([TACTYPE]))

    @unittest.skipUnless(built("external-mt"), "configure builds external-mt only if it finds pthread")
    def test_external_mt_without_type(self):
        self.assertBackendError(self.external([TYPE], "external-mt"))

    @unittest.skipUnless(built("external-mt"), "configure builds external-mt only if it finds pthread")
    def test_external_mt_without_user(self):
        self.assertBackendError(self.external([USER], "external-mt"))

    def test_remote_without_type(self):
        peer = Peer(self, [TYPE])
        self.assertBackendError(peer.module())
        self.assertTrue(peer.requests)

    def test_remote_without_tactype(self):
        peer = Peer(self, [TACTYPE])
        self.assertBackendError(peer.module())

    # "script in" took TYPE from the request: the request with RESULT ERR is refused too. The session gets the
    # ERROR answer without TYPE, which is not its answer, and the login fails without the fallback.

    def test_external_request_and_answer_without_type(self):
        self.assertEqual(self.logins(self.external([TYPE], script=UNSET_TYPE)), ("FAIL", "FAIL"))

    def test_remote_timeout_without_type(self):
        peer = Peer(self, answer=False)
        self.assertEqual(self.logins(peer.module(UNSET_TYPE)), ("FAIL", "FAIL"))
        # a plain timeout gives the same statuses: the request must be the one without TYPE
        self.assertTrue(peer.requests)
        self.assertFalse([av for av in peer.requests if TYPE.encode() in av])

    # "action error = continue" does not give a refused request to the modules below. userdb read the NULL USER
    # of the FTP request, and the worker stopped (the crash detectors check it). The module refuses the request
    # after its "script in" (test_mavis_invalid_request.py), so the backend does not get it.

    def test_continue_after_refused_request_external(self):
        modules = self.external([], script=FTP_WITHOUT_USER) + USERDB
        self.assertEqual(self.logins(modules, answers=0), ("FAIL", "FAIL"))

    @unittest.skipUnless(built("external-mt"), "configure builds external-mt only if it finds pthread")
    def test_continue_after_refused_request_external_mt(self):
        modules = self.external([], "external-mt", script=FTP_WITHOUT_USER) + USERDB
        self.assertEqual(self.logins(modules, answers=0), ("FAIL", "FAIL"))

    def test_continue_after_refused_request_remote(self):
        peer = Peer(self)
        self.assertEqual(self.logins(peer.module(FTP_WITHOUT_USER) + USERDB), ("FAIL", "FAIL"))
        self.assertFalse(peer.requests)

    def test_continue_after_invalid_answer(self):
        """The request is valid, only the answer is not: the module below answers it."""
        below = self.scratch_file("below.py", BACKEND)
        below_answers = self.scratch_file("below-answers", "")
        modules = self.external([USER], script="\t\taction error = continue\n") + f"""
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-u" "{below}" "plain" "" "{below_answers}"
	}}
"""
        d = self.start_daemon(modules + POLICY)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        for answers in (self.answers, below_answers):
            with open(answers) as f:
                self.assertEqual(f.read().split(), ["answer"])


@unittest.skipUnless(LINUX and "address" in sanitizers("tac_plus-ng"), "LeakSanitizer needs an AddressSanitizer build on Linux")
class RefusedAnswerFreed(DaemonTestCase):
    """The session did not free the refused answer."""

    CONFIG = None

    def leaked_answers(self, modules):
        # the slow unwinder finds av_new() in the stack through the module
        with mock.patch.dict(os.environ, {"ASAN_OPTIONS": "detect_leaks=1:fast_unwind_on_malloc=0"}):
            d = self.start_daemon(modules + POLICY, check=False)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "FAIL")
        # only the ERROR answer opens the fallback, a timeout does not
        with d.connect() as c:
            self.assertEqual(c.pap("rescue", "rescuepw").status_name, "PASS")
        (worker,) = d.workers().items()
        return [b for b in worker_leaks(self, d, worker) if re.search(r" in av_new ", b)]

    def test_external(self):
        backend = self.scratch_file("backend.py", BACKEND)
        answers = self.scratch_file("answers", "")
        self.assertEqual(self.leaked_answers(f"""
	mavis module = external {{
		childs min = 1
		childs max = 1
		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}" "plain" "{TYPE}" "{answers}"
	}}
"""), [])
        with open(answers) as f:
            self.assertEqual(f.read().split(), ["answer"])

    def test_remote(self):
        peer = Peer(self, [TYPE])
        self.assertEqual(self.leaked_answers(peer.module()), [])
