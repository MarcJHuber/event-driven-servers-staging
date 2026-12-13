"""A MAVIS module gets an FTP or TACPLUS request or answer without an attribute of its type.

libmavis checks the request of the application, but a "script in", "script interim" or "script out" can
unset an attribute later, and the next modules get the request or answer without it. userdb, anonftp,
asciiftp and pam gave a NULL USER or PASSWORD to a string function, and the worker stopped. Now each
module checks the request after its "script in": without the attributes of its type, the answer is ERROR
and no module gets the request. userdb also accepts an answer without USER. A request or answer without
TYPE: see test_mavis_no_type.
"""

import os
import re
import subprocess
import unittest

from tactest import DaemonTestCase, Stub
from tactest.daemon import prefix, sanitizer_env

POLICY = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {
		rule { script { permit } }
	}
"""

# userdb handles FTP requests only: the script makes the TACACS+ request one
FTP_WITHOUT_USER = "{\n\t\t\tset $$TYPE = FTP\n\t\t\tunset $$USER\n\t\t}"


USERDB_ALICE = "\t\tuser = alice { password = clear alicepw }\n"


def userdb(script=""):
    return f"\tmavis module = userdb {{\n{script}{USERDB_ALICE}\t}}\n"


class Daemon(DaemonTestCase):
    """tac_plus-ng: the login gets an answer, the crash detectors check the worker after each test.

    tac_plus-ng does not accept an FTP answer as the answer to its request, so the login fails; the
    Mavistest cases check the ERR result. Here the journal of the back-end shows which module got the request.
    """

    CONFIG = None

    def login(self, mavis, status, requests):
        d = self.start_daemon(mavis + POLICY)
        Stub(d).set(users={"alice": {"password": "alicepw"}})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, status)
        self.assertEqual(Stub(d).count(), requests)

    def test_request_after_a_backend_error(self):
        """The configuration of the report: the external module refuses the request, so userdb does not get it.

        Before, the back-end answered without USER, the answer became an error, and "action error =
        continue" gave it to userdb.
        """
        script = f"\t\tscript in {FTP_WITHOUT_USER}\n\t\taction error = continue"
        self.login(Stub.module(childs=(1, 1), script=script) + userdb(), "FAIL", 0)

    def test_request_without_user(self):
        """userdb refuses the request, and the back-end below does not get it."""
        self.login(userdb(f"\t\tscript in {FTP_WITHOUT_USER}\n") + Stub.module(childs=(1, 1)), "FAIL", 0)

    def test_answer_without_user(self):
        """userdb above the back-end reads USER of the answer in mavis_recv_out()."""
        self.login(userdb() + Stub.module(childs=(1, 1), script=f"\t\tscript out {FTP_WITHOUT_USER}"), "FAIL", 1)

    def test_valid_answer(self):
        """The same modules without a script: the back-end answers the login."""
        self.login(userdb() + Stub.module(childs=(1, 1)), "PASS", 1)


class Mavistest(DaemonTestCase):
    """FTP requests (ftpd, mavisd): mavistest gives one request to the modules, without a daemon."""

    CONFIG = None

    def answer(self, modules, kind="FTP"):
        """The answer of the modules to a request of alice; it must be the refusal."""
        cfg = self.scratch_file("mavistest.cfg", f"id = test {{\n{modules}}}\n")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", kind, "alice", "alicepw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        # mavistest prints the answer after "Output"
        self.assertIn("\nOutput ", stderr)
        output = stderr.split("\nOutput ", 1)[1]
        self.assertRegex(output, re.compile(r"^RESULT\s+ERR$", re.M))
        self.assertRegex(output, re.compile(r"^COMMENT\s+invalid request$", re.M))

    @staticmethod
    def module(name, settings="", unset=None):
        script = f"\t\tscript in {{ unset ${unset} }}\n" if unset else ""
        return f"\tmavis module = {name} {{\n{script}{settings}\t}}\n"

    def test_without_user(self):
        users = self.scratch_file("users", "alice:x:1000:1000::/:/bin/sh\n")
        for name, settings in (("userdb", USERDB_ALICE),
                               ("anonftp", "\t\tuserid = 1000\n\t\tgroupid = 1000\n\t\thome = /\n\t\troot = /\n"),
                               ("asciiftp", f"\t\tfile = \"{users}\"\n")):
            with self.subTest(name):
                self.answer(self.module(name, settings, unset="USER"))

    @unittest.skipUnless(os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_pam.so")),
                         "configure builds the PAM module only if it finds PAM")
    def test_pam_without_user(self):
        self.answer(self.module("pam", unset="USER"))

    def test_userdb_without_password(self):
        """userdb gave the NULL password to md5crypt()."""
        self.answer(self.module("userdb", "\t\tuser = alice { password = crypt $1$salt$hash }\n", unset="PASSWORD"))

    def test_tacplus_without_tactype(self):
        self.answer(self.module("userdb", USERDB_ALICE, unset="TACTYPE"), kind="TACPLUS")

    def test_script_of_an_earlier_module(self):
        """log reads no request: userdb below it refuses the request without USER."""
        self.answer(self.module("log", unset="USER") + self.module("userdb", USERDB_ALICE))

    def test_refused_request_keeps_the_error(self):
        """The "action error", mavis_recv_out() and "script out" of the module and the modules below do not apply."""
        settings = "\t\taction error = continue\n\t\tscript out { set $RESULT = ACK }\n"
        self.answer(self.module("cache", settings, unset="PASSWORD") + self.module("null"))
