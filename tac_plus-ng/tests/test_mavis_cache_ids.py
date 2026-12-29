"""The cache modules tacinfo_cache and tacauth_limit use their directory only with the ids of "userid" and "groupid"."""

import os
import shutil
import subprocess
import time
import unittest

from tactest import LINUX, DaemonTestCase, Syslog, needs_syslog, syslog_outside
from tactest.daemon import prefix, sanitizer_env
from tactest.mavis_stub import Stub
from test_mavis import BACKEND, PERMIT

# the namespace of syslog_outside() maps only the ids 0: a change to this user and group id fails there
UNMAPPED = 54321


class CacheIds(DaemonTestCase):
    CONFIG = None

    def failed_change(self, module, status, *more):
        """alice logs in with her password; status: the answer; more: other log texts that must come; gives the daemon and
        the stub"""
        if syslog_outside(self):
            return None, None
        log = Syslog(self)
        directory = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "cache")
        d = self.start_daemon(f"""
	mavis module = {module} {{ directory = "{directory}" userid = {UNMAPPED} groupid = {UNMAPPED} }}
""" + Stub.module(childs=(1, 1)) + BACKEND + PERMIT)
        stub = Stub(d)
        stub.set(users={"alice": {"password": "alicepw"}})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, status)
        # the reader adds one message at a time: wait for each of them
        texts = [b"Can't set the effective user and group ids to %d:%d" % (UNMAPPED, UNMAPPED), *more]
        deadline = time.monotonic() + 5
        while not all(any(t in m for m in log.messages) for t in texts) and time.monotonic() < deadline:
            time.sleep(0.05)
        for t in texts:
            self.assertTrue(any(t in m for m in log.messages), log.messages)
        self.assertFalse(os.path.exists(directory), "the module made its directory with the ids of root")
        return d, stub

    def author(self, d, stub):
        """an authorization request of alice goes to the back-end (INFO)"""
        before = len(stub.requests())
        with d.connect() as c:
            c.author("alice", ["service=shell", "cmd="])
        self.assertEqual([(e["type"], e["user"]) for e in stub.requests()[before:]], [("INFO", "alice")])

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_tacinfo_cache_failed_change_makes_no_directory(self):
        # a cache only keeps answers: without its directory, the back-end answers each request
        d, stub = self.failed_change("tacinfo_cache", "PASS")
        if stub:
            # the module does not answer the AUTH request itself
            self.assertIn(("AUTH", "alice"), [(e["type"], e["user"]) for e in stub.requests()])
            # no cache file: the second INFO also goes to the back-end
            self.author(d, stub)
            self.author(d, stub)

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_tacauth_limit_failed_change_makes_no_directory(self):
        # without its directory the module cannot count: it does not let a login go to the back-end
        # the module refuses only the AUTH requests that it counts, not every login
        d, stub = self.failed_change("tacauth_limit", "FAIL",
                                     b"tacauth_limit module uses no directory and refuses each AUTH request")
        if stub:
            self.assertEqual(stub.requests(), [])
            # the refusal stays for each AUTH request
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "alicepw").status_name, "FAIL")
            self.assertEqual(stub.requests(), [])
            # an INFO request goes to the next module
            self.author(d, stub)

    def not_a_directory(self, module):
        if syslog_outside(self):
            return
        log = Syslog(self)
        path = self.scratch_file("file", "")
        d = self.start_daemon(f"""
	mavis module = {module} {{ directory = "{path}" }}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "FAIL")
        # the check of the directory runs with the ids of the module user, its message comes after the restore
        text = b"module %s: %s is not a directory" % (module.encode(), path.encode())
        deadline = time.monotonic() + 5
        while not any(text in m for m in log.messages) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(any(text in m for m in log.messages), log.messages)

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_tacinfo_cache_not_a_directory(self):
        self.not_a_directory("tacinfo_cache")

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_tacauth_limit_not_a_directory(self):
        self.not_a_directory("tacauth_limit")

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_directory_path_longer_than_path_max_keeps_the_reason(self):
        """The message of a check keeps the whole path and the text after it, also for a path longer than PATH_MAX."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        base = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "d" * 5000)
        for path, text in ((base, b"can't use directory %s: File name too long"),
                           (base + "/..", b"directory %s ends in ..")):
            with self.subTest(path=path[-8:]):
                d = self.start_daemon(f"""
	mavis module = tacinfo_cache {{ directory = "{path}" }}
""" + BACKEND + PERMIT)
                with d.connect() as c:
                    c.pap("alice", "alicepw")
                line = b"module tacinfo_cache: " + text % path.encode()
                deadline = time.monotonic() + 5
                while not any(m.rstrip(b"\x00\n").endswith(line) for m in log.messages) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(any(m.rstrip(b"\x00\n").endswith(line) for m in log.messages), log.messages[-3:])

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "needs unshare")
    def test_tacauth_limit_in_a_namespace_without_the_ids(self):
        """In a user namespace that maps only the ids of the test (as 1:1), the change to 0:0 fails with EINVAL: the
        module uses its directory with the ids of the test, and does not refuse the login."""
        # not 0:0 in the namespace, also for a test that runs as root
        unshare = ["unshare", "--user", "--map-user=1", "--map-group=1"]
        probe = subprocess.run(unshare + ["true"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=30, check=False)
        if probe.returncode:
            self.skipTest("no such user namespace here: " + probe.stdout.decode("utf-8", "replace").strip())
        directory = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "limit")

        def mavistest(result):
            """mavistest with tacauth_limit and a back-end that answers result; gives the answer"""
            cfg = self.scratch_file("mavistest-%s.cfg" % result, f"""id = test {{
	mavis module = tacauth_limit {{ directory = "{directory}" blacklist count = 1 }}
	mavis module = null {{ script in = {{ set $RESULT = {result} return }} }}
}}
""")
            p = subprocess.run(unshare + [os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
                               env=sanitizer_env(), check=False)
            self.assertEqual(p.returncode, 0, p.stdout)
            # mavistest writes the answer to stderr
            return p.stdout
        self.assertRegex(mavistest("ACK"), rb"\nRESULT +ACK\n")
        self.assertTrue(os.path.isdir(directory), "the module made no directory")
        # the module counts the failed login with the ids of the test: the next login is refused, the back-end ACK is not used
        self.assertRegex(mavistest("NAK"), rb"\nRESULT +NAK\n")
        self.assertRegex(mavistest("ACK"), rb"\nRESULT +NAK\n", "no refusal after a counted failed login")
