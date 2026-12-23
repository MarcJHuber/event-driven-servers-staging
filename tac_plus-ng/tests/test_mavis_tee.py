"""The tee module: it writes only to files that it opened, and it opens them with the ids of "userid" and "groupid"."""

import os
import shutil
import subprocess
import tempfile
import time
import unittest

from tactest import LINUX, DaemonTestCase, Syslog, needs_syslog, syslog_outside
from tactest.daemon import prefix, sanitizer_env
from test_mavis import BACKEND, PERMIT, TEE_IDS

# the namespace of syslog_outside() maps only the ids 0: a change to this user and group id fails there
UNMAPPED = 54321


class Tee(DaemonTestCase):
    CONFIG = None

    def start_tee(self):
        path = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "tee.log")
        d = self.start_daemon(f"""
	mavis module = tee {{ path = "{path}" userid = {UNMAPPED} groupid = {UNMAPPED} }}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            # no module after tee answers
            self.assertEqual(c.pap("alice", "alicepw").status_name, "FAIL")
        return path

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_failed_change_opens_no_file(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        path = self.start_tee()
        self.assertFalse(os.path.exists(path), "the module opened the file with the ids of root")
        text = b"Can't set the effective user and group ids to %d:%d" % (UNMAPPED, UNMAPPED)
        deadline = time.monotonic() + 5
        while not any(text in m for m in log.messages) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(any(text in m for m in log.messages), log.messages)

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_failed_open_is_logged(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        path = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "missing", "tee.log")
        d = self.start_daemon(f"""
	mavis module = tee {{ path = "{path}" }}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "FAIL")
        text = b"Warning: tee: open(%s): No such file or directory" % path.encode()
        deadline = time.monotonic() + 5
        while not any(text in m for m in log.messages) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(any(text in m for m in log.messages), log.messages)

    def test_daemon_not_root_keeps_its_ids(self):
        if os.getuid() == 0:
            self.skipTest("the daemon runs as root")
        if LINUX:
            with open("/proc/self/status") as f:
                caps = dict(line.split(":", 1) for line in f if ":" in line)["CapEff"]
            # CAP_SETGID (6) or CAP_SETUID (7): the daemon may change its ids
            if int(caps, 16) & 0xC0:
                self.skipTest("the daemon may change its ids")
        path = self.start_tee()
        st = os.stat(path)
        # a file of the test in the same directory: the same owner, also where the directory gives its group
        ref = os.stat(os.path.join(os.path.dirname(path), "empty"))
        self.assertEqual((st.st_uid, st.st_gid), (ref.st_uid, ref.st_gid))
        with open(path, "rb") as f:
            self.assertIn(b"\n4 alice\n", f.read())

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "needs unshare")
    def test_namespace_without_the_ids_keeps_them(self):
        """In a user namespace that maps only the ids of the test (as 1:1), the change to 0:0 fails with EINVAL: the
        module keeps the ids, as for EPERM."""
        # not 0:0 in the namespace, also for a test that runs as root
        unshare = ["unshare", "--user", "--map-user=1", "--map-group=1"]
        probe = subprocess.run(unshare + ["true"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=30, check=False)
        if probe.returncode:
            self.skipTest("no such user namespace here: " + probe.stdout.decode("utf-8", "replace").strip())
        requests = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "requests.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path in = "{requests}" }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        p = subprocess.run(unshare + [os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                           env=sanitizer_env(), check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.exists(requests), "the module opened no file")
        with open(requests, "rb") as f:
            self.assertIn(b"\n4 alice\n", f.read())

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "needs unshare")
    def test_reserved_group_id_refuses(self):
        """A group with the id (gid_t) -1 in the group file: the module refuses it, also where it keeps the ids for
        EINVAL (glibc setegid() gives EINVAL for this id)."""
        db = self.scratch_file("group", "reserved:x:4294967295:\n")
        requests = os.path.join(os.path.dirname(db), "requests.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path in = "{requests}" groupid = reserved }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        # the outer namespace mounts the group file, the inner one runs mavistest as 1:1
        command = ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c",
                   'mount --bind "$0" /etc/group && exec unshare --user --map-user=1 --map-group=1 "$@"', db,
                   os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"]
        # the same mount and namespaces, with "true" for mavistest
        probe = subprocess.run(command[:8] + ["true"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30,
                               check=False)
        if probe.returncode:
            self.skipTest("no nested user namespace here: " + probe.stdout.decode("utf-8", "replace").strip())
        p = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=60, env=sanitizer_env(), check=False)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertFalse(os.path.exists(requests), "the module opened the file")

    def test_one_path_writes_to_no_other_descriptor(self):
        """With "path in" only, the module has no file for the answers: it writes them nowhere, not to descriptor 0."""
        requests = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "requests.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path in = "{requests}" {TEE_IDS} }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        # descriptor 0 of mavistest: a file that it can write to
        with tempfile.TemporaryFile() as stdin:
            p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                               stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                               env=sanitizer_env(), check=False)
            self.assertEqual(p.returncode, 0, p.stderr)
            stdin.seek(0)
            self.assertEqual(stdin.read(), b"")
        with open(requests, "rb") as f:
            self.assertIn(b"\n4 alice\n", f.read())

    def test_path_out_only(self):
        """With "path out" only, the module writes the answers to that file."""
        answers = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "answers.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path out = "{answers}" {TEE_IDS} }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                           env=sanitizer_env(), check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(answers, "rb") as f:
            self.assertIn(b"\n6 ACK\n", f.read())
