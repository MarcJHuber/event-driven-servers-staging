"""Core files and debugger access of spawnd and the workers (Linux).

The memory of the processes holds passwords and keys. Without "coredump
directory" each process clears its dumpable flag (prctl(PR_SET_DUMPABLE)):
the kernel writes no core file, and other processes of the same user cannot
read its memory through /proc/<pid>/mem or attach a debugger.
"coredump directory" keeps the flag as the kernel set it.

The harness adds "coredump directory" to each daemon (Daemon(coredump=True)):
these tests turn that off.
"""

import os
import unittest

from tactest import LINUX, DaemonTestCase, Stub, detect

POLICY = Stub.module() + """
	user backend = mavis
	pap backend = mavis
	ruleset {
		rule { script { permit } }
	}
"""


def ptrace_scope():
    """The Yama ptrace_scope, 0 without Yama."""
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope") as f:
            return int(f.read())
    except FileNotFoundError:
        return 0


def readable(path):
    """True if this process can open path for reading, False on EACCES or EPERM."""
    try:
        with open(path, "rb"):
            return True
    except PermissionError:
        return False


@unittest.skipUnless(LINUX, "prctl(PR_SET_DUMPABLE) and /proc are Linux only")
@unittest.skipIf(os.geteuid() == 0, "root, also in a user namespace, has CAP_SYS_PTRACE: it reads the memory of the daemon")
class CoreFiles(DaemonTestCase):
    CONFIG = None

    def start(self, top="", spawnd=""):
        # check=False: the socket detector reads /proc/<pid>/fd of the worker
        d = self.start_daemon(POLICY, check=False, coredump=False, top=top, spawnd=spawnd)
        self.addCleanup(lambda: self.assertFalse({p: n for p, n in detect.sanitizer_reports(d.tmp).items() if n}))
        Stub(d).set(users={"alice": {"password": "alicepw"}})
        # the login goes through the MAVIS back-end, which the worker starts after it cleared the flag
        with d.connect(timeout=5.0) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        if d.single_process:
            return {"single process": d.pid}
        workers = list(d.workers())
        self.assertEqual(len(workers), 1, "not one worker")
        return {"spawnd": d.pid, "worker": workers[0]}

    def check(self, processes, dumpable):
        for role, pid in processes.items():
            with self.subTest(process=role):
                # /proc/<pid>/environ: a ptrace "read" access, which Yama does not limit
                self.assertEqual(readable("/proc/%d/environ" % pid), dumpable)
                # the processes descend from this test: Yama ptrace_scope 1 lets it attach
                if ptrace_scope() < 2:
                    self.assertEqual(readable("/proc/%d/mem" % pid), dumpable)

    def test_processes_are_not_dumpable_by_default(self):
        self.check(self.start(), False)

    def test_coredump_directory_keeps_the_processes_dumpable(self):
        cores = os.path.dirname(self.scratch_file("cores", ""))
        self.check(self.start('coredump directory = "%s"\n' % cores), True)

    def test_single_process_is_not_dumpable_by_default(self):
        self.check(self.start(spawnd="\tsingle process = yes\n"), False)
