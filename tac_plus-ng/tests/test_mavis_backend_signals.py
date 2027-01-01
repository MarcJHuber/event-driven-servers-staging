"""A process that the worker starts (a MAVIS back-end, a pipe log) has no blocked signal and ignores no signal of the
worker.

The worker blocks all signals but SIGSEGV and ignores SIGPIPE; after SIGHUP it also ignores SIGHUP and SIGTERM. exec
keeps the mask and the ignored signals, so the worker sets them back in the child. Then the SIGTERM of the worker ends a
back-end that does not read its stdin.

The programs are Python: a shell such as dash clears its signal mask when it starts. Python ignores SIGPIPE and SIGXFSZ itself.
"""

import os
import signal
import sys
import time
import unittest

from tactest import LINUX, DaemonTestCase
from tactest.daemon import STOP_TIMEOUT, alive, signal_masks
from test_mavis import BACKEND, PERMIT
from test_mavis_backend_fds import HAS_MT

# writes its pid to <argv[1]>/pid.<pid>, then waits and reads nothing
SLEEP_BACKEND = r"""
import os, sys, time

pid = str(os.getpid())
with open(os.path.join(sys.argv[1], "new." + pid), "w") as f:
    f.write(pid)
os.rename(os.path.join(sys.argv[1], "new." + pid), os.path.join(sys.argv[1], "pid." + pid))
time.sleep(600)
"""

# external: writes its pid to <argv[1]>/pid.<pid>, the first child also to <argv[1]>/first, and answers ACK. With
# <argv[2]> "wrong-serial", the first child answers the first request with a wrong serial. After that answer, or at the end of stdin, it waits and reads nothing.
PLAIN_BACKEND = r"""
import os, sys, time

d, mode = sys.argv[1], sys.argv[2]
pid = str(os.getpid())
with open(os.path.join(d, "new." + pid), "w") as f:
    f.write(pid)
os.rename(os.path.join(d, "new." + pid), os.path.join(d, "pid." + pid))
try:
    fd = os.open(os.path.join(d, "first"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.write(fd, pid.encode())
    os.close(fd)
    wrong = mode == "wrong-serial"
except FileExistsError:
    wrong = False
lines = []
for line in sys.stdin.buffer:
    if line != b"=\n":
        lines.append(line.rstrip(b"\n"))
        continue
    av = dict(line.split(b" ", 1) for line in lines if line)
    av[b"6"] = b"ACK"
    if wrong:
        av[b"21"] = b"wrong"
    sys.stdout.buffer.write(b"".join(b"%s %s\n" % kv for kv in av.items()) + b"=0\n")
    sys.stdout.buffer.flush()
    lines = []
    if wrong:
        break
time.sleep(600)
"""

# a pipe log: writes the signal lines of its /proc status to <argv[1]>/masks, then reads its stdin to the end
MASK_LOG = r"""
import os, sys

with open("/proc/self/status") as f:
    masks = "".join(line for line in f if line.startswith(("SigBlk:", "SigIgn:")))
with open(os.path.join(sys.argv[1], "masks.new"), "w") as f:
    f.write(masks)
os.rename(os.path.join(sys.argv[1], "masks.new"), os.path.join(sys.argv[1], "masks"))
while os.read(0, 4096):
    pass
"""

TERM = 1 << (signal.SIGTERM - 1)
# signals that a back-end must not ignore and that Python does not ignore itself: SIGHUP and SIGTERM (the worker
# ignores them after SIGHUP), and SIGCHLD
WORKER_IGNORED = TERM | 1 << (signal.SIGHUP - 1) | 1 << (signal.SIGCHLD - 1)


def running(pid):
    """False when pid is gone or a zombie (Linux). Elsewhere os.kill() also counts a zombie as running: the worker
    reaps it in its periodic callback (default 2 s), and the callers wait longer than that."""
    if LINUX:
        return alive(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


class BackendSignals(DaemonTestCase):
    """The worker sends SIGTERM to a back-end when it drops it; the back-end ends, also when it reads nothing."""

    CONFIG = None

    def start(self, module, script, args="", check=True):
        path = self.scratch_file("backend.py", script)
        self.dir = os.path.dirname(path)
        childs = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        return self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{path}" "{self.dir}"{args}{childs}
	}}
""" + BACKEND + PERMIT, check=check)

    def pids(self):
        return sorted(int(name[4:]) for name in os.listdir(self.dir) if name.startswith("pid."))

    def wait_for_pids(self, n):
        deadline = time.monotonic() + 10
        while len(self.pids()) < n:
            self.assertLess(time.monotonic(), deadline, "no back-end %d started" % n)
            time.sleep(0.02)
        return self.pids()

    def masks(self, pid):
        """SigBlk and the SigIgn bits of WORKER_IGNORED of pid (Linux), to compare with (0, 0)."""
        if not LINUX:
            return 0, 0
        masks = signal_masks(pid)
        return masks["SigBlk"], masks["SigIgn"] & WORKER_IGNORED

    def assert_ends(self, pid):
        deadline = time.monotonic() + 10
        while running(pid):
            self.assertLess(time.monotonic(), deadline, "back-end %d did not end after the SIGTERM" % pid)
            time.sleep(0.05)

    def stop_daemon(self, module):
        """The master gets SIGTERM; the idle worker drops its back-end and exits."""
        d = self.start(module, SLEEP_BACKEND, check=False)
        # spawnd starts the worker, and the worker its module, at the first connection
        with d.connect():
            (pid,) = self.wait_for_pids(1)
        masks = self.masks(pid)
        d.proc.terminate()
        self.assertEqual(d.proc.wait(STOP_TIMEOUT), 0)
        self.assert_ends(pid)
        self.assertEqual(masks, (0, 0))

    def test_external_ends_when_the_daemon_stops(self):
        self.stop_daemon("external")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt_ends_when_the_daemon_stops(self):
        self.stop_daemon("external-mt")

    def test_external_ends_after_an_answer_out_of_sync(self):
        """The worker drops a back-end that answers with a wrong serial."""
        d = self.start("external", PLAIN_BACKEND, ' "wrong-serial"')
        with d.connect() as c:
            c.pap("alice", "pw")
        # the first child wrote its pid before it read the request
        with open(os.path.join(self.dir, "first")) as f:
            first = int(f.read())
        d.baseline.forget(first)
        self.assert_ends(first)

    @unittest.skipUnless(LINUX, "the test reads the ignored signals of the worker from /proc")
    def test_external_ends_when_started_after_sighup(self):
        """After SIGHUP the worker ignores SIGTERM; a back-end that it starts then does not."""
        d = self.start("external", PLAIN_BACKEND, ' "answer"')
        with d.connect() as held:
            self.assertEqual(held.pap("alice", "pw").status_name, "PASS")
            (first,) = self.wait_for_pids(1)
            (worker,) = d.workers()
            os.kill(worker, signal.SIGHUP)
            deadline = time.monotonic() + 10
            while not signal_masks(worker)["SigIgn"] & TERM:
                self.assertLess(time.monotonic(), deadline, "the worker did not take the SIGHUP")
                time.sleep(0.02)
            # the worker retires, and the test ends the first back-end
            d.baseline.forget(worker)
            d.baseline.forget(first)
            os.kill(first, signal.SIGKILL)
            self.assertEqual(held.pap("alice", "pw").status_name, "PASS")
            (second,) = set(self.wait_for_pids(2)) - {first}
            masks = self.masks(second)
        # the worker exits when the last connection ends
        self.assert_ends(second)
        self.assertEqual(masks, (0, 0))

    @unittest.skipUnless(LINUX, "the pipe log reads its signals from /proc")
    def test_pipe_log(self):
        path = self.scratch_file("log.py", MASK_LOG)
        work = os.path.dirname(path)
        d = self.start_daemon(f"""
	log maskpipe {{ destination = "|exec {sys.executable} -I {path} {work}" }}
	connection log = maskpipe
""" + PERMIT)
        d.connect().close()
        deadline = time.monotonic() + 10
        while not os.path.exists(os.path.join(work, "masks")):
            self.assertLess(time.monotonic(), deadline, "the pipe log did not start")
            time.sleep(0.02)
        with open(os.path.join(work, "masks")) as f:
            masks = {name.rstrip(":"): int(mask, 16) for name, mask in (line.split() for line in f)}
        self.assertEqual((masks["SigBlk"], masks["SigIgn"] & WORKER_IGNORED), (0, 0), masks)
