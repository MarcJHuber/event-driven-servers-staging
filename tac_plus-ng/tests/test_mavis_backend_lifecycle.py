"""The children of the external and external-mt MAVIS modules: their end, their stderr and their requests.

Each back-end is a real Python program that the worker starts. It writes its pid to <dir>/pid.<pid> when it starts.
"""

import os
import re
import sys
import time
import unittest

from tactest import LINUX, DaemonTestCase, Syslog, needs_syslog, syslog_outside
from test_mavis import BACKEND, PERMIT
from test_mavis_backend_fds import HAS_MT

# the start of each back-end: writes its pid to <argv[1]>/pid.<pid>; nth: the number of this child (1, 2, ...)
START = r"""
import os, struct, sys, time
d = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else ""
pid = os.getpid()
with open(os.path.join(d, "new.%d" % pid), "w") as f:
    f.write(str(pid))
os.rename(os.path.join(d, "new.%d" % pid), os.path.join(d, "pid.%d" % pid))
nth = len([n for n in os.listdir(d) if n.startswith("pid.")])

def wait_for(name, timeout=30):
    deadline = time.monotonic() + timeout
    while not os.path.exists(os.path.join(d, name)):
        if time.monotonic() > deadline:
            os._exit(1)
        time.sleep(0.01)

def children():
    return len([n for n in os.listdir(d) if n.startswith("pid.")])

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

def mt_request():
    magic, length, _ = struct.unpack("!III", exact(12))
    return dict(line.split(b" ", 1) for line in exact(length).split(b"\n") if line)

def plain_request():
    lines = []
    for line in sys.stdin.buffer:
        if line == b"=\n":
            return dict(line.split(b" ", 1) for line in lines if line)
        lines.append(line.rstrip(b"\n"))
    sys.exit(0)

def encode(av):
    return b"".join(b"%s %s\n" % kv for kv in av.items())

def mt_answer(av, result=0):
    body = encode(av)
    os.write(1, struct.pack("!III", 0x4d610001, len(body), result) + body)

def plain_answer(av, result=b"0"):
    os.write(1, encode(av) + b"=" + result + b"\n")
"""

# the first child closes stdout, waits for the next child, writes a stderr line and exits; the next child answers ACK
STDERR_AFTER_STDOUT = START + r"""
request, answer = (mt_request, mt_answer) if mode == "mt" else (plain_request, plain_answer)
if nth == 1:
    os.close(1)
    deadline = time.monotonic() + 30
    while children() < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    os.write(2, b"line after the end of stdout\n")
    os._exit(0)
while True:
    av = request()
    av[b"6"] = b"ACK"
    answer(av)
"""

# external-mt: the first child answers ACK, closes stdout and reads stdin to its end; the next child answers ACK
CLOSES_STDOUT_MT = START + r"""
av = mt_request()
av[b"6"] = b"ACK"
mt_answer(av)
if nth == 1:
    os.close(1)
    while os.read(0, 4096):
        pass
    os._exit(0)
while True:
    av = mt_request()
    av[b"6"] = b"ACK"
    mt_answer(av)
"""

# external-mt: each answer in two writes, the header and then the body after 0.3 s
SPLIT_ANSWER_MT = START + r"""
while True:
    av = mt_request()
    av[b"6"] = b"ACK"
    body = encode(av)
    os.write(1, struct.pack("!III", 0x4d610001, len(body), 0))
    time.sleep(0.3)
    os.write(1, body)
"""


def cpu_ticks(pid):
    """The user and system time of pid in clock ticks."""
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


class Lifecycle(DaemonTestCase):
    CONFIG = None

    def start(self, module, script, mode="", body="", **kw):
        path = self.scratch_file("backend.py", script)
        self.dir = os.path.dirname(path)
        childs = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        # Python needs its path in argv[0] to find its library
        return self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{path}" "{self.dir}" "{mode}"{childs}
	}}
""" + BACKEND + PERMIT + body, **kw)

    def pids(self):
        """The pids of the back-ends, in the order of their start."""
        names = [n for n in os.listdir(self.dir) if n.startswith("pid.")]
        return [int(n[4:]) for n in sorted(names, key=lambda n: os.stat(os.path.join(self.dir, n)).st_mtime_ns)]

    def wait_for_pids(self, n, timeout=10):
        deadline = time.monotonic() + timeout
        while len(self.pids()) < n:
            self.assertLess(time.monotonic(), deadline, "no back-end %d started: %s" % (n, self.pids()))
            time.sleep(0.02)
        return self.pids()

    def wait_for_message(self, log, pattern, timeout=10):
        deadline = time.monotonic() + timeout
        while not any(pattern.search(m) for m in list(log.messages)):
            self.assertLess(time.monotonic(), deadline, [m for m in log.messages if sys.executable.encode() in m])
            time.sleep(0.05)


class StderrAfterTheEndOfStdout(Lifecycle):
    """A child closes stdout and writes a stderr line after the module started the next child; the line goes to the
    log with the pid of the child that wrote it."""

    def check(self, module, mode):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start(module, STDERR_AFTER_STDOUT, mode)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        first = self.pids()[0]
        d.baseline.forget(first)
        self.wait_for_message(log, re.compile(rb": %s: %d: line after the end of stdout\Z" % (re.escape(sys.executable.encode()), first)))

    @needs_syslog
    def test_external(self):
        self.check("external", "plain")

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt")


@unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
class MtStdout(Lifecycle):
    """external-mt reads the answers of its child as they come."""

    @unittest.skipUnless(LINUX, "the test reads the CPU time of the worker from /proc")
    def test_end_of_stdout_with_select(self):
        """The child closes stdout and runs on: the worker starts a new child and does not read the end again and
        again. select(2) gives the end of a pipe as readable, not as a hang-up."""
        d = self.start("external-mt", CLOSES_STDOUT_MT, env={"IO_POLL_MECHANISM": "16"})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        # the next child can run already
        first = self.wait_for_pids(1)[0]
        d.baseline.forget(first)
        (worker,) = d.workers()
        self.wait_for_pids(2)
        before = cpu_ticks(worker)
        time.sleep(1)
        used = cpu_ticks(worker) - before
        self.assertLess(used, os.sysconf("SC_CLK_TCK") // 4, "the worker used %d ticks in 1 s" % used)
        with d.connect(timeout=5) as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")

    def test_answer_in_two_writes(self):
        """The body of an answer comes after its header: the worker waits for it and keeps the child."""
        d = self.start("external-mt", SPLIT_ANSWER_MT)
        for _ in range(2):
            with d.connect(timeout=10) as c:
                self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertEqual(len(self.pids()), 1, self.pids())


if __name__ == "__main__":
    unittest.main()
