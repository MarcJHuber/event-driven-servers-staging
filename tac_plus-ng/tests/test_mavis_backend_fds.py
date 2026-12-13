"""MAVIS back-end processes get only the pipes of stdin, stdout and stderr from the daemon.

The worker keeps each other fd close-on-exec, also a connection that waits for its PROXY header.
"""

import json
import os
import re
import signal
import socket
import sys
import time
import unittest

from tactest import LINUX, DaemonTestCase, config, features, needs_loopback_net, prefix, tacacs
from test_mavis import BACKEND, PERMIT
from test_tac_plus import TAC_PLUS

# writes its open fds to <argv[2]>/fds.<pid> as {fd: readlink target}, then answers ACK; argv[1]: "mt" or "plain"
FD_BACKEND = r"""
import json, os, struct, sys

fds = {}
for fd in os.listdir("/proc/self/fd"):
    try:
        fds[fd] = os.readlink("/proc/self/fd/" + fd)
    except FileNotFoundError:
        pass  # the fd of the directory that listdir() read
path = os.path.join(sys.argv[2], "fds.%d" % os.getpid())
with open(path + ".new", "w") as f:
    json.dump(fds, f)
os.rename(path + ".new", path)

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

def answer(lines):
    av = dict(line.split(b" ", 1) for line in lines if line)
    av[b"6"] = b"ACK"
    return b"".join(b"%s %s\n" % kv for kv in av.items())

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

HAS_MT = os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_external-mt.so"))


def fds_without_cloexec(pid):
    """{fd: target} of the fds above 2 of pid that do not have close-on-exec."""
    out = {}
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, fd))
            with open("/proc/%d/fdinfo/%s" % (pid, fd)) as f:
                flags = next(int(line.split()[1], 8) for line in f if line.startswith("flags:"))
        except FileNotFoundError:
            continue    # closed in the meantime
        if int(fd) > 2 and not flags & os.O_CLOEXEC:
            out[int(fd)] = target
    return out


def fds_of(pid):
    """{fd: target} of pid."""
    out = {}
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            out[int(fd)] = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except FileNotFoundError:
            pass
    return out


def udp_fds(pid):
    """The fds of pid that are UDP sockets."""
    inodes = set()
    for table in ("udp", "udp6"):
        try:
            with open("/proc/%d/net/%s" % (pid, table)) as f:
                inodes.update(line.split()[9] for line in list(f)[1:])
        except FileNotFoundError:
            pass    # no IPv6 in the kernel
    out = set()
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except FileNotFoundError:
            continue
        if target.startswith("socket:[") and target[8:-1] in inodes:
            out.add(int(fd))
    return out


@unittest.skipUnless(LINUX, "the fds come from /proc")
class BackendFds(DaemonTestCase):
    """The worker's socket to spawnd, the original pipe fds, the log files and sockets and an fd that spawnd inherited
    stay out of a back-end process."""

    CONFIG = None

    def start(self, module, mode, childs="", body="", pass_fds=()):
        self.dir = os.path.dirname(self.scratch_file("backend.py", FD_BACKEND))
        backend = os.path.join(self.dir, "backend.py")
        # spawnd keeps its pid file open, and a worker is a child of spawnd
        return self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "-u" "{backend}" "{mode}" "{self.dir}"{childs}
	}}
""" + self.BACKEND + self.POLICY + body, listen={"proxy": "haproxy = yes"}, pass_fds=pass_fds,
                                 spawnd='\tpidfile = "%s"\n' % os.path.join(self.dir, "spawnd.pid"))

    BACKEND = BACKEND
    # a syslog log with two destinations: the daemon opens a socket for each when it reads the configuration
    POLICY = PERMIT + """
	log syslog2 { destination = 127.0.0.1:9, 127.0.0.1:9 }
"""

    def listings(self):
        """{pid: {fd: target}} of each back-end process that started."""
        out = {}
        for name in os.listdir(self.dir):
            if re.fullmatch(r"fds\.\d+", name):
                with open(os.path.join(self.dir, name)) as f:
                    out[int(name[4:])] = {int(fd): target for fd, target in json.load(f).items()}
        return out

    def login(self, d, conn=None):
        c = conn or d.connect()
        try:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        finally:
            if conn is None:
                c.close()

    def wait_for_log(self, d):
        """The worker writes the log asynchronously: wait until the log file has the record (and so is open)."""
        deadline = time.monotonic() + 10
        while not d.log_size("authentication"):
            self.assertLess(time.monotonic(), deadline, "no record in the authentication log")
            time.sleep(0.05)

    def check(self, module, mode, childs=""):
        # an fd that spawnd got from its parent without close-on-exec: the worker has it too, only exec closes it
        path = os.path.realpath(self.scratch_file("inherited", ""))
        inherited = os.open(path, os.O_WRONLY)
        self.addCleanup(os.close, inherited)
        d = self.start(module, mode, childs, pass_fds=(inherited,))
        (worker,) = d.workers()
        self.assertIn(path, fds_without_cloexec(worker).values(), "the worker did not inherit the fd")
        # the first back-end process starts with the worker, before a log file or a client connection is open
        self.login(d)
        first = self.listings()
        self.assertEqual(len(first), 1, first)
        # a later one starts while the worker has a log file and a client connection open
        with d.connect() as held:
            self.login(d, held)
            self.wait_for_log(d)
            (pid,) = first
            d.baseline.forget(pid)
            # SIGKILL: the worker starts its back-ends with SIGTERM blocked
            os.kill(pid, signal.SIGKILL)
            deadline = time.monotonic() + 30
            while True:
                # a request can still go to the stopped process: only the new listing counts here
                with d.connect() as c:
                    c.pap("alice", "pw")
                listings = self.listings()
                if len(listings) > 1:
                    break
                self.assertLess(time.monotonic(), deadline, "no second back-end process started")
                time.sleep(0.1)
            self.login(d, held)
        for pid, fds in sorted(listings.items()):
            with self.subTest(pid=pid):
                self.assertEqual(sorted(fds), [0, 1, 2], fds)
                self.assertTrue(all(t.startswith("pipe:") for t in fds.values()), fds)
                self.assertEqual(len(set(fds.values())), 3, "0, 1 and 2 are not three pipes: %s" % fds)

    def test_external(self):
        self.check("external", "plain", "\n\t\tchilds min = 1\n\t\tchilds max = 1")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt")

    def test_worker_fds_are_close_on_exec(self):
        """Each fd of the worker above 2 has close-on-exec while the spawnd pid file, a log file and two connections
        are open.

        One connection waits for its PROXY header: the worker has it from spawnd but has not accepted it yet.
        """
        d = self.start("external", "plain", "\n\t\tchilds min = 1\n\t\tchilds max = 1")
        pidfile = os.path.realpath(os.path.join(self.dir, "spawnd.pid"))
        self.assertIn(pidfile, fds_of(d.pid).values(), "spawnd does not keep its pid file open")
        (worker,) = d.workers()
        with d.connect() as held:
            self.login(d, held)
            self.wait_for_log(d)
            before = d.users(worker)
            start = time.monotonic()
            with d.connect(listener="proxy"):
                # the worker counts the connection after scm_recv_msg() set close-on-exec
                while d.users(worker) <= before:
                    self.assertLess(time.monotonic() - start, 1, "the worker did not get the connection")
                    time.sleep(0.01)
                leaked = fds_without_cloexec(worker)
                # the worker waits 2 s for the header, then takes the connection as one without it
                self.assertLess(time.monotonic() - start, 1.8, "the check came too late to see a waiting connection")
        self.assertEqual(leaked, {})


@unittest.skipUnless(TAC_PLUS, "no tac_plus in the installation under test")
class TacPlusBackendFds(BackendFds):
    """tac_plus: the same check, with its own spawnd socket."""

    PROGRAM = "tac_plus"
    TEMPLATE = config.TAC_PLUS
    BACKEND = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	mavis cache timeout = 0
"""
    # the PROXY header only with "accept haproxy", whatever the spawnd listener says
    POLICY = "\taccept haproxy = yes\n"


@needs_loopback_net
@unittest.skipUnless(LINUX, "the fds come from /proc")
@unittest.skipUnless("ares" in features(), "the reverse lookup needs a build with c-ares")
class WorkerDnsSocket(DaemonTestCase):
    """The socket of a reverse lookup that waits for its answer has close-on-exec."""

    CONFIG = None

    def test_dns_socket_is_close_on_exec(self):
        # bound, so no ICMP error ends the query; it never reads
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(silent.close)
        silent.bind(("127.0.0.1", 0))
        d = self.start_daemon(f"""
	dns servers = "127.0.0.1:{silent.getsockname()[1]}"
	device nas {{
		address = 127.0.6.0/24
		key = tactest
		dns reverse-lookup = yes
		dns timeout = 5
	}}
""")
        (worker,) = d.workers()
        self.assertEqual(udp_fds(worker), set())
        start = time.monotonic()
        with d.connect(source="127.0.6.1") as c:
            # the worker looks the device up when the first packet came
            c.send_raw(tacacs.Packet.authen_start(user="alice").encode("tactest"))
            while not udp_fds(worker):
                self.assertLess(time.monotonic() - start, 3, "no DNS socket in the worker")
                time.sleep(0.01)
            leaked = fds_without_cloexec(worker)
            self.assertLess(time.monotonic() - start, 4.5, "the check came after the query timed out")
        self.assertEqual(leaked, {})
