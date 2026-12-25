"""MAVIS back-end processes get only the pipes of stdin, stdout and stderr from the daemon.

The worker keeps each other fd close-on-exec, also a connection that waits for its PROXY header.
"""

import ctypes
import errno
import fcntl
import json
import os
import platform
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest

from tactest import (LINUX, DaemonTestCase, Syslog, config, features, needs_loopback_net, needs_syslog, prefix,
                     syslog_outside, tacacs)
from tactest.daemon import SYSCALL_MACHINE, proc_stat, sanitizer_env, sigstop
from test_mavis import BACKEND, PERMIT
from test_mavistest import MT_BACKEND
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
    # a syslog log with two destinations: the daemon opens a socket for each when it reads the configuration;
    # 127.0.0.2 is a trusted proxy for the listener "proxy"
    POLICY = PERMIT + """
	log syslog2 { destination = 127.0.0.1:9, 127.0.0.1:9 }
	device proxy {
		address = 127.0.0.2
		key = tactest
		haproxy auto-detect = yes
	}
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
            with d.connect(listener="proxy", source="127.0.0.2"):
                # the worker counts the connection after scm_recv_msg() set close-on-exec
                while d.users(worker) <= before:
                    self.assertLess(time.monotonic() - start, 1, "the worker did not get the connection")
                    time.sleep(0.01)
                leaked = fds_without_cloexec(worker)
                # the worker waits 2 s for the header, then takes the connection as one without it
                self.assertLess(time.monotonic() - start, 1.8, "the check came too late to see a waiting connection")
        self.assertEqual(leaked, {})


# AUDIT_ARCH and getdents64 of each machine; close_range is 436 on all of them
SECCOMP_ARCH = {"x86_64": (0xC000003E, 217), "aarch64": (0xC00000B7, 61), "s390x": (0x80000016, 220)}
CLOSE_RANGE = 436


def no_close_range_no_fd_list():
    """preexec_fn: close_range fails with ENOSYS and getdents64 with EPERM, as on Linux before 5.9 without /proc."""
    arch, getdents64 = SECCOMP_ARCH[SYSCALL_MACHINE]
    ret_errno, ret_allow, ret_kill = 0x00050000, 0x7FFF0000, 0x80000000
    ld_abs, jeq, ret = 0x20, 0x15, 0x06
    # a system call of another ABI (a 32-bit daemon) kills the process: it would get both fast paths
    prog = [(ld_abs, 0, 0, 4), (jeq, 0, 6, arch), (ld_abs, 0, 0, 0), (jeq, 2, 0, CLOSE_RANGE), (jeq, 2, 0, getdents64),
            (ret, 0, 0, ret_allow), (ret, 0, 0, ret_errno | errno.ENOSYS), (ret, 0, 0, ret_errno | errno.EPERM),
            (ret, 0, 0, ret_kill)]
    code = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *insn) for insn in prog))
    fprog = struct.pack("HP", len(prog), ctypes.addressof(code))
    libc = ctypes.CDLL(None, use_errno=True)
    # PR_SET_NO_NEW_PRIVS, then PR_SET_SECCOMP with SECCOMP_MODE_FILTER
    if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.c_char_p(fprog), 0, 0):
        raise OSError(ctypes.get_errno(), "prctl")


# writes "open" or "closed" for fd <argv[2]> to <argv[1]>/fd, then reads stdin to its end with stdout open (the worker
# takes the end of stdout as the end of the back-end); no directory read, no child process
FD_CHECK_BACKEND = r"""
if [ -e /proc/self/fd/$2 ]; then state=open; else state=closed; fi
echo $state > "$1/fd"
while read -r line; do :; done
"""


@unittest.skipUnless(LINUX, "the seccomp filter and the fd check need Linux")
class BackendFdAboveSoftLimit(DaemonTestCase):
    """Without close_range and /proc/self/fd, a back-end process does not get an fd above the soft limit.

    With the select mechanism, the soft limit is FD_SETSIZE; the inherited fd comes before that limit.
    """

    CONFIG = None
    HIGH = 1500

    def test_external(self):
        if SYSCALL_MACHINE not in SECCOMP_ARCH:
            self.skipTest("no syscall numbers for %s in a %d-bit Python" % (platform.machine(), ctypes.sizeof(ctypes.c_void_p) * 8))
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < self.HIGH + 100:
            self.skipTest("the hard fd limit %d is below %d" % (hard, self.HIGH + 100))
        if soft < self.HIGH + 100:
            resource.setrlimit(resource.RLIMIT_NOFILE, (self.HIGH + 100, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        opened = os.open(os.path.realpath(self.scratch_file("inherited", "")), os.O_WRONLY)
        # the lowest free fd from HIGH on: an fd of the test runner stays as it is
        fd = fcntl.fcntl(opened, fcntl.F_DUPFD, self.HIGH)
        os.close(opened)
        self.addCleanup(os.close, fd)
        backend = self.scratch_file("backend.sh", FD_CHECK_BACKEND)
        work = os.path.dirname(backend)
        # IO_POLL_MECHANISM=16: select(2)
        d = self.start_daemon(f"""
	mavis module = external {{
		exec = "/bin/sh" "sh" "{backend}" "{work}" "{fd}"
		childs min = 1
		childs max = 1
	}}
""" + BACKEND + PERMIT, pass_fds=(fd,), env={"IO_POLL_MECHANISM": "16"},
                              preexec_fn=no_close_range_no_fd_list)
        # spawnd starts the worker, and the worker its module, at the first connection
        conn = d.connect()
        self.addCleanup(conn.close)
        deadline = time.monotonic() + 10
        state = ""
        # the shell writes the line in one write(2)
        while not state.endswith("\n"):
            self.assertLess(time.monotonic(), deadline, "the back-end did not start")
            time.sleep(0.01)
            try:
                with open(os.path.join(work, "fd")) as f:
                    state = f.read()
            except FileNotFoundError:
                pass
        (worker,) = d.workers()
        self.assertIn(fd, fds_without_cloexec(worker), "the worker did not inherit the fd")
        # the fd is above the soft limit of the worker and below its hard limit
        worker_soft, worker_hard = resource.prlimit(worker, resource.RLIMIT_NOFILE)
        self.assertLessEqual(worker_soft, fd)
        self.assertTrue(worker_hard == resource.RLIM_INFINITY or fd < worker_hard, worker_hard)
        self.assertEqual(state, "closed\n")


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


# the first child: writes its pid to <argv[1]>/pid, waits for <argv[1]>/go, closes stdout, writes a stderr line, exits;
# a later child waits for the end of stdin
STDERR_AT_END_BACKEND = r"""
import os, sys, time
d = sys.argv[1]
if os.path.exists(os.path.join(d, "done")):
    while os.read(0, 4096):
        pass
    sys.exit(0)
with open(os.path.join(d, "pid.new"), "w") as f:
    f.write(str(os.getpid()))
os.rename(os.path.join(d, "pid.new"), os.path.join(d, "pid"))
while not os.path.exists(os.path.join(d, "go")):
    time.sleep(0.01)
open(os.path.join(d, "done"), "w").close()
os.close(1)
os.write(2, b"last line\n")
"""


# external-mt framing; answers ACK when no other child of its parent runs (an exec that failed has ended)
AFTER_SIBLINGS_MT_BACKEND = r"""
import os, time

def wait_for_siblings():
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for name in os.listdir("/proc"):
            if name.isdigit() and int(name) != os.getpid():
                try:
                    # bytes: a process name need not be UTF-8
                    with open("/proc/%s/stat" % name, "rb") as f:
                        state, ppid = f.read().rsplit(b")", 1)[1].split()[:2]
                except OSError:
                    continue
                if int(ppid) == os.getppid() and state != b"Z":
                    break
        else:
            return
        time.sleep(0.01)
""" + MT_BACKEND.replace("exact(12))\n", "exact(12))\n    wait_for_siblings()\n", 1)


# external: the first child writes its pid to <argv[1]>/first, reads a request, closes stdout, waits for <argv[1]>/go,
# writes a stderr line and exits; a later child answers each request NFD
RETIRED_BACKEND = r"""
import os, sys, time
d = sys.argv[1]
first = os.path.join(d, "first")
if not os.path.exists(first):
    with open(first + ".new", "w") as f:
        f.write(str(os.getpid()))
    os.rename(first + ".new", first)
    for line in sys.stdin.buffer:
        if line == b"=\n":
            break
    os.close(1)
    deadline = time.monotonic() + 10
    while not os.path.exists(os.path.join(d, "go")):
        if time.monotonic() > deadline:
            os._exit(1)   # without the line: the module could still read it in its event loop
        time.sleep(0.01)
    os.write(2, b"late line\n")
    os._exit(0)
lines = []
for line in sys.stdin.buffer:
    if line == b"=\n":
        av = dict(line.split(b" ", 1) for line in lines if line)
        av[b"6"] = b"NFD"
        sys.stdout.buffer.write(b"".join(b"%s %s\n" % kv for kv in av.items()) + b"=0\n")
        sys.stdout.buffer.flush()
        lines = []
    else:
        lines.append(line.rstrip(b"\n"))
"""

# external-mt framing; at a request it creates <argv[1]>/go and answers ACK when the first child of RETIRED_BACKEND ended
AFTER_RETIRED_MT_BACKEND = r"""
import os, sys, time

def wait_for_first():
    d = sys.argv[1]
    open(os.path.join(d, "go"), "w").close()
    with open(os.path.join(d, "first")) as f:
        pid = f.read()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with open("/proc/%s/stat" % pid, "rb") as f:
                if f.read().rsplit(b")", 1)[1].split()[0] == b"Z":
                    return
        except OSError:
            return
        time.sleep(0.01)
""" + MT_BACKEND.replace("exact(12))\n", "exact(12))\n    wait_for_first()\n", 1)


class BackendStartLog(DaemonTestCase):
    """The syslog socket of the process that starts a back-end stays usable for the process and for the back-end."""

    CONFIG = None

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_stdin_of_a_back_end_when_syslog_has_fd_0(self):
        # mavistest starts with fd 0 closed, so its syslog socket gets fd 0; the back-end pipe replaces it
        if syslog_outside(self):
            return
        Syslog(self)
        backend = self.scratch_file("backend.py", MT_BACKEND)
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = external-mt {{
		exec = "{sys.executable}" "{sys.executable}" "{backend}"
	}}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           preexec_fn=lambda: os.close(0), check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        self.assertRegex(stderr, re.compile(r"^RESULT\s+ACK$", re.M))

    def exec_error(self, module):
        """A back-end path without execute permission: the worker logs the exec error of the child."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        path = self.scratch_file("not-executable", "")
        argv0 = "backend-" + module
        # one child at a time: the module throttles after a few children and starts no more for 30 seconds
        options = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        d = self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{path}" "{argv0}"{options}
	}}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            c.pap("alice", "pw")
        name = re.escape(argv0.encode())
        # the module logs each stderr line of a child as "<argv[0]>: <pid>: <line>"
        error = re.compile(rb": %s: (\d+): exec \(%s\): Permission denied\Z" % (name, re.escape(path.encode())))
        ended = re.compile(rb": %s: (\d+): terminated before finishing first request\Z" % name)
        throttled = re.compile(rb": %s respawning too fast; throttling" % re.escape(path.encode()))

        def pids(pattern):
            return {m.group(1) for m in map(pattern.search, list(log.messages)) if m}

        # after the throttle no child ends any more; each child that ended has its exec error in the log
        deadline = time.monotonic() + 10
        while not any(map(throttled.search, list(log.messages))) or not pids(ended) <= pids(error):
            self.assertLess(time.monotonic(), deadline, (sorted(pids(ended)), sorted(pids(error))))
            time.sleep(0.05)
        # the children fail on purpose
        for pid in pids(ended):
            d.baseline.forget(int(pid))

    @needs_syslog
    def test_external_exec_error(self):
        self.exec_error("external")

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt_exec_error(self):
        self.exec_error("external-mt")

    def unused_module_exec_error(self, module):
        """mavistest: the first module answers, so no event loop reads the stderr pipe of the second module.

        The module logs the exec error of its child when mavistest drops it.
        """
        if syslog_outside(self):
            return
        log = Syslog(self)
        first = self.scratch_file("first.py", AFTER_SIBLINGS_MT_BACKEND)
        path = self.scratch_file("not-executable", "")
        argv0 = "backend-" + module
        options = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = external-mt {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{first}"
	}}
	mavis module = {module} {{
		exec = "{path}" "{argv0}"{options}
	}}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        self.assertRegex(stderr, re.compile(r"^RESULT\s+ACK$", re.M))
        error = re.compile(rb": %s: \d+: exec \(%s\): Permission denied\Z" % (re.escape(argv0.encode()),
                                                                            re.escape(path.encode())))
        # mavistest has ended: each message is in the socket
        deadline = time.monotonic() + 10
        while not any(map(error.search, list(log.messages))):
            self.assertLess(time.monotonic(), deadline, list(log.messages))
            time.sleep(0.05)

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_stderr_of_an_ended_child(self):
        """mavistest: a child of external ends, its successor answers NFD, and the next module answers.

        The ended child writes its stderr line when the first module no longer has the event loop. The module logs
        the line when mavistest drops it.
        """
        if syslog_outside(self):
            return
        log = Syslog(self)
        retired = self.scratch_file("retired.py", RETIRED_BACKEND)
        work = os.path.dirname(retired)
        after = self.scratch_file("after.py", AFTER_RETIRED_MT_BACKEND)
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{retired}" "{work}"
		childs min = 1
		childs max = 1
	}}
	mavis module = external-mt {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{after}" "{work}"
	}}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        self.assertRegex(stderr, re.compile(r"^RESULT\s+ACK$", re.M))
        with open(os.path.join(work, "first")) as f:
            first = int(f.read())
        line = re.compile(rb": %s: %d: late line\Z" % (re.escape(sys.executable.encode()), first))
        # mavistest has ended: each message is in the socket
        deadline = time.monotonic() + 10
        while not any(map(line.search, list(log.messages))):
            self.assertLess(time.monotonic(), deadline, list(log.messages))
            time.sleep(0.05)

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_exec_error_of_an_unused_module(self):
        self.unused_module_exec_error("external")

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt_exec_error_of_an_unused_module(self):
        self.unused_module_exec_error("external-mt")

    def stderr_at_end(self, module):
        """The worker sees the end of stdout of a child before its last stderr line; the line goes to the log."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        backend = self.scratch_file("backend.py", STDERR_AT_END_BACKEND)
        work = os.path.dirname(backend)
        # Python needs its path in argv[0] to find its library
        argv0 = sys.executable
        # one child: each child that starts before "done" exists does the same
        options = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        d = self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{argv0}" "-I" "{backend}" "{work}"{options}
	}}
""" + BACKEND + PERMIT)
        # spawnd starts the worker, and the worker its module, at the first connection
        conn = d.connect()
        self.addCleanup(conn.close)
        deadline = time.monotonic() + 10
        while not os.path.exists(os.path.join(work, "pid")):
            self.assertLess(time.monotonic(), deadline, "the back-end did not start")
            time.sleep(0.01)
        with open(os.path.join(work, "pid")) as f:
            child = int(f.read())
        (worker,) = d.workers()
        # epoll gives the worker both events in one poll, the end of stdout first (poll(2) gives stderr first)
        sigstop(worker)
        try:
            open(os.path.join(work, "go"), "w").close()
            # a zombie, or gone if nobody waits for it
            while (proc_stat(child) or ("Z",))[0] != "Z":
                self.assertLess(time.monotonic(), deadline, "the back-end did not end")
                time.sleep(0.01)
        finally:
            os.kill(worker, signal.SIGCONT)
        d.baseline.forget(child)
        line = re.compile(rb": %s: %d: last line\Z" % (re.escape(argv0.encode()), child))
        while not any(line.search(m) for m in list(log.messages)):
            self.assertLess(time.monotonic(), deadline, [m for m in log.messages if argv0.encode() in m])
            time.sleep(0.05)

    @needs_syslog
    def test_external_stderr_at_end(self):
        self.stderr_at_end("external")

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt_stderr_at_end(self):
        self.stderr_at_end("external-mt")
