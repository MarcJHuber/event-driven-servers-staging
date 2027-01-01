"""MAVIS external and external-mt: the module holds each child that it starts until the child ended.

mavis_drop_in() sends SIGTERM to each child that runs, also to one that closed stdout. No signal of a module goes to a
process that took the pid of an ended child. The module reads the stderr pipe of a child to its end. The zombie children
of a host stay bounded when back-ends or log pipe commands end again and again. mavisd reaps its ended back-ends, and
at SIGTERM it ends its back-end, also during a request.
"""

import ctypes
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import tactest
from tactest import LINUX, DaemonTestCase, Syslog, config, needs_syslog, prefix, run_in_namespace, syslog_outside
from tactest.daemon import STOP_TIMEOUT, children, proc_stat, sanitizer_env, sanitizers, signal_masks
from test_mavis import BACKEND, PERMIT
from test_mavis_backend_fds import HAS_MT
from test_mavis_backend_lifecycle import ROOT_PID_NAMESPACE, UNSHARE_ROOT_PID, cpu_ticks
from test_tac_plus import TAC_PLUS

MT_ONLY = unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")

# the wire protocol of both modules: request(proto) and answer(proto, lines, result)
PROTOCOL = r'''
import os, signal, struct, sys, time

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            return None
        buf += part
    return buf

def request(proto):
    """The attribute lines of the next request; None at the end of stdin."""
    if proto == "mt":
        head = exact(12)
        if head is None:
            return None
        body = exact(struct.unpack("!III", head)[1])
        return None if body is None else [l for l in body.split(b"\n") if l]
    lines, line = [], b""
    while True:
        c = os.read(0, 1)
        if not c:
            return None
        line += c
        if c != b"\n":
            continue
        if line == b"=\n":
            return lines
        lines.append(line[:-1])
        line = b""

def answer(proto, lines, result=b"ACK"):
    av = dict(l.split(b" ", 1) for l in lines if l)
    av[b"6"] = result
    body = b"".join(b"%s %s\n" % kv for kv in av.items())
    out = struct.pack("!III", 0x4d610001, len(body), 0) + body if proto == "mt" else body + b"=0\n"
    while out:
        out = out[os.write(1, out):]

def first(d):
    """True for the first child of the module: it writes its pid to <d>/first."""
    try:
        os.close(os.open(os.path.join(d, "first.lock"), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        return False
    with open(os.path.join(d, "first.new"), "w") as f:
        f.write(str(os.getpid()))
    os.rename(os.path.join(d, "first.new"), os.path.join(d, "first"))
    return True

def serve(proto, result=b"ACK"):
    while True:
        lines = request(proto)
        if lines is None:
            sys.exit(0)
        answer(proto, lines, result)
'''

# argv: <d> plain|mt stdout|both. Each child creates <d>/pid.<pid>; SIGTERM creates <d>/term.<pid>. The first child reads
# a request, closes stdout (and stderr with "both"), creates <d>/closed and runs on. Each later child answers ACK, and
# at the end of stdin waits 5 s for SIGTERM.
CLOSING_BACKEND = PROTOCOL + r'''
d, proto, what = sys.argv[1], sys.argv[2], sys.argv[3]
pid = os.getpid()
def term(signum, frame):
    open(os.path.join(d, "term.%d" % pid), "w").close()
    os._exit(0)
signal.signal(signal.SIGTERM, term)
open(os.path.join(d, "pid.%d" % pid), "w").close()
if not first(d):
    while True:
        lines = request(proto)
        if lines is None:
            time.sleep(5)
            sys.exit(0)
        answer(proto, lines)
request(proto)
os.close(1)
if what == "both":
    os.close(2)
open(os.path.join(d, "closed"), "w").close()
while True:
    time.sleep(1)
'''

# argv: <d> plain|mt. The first child reads a request and closes stdout; after <d>/go it writes a stderr line and exits.
# SIGTERM creates <d>/term. Each later child answers ACK.
LATE_STDERR_BACKEND = PROTOCOL + r'''
d, proto = sys.argv[1], sys.argv[2]
signal.signal(signal.SIGTERM, lambda s, f: open(os.path.join(d, "term"), "w").close())
if not first(d):
    serve(proto)
request(proto)
os.close(1)
deadline = time.monotonic() + 10
while not os.path.exists(os.path.join(d, "go")) and time.monotonic() < deadline:
    time.sleep(0.01)
os.write(2, b"late line\n")
'''

# argv: <d> plain|mt. Each child answers two requests and exits at the third.
CHURN_BACKEND = PROTOCOL + r'''
d, proto = sys.argv[1], sys.argv[2]
for _ in range(2):
    lines = request(proto)
    if lines is None:
        sys.exit(0)
    answer(proto, lines)
request(proto)
'''

# argv: <d> plain|mt timeout|teardown|error|sync|silent. In a new pid namespace. The first child C ends at once; its
# child G keeps the pipes, waits up to 2 s for the pid of C to be free, makes it the next pid of the namespace and
# creates <d>/nextpid. Then G starts bystander.py there (not with "silent") and waits until it is ready.
# timeout, silent: G answers nothing; teardown: G answers ACK; error (mt): G sends a header with a wrong magic; sync
# (plain): G answers with another serial. Each later child answers ACK.
REUSE_BACKEND = PROTOCOL + r'''
import subprocess
d, proto, scenario = sys.argv[1], sys.argv[2], sys.argv[3]
if not first(d):
    serve(proto)
c = os.getpid()
if os.fork():
    os._exit(0)
deadline = time.monotonic() + 2
while time.monotonic() < deadline:
    try:
        os.kill(c, 0)
    except ProcessLookupError:
        break
    time.sleep(0.01)
with open("/proc/sys/kernel/ns_last_pid", "w") as f:
    f.write(str(c - 1))
open(os.path.join(d, "nextpid"), "w").close()
if scenario != "silent":
    bystander = subprocess.Popen([sys.executable, "-I", os.path.join(d, "bystander.py"), d])
    while not os.path.exists(os.path.join(d, "ready")):
        time.sleep(0.01)
    with open(os.path.join(d, "pids"), "w") as f:
        f.write("%d %d\n" % (c, bystander.pid))
lines = request(proto)
if scenario == "teardown":
    answer(proto, lines)
elif scenario == "error":
    os.write(1, struct.pack("!III", 0, 0, 0))
elif scenario == "sync":
    answer(proto, [l for l in lines if not l.startswith(b"21 ")] + [b"21 other"])
while request(proto) is not None:
    pass
'''

# argv: <d>. The child of module B, which comes before module A. The first child waits for <d>/nextpid and exits
# without an answer. The next child takes the pid of the ended child of A: it writes its pid to <d>/bystander, answers NFD,
# and creates <d>/survived after <d>/done. It ignores the SIGTERM of the teardown of B.
B_FIRST_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
try:
    os.close(os.open(os.path.join(d, "b.lock"), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
except FileExistsError:
    pass
else:
    deadline = time.monotonic() + 10
    while not os.path.exists(os.path.join(d, "nextpid")) and time.monotonic() < deadline:
        time.sleep(0.01)
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
with open(os.path.join(d, "bystander"), "w") as f:
    f.write(str(os.getpid()))
answer("plain", request("plain"), b"NFD")
deadline = time.monotonic() + 30
while not os.path.exists(os.path.join(d, "done")) and time.monotonic() < deadline:
    time.sleep(0.02)
open(os.path.join(d, "survived"), "w").close()
'''

# argv: <d>. Each child writes the number of zombie children of its parent to <d>/zombies, reads a request and exits
# without an answer: the module starts the next child for the request, until its respawn throttle stops it.
DIES_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
ppid = os.getppid()
zombies = 0
for n in os.listdir("/proc"):
    try:
        with open("/proc/%s/stat" % n) as f:
            st = f.read().rsplit(")", 1)[1].split()
    except (OSError, ValueError, IndexError):
        continue
    zombies += st[0] == "Z" and int(st[1]) == ppid
with open(os.path.join(d, "zombies"), "a") as f:
    f.write("%d\n" % zombies)
request("plain")
'''

# argv: <d>. SIGTERM adds a line to <d>/term; after <d>/done it creates <d>/survived.
BYSTANDER = r'''
import os, signal, sys, time
d = sys.argv[1]
def term(signum, frame):
    with open(os.path.join(d, "term"), "a") as f:
        f.write("TERM\n")
signal.signal(signal.SIGTERM, term)
open(os.path.join(d, "ready"), "w").close()
deadline = time.monotonic() + 30
while not os.path.exists(os.path.join(d, "done")) and time.monotonic() < deadline:
    time.sleep(0.02)
open(os.path.join(d, "survived"), "w").close()
'''

def wait_for(path, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def proto(module):
    return "mt" if module == "external-mt" else "plain"


class TeardownEndsEachChild(DaemonTestCase):
    """The worker exits; each child of the module that runs gets SIGTERM, also a child that closed stdout."""

    CONFIG = None

    def teardown(self, module, childs_min, what="stdout", policy=BACKEND + PERMIT, **kw):
        backend = self.scratch_file("backend.py", CLOSING_BACKEND)
        work = os.path.join(os.path.dirname(backend), "work")
        os.mkdir(work)
        childs = f"\n\t\tchilds min = {childs_min}\n\t\tchilds max = 1" if module == "external" else ""
        d = self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend}" "{work}" "{proto(module)}" "{what}"{childs}
	}}
""" + policy, check=False, **kw)
        with d.connect() as c:
            # the next child gets the request of the first child
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertTrue(wait_for(os.path.join(work, "closed")), "the first child did not close stdout")
        with open(os.path.join(work, "first")) as f:
            first = int(f.read())
        d.proc.terminate()
        self.assertEqual(d.proc.wait(STOP_TIMEOUT), 0)
        self.assertTrue(wait_for(os.path.join(work, "term.%d" % first)), "no SIGTERM for the child that closed stdout")
        pids = [n[4:] for n in os.listdir(work) if n.startswith("pid.")]
        self.assertGreater(len(pids), 1, "no second child")
        for pid in pids:
            self.assertTrue(wait_for(os.path.join(work, "term." + pid)), "no SIGTERM for child %s of %s" % (pid, pids))

    def test_external_min_0(self):
        self.teardown("external", 0, "stdout")

    def test_external_min_1(self):
        self.teardown("external", 1, "stdout")

    def test_external_min_0_stdout_and_stderr(self):
        self.teardown("external", 0, "both")

    def test_external_min_1_stdout_and_stderr(self):
        self.teardown("external", 1, "both")

    @MT_ONLY
    def test_external_mt(self):
        self.teardown("external-mt", None, "stdout")

    @MT_ONLY
    def test_external_mt_stdout_and_stderr(self):
        self.teardown("external-mt", None, "both")


UNSHARE = ["unshare", "--user", "--map-root-user", "--pid", "--fork", "--kill-child", "--mount-proc"]


def pid_namespace_error():
    """None if a new user and pid namespace can set the next pid of its processes, else the reason."""
    if not LINUX or not shutil.which("unshare"):
        return "needs Linux and unshare"
    p = subprocess.run(UNSHARE + ["sh", "-c", "echo 99 > /proc/sys/kernel/ns_last_pid && sh -c 'echo $$'"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, check=False)
    return None if p.returncode == 0 and p.stdout.strip() == b"100" else p.stdout.decode(errors="replace")


class SignalsReachOnlyTheirChild(DaemonTestCase):
    """mavistest in a new pid namespace: a process takes the pid of a child that ended, and the module signals that
    child (timeout, read error, teardown). The process gets no signal."""

    CONFIG = None

    def setUp(self):
        super().setUp()
        error = pid_namespace_error()
        if error:
            self.skipTest(error)

    def mavistest(self, modules, ignore_sigchld=False):
        """modules: (module, script, args, options); the work directory. ignore_sigchld: mavistest starts with SIGCHLD
        ignored (exec keeps SIG_IGN)."""
        backend = self.scratch_file("reuse.py", REUSE_BACKEND)
        work = os.path.join(os.path.dirname(backend), "work")
        os.mkdir(work)
        with open(os.path.join(work, "bystander.py"), "w") as f:
            f.write(BYSTANDER)
        blocks = ""
        for n, (module, script, args, options) in enumerate(modules):
            path = self.scratch_file("backend%d.py" % n, script)
            blocks += f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{path}" "{work}" {args}
{options}
	}}
"""
        cfg = self.scratch_file("mavistest.cfg", "id = test {" + blocks + "}\n")
        script = '"$@" > "$WORK/out" 2>&1; touch "$WORK/done"; sleep 1'
        env = sanitizer_env()
        env["WORK"] = work
        ign = [sys.executable, "-I", "-c", "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); "
               "os.execv(sys.argv[1], sys.argv[1:])"] if ignore_sigchld else []
        subprocess.run(UNSHARE + ["sh", "-c", script, "sh"] + ign + [os.path.join(prefix(), "bin", "mavistest"), cfg,
                                                                     "test", "TACPLUS", "alice", "pw"],
                       env=env, timeout=60, check=True)
        return work

    def reuse(self, module, scenario, options, ignore_sigchld=False):
        work = self.mavistest([(module, REUSE_BACKEND, f'"{proto(module)}" "{scenario}"', options)], ignore_sigchld)
        with open(os.path.join(work, "out")) as f:
            out = f.read()
        with open(os.path.join(work, "pids")) as f:
            pids = f.read()
        self.assertTrue(os.path.exists(os.path.join(work, "survived")), (pids, out))
        self.assertFalse(os.path.exists(os.path.join(work, "term")), (pids, out))

    def test_external_timeout(self):
        self.reuse("external", "timeout", "\t\tchilds min = 1\n\t\tchilds max = 1\n\t\ttimeout = 3")

    def test_external_teardown(self):
        self.reuse("external", "teardown", "\t\tchilds min = 1\n\t\tchilds max = 1")

    def test_external_out_of_sync(self):
        self.reuse("external", "sync", "\t\tchilds min = 1\n\t\tchilds max = 1")

    def test_external_teardown_sigchld_ignored(self):
        """mavistest inherits an ignored SIGCHLD: io_child_fork() sets SIG_DFL, so the ended child stays a zombie."""
        self.reuse("external", "teardown", "\t\tchilds min = 1\n\t\tchilds max = 1", ignore_sigchld=True)

    @MT_ONLY
    def test_external_mt_teardown_sigchld_ignored(self):
        self.reuse("external-mt", "teardown", "", ignore_sigchld=True)

    def test_child_of_another_module_timeout(self):
        """Module B comes first, and its child takes the pid of the ended child of module A. The child_timeout() SIGKILL
        of A must not reach it (SIGKILL cannot merge and cannot be caught)."""
        work = self.mavistest([("external", B_FIRST_BACKEND, "", "\t\tchilds min = 1\n\t\tchilds max = 1"),
                               ("external", REUSE_BACKEND, '"plain" "silent"',
                                "\t\tchilds min = 1\n\t\tchilds max = 1\n\t\ttimeout = 3")])
        with open(os.path.join(work, "out")) as f:
            out = f.read()
        with open(os.path.join(work, "first")) as f, open(os.path.join(work, "bystander")) as g:
            pids = (int(f.read()), int(g.read()))
        self.assertEqual(pids[0], pids[1], "the child of B did not take the pid of the ended child of A")
        self.assertTrue(os.path.exists(os.path.join(work, "survived")), (pids, out))

    def test_respawn_zombies(self):
        """Each child ends at the request. mavistest has no periodic reap: the prune of the retired list at each
        child_died() and the reap in io_child_fork() bound the zombies (RetiredList tests the prune alone)."""
        work = self.mavistest([("external", DIES_BACKEND, "", "\t\tchilds min = 1\n\t\tchilds max = 1")])
        with open(os.path.join(work, "zombies")) as f:
            counts = [int(n) for n in f.read().split()]
        self.assertGreaterEqual(len(counts), 10, "the module did not respawn the child")
        self.assertLessEqual(max(counts), 1, counts)

    @MT_ONLY
    def test_external_mt_read_error(self):
        self.reuse("external-mt", "error", "")

    @MT_ONLY
    def test_external_mt_teardown(self):
        self.reuse("external-mt", "teardown", "")


LIBMAVIS = os.path.join(prefix(), "lib", "libmavis.so")

# the child of RetiredList: SIGTERM creates <argv[1]>; <argv[1]>.ready tells that the handler is set
TERM_FILE = "import os, signal, sys, time; signal.signal(signal.SIGTERM, lambda s, f: (open(sys.argv[1], 'w').close(), " \
    "os._exit(0))); open(sys.argv[1] + '.ready', 'w').close(); time.sleep(60)"


# the scenarios of RetiredList in a process with one thread: the child of io_child_fork() runs Python code until its
# exec, and that code waits for the GIL without end when another thread of the forking process asked for it
# argv: libmavis.so, a directory, the scenario ("ended", "release", else "end"), TERM_FILE; exit 0: passed, else the
# failure
RETIRED_LIST = r"""
import ctypes, os, signal, sys, time
lib = ctypes.PyDLL(sys.argv[1])
lib.io_child_fork.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.mavis_child_retire.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
lib.mavis_child_retired_end.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
work, scenario, term_file = sys.argv[2:5]
retired = ctypes.c_void_p()

# struct mavis_retired of mavis/libmavis.c
class Retired(ctypes.Structure):
    _fields_ = [("next", ctypes.c_void_p), ("child", ctypes.c_void_p)]

# the handles in the retired list, from its head
def entries():
    out, r = [], retired.value
    while r:
        out.append(Retired.from_address(r).child)
        r = Retired.from_address(r).next
    return out

def expect(handles, failure):
    if entries() != [h.value for h in handles]:
        sys.exit("%s: %s, expected %s" % (failure, entries(), [h.value for h in handles]))

def state(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return None

def wait_for(cond, failure):
    deadline = time.monotonic() + 10
    while not cond():
        if time.monotonic() > deadline:
            sys.exit(failure())
        time.sleep(0.02)

libc = ctypes.CDLL(None)
pids = []

# a child of io_child_fork() that runs TERM_FILE: (pid, handle, the file that SIGTERM creates)
def start(name):
    path = os.path.join(work, name)
    handle = ctypes.c_void_p()
    parent = os.getpid()
    pid = lib.io_child_fork(ctypes.byref(handle))
    if pid == 0:
        try:
            # PR_SET_PDEATHSIG: SIGKILL when the helper ends, also at an abrupt end or at the kill of the test
            if libc.prctl(1, signal.SIGKILL) == 0 and os.getppid() == parent:
                os.execv(sys.executable, [sys.executable, "-I", "-c", term_file, path])
        finally:
            os._exit(127)
    if pid > 0:
        pids.append(pid)
    if pid < 0 or not handle.value:
        sys.exit("io_child_fork: %d, handle %s" % (pid, handle.value))
    wait_for(lambda: os.path.exists(path + ".ready"), lambda: "the child did not start")
    return pid, handle, path

try:
    if scenario == "ended":
        # all forks first: io_child_fork() reaps, and only the prune may reap in the checks
        (a, ha, _), (b, hb, _), (c, hc, _), (d, hd, _), (e, he, _), (f, hf, _), (g, hg, _) = (
            start(n) for n in "abcdefg")

        def end(*children):
            for pid in children:
                os.kill(pid, signal.SIGKILL)
                wait_for(lambda: state(pid) == "Z", lambda: "pid %d: %s" % (pid, state(pid)))

        def reaped(*children):
            if any(state(pid) for pid in children):
                sys.exit("the prune did not reap: %s" % [pid for pid in children if state(pid)])

        lib.mavis_child_retire(ha, ctypes.byref(retired))
        lib.mavis_child_retire(None, ctypes.byref(retired))
        expect([ha], "the list dropped the child that runs")
        end(a)
        lib.mavis_child_retire(None, ctypes.byref(retired))
        expect([], "the list keeps the child that ended")
        reaped(a)
        # an entry that ended behind a child that runs: the prune goes past the child that runs
        lib.mavis_child_retire(hb, ctypes.byref(retired))
        end(b)
        lib.mavis_child_retire(hc, ctypes.byref(retired))
        expect([hc], "the retire of a child that runs keeps an older entry that ended")
        reaped(b)
        # two entries that ended: one prune takes both
        lib.mavis_child_retire(hd, ctypes.byref(retired))
        expect([hd, hc], "the list dropped a child that runs")
        end(c, d)
        lib.mavis_child_retire(None, ctypes.byref(retired))
        expect([], "the prune keeps an entry that ended")
        reaped(c, d)
        # a child that ended before its retire, behind an entry that ended: the prune of that retire takes both
        lib.mavis_child_retire(hf, ctypes.byref(retired))
        end(e, f)
        lib.mavis_child_retire(he, ctypes.byref(retired))
        expect([], "the list keeps a retired child that ended")
        reaped(e, f)
        # a child that io_child_reap() reaped (at a fork or in periodics()): the prune takes its entry
        lib.mavis_child_retire(hg, ctypes.byref(retired))
        end(g)
        lib.io_child_reap()
        if state(g):
            sys.exit("io_child_reap() did not reap %d" % g)
        lib.mavis_child_retire(None, ctypes.byref(retired))
        expect([], "the list keeps the entry of a reaped child")
    elif scenario == "release":
        # the prune and mavis_child_retired_end() free each handle and entry: 200 of each do not grow the heap
        class MallInfo2(ctypes.Structure):
            _fields_ = [(n, ctypes.c_size_t) for n in ("arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks",
                                                        "fsmblks", "uordblks", "fordblks", "keepcost")]
        libc.mallinfo2.restype = MallInfo2

        # a child without exec: it ends at once, or at a signal (SIGKILL when the helper ends); a child that runs is
        # in the cleanup list until it ended
        def fork_child(runs):
            handle = ctypes.c_void_p()
            parent = os.getpid()
            pid = lib.io_child_fork(ctypes.byref(handle))
            if pid == 0:
                if runs and libc.prctl(1, signal.SIGKILL) == 0 and os.getppid() == parent:
                    signal.pause()
                os._exit(0)
            if pid > 0 and runs:
                pids.append(pid)
            if pid < 0:
                sys.exit("io_child_fork: %d" % pid)
            return pid, handle

        def kill(pid):
            os.kill(pid, signal.SIGKILL)
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
            pids.remove(pid)

        # the prunes free an entry that ended behind a child that runs, a child that ended before its retire, and
        # an entry that ended at the head
        def retire_ended():
            older, first = fork_child(True)
            lib.mavis_child_retire(first, ctypes.byref(retired))
            kill(older)
            runs, second = fork_child(True)
            lib.mavis_child_retire(second, ctypes.byref(retired))
            pid, handle = fork_child(False)
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
            lib.mavis_child_retire(handle, ctypes.byref(retired))
            kill(runs)
            lib.mavis_child_retire(None, ctypes.byref(retired))

        # a child without SIGTERM: the finally block kills it, and the scenario fails
        signal.signal(signal.SIGALRM, lambda *_: sys.exit("no SIGTERM for a retired child in 10 s"))

        def end_running():
            pid, handle = fork_child(True)
            lib.mavis_child_retire(handle, ctypes.byref(retired))
            lib.mavis_child_retired_end(ctypes.byref(retired))
            signal.alarm(10)
            os.waitpid(pid, 0)
            signal.alarm(0)
            pids.remove(pid)

        def end_reaped():
            pid, handle = fork_child(True)
            lib.mavis_child_retire(handle, ctypes.byref(retired))
            kill(pid)
            lib.io_child_reap()
            lib.mavis_child_retired_end(ctypes.byref(retired))

        for cycle, what in ((retire_ended, "retires of children that ended"),
                            (end_running, "ends of retired children that run"),
                            (end_reaped, "ends of retired children that io_child_reap() reaped")):
            for i in range(250):
                if i == 50:
                    before = libc.mallinfo2().uordblks
                cycle()
            expect([], "the list keeps an entry")
            grown = libc.mallinfo2().uordblks - before
            if grown >= 100 * 16:
                sys.exit("the heap grew by %d bytes in 200 %s" % (grown, what))
    else:
        (p1, h1, f1), (p2, h2, f2), (p0, h0, _) = start("t1"), start("t2"), start("t0")
        for h in (h1, h2, h0):
            lib.mavis_child_retire(h, ctypes.byref(retired))
        expect([h0, h2, h1], "the list dropped a child that runs")
        # a reaped child at the head of the list: mavis_child_retired_end() goes on to the others
        os.kill(p0, signal.SIGKILL)
        wait_for(lambda: state(p0) == "Z", lambda: "pid %d: %s" % (p0, state(p0)))
        lib.io_child_reap()
        if state(p0):
            sys.exit("io_child_reap() did not reap %d" % p0)
        lib.mavis_child_retired_end(ctypes.byref(retired))
        expect([], "the list keeps an entry")
        for pid, path in ((p1, f1), (p2, f2)):
            wait_for(lambda: os.path.exists(path), lambda: "no SIGTERM for the retired child %d" % pid)
            wait_for(lambda: state(pid) == "Z", lambda: "pid %d: %s" % (pid, state(pid)))   # the cleanup reaps it
finally:
    lib.mavis_child_retired_end(ctypes.byref(retired))
    lib.io_child_reap()
    # a failed scenario can leave a child: kill and reap it
    for pid in pids:
        try:
            if os.waitpid(pid, os.WNOHANG) == (0, 0):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        except ChildProcessError:
            pass
"""


@unittest.skipUnless(LINUX, "the state of a child through /proc")
@unittest.skipUnless(os.path.exists(LIBMAVIS), "no installed libmavis.so")
@unittest.skipIf(os.path.exists(LIBMAVIS) and sanitizers("lib/libmavis.so"),
                 "a sanitizer build of libmavis.so needs the sanitizer runtime of the daemon; the daemon tests use it")
class RetiredList(unittest.TestCase):
    """The retired list of libmavis.so, with children of io_child_fork() in a Python process (RETIRED_LIST):
    mavis_child_retire() releases the handle of each retired child that ended, and mavis_child_retired_end() sends
    SIGTERM to the others and releases their handles."""

    def scenario(self, name):
        work = tempfile.mkdtemp(prefix="tactest-retired-")
        self.addCleanup(shutil.rmtree, work, True)
        # a file, not a pipe: a child that got no SIGTERM keeps its stdout open
        with tempfile.TemporaryFile("w+") as out:
            r = subprocess.run([sys.executable, "-I", "-c", RETIRED_LIST, LIBMAVIS, work, name, TERM_FILE], stdout=out,
                               stderr=subprocess.STDOUT, timeout=60, check=False)
            out.seek(0)
            self.assertEqual(r.returncode, 0, out.read())

    def test_ended_child_leaves_the_list(self):
        self.scenario("ended")

    def test_end_of_the_list(self):
        self.scenario("end")

    @unittest.skipUnless(hasattr(ctypes.CDLL(None), "mallinfo2"), "no mallinfo2() in the C library (glibc 2.33)")
    def test_prune_frees_the_handle(self):
        self.scenario("release")


class StderrToItsEnd(DaemonTestCase):
    """A child closes stdout; after the module took it as ended, the child writes a stderr line and exits by itself. The
    module logs the line, and it sends the child no signal."""

    CONFIG = None

    def late_line(self, module):
        if syslog_outside(self):
            return
        log = Syslog(self)
        backend = self.scratch_file("backend.py", LATE_STDERR_BACKEND)
        work = os.path.join(os.path.dirname(backend), "work")
        os.mkdir(work)
        childs = "\n\t\tchilds min = 1\n\t\tchilds max = 1" if module == "external" else ""
        d = self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend}" "{work}" "{proto(module)}"{childs}
	}}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        with open(os.path.join(work, "first")) as f:
            first = int(f.read())
        d.baseline.forget(first)
        name = re.escape(sys.executable.encode())
        ended = re.compile(rb": %s: %d: terminated " % (name, first))
        line = re.compile(rb": %s: %d: late line\Z" % (name, first))
        deadline = time.monotonic() + 10
        while not any(map(ended.search, list(log.messages))):
            self.assertLess(time.monotonic(), deadline, "the module did not take the first child as ended")
            time.sleep(0.02)
        open(os.path.join(work, "go"), "w").close()
        while not any(map(line.search, list(log.messages))):
            self.assertLess(time.monotonic(), deadline, [m for m in log.messages if b"late" in m or b"terminated" in m])
            time.sleep(0.05)
        self.assertFalse(os.path.exists(os.path.join(work, "term")))

    @needs_syslog
    def test_external(self):
        self.late_line("external")

    @needs_syslog
    @MT_ONLY
    def test_external_mt(self):
        self.late_line("external-mt")


@unittest.skipUnless(LINUX, "the zombies of a worker through /proc")
class BoundedChildren(DaemonTestCase):
    """Back-ends that exit at each third request: the worker has no more children than "childs max" and its live
    back-ends, and no zombie stays."""

    CONFIG = None

    def churn(self, module, logins):
        backend = self.scratch_file("backend.py", CHURN_BACKEND)
        work = os.path.dirname(backend)
        childs = "\n\t\tchilds min = 1\n\t\tchilds max = 2" if module == "external" else ""
        d = self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend}" "{work}" "{proto(module)}"{childs}
	}}
""" + BACKEND + PERMIT)
        d.baseline.forget_mavis_children()
        worst = 0
        for n in range(logins):
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
            for worker in d.workers():
                worst = max(worst, sum(1 for st in children(worker).values() if st[0] == "Z"))
        self.assertLessEqual(worst, 3)
        # the host reaps in periodics(), each "cleanup interval" (2 s)
        deadline = time.monotonic() + 5
        while True:
            zombies = [pid for worker in d.workers() for pid, st in children(worker).items() if st[0] == "Z"]
            if not zombies or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        self.assertEqual(zombies, [])
        d.baseline.forget_mavis_children()
        for pid in list(d.baseline.processes):
            if pid not in d.workers() and pid != d.pid:
                d.baseline.forget(pid)

    def test_external(self):
        self.churn("external", 90)

    @MT_ONLY
    def test_external_mt(self):
        # external-mt counts each end for its respawn throttle (30 in 30 s): fewer ends
        self.churn("external-mt", 45)


# argv: <d>. The child of the external module of mavisd: it writes <d>/pid.<pid>, answers ACK, and creates
# <d>/term.<pid> at SIGTERM.
MAVISD_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
pid = os.getpid()
def term(signum, frame):
    open(os.path.join(d, "term.%d" % pid), "w").close()
    os._exit(0)
signal.signal(signal.SIGTERM, term)
open(os.path.join(d, "pid.%d" % pid), "w").close()
serve("plain")
'''

# argv: <d>. As MAVISD_BACKEND, but the child creates <d>/got.<pid> when it reads a request and answers 1.5 s later.
MAVISD_SLOW_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
pid = os.getpid()
def term(signum, frame):
    open(os.path.join(d, "term.%d" % pid), "w").close()
    os._exit(0)
signal.signal(signal.SIGTERM, term)
open(os.path.join(d, "pid.%d" % pid), "w").close()
while True:
    lines = request("plain")
    if lines is None:
        sys.exit(0)
    open(os.path.join(d, "got.%d" % pid), "w").close()
    time.sleep(1.5)
    answer("plain", lines)
'''

MAVISD = os.path.join(prefix(), "sbin", "mavisd")


# the scratch path is too long for sockaddr_un: both sockets go through /proc/self/fd/<fd of the scratch directory>
@unittest.skipUnless(LINUX, "the socket paths go through /proc/self/fd (Linux)")
@unittest.skipUnless(os.path.exists(MAVISD), "no mavisd in the test prefix (TACTEST_CONFIGURE=mavisd builds it)")
class MavisdTerm(DaemonTestCase):
    """mavisd ends at SIGTERM and sends SIGTERM to its back-end."""

    CONFIG = None

    def mavisd(self, script):
        """mavisd with one external module that runs script; (process, scratch directory, socket directory, back-end)."""
        backend = self.scratch_file("backend.py", script)
        work = os.path.dirname(backend)
        dirfd = os.open(work, os.O_RDONLY)
        self.addCleanup(os.close, dirfd)
        path = "/proc/self/fd/%d/" % dirfd
        cfg = self.scratch_file("mavisd.cfg", f"""id = mavisd {{
	background = no
	listen = {{ path = {path}sock }}
	mavis path = {os.path.join(prefix(), "lib", "mavis")}
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend}" "{work}"
		childs min = 1
		childs max = 1
	}}
}}
""")
        p = subprocess.Popen([MAVISD, cfg], pass_fds=(dirfd,), env=sanitizer_env(), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.addCleanup(p.wait)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        deadline = time.monotonic() + 10
        while not [n for n in os.listdir(work) if n.startswith("pid.")] or not os.path.exists(os.path.join(work, "sock")):
            self.assertLess(time.monotonic(), deadline, "mavisd did not start its back-end")
            time.sleep(0.02)
        (child,) = [int(n[4:]) for n in os.listdir(work) if n.startswith("pid.")]
        return p, work, path, child

    def request(self, path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(path + "client")
        s.settimeout(10)
        s.sendto(b"0 TACPLUS\n3 ts\n21 serial1\n4 alice\n8 pw\n49 AUTH\n", path + "sock")
        return s

    def test_sigterm(self):
        """mavisd ends with exit code 0 less than 2.5 s after SIGTERM and sends SIGTERM to its back-end."""
        p, work, path, child = self.mavisd(MAVISD_BACKEND)
        self.assertIn(b"\n6 ACK\n", b"\n" + self.request(path).recv(65536))
        # with SIGCHLD ignored, the kernel reaps the back-end at its end, and its pid can go to another process
        self.assertFalse(signal_masks(p.pid)["SigIgn"] & (1 << (signal.SIGCHLD - 1)), "mavisd ignores SIGCHLD")
        start = time.monotonic()
        p.terminate()
        out = p.communicate(timeout=10)[0].decode(errors="replace")
        self.assertEqual(p.returncode, 0, out)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertTrue(wait_for(os.path.join(work, "term.%d" % child)), "no SIGTERM for the back-end")

    def test_sigterm_during_a_request(self):
        """SIGTERM while the back-end holds a request: the teardown waits until the request ends (the module runs it
        in a local event loop), so the answer still comes."""
        p, work, path, child = self.mavisd(MAVISD_SLOW_BACKEND)
        s = self.request(path)
        self.assertTrue(wait_for(os.path.join(work, "got.%d" % child)), "the back-end did not get the request")
        p.terminate()
        try:
            answer = s.recv(65536)
        except socket.timeout:
            answer = b""
        out = p.communicate(timeout=10)[0].decode(errors="replace")
        self.assertIn(b"\n6 ACK\n", b"\n" + answer, out)
        self.assertEqual(p.returncode, 0, out)
        self.assertTrue(wait_for(os.path.join(work, "term.%d" % child)), "no SIGTERM for the back-end")


SINGLE = "\tsingle process = yes\n"
TAC_PLUS_BACKEND = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	mavis cache timeout = 0
"""


class TeardownInOtherHosts(DaemonTestCase):
    """As TeardownEndsEachChild, in tac_plus-ng with "single process = yes" and in the tac_plus worker."""

    CONFIG = None
    teardown = TeardownEndsEachChild.teardown

    def tac_plus(self, module, childs_min):
        self.teardown(module, childs_min, policy=TAC_PLUS_BACKEND, program="tac_plus", template=config.TAC_PLUS)

    def test_single_process_external_min_0(self):
        self.teardown("external", 0, spawnd=SINGLE)

    def test_single_process_external_min_1(self):
        self.teardown("external", 1, spawnd=SINGLE)

    @MT_ONLY
    def test_single_process_external_mt(self):
        self.teardown("external-mt", None, spawnd=SINGLE)

    @tactest.program("tac_plus")
    @unittest.skipUnless(TAC_PLUS, "no tac_plus")
    def test_tac_plus_external_min_0(self):
        self.tac_plus("external", 0)

    @tactest.program("tac_plus")
    @unittest.skipUnless(TAC_PLUS, "no tac_plus")
    def test_tac_plus_external_min_1(self):
        self.tac_plus("external", 1)

    @tactest.program("tac_plus")
    @unittest.skipUnless(TAC_PLUS, "no tac_plus")
    @MT_ONLY
    def test_tac_plus_external_mt(self):
        self.tac_plus("external-mt", None)


# argv: <d>. The first child C forks G and ends; G keeps the pipes and answers nothing. Each later child answers ACK.
SILENT_GRANDCHILD_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
if not first(d):
    serve("plain")
if os.fork():
    os._exit(0)
while request("plain") is not None:
    pass
'''


@unittest.skipUnless(LINUX, "ns_last_pid is a Linux file")
class WorkerReuse(DaemonTestCase):
    """The tac_plus-ng worker in a pid namespace where the test is root (as NoSignalToAnEndedChild of
    test_mavis_backend_lifecycle.py): periodics() reaps the ended child C, a new process takes the pid of C, then
    child_timeout() fires for the request on the pipes of C. The process gets no signal."""

    CONFIG = None

    def test_timeout_after_the_periodic_reap(self):
        if not os.environ.get(ROOT_PID_NAMESPACE):
            run_in_namespace(self, self.id(), {ROOT_PID_NAMESPACE: "1"}, None, unshare=UNSHARE_ROOT_PID)
            return
        backend = self.scratch_file("backend.py", SILENT_GRANDCHILD_BACKEND)
        work = os.path.join(os.path.dirname(backend), "work")
        os.mkdir(work)
        d = self.start_daemon(f"""
	cleanup interval = 1
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend}" "{work}"
		childs min = 1
		childs max = 1
		timeout = 3
	}}
""" + BACKEND + PERMIT, check=False)
        self.assertTrue(wait_for(os.path.join(work, "first")), "no first child")
        with open(os.path.join(work, "first")) as f:
            first = int(f.read())
        deadline = time.monotonic() + 10
        while os.path.exists("/proc/%d" % first):
            self.assertLess(time.monotonic(), deadline, "the worker did not reap the ended child")
            time.sleep(0.02)
        with open("/proc/sys/kernel/ns_last_pid", "w") as f:
            f.write(str(first - 1))
        p = subprocess.Popen(["sleep", "60"])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.pid, first, "another process took the pid first")
        start = time.monotonic()
        with d.connect() as c:
            status = c.pap("alice", "pw").status_name
        elapsed = time.monotonic() - start
        time.sleep(0.5)
        self.assertGreaterEqual(elapsed, 2.5, "the login did not wait for child_timeout(): %s" % status)
        self.assertIsNone(p.poll(), "the process with the pid of the ended child got signal %s (login: %s after %.1f s)"
                          % (p.returncode, status, elapsed))


def zombies(pid):
    return [p for p, st in children(pid).items() if st[0] == "Z"]


class LogPipeRounds:
    """A log pipe command that the test kills again and again: each next accounting record makes the worker start the
    next command. The most zombie children of the worker after a round."""

    ROUNDS = 8

    def rounds(self, d, accounting):
        path = os.path.join(d.tmp, "reader.pids")
        log = os.path.join(d.tmp, "piped.log")
        seen, worst = 0, 0
        c = self.connect(d)
        self.addCleanup(c.close)
        for n in range(self.ROUNDS):
            deadline = time.monotonic() + 10
            while True:
                # a record makes the worker see the end of the pipe and start the next command
                accounting(c, n)
                pids = open(path).read().split() if os.path.exists(path) else []
                logged = os.path.exists(log) and "round%d" % n in open(log).read()
                # the kill only after the command wrote a record of this round: a record in the pipe goes with it
                if len(pids) > seen and logged:
                    break
                self.assertLess(time.monotonic(), deadline, "no new log pipe command with a record of round %d: %s, "
                                "logged %s" % (n, pids, logged))
                time.sleep(0.1)
            seen = len(pids)
            reader = int(pids[-1])
            (worker,) = d.workers()
            os.kill(reader, signal.SIGKILL)
            # count when the command ended: it is a zombie of the worker, or the worker reaped it
            deadline = time.monotonic() + 10
            while True:
                found = zombies(worker)
                if reader in found or reader not in children(worker):
                    break
                self.assertLess(time.monotonic(), deadline, "pid %d did not end" % reader)
                time.sleep(0.01)
            worst = max(worst, len(found))
        return worst


@unittest.skipUnless(LINUX, "the zombies through /proc")
class LogPipeZombies(LogPipeRounds, DaemonTestCase):
    """tac_plus-ng: log_start() starts a pipe command at most each 5 s, so the rounds take about 35 s. With "cleanup
    interval = 60" no periodic reap comes during the test, so the reap in io_child_fork() before the next command bounds
    the zombies."""

    CONFIG = None

    def run_rounds(self, interval):
        d = self.start_daemon("""
	cleanup interval = %d
	log piped {
		destination = "|echo $$$$ >> '$tmp/reader.pids'; exec cat >> '$tmp/piped.log'"
		accounting format = "REC $${user} $${cmd}"
	}
	accounting log = piped
	ruleset { rule { script { permit } } }
""" % interval, check=False)
        return self.rounds(d, lambda c, n: self.assertTrue(c.acct("alice", ["service=shell", "cmd=round%d" % n]).ok))

    def test_cleanup_interval_60(self):
        self.assertLessEqual(self.run_rounds(60), 2)

    def test_cleanup_interval_default(self):
        self.assertLessEqual(self.run_rounds(2), 2)


@unittest.skipUnless(LINUX, "the zombies through /proc")
@unittest.skipUnless(TAC_PLUS, "no tac_plus")
class TacPlusLogPipe(LogPipeRounds, DaemonTestCase):
    """tac_plus: a log pipe command that ends again and again starts again and gets the next records, and its zombies
    stay bounded."""

    CONFIG = None
    PROGRAM = "tac_plus"
    TEMPLATE = config.TAC_PLUS
    ROUNDS = 6

    def test_restart_and_zombies(self):
        d = self.start_daemon("""
	accounting log = "|echo $$$$ >> '$tmp/reader.pids'; exec cat >> '$tmp/piped.log'"
""", check=False)
        self.assertLessEqual(self.rounds(d, lambda c, n: c.acct("alice", ["service=shell", "cmd=round%d" % n])), 2)


# argv: <d>. The child of mavisd: it writes <d>/pid.<pid>, answers one request, closes stdout and exits 0.5 s later, so
# it still runs when the module takes it as ended
MAVISD_ONE_SHOT_BACKEND = PROTOCOL + r'''
d = sys.argv[1]
open(os.path.join(d, "pid.%d" % os.getpid()), "w").close()
answer("plain", request("plain"))
os.close(1)
time.sleep(0.5)
'''


@unittest.skipUnless(LINUX, "the socket paths go through /proc/self/fd (Linux)")
@unittest.skipUnless(os.path.exists(MAVISD), "no mavisd in the test prefix (TACTEST_CONFIGURE=mavisd builds it)")
class MavisdZombie(DaemonTestCase):
    """mavisd reaps an ended back-end in its periodic callback, also when no other request comes."""

    CONFIG = None
    mavisd = MavisdTerm.mavisd
    request = MavisdTerm.request

    def test_ended_child_is_reaped_without_a_request(self):
        p, work, path, child = self.mavisd(MAVISD_ONE_SHOT_BACKEND)
        self.assertIn(b"\n6 ACK\n", b"\n" + self.request(path).recv(65536))
        busy = cpu_ticks(p.pid)
        time.sleep(3)
        state = proc_stat(child)
        busy = cpu_ticks(p.pid) - busy
        # the back-end of the next request: a reap timer that runs only once leaves it a zombie
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(path + "client2")
        s.settimeout(10)
        s.sendto(b"0 TACPLUS\n3 ts\n21 serial2\n4 alice\n8 pw\n49 AUTH\n", path + "sock")
        self.assertIn(b"\n6 ACK\n", b"\n" + s.recv(65536))
        (second,) = [int(n[4:]) for n in os.listdir(work) if n.startswith("pid.") and int(n[4:]) != child]
        deadline = time.monotonic() + 10
        while proc_stat(second) and time.monotonic() < deadline:
            time.sleep(0.05)
        second_state = proc_stat(second)
        p.terminate()
        self.assertEqual(p.wait(10), 0)
        self.assertIsNone(state, "the ended back-end is still a zombie 3 s after its answer")
        self.assertIsNone(second_state, "the second back-end is still there 10 s after its answer")
        # a reap timer without a renew runs again at once: mavisd then uses its CPU without a request
        self.assertLess(busy, os.sysconf("SC_CLK_TCK") // 2, "CPU time of mavisd in 3 s without a request (ticks)")


if __name__ == "__main__":
    unittest.main()
