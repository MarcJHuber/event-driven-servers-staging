"""The retirement exit of a worker writes its buffered log records first (logs_drain() in utils.c).

When a worker retires, it ends its idle plain UDP contexts (or its last context ends) and it exits.
The CONN-STOP records and the records of the last requests can still be in the buffer of an
asynchronous log destination (file or pipe). The worker must write them before it exits, and it must
exit within its bound also when a destination cannot take them.

The daemons run with tactest/spawnd_hook.c (LD_PRELOAD): "in-drain" shows that the worker waits in the drain,
"report-at" and "report-last" when it reported its first and its last loss (all CLOCK_MONOTONIC of the worker),
so that the time of the drain does not include the stop of spawnd or the delays of this test process.
"drain-timeout" has the timeout of the first drain wait, and "monotonic-at" stops the clock of the worker.
"""

import errno
import fcntl
import glob
import os
import re
import signal
import struct
import termios
import time
import unittest

import test_radius
from tactest import LINUX, DaemonTestCase
from tactest.daemon import alive, children, proc_stat
from tactest.tacacs import ACCT_FLAG_START
from test_radius_udp_queue import SpawndHook

BOUND = 1.0     # LOGS_DRAIN_SECONDS in utils.c
LOG = """
	log %s {
		destination = "%s"
		connection format = "$${msgid} $${peer.address} $${peer.port}%s"
		buffer limit = 1000000
	}
	connection log = %s
"""
FILE = "$tmp/connection.log"
TACACS_POLICY = """
	user alice { password pap = clear alicepw }
	ruleset {
		rule { script { permit } }
	}
"""
RECORD = r"(?m) (CONN-START|CONN-STOP) ([0-9.]+) (\d+)"
LINE = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4} CONN-(?:START|STOP) [0-9.]+ \d+%s"     # the default prefix
PREFIX = len("2026-01-01 00:00:00 +0000 ")
DEBUG = 1 << 20     # DNS: no output here, but report() writes "Exiting." to stderr_path
LOST = "not written at exit"
TIMEOUT_REPORT = r"(?m)log destination '%s' \(%s\): [1-9]\d* bytes not written at exit$"
ERROR_REPORT = r"(?m)log destination '%s' \(%s\): [1-9]\d* bytes not written at exit: %s$"
EXACT_REPORT = r"(?m)log destination '%s' \(%s\): %d bytes not written at exit%s$"
F_OFD_SETLK = getattr(fcntl, "F_OFD_SETLK", 37)     # Linux; the fcntl module has it from Python 3.13
F_SETPIPE_SZ = getattr(fcntl, "F_SETPIPE_SZ", 1031)
F_GETPIPE_SZ = getattr(fcntl, "F_GETPIPE_SZ", 1032)
PIPE_SIZE = 8192    # a record with PAD bytes of padding takes about 4050 bytes; the tests queue more than 2
PAD = 4000
RESPAWN = 5         # utils.c log_start(): no new pipe command within 5 s of the last one
SLEEPER = "|echo $$$$ > '$tmp/reader.pid'; exec sleep 600"     # a pipe command that never reads


def log_config(dest, pad=0, name="connection"):
    return LOG % (name, dest, " " + "x" * pad if pad else "", name)


def records(log, kind):
    return sorted((addr, port) for k, addr, port in re.findall(RECORD, log) if k == kind)


def line_length(kind, client, pad=0):
    """The bytes of one record of log_config() with the default prefix."""
    return PREFIX + len("%s %s %s" % (kind, *client)) + (1 + pad if pad else 0) + 1


def process_state(pid):
    with open("/proc/%d/stat" % pid) as f:
        return f.read().rsplit(") ", 1)[1][0]


def process_name(pid):
    with open("/proc/%d/comm" % pid) as f:
        return f.read().strip()


def wait_for(condition, timeout):
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)
    return condition()


def take_lock(f):
    """Take a write lock of the open file description of f on the whole file; False while another process holds one."""
    try:
        fcntl.fcntl(f, F_OFD_SETLK, struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0))
    except (BlockingIOError, PermissionError):     # EAGAIN, EACCES
        return False
    return True


@unittest.skipUnless(LINUX, "workers through /proc, LD_PRELOAD")
class ExitBase(DaemonTestCase):
    CONFIG = None

    def start(self, config, **kw):
        hook = SpawndHook(self)
        hook.arm("drain-poll")
        d = hook.start_daemon(config, debug=DEBUG, **kw)
        d.hook = hook
        d.clients = []      # (address, port) of each client, from the side of the test
        self.addCleanup(lambda: os.path.exists(hook.path("report-paused")) and hook.arm("report-go"))
        self.addCleanup(lambda: os.path.exists(hook.path("drain-paused")) and hook.arm("drain-go"))
        return d

    def access(self, d):
        c = self.radius(test_radius.SECRET, daemon=d, source=test_radius.NAS)
        d.clients.append(c.sock.getsockname()[:2])
        r = c.access_request("alice", "alicepw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)

    def worker_of(self, d):
        (worker,) = d.workers()
        d.baseline.forget(worker)
        return worker

    def idle_udp_contexts(self, n, dest=FILE, extra="", pad=0, wait_written=True, **kw):
        d = self.start(log_config(dest, pad) + extra + test_radius.POLICY, udp=True, **kw)
        worker = self.worker_of(d)
        for _ in range(n):
            self.access(d)     # each client has its own source port: its own context
        self.assertEqual(list(d.workers()), [worker])
        if wait_written:
            self.assertTrue(wait_for(lambda: len(records(self.read_log(d), "CONN-START")) == n, 3), self.read_log(d))
        return d, worker

    def two_files(self, n=1):
        """Destinations "connection" and, after it in the walk, "connection2"; n idle UDP contexts in both files."""
        second = log_config("$tmp/connection2.log", name="connection2")
        d, worker = self.idle_udp_contexts(n, extra=second)
        self.assertTrue(wait_for(lambda: len(records(self.read_log(d, "connection2.log"), "CONN-START")) == n, 3))
        return d, worker

    def read_log(self, d, name="connection.log"):
        try:
            with open(os.path.join(d.tmp, name)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def stderr(self, d):
        with open(d.stderr_path) as f:
            return f.read()

    def exited(self, d, pid, timeout=10.0):
        """Wait for the process to exit; check that it exited normally; return its stderr text."""
        self.assertTrue(wait_for(lambda: not alive(pid), timeout), "process %d did not exit in %.0f s" % (pid, timeout))
        problems = d.baseline.marker() + d.baseline.sanitizer()
        d.baseline = None   # the master can be gone on purpose: no census and no login probe
        self.assertEqual(problems, [])
        err = self.stderr(d)
        self.assertRegex(err, rf"(?m)^{pid}: .* Exiting\.$", "the process did not exit normally")
        status = [line.split(" - ")[-1] for line in err.splitlines() if line.startswith("%d: " % pid) and "exit status" in line]
        self.assertEqual(status, ["exit status=0"], "the process did not exit with status 0")
        self.assertNotIn("dropping records", err, "a record did not get into the buffer: not a test of the exit")
        return err

    def marker(self, d, name, pid):
        """The CLOCK_MONOTONIC time of a preload marker; the marker must come from pid."""
        with open(d.hook.path(name)) as f:
            who, when = f.read().split()
        self.assertEqual(int(who), pid, "%s from another process" % name)
        return float(when)

    def in_drain(self, d, worker):
        """Wait until the worker waits in the drain (its first poll() with no descriptor); return that time."""
        path = d.hook.path("in-drain")
        self.assertTrue(wait_for(lambda: os.path.exists(path), 5), "the worker did not wait in the drain")
        return self.marker(d, "in-drain", worker)

    def late(self, entered):
        """time.monotonic() and the markers use the same clock: a release later than this does not test recovery."""
        return time.monotonic() > entered + BOUND - 0.3

    def recovered(self, d, worker, late):
        """After a release in the drain: the normal exit checks first, then a late release skips the rest."""
        err = self.exited(d, worker, 3)
        if late:
            self.skipTest("setup not established: the test process released the destination late in the drain")
        self.assertNotIn(LOST, err)
        return err

    def paused_in_drain(self, d, worker):
        """Wait until the hook holds the worker in its first drain wait ("pause-drain")."""
        self.assertTrue(wait_for(lambda: os.path.exists(d.hook.path("drain-paused")), 5), "the worker did not wait in the drain")
        return self.marker(d, "in-drain", worker)

    def expire_and_resume(self, d):
        """Move the clock of the worker past the deadline of the drain, then let its paused wait go on."""
        offset = d.hook.path("monotonic-offset")
        with open(offset + ".new", "w") as f:
            f.write("100")
        os.replace(offset + ".new", offset)
        d.hook.arm("drain-go")

    def waited(self, d):
        return os.path.exists(d.hook.path("in-drain"))

    def check_bound(self, d, pid):
        """From the first wait of the drain to its first and to its last loss report, on the clock of the worker.
        The first wait asks for 5 ms: no busy loop and no long sleep."""
        self.assertEqual(self.marker(d, "drain-timeout", pid), 5, "the first wait of the drain does not ask for 5 ms")
        entered = self.marker(d, "in-drain", pid)
        for name in ("report-at", "report-last"):
            t = self.marker(d, name, pid) - entered
            self.assertGreater(t, BOUND - 0.3, "the drain did not wait for its bound (%s)" % name)
            self.assertLess(t, BOUND + 0.8, "the drain waited longer than its bound (%s)" % name)

    def check_lines(self, log, pad=0):
        """Each line is one whole record with the default prefix (and all its padding)."""
        lines = log.split("\n")
        self.assertEqual(lines[-1], "", "the last record is not whole")
        for line in lines[:-1]:
            self.assertRegex(line, "^%s$" % (LINE % (" x{%d}" % pad if pad else "")))

    def check_stops(self, log, n, d=None, pad=0):
        """Exactly one CONN-STOP for each CONN-START; with d, the CONN-START records are those of the clients."""
        self.check_lines(log, pad)
        starts = records(log, "CONN-START")
        self.assertEqual(len(starts), n, log)
        if d is not None:
            self.assertEqual(starts, sorted((a, str(p)) for a, p in d.clients), log)
        self.assertEqual(records(log, "CONN-STOP"), starts, "not exactly one CONN-STOP record for each context:\n" + log)

    def check_complete(self, log, n, pad, d):
        self.assertEqual(len(log.split("\n")) - 1, 2 * n)
        self.check_stops(log, n, d, pad)

    def lock(self, path):
        """Hold a lock of the open file description on the whole file, against the F_SETLK of the worker.

        The worker holds its own lock while it writes a record: wait until it releases it."""
        f = open(path, "a")  # noqa: SIM115 (the lock lives until the file is closed)
        self.addCleanup(f.close)
        self.assertTrue(wait_for(lambda: take_lock(f), 5), "the worker did not release its lock of " + path)
        return f

    def stop_spawnd(self, d):
        d.proc.terminate()     # SCM_MAY_DIE
        d.proc.wait(10)

    def login(self, d):
        user = "tactest-generation-%d" % d.generation
        with d.connect() as c:
            d.clients.append(c.sock.getsockname()[:2])
            self.assertTrue(c.pap(user, "tactest").ok)
        return user

    def reader_pid(self, d):
        path = os.path.join(d.tmp, "reader.pid")

        def pid():
            try:
                with open(path) as f:
                    return f.read().strip()
            except FileNotFoundError:   # the shell of the command makes it
                return ""
        self.assertTrue(wait_for(pid, 5), "the command of the pipe did not start")
        reader = int(pid())
        st = proc_stat(reader)
        self.assertIsNotNone(st, "the command of the pipe ended at once")
        self.reader_start = st[2]
        self.addCleanup(lambda: self.running(reader) and os.kill(reader, signal.SIGKILL))
        return reader

    def running(self, reader):
        """The command of the pipe runs: not a later process with the same pid."""
        return alive(reader, self.reader_start)

    def signal_reader(self, reader, sig):
        """Send sig to the command of the pipe, never to a later process with the same pid."""
        self.assertTrue(self.running(reader), "the command of the pipe ended")
        os.kill(reader, sig)

    def small_pipe(self, reader):
        """The pipe of the command takes PIPE_SIZE bytes: the records of the test do not fit."""
        fd = os.open("/proc/%d/fd/0" % reader, os.O_RDONLY | os.O_NONBLOCK)
        try:
            fcntl.fcntl(fd, F_SETPIPE_SZ, PIPE_SIZE)
            capacity = fcntl.fcntl(fd, F_GETPIPE_SZ)
        finally:
            os.close(fd)
        if capacity > PIPE_SIZE:    # the kernel gives at least one memory page
            self.skipTest("the pipe holds %d bytes, not %d: the records of the test fit in it" % (capacity, PIPE_SIZE))
        self.assertEqual(capacity, PIPE_SIZE)

    def pipe_read(self, reader):
        """The command took every byte of its pipe and sleeps (in read())."""
        fd = os.open("/proc/%d/fd/0" % reader, os.O_RDONLY | os.O_NONBLOCK)
        try:
            queued = struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0" * 4))[0]
        finally:
            os.close(fd)
        return queued == 0 and process_state(reader) == "S" and self.running(reader)

    def output_complete(self, d, reader):
        """The command (cat >> connection.log) wrote every byte that its pipe took: two checks 50 ms apart."""
        size = len(self.read_log(d))
        if not self.pipe_read(reader):
            return False
        time.sleep(0.05)
        return self.pipe_read(reader) and len(self.read_log(d)) == size


class ExitLog(ExitBase):
    """E1: the CONN-STOP records of the contexts that the retirement ends."""

    def test_conn_stop_of_idle_udp_context_when_spawnd_goes_away(self):
        d, worker = self.idle_udp_contexts(1)
        os.kill(d.pid, signal.SIGKILL)     # not SIGTERM: spawnd_exit() sends SCM_MAY_DIE, another path
        d.proc.wait()
        self.exited(d, worker)
        self.check_stops(self.read_log(d), 1, d)

    def test_conn_stop_of_idle_udp_context_when_spawnd_stops(self):
        d, worker = self.idle_udp_contexts(1)
        self.stop_spawnd(d)
        err = self.exited(d, worker)
        self.assertFalse(self.waited(d), "the drain waited, with nothing held back")
        self.assertNotIn(LOST, err)
        self.check_stops(self.read_log(d), 1, d)

    def test_conn_stop_of_two_idle_udp_contexts_when_spawnd_stops(self):
        d, worker = self.idle_udp_contexts(2)
        self.stop_spawnd(d)
        self.exited(d, worker)
        self.check_stops(self.read_log(d), 2, d)

    def test_records_of_the_last_tcp_connection_at_the_retire_limit(self):
        # the worker retires at its first connection; it exits when the client closes it
        d = self.start(log_config(FILE) + "\tretire limit = 1\n" + TACACS_POLICY)
        worker = self.worker_of(d)
        c = self.connect(daemon=d)
        d.clients.append(c.sock.getsockname()[:2])
        r = c.acct("alice", ["task_id=42", "service=shell", "cmd=show version <cr>"], flags=ACCT_FLAG_START)
        self.assertEqual(r.status_name, "SUCCESS", r)
        c.close()
        self.exited(d, worker)
        self.check_stops(self.read_log(d), 1, d)
        self.assertEqual(self.read_log(d, "accounting.log").count("show version"), 1, self.read_log(d, "accounting.log"))


class ExitPipe(ExitBase):
    """E2: a pipe destination gets the records before the worker closes the pipe."""

    READER = "cat >> '$tmp/connection.log'; touch '$tmp/reader.done'"

    def reader_done(self, d):
        self.assertTrue(wait_for(lambda: os.path.exists(os.path.join(d.tmp, "reader.done")), 5),
                        "the command of the pipe did not get its end of file")

    def stops(self, n):
        d, worker = self.idle_udp_contexts(n, dest="|" + self.READER)
        self.stop_spawnd(d)
        self.exited(d, worker)
        self.reader_done(d)
        self.check_stops(self.read_log(d), n, d)

    def test_pipe_conn_stop_of_idle_udp_context_when_spawnd_stops(self):
        self.stops(1)

    def test_pipe_conn_stop_of_two_idle_udp_contexts_when_spawnd_stops(self):
        self.stops(2)

    def stopped_reader(self, n=15):
        """A pipe of PIPE_SIZE bytes to a command (cat) that the test stops: n contexts fill it and the buffer."""
        d = self.start(log_config("|echo $$$$ > '$tmp/reader.pid'; exec cat >> '$tmp/connection.log'", PAD)
                       + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        reader = self.reader_pid(d)
        self.assertTrue(wait_for(lambda: process_name(reader) == "cat" and self.running(reader), 5), "the command did not start cat")
        self.small_pipe(reader)
        self.signal_reader(reader, signal.SIGSTOP)
        self.addCleanup(lambda: self.running(reader) and os.kill(reader, signal.SIGCONT))
        self.assertTrue(wait_for(lambda: process_state(reader) == "T" and self.running(reader), 2), "the command did not stop")
        for _ in range(n - 1):
            self.access(d)
        return d, worker, reader

    def test_pipe_full_then_the_reader_starts_during_the_drain(self):
        # the test stops the command (cat) until drain entry
        d, worker, reader = self.stopped_reader()
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        self.signal_reader(reader, signal.SIGCONT)
        self.recovered(d, worker, self.late(entered))
        self.assertTrue(wait_for(lambda: not self.running(reader), 5), "the command did not get its end of file")
        self.check_complete(self.read_log(d), 15, PAD, d)

    def test_expired_drain_does_not_resume_a_pipe_write(self):
        # the pipe gets free while the hook holds the worker in its first drain wait; then the deadline is over
        d, worker, reader = self.stopped_reader()
        d.hook.arm("pause-drain")
        self.stop_spawnd(d)
        self.paused_in_drain(d, worker)
        self.signal_reader(reader, signal.SIGCONT)
        self.assertTrue(wait_for(lambda: self.output_complete(d, reader), 5), "the command did not read the pipe")
        written = self.read_log(d)
        whole = written.split("\n")[:-1]
        self.assertTrue(whole, "the pipe took no whole record")
        for line in whole:
            kind, address, port = re.search(RECORD, line).groups()
            self.assertEqual(len(line) + 1, line_length(kind, (address, port), PAD), line)
        self.expire_and_resume(d)
        err = self.exited(d, worker, 3)
        self.assertTrue(wait_for(lambda: not self.running(reader), 5), "the command did not get its end of file")
        self.assertEqual(len(self.read_log(d)), len(written), "a pipe write after the deadline")
        total = sum(line_length(kind, c, PAD) for kind in ("CONN-START", "CONN-STOP") for c in d.clients)
        self.assertRegex(err, EXACT_REPORT % ("connection", r"echo .*connection\.log'", total - len(written), ""))
        self.assertEqual(err.count(LOST), 1, err)


class ExitHeldBack(ExitBase):
    """E2, E3: another process holds the file lock, so the records wait in the buffer."""

    def released_during_the_drain(self, d, worker, lock):
        entered = self.in_drain(d, worker)
        lock.close()
        self.recovered(d, worker, self.late(entered))
        self.check_stops(self.read_log(d), 1, d)

    def test_conn_stop_written_when_the_lock_goes_away(self):
        d, worker = self.idle_udp_contexts(1)
        lock = self.lock(os.path.join(d.tmp, "connection.log"))
        self.stop_spawnd(d)
        self.released_during_the_drain(d, worker, lock)

    def test_worker_sighup_conn_stop_written_when_the_lock_goes_away(self):
        d, worker = self.idle_udp_contexts(1)
        lock = self.lock(os.path.join(d.tmp, "connection.log"))
        os.kill(worker, signal.SIGHUP)  # catchhup() in periodics(); the exit comes from free_ended() -> context_free()
        self.released_during_the_drain(d, worker, lock)

    def test_retire_timeout_conn_stop_written_when_the_lock_goes_away(self):
        d, worker = self.idle_udp_contexts(1, extra="\tretire timeout = 1\n")
        lock = self.lock(os.path.join(d.tmp, "connection.log"))
        self.released_during_the_drain(d, worker, lock)

    def held_back_access_record(self):
        d = self.start(test_radius.POLICY)
        worker = self.worker_of(d)
        path = os.path.join(d.tmp, "authentication.log")
        lock = self.lock(path)
        user = self.login(d)
        with open(path) as f:
            self.assertNotIn(user, f.read(), "the lock did not hold the record back")
        return d, worker, path, lock, user

    def test_access_record_of_the_last_request_written_when_the_lock_goes_away(self):
        d, worker, path, lock, user = self.held_back_access_record()
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        lock.close()
        self.recovered(d, worker, self.late(entered))
        with open(path) as f:
            self.assertEqual(f.read().count(user), 1, "not exactly one access record of the last request")

    def test_new_file_at_the_path_of_a_moved_file_gets_its_records(self):
        # destination "connection" opens authorization.log at CONN-START; then the file moves away and stays locked.
        # Destination "authorization" (base configuration) opens the new file at that path: one path, two files.
        d = self.start(log_config("$tmp/authorization.log") + test_radius.POLICY)
        worker = self.worker_of(d)
        path = os.path.join(d.tmp, "authorization.log")
        moved = os.path.join(d.tmp, "moved.log")
        user = "tactest-generation-%d" % d.generation
        with d.connect() as c:
            d.clients.append(c.sock.getsockname()[:2])
            self.assertTrue(c.pap(user, "tactest").ok)
            self.assertTrue(wait_for(lambda: records(self.read_log(d, "authorization.log"), "CONN-START"), 3))
            self.assertNotIn(user, self.read_log(d, "authorization.log"), "destination \"authorization\" wrote early")
            os.rename(path, moved)
            self.lock(moved)
            lock = self.lock(path)  # the new file
            self.assertEqual(c.author(user, ["service=shell", "cmd="]).status_name, "PASS_ADD")
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        lock.close()
        late = self.late(entered)
        err = self.exited(d, worker, BOUND + 8)
        if late:
            self.skipTest("setup not established: the test process released the destination late in the drain")
        log = self.read_log(d, "authorization.log")
        self.assertEqual(log.count(user), 1, "the record of the new file is not written:\n" + log)
        self.assertNotIn("CONN-", log)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", re.escape(path)))
        self.assertEqual(err.count(LOST), 1, err)

    def test_worker_exits_at_the_bound_when_the_lock_stays(self):
        d, worker, path, _lock, user = self.held_back_access_record()
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.check_bound(d, worker)
        self.assertRegex(err, TIMEOUT_REPORT % ("authentication", re.escape(path)))
        self.assertNotIn(user, self.read_log(d, "authentication.log"))

    def test_locked_first_destination_does_not_hold_back_a_write(self):
        d, worker = self.two_files()
        path = os.path.join(d.tmp, "connection.log")
        self.lock(path)
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.check_bound(d, worker)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", re.escape(path)))
        self.assertEqual(err.count(LOST), 1, err)
        self.check_stops(self.read_log(d, "connection2.log"), 1, d)
        self.assertEqual(records(self.read_log(d), "CONN-STOP"), [])

    def test_later_destination_recovers_while_the_first_stays_locked(self):
        d, worker = self.two_files()
        path = os.path.join(d.tmp, "connection.log")
        self.lock(path)
        lock = self.lock(os.path.join(d.tmp, "connection2.log"))
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        lock.close()
        late = self.late(entered)
        err = self.exited(d, worker, BOUND + 8)
        if late:
            self.skipTest("setup not established: the test process released the destination late in the drain")
        self.check_stops(self.read_log(d, "connection2.log"), 1, d)
        self.check_bound(d, worker)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", re.escape(path)))
        self.assertEqual(err.count(LOST), 1, err)
        self.assertEqual(records(self.read_log(d), "CONN-STOP"), [])

    def test_expired_drain_starts_no_write(self):
        # the lock goes away while the hook holds the worker in its first drain wait; then the deadline is over
        d, worker, path, lock, user = self.held_back_access_record()
        d.hook.arm("pause-drain")
        self.stop_spawnd(d)
        self.paused_in_drain(d, worker)
        with open(path) as f:
            before = f.read()
        lock.close()
        self.expire_and_resume(d)
        err = self.exited(d, worker, 3)
        with open(path) as f:
            self.assertEqual(f.read(), before, "a write started after the deadline")
        self.assertNotIn(user, before)
        self.assertRegex(err, TIMEOUT_REPORT % ("authentication", re.escape(path)))
        self.assertEqual(err.count(LOST), 1, err)

    def test_one_bound_for_two_blocked_destinations_and_a_free_one_gets_its_records(self):
        d = self.start(log_config(FILE) + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        self.assertTrue(wait_for(lambda: records(self.read_log(d), "CONN-START"), 3))
        paths = [os.path.join(d.tmp, name + ".log") for name in ("authentication", "accounting")]
        for p in paths:
            self.lock(p)
        user = self.login(d)        # an access record for the locked authentication log
        c = self.connect(daemon=d)
        d.clients.append(c.sock.getsockname()[:2])
        self.assertEqual(c.acct("alice", ["task_id=7", "service=shell", "cmd=exit <cr>"]).status_name, "SUCCESS")
        c.close()
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND * 2 + 8)
        self.check_bound(d, worker)     # both reports: one bound for both destinations, not one each
        for name, p in zip(("authentication", "accounting"), paths, strict=True):
            self.assertRegex(err, TIMEOUT_REPORT % (name, re.escape(p)))
        self.assertEqual(err.count(LOST), 2, err)
        self.check_stops(self.read_log(d), 3, d)    # the RADIUS context and the two TACACS+ connections
        self.assertNotIn(user, self.read_log(d, "authentication.log"))


class ExitDeadline(ExitBase):
    """The deadline holds also while a destination takes bytes; reports come after the last write."""

    def no_write_after_the_deadline(self, offset):
        # the hook writes 10 bytes of the first CONN-STOP and moves the clock of the worker by offset seconds
        d, worker = self.two_files()
        with open(d.hook.path("short-write-log"), "w") as f:
            f.write(str(offset))
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(os.path.exists(d.hook.path("short-write-log")), "the hook did not shorten a write")
        self.assertFalse(os.path.exists(d.hook.path("late-seek")), "a lock and a seek of connection2.log after the deadline")
        for name in ("connection", "connection2"):
            log = self.read_log(d, name + ".log")
            start = log.split("\n")[0] + "\n"
            written = 10 if name == "connection" else 0
            self.assertEqual(len(log), len(start) + written, "a write after the deadline:\n" + log)
            left = len(start) - 1 - written    # the CONN-STOP line is 1 byte shorter than the CONN-START line
            self.assertRegex(err, EXACT_REPORT % (name, re.escape(os.path.join(d.tmp, name + ".log")), left, ""))

    def clock_at(self, d, ns):
        """The CLOCK_MONOTONIC clock of the daemon stands at ns nanoseconds."""
        path = d.hook.path("monotonic-at")
        with open(path + ".new", "w") as f:
            f.write("%d.%09d" % divmod(ns, 10**9))
        os.replace(path + ".new", path)

    def drain_at(self, after):
        """The clock stands still from before the retirement: the drain takes its deadline from that time. The lock
        goes away while the hook holds the first drain wait; then the clock moves on by after ns, and the wait goes
        on."""
        d, worker = self.idle_udp_contexts(1)
        path = os.path.join(d.tmp, "connection.log")
        lock = self.lock(path)
        start = time.monotonic_ns() + 10**8     # a little ahead: the clock does not go back
        self.clock_at(d, start)
        d.hook.arm("pause-drain")
        self.stop_spawnd(d)
        self.paused_in_drain(d, worker)
        before = self.read_log(d)
        lock.close()
        self.clock_at(d, start + after)
        d.hook.arm("drain-go")
        return d, path, before, self.exited(d, worker, 5)

    def test_no_write_at_the_deadline(self):
        d, path, before, err = self.drain_at(int(BOUND * 10**9))
        self.assertEqual(self.read_log(d), before, "a write at the deadline")
        self.assertRegex(err, EXACT_REPORT % ("connection", re.escape(path), len(before) - 1, ""))
        self.assertEqual(err.count(LOST), 1, err)

    def test_write_just_before_the_deadline(self):
        d, path, before, err = self.drain_at(int(BOUND * 10**9) - 1)
        self.assertNotIn(LOST, err)
        self.check_stops(self.read_log(d), 1, d)

    def test_write_error_does_not_reopen_the_file(self):
        # the file moves to a directory (the hook knows it by its name), and its CONN-STOP write fails (ENOSPC)
        d, worker = self.idle_udp_contexts(1)
        path = os.path.join(d.tmp, "connection.log")
        moved = os.path.join(d.tmp, "moved", "connection.log")
        os.mkdir(os.path.dirname(moved))
        start = self.read_log(d)
        os.rename(path, moved)
        d.hook.arm("enospc-log")
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(os.path.exists(d.hook.path("enospc-log")), "the hook did not fail a write")
        self.assertFalse(os.path.exists(path), "the drain opened the file again")
        with open(moved) as f:
            self.assertEqual(f.read(), start)
        enospc = ": " + re.escape(os.strerror(errno.ENOSPC))
        self.assertRegex(err, EXACT_REPORT % ("connection", re.escape(path), len(start) - 1, enospc))
        self.assertEqual(err.count(LOST), 1, err)

    def test_no_write_after_the_deadline_while_a_destination_takes_bytes(self):
        self.no_write_after_the_deadline(100)

    def test_no_write_after_the_deadline_after_a_stop_of_25_days(self):
        self.no_write_after_the_deadline(2147584)     # the seconds times 1000 do not fit into 32 bits

    def test_each_destination_gets_a_write_in_each_pass_and_a_file_keeps_its_lock(self):
        # each write to the two files takes 10 bytes and 300 ms: neither file takes its CONN-STOP before the deadline
        d, worker = self.two_files()
        start = {name: self.read_log(d, name + ".log") for name in ("connection", "connection2")}
        d.hook.arm("slow-write-log")
        d.hook.arm("pause-report")
        self.stop_spawnd(d)
        paused = d.hook.path("report-paused")
        unlock = struct.pack("hhqqi", fcntl.F_UNLCK, os.SEEK_SET, 0, 0, 0)
        # another writer of connection.log: it adds "X\n" each time that it gets the lock, until the first loss report
        end = time.monotonic() + BOUND + 8
        with open(os.path.join(d.tmp, "connection.log"), "a") as f:
            while not os.path.exists(paused) and alive(worker) and time.monotonic() < end:
                if take_lock(f):
                    f.write("X\n")
                    f.flush()
                    fcntl.fcntl(f, F_OFD_SETLK, unlock)
                time.sleep(0.005)
            self.assertTrue(os.path.exists(paused), "no loss report")
            with open(os.path.join(d.tmp, "connection2.log"), "a") as f2:
                for lock in (f, f2):
                    self.assertTrue(take_lock(lock), "the worker holds a file lock while it reports")
                    fcntl.fcntl(lock, F_OFD_SETLK, unlock)
        d.hook.arm("report-go")
        err = self.exited(d, worker, BOUND + 8)
        for name in ("connection", "connection2"):
            log = self.read_log(d, name + ".log")
            m = re.fullmatch(r"(?:X\n)*([^X]*)(?:X\n)*", log[len(start[name]):])
            self.assertIsNotNone(m, "another process wrote between two writes of the drain:\n" + log)
            self.assertGreaterEqual(len(m.group(1)), 10, "no write of the drain to %s.log:\n%s" % (name, log))
            self.assertRegex(err, TIMEOUT_REPORT % (name, re.escape(os.path.join(d.tmp, name + ".log"))))
        self.assertEqual(err.count(LOST), 2, err)

    def test_two_destinations_of_one_file_do_not_mix_their_records(self):
        # file locks do not separate the destinations of one process; each write takes 10 bytes and 300 ms.
        # The second destination names the file by another path.
        d, worker = self.idle_udp_contexts(1, extra=log_config("$tmp/./connection.log", name="connection2"), wait_written=False)
        self.assertTrue(wait_for(lambda: len(records(self.read_log(d), "CONN-START")) == 2, 3), self.read_log(d))
        start = self.read_log(d)
        d.hook.arm("slow-write-log")
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        written = self.read_log(d)[len(start):]
        stop = start.split("\n")[0].replace("CONN-START", "CONN-STOP") + "\n"
        self.assertGreaterEqual(len(written), 10, "no write of the drain")
        self.assertLess(len(written), len(stop), "the slow writes did not hold the drain to its deadline")
        for i, c in enumerate(written):     # a part of one CONN-STOP record; the clock can give other digits
            same = c.isdigit() if i < PREFIX and stop[i].isdigit() else c == stop[i]
            self.assertTrue(same, "the records of the two destinations are mixed:\n" + start + written)
        self.assertEqual(err.count(LOST), 2, err)

    def test_second_destination_of_a_file_waits_while_the_first_has_bytes(self):
        # the first CONN-STOP write takes 10 bytes, the next one gets EAGAIN: the file lock is free between them
        d, worker = self.idle_udp_contexts(1, extra=log_config(FILE, name="connection2"), wait_written=False)
        self.assertTrue(wait_for(lambda: len(records(self.read_log(d), "CONN-START")) == 2, 3), self.read_log(d))
        d.hook.arm("again-log")
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(os.path.exists(d.hook.path("again-log")), "the hook did not shorten a write")
        self.assertTrue(os.path.exists(d.hook.path("again-failed")), "the hook did not fail a write with EAGAIN")
        self.assertNotIn(LOST, err)
        log = self.read_log(d)
        self.assertEqual(len(log.split("\n")) - 1, 4, log)
        self.check_lines(log)
        self.assertEqual(records(log, "CONN-STOP"), records(log, "CONN-START"), log)

    def test_second_destination_of_a_file_does_not_write_after_a_write_error_of_the_first(self):
        # the first CONN-STOP write takes 10 bytes, the next one fails (ENOSPC): those 10 bytes are an unfinished record
        d, worker = self.idle_udp_contexts(1, extra=log_config(FILE, name="connection2"), wait_written=False)
        self.assertTrue(wait_for(lambda: len(records(self.read_log(d), "CONN-START")) == 2, 3), self.read_log(d))
        start = self.read_log(d)
        d.hook.arm("enospc-next-log")
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(os.path.exists(d.hook.path("enospc-next-log")), "the hook did not shorten a write")
        self.assertFalse(os.path.exists(d.hook.path("enospc-log")), "the hook did not fail a write")
        written = self.read_log(d)[len(start):]
        self.assertEqual(len(written), 10, "a write after the unfinished record:\n" + start + written)
        self.assertNotIn("\n", written)
        enospc = re.escape(os.strerror(errno.ENOSPC))
        for name in ("connection", "connection2"):
            self.assertRegex(err, ERROR_REPORT % (name, re.escape(os.path.join(d.tmp, "connection.log")), enospc))
        self.assertEqual(err.count(LOST), 2, err)
        self.assertFalse(self.waited(d), "the drain waited for a destination that cannot write")

    @unittest.skipUnless(os.path.exists("/dev/full"), "no /dev/full")
    def test_a_blocked_report_does_not_hold_back_a_write(self):
        # the first destination fails (/dev/full); the hook holds its report until the test lets it go
        logs = log_config("/dev/full") + log_config(FILE, name="connection2")
        d = self.start(logs + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        self.assertTrue(wait_for(lambda: records(self.read_log(d), "CONN-START"), 3))
        d.hook.arm("pause-report")
        self.stop_spawnd(d)
        self.assertTrue(wait_for(lambda: os.path.exists(d.hook.path("report-paused")), 5), "no loss report")
        self.check_stops(self.read_log(d), 1, d)     # destination "connection2" writes connection.log
        d.hook.arm("report-go")
        err = self.exited(d, worker)
        self.assertRegex(err, ERROR_REPORT % ("connection", "/dev/full", re.escape(os.strerror(28))))

    def test_write_error_is_final_and_report_follows_recovery(self):
        # connection.log: its CONN-STOP write fails once (ENOSPC); connection2.log: locked until drain entry
        d, worker = self.two_files()
        start = self.read_log(d)
        lock = self.lock(os.path.join(d.tmp, "connection2.log"))
        d.hook.arm("enospc-log")
        d.hook.arm("pause-report")
        self.stop_spawnd(d)
        entered, paused = d.hook.path("in-drain"), d.hook.path("report-paused")
        self.assertTrue(wait_for(lambda: os.path.exists(entered) or os.path.exists(paused), 5), "no drain wait, no loss report")
        self.assertTrue(os.path.exists(entered), "a loss report came before the drain wait")
        drain = self.marker(d, "in-drain", worker)
        lock.close()
        late = self.late(drain)
        self.assertTrue(wait_for(lambda: os.path.exists(paused) or not alive(worker), BOUND + 5))
        self.assertFalse(os.path.exists(d.hook.path("enospc-log")), "the hook did not fail a write")
        self.assertEqual(self.read_log(d), start, "a write to connection.log after its write error")
        self.assertTrue(os.path.exists(paused), "no loss report")
        second = self.read_log(d, "connection2.log")     # while the hook holds the report
        d.hook.arm("report-go")
        err = self.exited(d, worker)
        if late:
            self.skipTest("setup not established: the test process released the destination late in the drain")
        self.check_stops(second, 1, d)
        path = re.escape(os.path.join(d.tmp, "connection.log"))
        self.assertRegex(err, EXACT_REPORT % ("connection", path, len(start) - 1, ": " + re.escape(os.strerror(errno.ENOSPC))))
        self.assertEqual(err.count(LOST), 1, err)


class ExitEmptyRecord(ExitBase):
    """A record of 0 bytes (empty format, prefix and postfix) leaves nothing for the drain."""

    def test_empty_async_record_does_not_wait_or_report_loss(self):
        empty = """
	log connection {
		destination = "%s"
		prefix = ""
		postfix = ""
		connection format = ""
	}
	connection log = connection
""" % FILE
        d = self.start(empty + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.lock(os.path.join(d.tmp, "connection.log"))
        self.access(d)
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(self.waited(d), "the drain waited for a record of 0 bytes")
        self.assertNotIn(LOST, err)
        self.assertEqual(self.read_log(d), "")

    def only(self, prefix, postfix):
        return """
	log connection {
		destination = "%s"
		prefix = "%s"
		postfix = "%s"
		connection format = ""
	}
	connection log = connection
""" % (FILE, prefix, postfix)

    def test_prefix_only_async_record_is_written_before_retirement(self):
        self.one_part_only(self.only("$${msgid}", ""))

    def test_postfix_only_async_record_is_written_before_retirement(self):
        self.one_part_only(self.only("", "$${msgid}"))

    def one_part_only(self, config):
        d = self.start(config + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        written = wait_for(lambda: self.read_log(d) == "CONN-START", 3)
        self.stop_spawnd(d)
        err = self.exited(d, worker)
        self.assertTrue(written, "the event loop did not write the record: it waited for the retirement")
        self.assertEqual(self.read_log(d), "CONN-STARTCONN-STOP")
        self.assertNotIn(LOST, err)


class ExitCannotDrain(ExitBase):
    """E3: a destination that does not take its records."""

    def full_pipe_first(self):
        """A pipe that its command never reads, full with 2 records; a file destination after it in the walk."""
        second = log_config("$tmp/connection2.log", name="connection2")
        d = self.start(log_config(SLEEPER, PAD) + second + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        self.small_pipe(self.reader_pid(d))
        self.access(d)
        self.assertTrue(wait_for(lambda: len(records(self.read_log(d, "connection2.log"), "CONN-START")) == 2, 3))
        return d, worker

    def test_worker_exits_at_the_bound_when_the_command_does_not_read(self):
        # the full pipe comes first in the walk; the file after it must get its records
        d, worker = self.full_pipe_first()
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.check_bound(d, worker)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", r"echo .*sleep 600"))
        self.assertEqual(err.count(LOST), 1, err)
        self.check_stops(self.read_log(d, "connection2.log"), 2, d)

    def test_later_destination_recovers_behind_a_full_pipe(self):
        # the full pipe stays first in the walk; the file after it is locked until drain entry
        d, worker = self.full_pipe_first()
        lock = self.lock(os.path.join(d.tmp, "connection2.log"))
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        lock.close()
        late = self.late(entered)
        err = self.exited(d, worker, BOUND + 8)
        if late:
            self.skipTest("setup not established: the test process released the destination late in the drain")
        self.check_stops(self.read_log(d, "connection2.log"), 2, d)
        self.check_bound(d, worker)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", r"echo .*sleep 600"))
        self.assertEqual(err.count(LOST), 1, err)

    def test_command_ends_during_the_drain_write_error_is_final(self):
        # the command of the full pipe ends at drain entry: EPIPE; the drain starts no new command
        d = self.start(log_config(SLEEPER, PAD) + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        self.access(d)
        reader = self.reader_pid(d)
        started = time.monotonic()
        self.small_pipe(reader)
        self.access(d)
        time.sleep(max(0.0, started + RESPAWN + 1.5 - time.monotonic()))     # a new command would not be throttled
        d.hook.arm("pause-report")
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        self.signal_reader(reader, signal.SIGKILL)
        late = self.late(entered)
        paused = d.hook.path("report-paused")
        self.assertTrue(wait_for(lambda: os.path.exists(paused) or not alive(worker), BOUND + 5))
        self.assertTrue(os.path.exists(paused), "no loss report")
        # while the hook holds the report: no child other than the command that ended
        others = {p: st for p, st in children(worker).items() if (p, st[2]) != (reader, self.reader_start)}
        self.assertEqual(others, {}, "the drain started the command again")
        d.hook.arm("report-go")
        err = self.exited(d, worker, BOUND + 8)
        if late:
            self.skipTest("setup not established: the test process ended the command late in the drain")
        self.assertRegex(err, ERROR_REPORT % ("connection", r"echo .*sleep 600", re.escape(os.strerror(errno.EPIPE))))
        self.assertEqual(err.count(LOST), 1, err)
        with open(os.path.join(d.tmp, "reader.pid")) as f:
            self.assertEqual(f.read().strip(), str(reader), "the drain started the command again")

    @unittest.skipUnless(os.path.exists("/dev/full"), "no /dev/full")
    def test_failed_synchronous_destination_is_excluded(self):
        # the failed writes of a synchronous destination leave their bytes in its buffer: the drain is not for them
        d, worker = self.idle_udp_contexts(1, dest=">/dev/full", wait_written=False)
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(self.waited(d), "the drain waited for a synchronous destination")
        self.assertNotIn(LOST, err)

    @unittest.skipUnless(os.path.exists("/dev/full"), "no /dev/full")
    def test_worker_exits_at_once_when_each_write_fails(self):
        d, worker = self.idle_udp_contexts(1, dest="/dev/full", wait_written=False)
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        self.assertFalse(self.waited(d), "a write error is not a reason to wait")
        self.assertRegex(err, ERROR_REPORT % ("connection", "/dev/full", re.escape(os.strerror(28))))


class ExitRotated(ExitBase):
    """A rotated-out context with bytes counts as the current one."""

    def rotated(self):
        d = self.start(log_config("$tmp/conn-%S.log") + test_radius.POLICY, udp=True)
        worker = self.worker_of(d)
        paths = [os.path.join(d.tmp, "conn-%02d.log" % s) for s in range(60)]
        locks = [self.lock(p) for p in paths]      # every file the path can name: no record is written
        while time.time() % 1 > 0.3:    # CONN-START early in a second: its file is known
            time.sleep(0.01)
        second = int(time.time()) % 60
        self.access(d)
        if int(time.time()) % 60 != second:
            self.skipTest("the request crossed a second")
        time.sleep(1.2)                 # CONN-STOP in a later second: log_start() rotates the context of CONN-START out
        return d, worker, paths, locks, second

    def read(self, d):
        out = {}
        for p in glob.glob(os.path.join(glob.escape(d.tmp), "conn-*.log")):
            with open(p) as f:
                out[p] = f.read()
        return out

    def test_records_of_the_rotated_out_context_are_written(self):
        d, worker, paths, locks, second = self.rotated()
        self.stop_spawnd(d)
        entered = self.in_drain(d, worker)
        for f in locks:
            f.close()
        self.recovered(d, worker, self.late(entered))
        logs = self.read(d)
        for log in logs.values():
            self.check_lines(log)
        clients = sorted((a, str(p)) for a, p in d.clients)
        self.assertEqual(sorted(r for log in logs.values() for r in records(log, "CONN-START")), clients, logs)
        self.assertEqual(records(logs[paths[second]], "CONN-START"), clients, logs)
        self.assertEqual(sorted(r for log in logs.values() for r in records(log, "CONN-STOP")), clients, logs)
        self.assertEqual(records(logs[paths[second]], "CONN-STOP"), [], "the CONN-STOP record is in the rotated-out file")

    def test_each_locked_generation_is_reported_with_its_path(self):
        d, worker, paths, _locks, second = self.rotated()
        self.stop_spawnd(d)
        err = self.exited(d, worker, BOUND + 8)
        reported = re.findall(r"log destination 'connection' \((%s/conn-\d\d\.log)\): [1-9]\d* bytes not written at exit$"
                              % re.escape(d.tmp), err, re.MULTILINE)
        self.assertEqual(len(reported), 2, err)
        self.assertIn(paths[second], reported)
        self.assertEqual(len(set(reported)), 2, err)


class ExitSingleProcess(ExitBase):
    """Single process mode: the process retires at SIGTERM in periodics(), ends its idle UDP context and exits."""

    def start_single(self):
        return self.start(log_config(FILE) + test_radius.POLICY, udp=True, spawnd="\tsingle process = yes\n")

    def test_single_process_conn_stop_at_sigterm(self):
        d = self.start_single()
        self.access(d)
        os.kill(d.pid, signal.SIGTERM)      # periodics() takes it within the cleanup interval
        self.assertEqual(d.proc.wait(10), 0)
        self.exited(d, d.pid)
        self.check_stops(self.read_log(d), 1, d)

    def test_single_process_exits_at_the_bound_when_the_lock_stays(self):
        d = self.start_single()
        self.access(d)
        self.assertTrue(wait_for(lambda: records(self.read_log(d), "CONN-START"), 3))
        path = os.path.join(d.tmp, "connection.log")
        self.lock(path)
        os.kill(d.pid, signal.SIGTERM)
        self.assertEqual(d.proc.wait(BOUND + 10), 0)
        err = self.exited(d, d.pid)
        self.check_bound(d, d.pid)
        self.assertRegex(err, TIMEOUT_REPORT % ("connection", re.escape(path)))

    def test_single_process_serves_no_new_client_during_the_drain(self):
        d = self.start_single()
        self.access(d)
        self.assertTrue(wait_for(lambda: records(self.read_log(d), "CONN-START"), 3))
        start = self.read_log(d)
        path = os.path.join(d.tmp, "connection.log")
        self.lock(path)
        os.kill(d.pid, signal.SIGTERM)
        entered = self.in_drain(d, d.pid)
        c = self.radius(test_radius.SECRET, daemon=d, source=test_radius.NAS, timeout=BOUND + 2)
        late = self.late(entered)
        with self.assertRaises((TimeoutError, ConnectionError), msg="the process served a new client in the drain"):
            c.access_request("alice", "alicepw", message_authenticator=True)
        self.assertEqual(d.proc.wait(BOUND + 10), 0)
        err = self.exited(d, d.pid)
        if late:
            self.skipTest("setup not established: the test process sent the request late in the drain")
        self.check_bound(d, d.pid)
        self.assertEqual(self.read_log(d), start)
        # the CONN-STOP of the first client only: no record of the new client in the buffer
        self.assertRegex(err, EXACT_REPORT % ("connection", re.escape(path), len(start) - 1, ""))
        self.assertEqual(err.count(LOST), 1, err)
