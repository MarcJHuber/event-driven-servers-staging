"""Test nodes that only a collision scenario runs (test_portspace.py names them; the suite does not collect collide/)."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import time
import unittest

from tactest import DaemonTestCase
from tactest.daemon import TCP_LISTEN, children, free_port, proc_stat, tcp_fds
from test_radius import NAS, SECRET
from test_radius import POLICY as RADIUS_POLICY

POLICY = """
	user alice { password pap = clear alicepw }
	ruleset {
		rule { script { permit } }
	}
"""
TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def status(*words):
    with open(os.environ["TACTEST_COLLIDE_STATUS"], "a") as f:
        f.write(" ".join(map(str, words)) + "\n")


class Start(DaemonTestCase):
    CONFIG = None

    def test_tcp_login(self):
        d = self.start_daemon(POLICY)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    def test_udp_access_accept(self):
        d = self.start_daemon(RADIUS_POLICY, udp=True)
        r = self.radius(SECRET, daemon=d, source=NAS).access_request("alice", "alicepw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)

    def test_login_on_a_listener(self):
        d = self.start_daemon(POLICY, listen={"x": ""})
        with d.connect(listener="x") as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")


class CallerListener(DaemonTestCase):
    CONFIG = None

    def test_listener_with_bind_retry_delay_is_bound_at_the_start(self):
        port = free_port("127.0.0.1")
        d = self.start_daemon(POLICY, spawnd="\tlisten { address = 127.0.0.1 port = %d bind retry delay = 600 }\n" % port)
        self.assertIn((port, TCP_LISTEN), tcp_fds(d.pid), "the listener of the caller is not bound")


class Inner(unittest.TestCase):
    def test_max_dgram_qlen_of_the_enclosure(self):
        with open("/proc/sys/net/unix/max_dgram_qlen") as f:
            self.assertEqual(f.read().strip(), os.environ["TACTEST_COLLIDE_QLEN"])


def dc():
    host, port = os.environ["TACTEST_SAMBA_DC"].rsplit("/", 1)[-1].rsplit(":", 1)
    return host, int(port)


def relay_pid():
    """The relay: a child of the controller (the parent of an xdist worker)."""
    controller = os.getppid() if "PYTEST_XDIST_WORKER" in os.environ else os.getpid()
    for pid in children(controller):
        with open("/proc/%d/cmdline" % pid, "rb") as c:
            if b"relay.py" in c.read():
                return pid
    raise AssertionError("no relay among the children of %d" % controller)


def ended(pid, start):
    """True after each thread of pid exited: a leader in state Z can have threads that still hold the fds."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):     # the controller reaped it
        return True
    # state, num_threads (0 while the controller reaps it), starttime
    return int(fields[19]) != start or (fields[0] in ("Z", "X") and int(fields[17]) <= 1)


@unittest.skipUnless(os.environ.get("TACTEST_COLLIDE_DC"), "only in a relay scenario")
class Relay(unittest.TestCase):
    def assert_refused(self):
        start = time.monotonic()
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(dc(), timeout=1).close()
        self.assertLess(time.monotonic() - start, 1.0)

    def test_a_relays_connections(self):
        """Five connections at the same time, read in the reverse order: each gets the reply to its request."""
        with contextlib.ExitStack() as stack:
            conns = [stack.enter_context(socket.create_connection(dc(), timeout=5)) for _ in range(5)]
            for i, c in enumerate(conns):
                c.sendall(b"hello %d\n" % i)
            for i, c in reversed(list(enumerate(conns))):
                with c.makefile("rb") as f:
                    self.assertEqual(f.readline(), b"hello %d\n" % i)

    def test_b_reserves_the_number(self):
        from tactest.daemon import candidate_ports
        port = dc()[1]
        with open("/proc/sys/net/ipv4/ip_local_reserved_ports") as f:
            self.assertEqual(f.read().strip(), str(port))
        self.assertNotIn(port, candidate_ports())
        path = "/proc/sys/net/ipv4/ip_local_port_range"
        with open(path) as f:
            old = f.read()
        with open(path, "w") as f:
            f.write("%d %d" % (port, port + 1))
        try:
            with socket.socket() as s:
                s.bind((dc()[0], 0))
                self.assertEqual(s.getsockname()[1], port + 1)
        finally:
            with open(path, "w") as f:
                f.write(old)

    def test_c_relay_killed(self):
        with socket.create_connection(dc(), timeout=5):
            pass
        pid = relay_pid()
        start = proc_stat(pid)[2]
        os.kill(pid, signal.SIGKILL)
        deadline = time.monotonic() + 5
        while not ended(pid, start):
            self.assertLess(time.monotonic(), deadline, "relay %d is alive 5 s after SIGKILL" % pid)
            time.sleep(0.01)
        status("killed", pid)

    def test_d_refused_after_the_relay(self):
        self.assert_refused()

    def test_e_worker_exits(self):
        status("worker", os.getpid())
        os._exit(1)

    def test_f_replacement_worker_refused(self):
        status("worker", os.getpid())
        self.assert_refused()


class CleanupPort:
    def __init__(self):
        self.port = free_port("127.0.0.1")

    def stop(self):
        pass


class Cleanup(unittest.TestCase):
    def test_call_in_a_cleanup_only(self):
        self.addCleanup(CleanupPort().stop)


class ArgumentError(unittest.TestCase):
    def test_error_in_the_arguments_of_an_assertion(self):
        self.assertTrue(int("x"), "the listener of the caller is not bound")


class SetupCall(unittest.TestCase):
    def setUp(self):
        CleanupPort().stop()

    def test_call_in_setup_only(self):
        pass


class FailedSetup(unittest.TestCase):
    def setUp(self):
        self.addCleanup(CleanupPort().stop)
        raise RuntimeError("setUp fails after it added a cleanup")

    def test_never_runs(self):
        pass


@unittest.skipUnless(os.environ.get("TACTEST_COLLIDE_MARK"), "only in a timeout scenario")
class Hang(unittest.TestCase):
    def test_leaves_a_process_and_hangs(self):
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", os.environ["TACTEST_COLLIDE_MARK"]],
                         start_new_session=True)
        status("hang", os.getpid())
        time.sleep(600)


@unittest.skipUnless(os.environ.get("TACTEST_COLLIDE_MUTEX"), "only in a mutex scenario")
class Mutex(unittest.TestCase):
    def test_second_run_fails(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("TACTEST_PORT_", "PYTEST_XDIST"))}   # a new run
        p = subprocess.run([sys.executable, "-c", "import tactest"], cwd=TESTS, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("another test run uses the ports of this network namespace", p.stdout)
