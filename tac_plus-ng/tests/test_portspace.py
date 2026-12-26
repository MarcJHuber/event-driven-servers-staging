"""The port space of a run (tactest/portspace.py), the run counter (tactest/daemon.py) and the relay (tactest/relay.py)."""

import errno
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from unittest import mock

import conftest
from tactest import LINUX, portspace, relay
from tactest.daemon import candidate_ports, free_port, free_udp_port
from test_radius import NAS6

HERE = os.path.dirname(os.path.abspath(__file__))
IN_PRIVATE_SPACE = os.environ.get(portspace.SPACE) == "private"
RELAY = os.path.join(HERE, "tactest", "relay.py")


def child_env(**overrides):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (HERE, os.environ.get("PYTHONPATH")))))
    for name in ("PYTEST_ADDOPTS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"):    # -k deselects, no autoload drops xdist
        env.pop(name, None)
    env.update(overrides)
    return {k: v for k, v in env.items() if v is not None}     # None: not in the environment of the child


def new_run_env(**overrides):
    """The environment of a process that is not part of this run: it enters a port space itself."""
    env = {k: v for k, v in child_env().items() if not k.startswith(("TACTEST_PORT_", "PYTEST_XDIST"))}
    env.update(overrides)
    return {k: v for k, v in env.items() if v is not None}


def python(code, new_run=False, **env):
    """Run code in a child of this run (new_run: in a process that is not part of it); its stdout split into words."""
    p = subprocess.run([sys.executable, "-c", code], cwd=HERE, env=(new_run_env if new_run else child_env)(**env),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    if p.returncode:
        raise AssertionError("child exited with %d:\n%s" % (p.returncode, p.stderr[-3000:]))
    return p.stdout.split()


PICKS = ("from tactest.daemon import free_port, free_udp_port\n"
         "print(*[f('127.0.0.1') for _ in range(%d) for f in (free_port, free_udp_port)])")
TCP_PICKS = "from tactest.daemon import free_port\nprint(*[free_port('127.0.0.1') for _ in range(%d)])"
SLAPD_WITHOUT_A_PORT = """import glob
import errno
import os
import tempfile
from tactest.daemon import DaemonError, free_port
from test_ldapmavis import Slapd
free_port("127.0.0.1")   # the only number
try:
    Slapd(tempfile.mkdtemp(), ldapi=True)
except DaemonError as e:
    print(type(e).__name__)
print(len(glob.glob(os.path.join(tempfile.gettempdir(), "ldapi-*"))))
"""


class Counter(unittest.TestCase):
    """The run counter gives each number of TACTEST_PORT_RANGES at most once, to all processes of the run."""

    def own_counter(self, numbers):
        """The environment of a counter of its own that gives these numbers, in this order."""
        fd, path = tempfile.mkstemp(dir=os.environ.get("TACTEST_WORKDIR"))
        os.close(fd)
        self.addCleanup(os.unlink, path)
        return {portspace.RANGES: ",".join("%d-%d" % (n, n) for n in numbers), portspace.COUNTER: path}

    def test_processes_and_a_nested_run_share_the_counter(self):
        """12 processes and a nested pytest run share a counter of their own: together they take each number once."""
        numbers = [free_port("127.0.0.1") for _ in range(20 + 12 * 40)]
        self.assertEqual(len(set(numbers)), len(numbers), "the run counter gave a number twice")
        self.assertEqual(set(numbers) - set(candidate_ports()), set())
        env = child_env(**self.own_counter(numbers))
        procs = []
        for _ in range(12):
            procs.append(subprocess.Popen([sys.executable, "-c", PICKS % 20], cwd=HERE, env=env,
                                          stdout=subprocess.PIPE, text=True))
            self.addCleanup(procs[-1].__exit__, None, None, None)     # closes stdout, waits
            self.addCleanup(procs[-1].kill)
        with tempfile.TemporaryDirectory(dir=os.environ.get("TACTEST_WORKDIR")) as tmp:
            with open(os.path.join(tmp, "test_nested.py"), "w") as f:
                f.write("from tactest.daemon import free_port\n\ndef test_picks():\n"
                        "    print('PICKS', *[free_port('127.0.0.1') for _ in range(20)])\n")
            nested = subprocess.run([sys.executable, "-m", "pytest", "-p", "conftest", "-p", "no:cacheprovider", "-s",
                                     "-q", "test_nested.py"], cwd=tmp, env=env, stdout=subprocess.PIPE, text=True,
                                    timeout=120)
        self.assertEqual(nested.returncode, 0, nested.stdout[-3000:])
        ports = [int(p) for line in nested.stdout.splitlines() if line.startswith("PICKS") for p in line.split()[1:]]
        self.assertEqual(len(ports), 20, nested.stdout[-3000:])
        for p in procs:
            out, _ = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0)
            ports += map(int, out.split())
        self.assertEqual(sorted(ports), sorted(numbers))

    CRASH = """import os

from tactest.daemon import free_port


def record():
    with open(os.environ["PYTEST_XDIST_WORKER"], "a") as f:
        f.write("%d\\n" % free_port("127.0.0.1"))


def test_crash():
    record()
    if os.environ["PYTEST_XDIST_WORKER"] == "gw1":
        os._exit(1)


def test_port():
    record()
"""

    def test_replacement_worker_gets_new_numbers(self):
        """xdist replaces crashed gw1 with gw2: gw2 takes the next numbers of the same counter."""
        candidates = [free_port("127.0.0.1") for _ in range(4)]
        env = child_env(**self.own_counter(candidates))
        with tempfile.TemporaryDirectory(dir=os.environ.get("TACTEST_WORKDIR")) as tmp:
            with open(os.path.join(tmp, "test_crash.py"), "w") as f:
                f.write(self.CRASH)
            subprocess.run([sys.executable, "-m", "pytest", "-n", "2", "--dist", "each", "-p", "conftest",
                            "-p", "no:cacheprovider", "test_crash.py"], cwd=tmp, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            numbers = {}
            for worker in ("gw0", "gw1", "gw2"):
                with open(os.path.join(tmp, worker)) as f:
                    numbers[worker] = [int(n) for n in f.read().split()]
        self.assertEqual({w: len(n) for w, n in numbers.items()}, {"gw0": 2, "gw1": 1, "gw2": 1}, numbers)
        self.assertEqual(sorted(n for ports in numbers.values() for n in ports), sorted(candidates), numbers)

    def test_all_numbers_taken(self):
        env = self.own_counter([free_port("127.0.0.1"), free_port("127.0.0.1")])
        code = TCP_PICKS % 2 + "\nfree_port('127.0.0.1')"    # TCP only: the numbers are free for TCP
        with self.assertRaisesRegex(AssertionError, r"DaemonError: the run took all 2 port numbers"):
            python(code, **env)
        with open(env[portspace.COUNTER]) as f:
            self.assertEqual(f.read(), "...")

    def test_failed_pick_of_slapd_leaves_no_directory(self):
        """Slapd() takes its port before it makes the directory of its Unix socket."""
        port = free_port("127.0.0.1")
        with tempfile.TemporaryDirectory(dir=os.environ.get("TACTEST_WORKDIR")) as tmp:
            words = python(SLAPD_WITHOUT_A_PORT, TMPDIR=tmp, **self.own_counter([port]))
        self.assertEqual(words, ["DaemonError", "0"])

    def test_missing_counter(self):
        counter = os.path.join(tempfile.mkdtemp(dir=os.environ.get("TACTEST_WORKDIR")), "none")
        self.addCleanup(os.rmdir, os.path.dirname(counter))
        with self.assertRaisesRegex(AssertionError, "FileNotFoundError"):
            python(PICKS % 1, **{portspace.COUNTER: counter})
        self.assertFalse(os.path.exists(counter), "a new counter gives the numbers again")

    def test_numbers_in_the_order_of_the_ranges(self):
        """The ranges in their order, not in the order of the numbers."""
        numbers = sorted((free_port("127.0.0.1") for _ in range(4)), reverse=True)
        words = python(TCP_PICKS % 4, **self.own_counter(numbers))
        self.assertEqual(words, [str(n) for n in numbers])

    def test_held_number_is_skipped(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with self.subTest(kind=kind.name), socket.socket(socket.AF_INET, kind) as held:
                pick = free_port if kind == socket.SOCK_STREAM else free_udp_port
                port, after = pick("127.0.0.1"), pick("127.0.0.1")
                held.bind(("127.0.0.1", port))
                words = python("from tactest.daemon import %s\nprint(%s('127.0.0.1'))" % (pick.__name__, pick.__name__),
                               **self.own_counter([port, after]))
                self.assertEqual(words, [str(after)])


class CandidateRanges(unittest.TestCase):
    """The candidates are outside the ephemeral range, unprivileged, below 65535, and without the relay's number."""

    def ranges(self, ephemeral, unprivileged="1024", exclude=()):
        with tempfile.TemporaryDirectory() as tmp:
            for name, value in (("EPHEMERAL", ephemeral), ("UNPRIVILEGED", unprivileged)):
                with open(os.path.join(tmp, name), "w") as f:
                    f.write(value + "\n")
            with mock.patch.object(portspace, "EPHEMERAL", os.path.join(tmp, "EPHEMERAL")), \
                    mock.patch.object(portspace, "UNPRIVILEGED", os.path.join(tmp, "UNPRIVILEGED")):
                return portspace.candidate_ranges(exclude)

    def test_outside_the_ephemeral_range(self):
        self.assertEqual(self.ranges("32768 60999"), [(1024, 32767), (61000, 65534)])

    def test_ephemeral_range_from_1024(self):
        self.assertEqual(self.ranges("1024 60999"), [(61000, 65534)])

    def test_reversed_ephemeral_range(self):
        """FreeBSD keeps a first port above the last port, and takes the ports between the two."""
        self.assertEqual(self.ranges("60000 10000"), [(1024, 9999), (60001, 65534)])

    def test_no_privileged_ports(self):
        self.assertEqual(self.ranges("40000 50000", "32768"), [(32768, 39999), (50001, 65534)])

    def test_no_ports_outside_the_ephemeral_range(self):
        with self.assertRaisesRegex(RuntimeError, "no port numbers for the tests"):
            self.ranges("1024 65535")

    def test_no_port_65535(self):
        """ldap3 refuses port 65535: a slapd there fails each login through the Python back-end."""
        self.assertEqual(self.ranges("1024 65533"), [(65534, 65534)])

    def test_without_the_relay_number(self):
        self.assertEqual(self.ranges("32768 60999", exclude=[5000]), [(1024, 4999), (5001, 32767), (61000, 65534)])

    def test_dc_port_in_host_mode(self):
        """The DC on the host can listen on the number on another address than the test: the number is no candidate."""
        code = LOAD_PORTSPACE + ('portspace._private = lambda target: "host mode for the test"\n'
                                 'portspace._own = lambda reason: None     # the run of this test has the mutex\n'
                                 'portspace.ephemeral_range = lambda: (32768, 60999)\n'
                                 'portspace.UNPRIVILEGED = "/nonexistent"     # 1024\n'
                                 'portspace.enter()\nprint(portspace.in_host_mode(), os.environ[portspace.RANGES])\n')
        self.assertEqual(python(code, new_run=True, TACTEST_SAMBA_DC="ldaps://127.0.0.1:1024"),
                         ["True", "1025-32767,61000-65534"])

    def test_this_run(self):
        """TACTEST_PORT_RANGES of the run: the candidates of its namespace, without the number of TACTEST_SAMBA_DC."""
        target = portspace._relay_target()
        self.assertEqual(os.environ[portspace.RANGES],
                         ",".join("%d-%d" % r for r in portspace.candidate_ranges([target[1]] if target else ())))

    SYSCTL = """#!/bin/sh
printf "%s " "$@" > "$0.args"
[ "$2" = net.inet.ip.portrange.first ] || [ "$2" = net.inet.ip.portfirst ] || exit 1
printf '%s\\n%s\\n' 10000 65535
"""

    def sysctl_range(self, platform, script=SYSCTL):
        """ephemeral_range() and the arguments of sysctl, with no EPHEMERAL file and a fake sysctl."""
        with tempfile.TemporaryDirectory() as tmp:
            sysctl = os.path.join(tmp, "sysctl")
            with open(sysctl, "w") as f:
                f.write(script)
            os.chmod(sysctl, 0o755)
            with mock.patch.object(portspace, "EPHEMERAL", os.path.join(tmp, "none")), \
                    mock.patch.object(sys, "platform", platform), \
                    mock.patch.dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"]):
                found = portspace.ephemeral_range()
            try:
                with open(sysctl + ".args") as f:
                    return found, f.read().split()
            except FileNotFoundError:
                return found, None

    def test_ephemeral_range_from_sysctl(self):
        """Off Linux, the range comes from sysctl: net.inet.ip.portrange on FreeBSD and macOS, portfirst on OpenBSD."""
        for platform, names in (("freebsd14", ["net.inet.ip.portrange.first", "net.inet.ip.portrange.last"]),
                                ("darwin", ["net.inet.ip.portrange.first", "net.inet.ip.portrange.last"]),
                                ("openbsd7", ["net.inet.ip.portfirst", "net.inet.ip.portlast"])):
            with self.subTest(platform=platform):
                self.assertEqual(self.sysctl_range(platform), ((10000, 65535), ["-n"] + names))

    def test_ephemeral_range_without_sysctl(self):
        """When sysctl fails, or the system has no known sysctl names, the candidates are FALLBACK_PORTS."""
        self.assertEqual(self.sysctl_range("freebsd14", "#!/bin/sh\nexit 1\n")[0], None)
        self.assertEqual(self.sysctl_range("sunos5"), (None, None))
        with mock.patch.object(portspace, "ephemeral_range", return_value=None):
            self.assertEqual(portspace.candidate_ranges(), [portspace.FALLBACK_PORTS])


CHILDREN = """def ppid(pid):
    try:
        with open("/proc/%s/stat" % pid, "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[1])
    except OSError:     # gone, or not ours
        return None


print("children", sum(ppid(p) == os.getpid() for p in os.listdir("/proc") if p.isdigit()))
"""
LOAD_PORTSPACE = """import importlib.util
import errno
import os
spec = importlib.util.spec_from_file_location("portspace", os.path.join("tactest", "portspace.py"))
portspace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(portspace)     # not through tactest: its import enters
"""
# a process that is not a child of a run: it enters a port space itself
NEW_RUN = {"new_run": True, "TACTEST_SAMBA_DC": None}
FAILED_SETUP = LOAD_PORTSPACE + """write = portspace._write


def failing_write(path, text):
    if path == "/proc/self/uid_map":
        raise OSError(5, "uid_map")
    write(path, text)


portspace._probe = lambda *args: None   # the probe in a child would see the failure too
portspace._write = failing_write
try:
    portspace.enter()
except OSError as e:
    print("raised", e.strerror)
"""
CAPS_AFTER_A_FAILURE = FAILED_SETUP + """with open("/proc/self/status") as f:
    caps = dict(line.split(":\\t", 1) for line in f if line.startswith("Cap"))
print(int(caps["CapEff"], 16), int(caps["CapPrm"], 16))
"""
ENTER_AFTER_A_FAILURE = FAILED_SETUP + """try:
    portspace.enter()
    print("again returned")
except RuntimeError:
    print("again raised")
"""
DROP_CAPS_FAILS = LOAD_PORTSPACE + """

hand_over = portspace._hand_over


def recorded_hand_over(*target):
    hand_over(*target)
    print("handed over")


def failing_drop_caps():
    raise OSError(1, "capset()")


portspace._hand_over = recorded_hand_over
portspace._drop_caps = failing_drop_caps
try:
    portspace.enter()
except OSError as e:
    print("raised", e.strerror)
""" + CHILDREN
REFUSED_DC = LOAD_PORTSPACE + """
if "%s" == "other system":
    portspace.LINUX = False
else:
    exists = os.path.exists
    os.path.exists = lambda path: path != "/proc/self/uid_map" and exists(path)
try:
    portspace.enter()
except RuntimeError as e:
    print("raised", "only ldaps://127.0.0.1:PORT" in str(e), os.environ.get(portspace.SPACE, "-"))
else:
    print("entered", os.environ[portspace.SPACE])
"""
PROBE_CHILD_FAILS = LOAD_PORTSPACE + """

def failing_setup(*args):
    raise RuntimeError("\\udcff")   # the child cannot encode its answer


portspace._setup = failing_setup
pid = os.getpid()
try:
    portspace._probe("128", [], [])
except BaseException as e:
    print(type(e).__name__, "in the caller" if os.getpid() == pid else "in the child")
else:
    print("returned", "in the caller" if os.getpid() == pid else "in the child")
"""
CAPS = """import os
import tactest
with open("/proc/self/status") as f:
    caps = dict(line.split(":\\t", 1) for line in f if line.startswith("Cap"))
print(os.environ["TACTEST_PORT_SPACE"], int(caps["CapEff"], 16), int(caps["CapPrm"], 16))
"""
FORK_EXIT = """import os
import sys
import tactest
from tactest.daemon import free_port
pid = os.fork()
if pid == 0:
    sys.exit(0)     # atexit handlers run in the child
os.waitpid(pid, 0)
print("port", free_port("127.0.0.1") > 0)
"""


# the kernel makes these in each new network namespace when their modules are loaded (fb_tunnels_only_for_init_net)
FALLBACK_TUNNELS = {"tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0", "ip6tnl0", "ip6gre0"}


RELAY_LOG_CHILD = '''import os
from tactest import portspace
log = os.environ.get(portspace.RELAY_LOG, "-")
print(log == portspace.relay_log(), os.path.exists(log) if log != "-" else "-")
'''
# a worker of the run of RELAY_LOG_CHILD: no relay of its own, and the AD tests name the stderr of the relay of the run
RELAY_LOG_WORKER = RELAY_LOG_CHILD + '''import subprocess
import sys
subprocess.run([sys.executable, "-c", WORKER], check=True)
'''.replace("WORKER", repr('''import os
from tactest import portspace
import test_ldapmavis_ad
try:
    test_ldapmavis_ad.ldap_tool("ldapsearch", ["-b", "", "-s", "base"], None)
except AssertionError as e:
    print(portspace.relay_log() is None, "(its stderr: %s)" % os.environ[portspace.RELAY_LOG] in str(e))
'''))
NO_IPV6 = """import errno
import os
import socket


class NoInet6(socket.socket):
    def __init__(self, family=-1, *args, **kwargs):
        if family == socket.AF_INET6:
            raise OSError(errno.EAFNOSUPPORT, os.strerror(errno.EAFNOSUPPORT))
        super().__init__(family, *args, **kwargs)


socket.socket = NoInet6
from tactest import portspace
print(os.environ[portspace.SPACE], portspace._ipv6_aliases())
"""


@unittest.skipUnless(IN_PRIVATE_SPACE, "the run is in host mode: %s" % os.environ.get(portspace.SPACE))
class PrivateSpace(unittest.TestCase):
    """The run has a user and network namespace of its own: same uid, no capabilities, the aliases."""

    def test_own_namespaces_with_the_same_uid(self):
        with open("/proc/self/uid_map") as f:
            self.assertEqual(f.read().split(), [str(os.getuid())] * 2 + ["1"])
        with open("/proc/self/net/dev") as f:
            devices = {line.split(":")[0].strip() for line in f.readlines()[2:]}
        self.assertEqual(devices - FALLBACK_TUNNELS, {"lo"})

    @unittest.skipIf(os.geteuid() == 0, "a root run keeps its capabilities")
    def test_no_capabilities(self):
        """The process that enters has no capabilities after enter(); an xdist worker (a new exec) would have none anyway."""
        self.assertEqual(python(CAPS, **NEW_RUN), ["private", "0", "0"])

    @unittest.skipIf(os.geteuid() == 0, "a root run keeps its capabilities")
    def test_no_capabilities_after_a_failed_setup(self):
        """A setup step after unshare() fails: the process has no capabilities of the new user namespace."""
        self.assertEqual(python(CAPS_AFTER_A_FAILURE, **NEW_RUN), ["raised", "uid_map", "0", "0"])

    @unittest.skipIf(os.geteuid() == 0, "a root run keeps its capabilities")
    def test_failed_capability_drop_stops_the_relay(self):
        """The capability drop fails after the relay got its listener: enter() raises, and the relay is gone."""
        self.assertEqual(python(DROP_CAPS_FAILS, **dict(NEW_RUN, TACTEST_SAMBA_DC="ldaps://127.0.0.1:%d" % free_port("127.0.0.1"))),
                         ["handed", "over", "raised", "capset()", "children", "0"])

    def test_no_second_enter_after_a_failed_setup(self):
        """A setup step after unshare() fails: the process is in the new namespaces, so enter() cannot run again."""
        self.assertEqual(python(ENTER_AFTER_A_FAILURE, **NEW_RUN), ["raised", "uid_map", "again", "raised"])

    def test_forked_child_keeps_the_counter(self):
        """A forked child that exits through sys.exit() does not remove the counter file of the process that entered."""
        self.assertEqual(python(FORK_EXIT, **NEW_RUN), ["port", "True"])

    def test_ipv6_aliases(self):
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        except OSError as e:
            if e.errno != errno.EAFNOSUPPORT:
                raise
            self.skipTest("a kernel without IPv6: the namespace has no IPv6 aliases")
        self.assertIn(NAS6, portspace._ipv6_aliases())
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        for address in portspace._ipv6_aliases():
            with self.subTest(address=address), socket.socket(socket.AF_INET6) as s:
                s.bind((address, 0))

    def test_probe_makes_the_namespaces(self):
        with open(portspace.QLEN) as f:
            qlen = f.read()
        self.enterContext(warnings.catch_warnings(action="ignore", category=DeprecationWarning))   # fork(), xdist threads
        self.assertIsNone(portspace._probe(qlen, [], []))

    def test_kernel_without_ipv6(self):
        """No IPv6 aliases where the kernel has no IPv6: the run still gets its port space."""
        self.assertEqual(python(NO_IPV6, new_run=True, TACTEST_SAMBA_DC=None), ["private", "[]"])

    def test_children_get_the_stderr_of_the_relay(self):
        """A worker has no relay of its own: the AD tests name the stderr file of the relay from the environment."""
        self.assertEqual(python(RELAY_LOG_CHILD, new_run=True, TACTEST_PORT_RELAY_LOG="/stale",
                                TACTEST_SAMBA_DC="ldaps://127.0.0.1:%d" % free_port("127.0.0.1")), ["True", "True"])
        self.assertEqual(python(RELAY_LOG_CHILD, new_run=True, TACTEST_PORT_RELAY_LOG="/stale", TACTEST_SAMBA_DC=None),
                         ["False", "-"])

    @unittest.skipUnless(shutil.which("ldapsearch"), "no ldapsearch (ldap-utils)")
    def test_worker_names_the_stderr_of_the_relay(self):
        """An ldap-utils command of a worker that cannot reach the DC names the stderr file of the relay of the run."""
        settings = {k: "x" for k in ("TACTEST_SAMBA_BASE", "TACTEST_SAMBA_ADMIN", "TACTEST_SAMBA_PASSWORD",
                                     "TACTEST_SAMBA_CA")}
        self.assertEqual(python(RELAY_LOG_WORKER, new_run=True, **settings,
                                TACTEST_SAMBA_DC="ldaps://127.0.0.1:%d" % free_port("127.0.0.1")),
                         ["True", "True", "True", "True"])


class ProbeAnswers(unittest.TestCase):
    """The answers of the probe child, with a _setup() of the test: also in host mode."""

    def probe(self, setup):
        self.enterContext(warnings.catch_warnings(action="ignore", category=DeprecationWarning))   # fork(), xdist threads
        with mock.patch.object(portspace, "_setup", setup):
            return portspace._probe("512", [], [])

    def test_setup_works(self):
        self.assertIsNone(self.probe(lambda *_: None))

    def test_setup_refused(self):
        self.assertEqual(self.probe(mock.Mock(side_effect=portspace.Unavailable("lo up: refused"))), "lo up: refused")

    def test_child_exits(self):
        with self.assertRaisesRegex(RuntimeError, "status 0x300"):
            self.probe(lambda *_: os._exit(3))

    def test_setup_error(self):
        with self.assertRaisesRegex(RuntimeError, "error OSError"):
            self.probe(mock.Mock(side_effect=OSError(5, "unshare()")))

    def test_probe_child_does_not_return(self):
        """The probe child cannot send its answer: it exits, and only the caller gets the failure."""
        self.assertEqual(python(PROBE_CHILD_FAILS, **NEW_RUN), ["RuntimeError", "in", "the", "caller"])


class XdistWorker(unittest.TestCase):
    def test_worker_without_the_space_fails(self):
        """A worker of a controller that did not load conftest.py (pytest outside this directory) does not enter."""
        p = subprocess.run([sys.executable, "-c", "import tactest"], cwd=HERE, env=new_run_env(PYTEST_XDIST_WORKER="gw0"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("an xdist worker without the port space of its controller", p.stdout)


@unittest.skipUnless(LINUX and portspace.in_host_mode(), "the run is not in host mode")
class HostMode(unittest.TestCase):
    def test_second_run_fails(self):
        """The child selects host mode itself: a refusal of the namespaces to the run can end before the child starts."""
        code = LOAD_PORTSPACE + 'portspace._private = lambda target: "host mode for the test"\nportspace.enter()\n'
        p = subprocess.run([sys.executable, "-c", code], cwd=HERE, env=new_run_env(), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("another test run uses the ports of this network namespace", p.stdout)


ENTER_FAILS = """import os
import sys
try:
    import tactest
except Exception as e:
    print("raised", type(e).__name__, e if isinstance(e, RuntimeError) else "")
ps = sys.modules["tactest.portspace"]
print("space", *(os.environ.get(name, "-") for name in (ps.SPACE, ps.RANGES, ps.COUNTER, ps.RELAY_LOG)))
""" + CHILDREN


@unittest.skipUnless(LINUX, "the relay and the host-mode mutex are for Linux")
class EnterFailure(unittest.TestCase):
    def test_failed_enter_has_no_relay_and_no_space(self):
        """A failure of enter() stops the relay and does not set SPACE.

        The child makes a namespace and a relay, then the counter file fails (FileExistsError); or the system refuses
        the namespaces to the child, and the mutex of a host-mode run (RuntimeError) or the counter file fails.
        """
        workdir = os.environ.get("TACTEST_WORKDIR")
        with tempfile.NamedTemporaryFile(dir=workdir) as not_a_directory:
            env = new_run_env(TACTEST_WORKDIR=not_a_directory.name,
                              TACTEST_SAMBA_DC="ldaps://127.0.0.1:%d" % free_port("127.0.0.1"))
            p = subprocess.run([sys.executable, "-c", ENTER_FAILS], cwd=HERE, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=60)
        lines = p.stdout.splitlines()
        self.assertRegex(lines[0], r"^raised (FileExistsError $|RuntimeError another test run uses the ports of this "
                                   r"network namespace )", p.stdout)
        self.assertEqual(lines[1:], ["space - - - -", "children 0"], p.stdout)


NPROC_PROBE = """import resource
import threading
import time
resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))
try:
    threading.Thread(target=int).start()
except RuntimeError:
    print("limited")
"""


HAND_OVER_FAILS = """import os
import resource
import sys
from tactest import portspace
portspace._start_relay()
resource.prlimit(portspace._relay[0].pid, resource.RLIMIT_NPROC, (1, 1))
try:
    portspace._hand_over("127.0.0.1", int(sys.argv[1]))
except RuntimeError as e:
    print("raised", e)
log = portspace.relay_log()
portspace.stop_relay()
with open(log) as f:
    print("log", "RuntimeError" if "RuntimeError" in f.read() else "-")
os.unlink(log)
"""


@unittest.skipUnless(LINUX, "resource.prlimit() is for Linux")
class RelayThreads(unittest.TestCase):
    def relay(self, target):
        """relay.py with one listener that it connects to target; returns the process and the listener's port."""
        control, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        proc = subprocess.Popen([sys.executable, "-I", RELAY, str(child.fileno())], pass_fds=(child.fileno(),),
                                stderr=subprocess.PIPE, text=True)
        child.close()
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.addCleanup(control.close)
        port = free_port("127.0.0.1")
        with socket.create_server(("127.0.0.1", port)) as listener:
            socket.send_fds(control, [b"127.0.0.1 %d\n" % target], [listener.fileno()])
        control.settimeout(10)
        self.assertEqual(control.makefile("rb").readline(), b"ok\n")
        return proc, port

    def test_target_closes_first(self):
        """The target replies and closes while the client can still send: the client gets the reply and EOF."""
        target = socket.create_server(("127.0.0.1", free_port("127.0.0.1")))
        self.addCleanup(target.close)
        _, port = self.relay(target.getsockname()[1])
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            target.settimeout(10)
            with target.accept()[0] as server:
                server.settimeout(10)
                client.sendall(b"request")
                request = b""
                while len(request) < 7 and (chunk := server.recv(7 - len(request))):
                    request += chunk
                self.assertEqual(request, b"request")
                server.sendall(b"reply")
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
        self.assertEqual(reply, b"reply")

    def no_thread(self, close_stderr):
        """The accept loop cannot start the threads of a connection: the relay exits 1, and the client gets EOF."""
        import resource
        if python(NPROC_PROBE) != ["limited"]:
            self.skipTest("RLIMIT_NPROC does not limit the threads of this user (root of the host)")
        target = socket.create_server(("127.0.0.1", free_port("127.0.0.1")))
        self.addCleanup(target.close)
        proc, port = self.relay(target.getsockname()[1])
        if close_stderr:
            proc.stderr.close()
        resource.prlimit(proc.pid, resource.RLIMIT_NPROC, (1, 1))
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            target.settimeout(10)
            target.accept()[0].close()
            self.assertEqual(proc.wait(10), 1)
            self.assertEqual(client.recv(1), b"")
        return proc

    def test_copies_both_ways(self):
        """A client of the listener reaches the target: more than one read of the relay each way, and the half-closes."""
        target = socket.create_server(("127.0.0.1", free_port("127.0.0.1")))
        self.addCleanup(target.close)
        _, port = self.relay(target.getsockname()[1])
        request = os.urandom(200000)
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            target.settimeout(10)
            server = target.accept()[0]
            self.addCleanup(server.close)
            server.settimeout(10)

            def answer():   # reads while the client sends: no socket buffer must hold the request
                data = b""
                while chunk := server.recv(65536):
                    data += chunk
                server.sendall(data[::-1])
                server.shutdown(socket.SHUT_WR)
            thread = threading.Thread(target=answer)
            thread.start()
            self.addCleanup(thread.join, 30)
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
        self.assertEqual(reply, request[::-1])

    def test_no_thread_for_a_connection_ends_the_relay(self):
        proc = self.no_thread(close_stderr=False)
        self.assertIn("relay: the accept loop of 127.0.0.1:", proc.stderr.read())

    def test_no_thread_and_no_stderr_ends_the_relay(self):
        """The message of the relay fails too (EPIPE): the relay still exits."""
        self.no_thread(close_stderr=True)

    def test_no_thread_at_the_hand_over_keeps_the_stderr(self):
        """The relay cannot start the thread of its first listener: the error has the exit status, and stop_relay()
        keeps the stderr file of the relay (the relay can close the control socket before poll() sees its exit)."""
        if python(NPROC_PROBE) != ["limited"]:
            self.skipTest("RLIMIT_NPROC does not limit the threads of this user (root of the host)")
        p = subprocess.run([sys.executable, "-c", HAND_OVER_FAILS, str(free_port("127.0.0.1"))], cwd=HERE,
                           env=child_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r"^raised the relay of 127\.0\.0\.1:\d+ answered b'' \(exit status 1\); its stderr: ")
        self.assertTrue(p.stdout.endswith("\nlog RuntimeError\n"), p.stdout)
        self.assertIn("exited with status 1", p.stderr)


class RelayPump(unittest.TestCase):
    def pumps(self, client, conn, out):
        """Both pumps of a connection, one after the other; returns what the client reads."""
        done = [threading.Lock(), 2]
        relay.pump(conn, out, done)
        relay.pump(out, conn, done)
        data = b""
        while chunk := client.recv(65536):
            data += chunk
        return data

    def test_reply_after_a_failed_write(self):
        """The DC replies and closes, then the client sends more: the failed write ends one direction, the reply arrives."""
        client, conn = socket.socketpair()
        out, dc = socket.socketpair()
        for s in (client, conn, out, dc):
            s.settimeout(10)
            self.addCleanup(s.close)
        dc.sendall(b"reply")
        dc.close()
        client.sendall(b"more")
        self.assertEqual(self.pumps(client, conn, out), b"reply")     # the write of "more" to the DC fails

    @unittest.skipUnless(LINUX, "TCP_INFO is for Linux")
    def test_reply_after_a_failed_half_close(self):
        """The DC replies and closes, and its reset ends the connection to the DC: the half-close fails, the reply arrives."""
        socks = []
        for _ in range(2):
            with socket.create_server(("127.0.0.1", free_port("127.0.0.1"))) as listener:
                socks.append(socket.create_connection(listener.getsockname(), timeout=10))
                socks.append(listener.accept()[0])
        client, conn, out, dc = socks
        for s in socks:
            s.settimeout(10)
            self.addCleanup(s.close)
        dc.sendall(b"reply")
        dc.close()
        out.sendall(b"x")   # data after the close of the DC: the DC answers with a reset
        deadline = time.monotonic() + 10
        while out.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] != 7 and time.monotonic() < deadline:
            time.sleep(0.01)    # 7: TCP_CLOSE, the reply stays in the receive queue
        self.assertEqual(out.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0], 7, "no reset from the DC")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(self.pumps(client, conn, out), b"reply")     # the half-close to the DC fails


class RelayTarget(unittest.TestCase):
    def target(self, url):
        with mock.patch.dict(os.environ, TACTEST_SAMBA_DC=url):
            return portspace._relay_target()

    def test_form_of_samba_dc_start(self):
        """Docker can give samba-dc/start each port, also 65535."""
        self.assertEqual(self.target("ldaps://127.0.0.1:1636"), ("127.0.0.1", 1636))
        self.assertEqual(self.target("ldaps://127.0.0.1:65535"), ("127.0.0.1", 65535))

    def test_refused_urls(self):
        """Each other form, also the ones that an LDAP library takes."""
        for url in ("ldaps://127.0.0.1", "ldaps://[::1]:1636", "ldap://127.0.0.1:389", "ldaps://127.0.0.1:0",
                    "ldaps://127.0.0.1:65536", "ldaps://localhost:1636",
                    "ldaps://192.0.2.1:1636", "ldaps://127.0.0.1:1636/", "ldaps://127.0.0.1:1636/dc=x",
                    "ldaps://127.0.0.1:1636 ldaps://192.0.2.1:1636", "ldaps://user@127.0.0.1:1636",
                    "ldapi://127.0.0.1:1636"):
            with self.subTest(url=url), self.assertRaisesRegex(RuntimeError, r"only ldaps://127\.0\.0\.1:PORT "):
                self.target(url)

    def test_refused_url_in_host_mode(self):
        """enter() refuses the URL before it selects the mode: also without user namespaces, and on other systems."""
        for system in ("no user namespaces", "other system"):
            with self.subTest(system=system):
                self.assertEqual(python(REFUSED_DC % system, new_run=True, TACTEST_SAMBA_DC="ldaps://192.0.2.1:1636"),
                                 ["raised", "True", "-"])


class SessionStatus(unittest.TestCase):
    """A relay exit that a check at the session end or at the summary sees is in the summary and fails the session."""

    LINE = "the relay of the Samba DC exited with status -9 during the run"

    def finish(self, statuses, log=None):
        """The hooks as pytest calls them; also for a conftest found late, which gets no pytest_sessionstart()."""
        session = mock.Mock(exitstatus=0)
        reporter = mock.Mock()
        with mock.patch.object(portspace, "relay_status", side_effect=statuses), \
                mock.patch.object(portspace, "relay_log", return_value=log), mock.patch.object(conftest, "_relay", {}):
            conftest.pytest_sessionfinish(session)
            conftest.pytest_terminal_summary(reporter)
        return session.exitstatus, [c.args[0] for c in reporter.write_line.call_args_list]

    def test_relay_runs(self):
        self.assertEqual(self.finish([None, None]), (0, []))

    def test_exit_before_the_session_end(self):
        self.assertEqual(self.finish([-9]), (1, [self.LINE]))

    def test_exit_between_the_session_end_and_the_summary(self):
        self.assertEqual(self.finish([None, -9]), (1, [self.LINE]))

    def test_summary_has_the_stderr_of_the_relay(self):
        with tempfile.NamedTemporaryFile("w", dir=os.environ.get("TACTEST_WORKDIR")) as log:
            log.write("relay: the accept loop of 127.0.0.1:636 ended\n")
            log.flush()
            self.assertEqual(self.finish([-9], log.name), (1, [self.LINE, "its stderr (%s):\nrelay: the accept loop of "
                                                                 "127.0.0.1:636 ended\n" % log.name]))
