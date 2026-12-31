"""spawnd logs one INFO "bind to ... succeeded" line for each listener that it binds or takes over, not one for each worker.

In the foreground (not from inetd), the lines of the start also go to stderr, as the lines of a failed bind() do.
"""

import contextlib
import os
import re
import shutil
import signal
import socket
import subprocess
import syslog
import tempfile
import unittest

from tactest import LINUX, Daemon, DaemonTestCase, Syslog, config, needs_syslog, syslog_outside
from tactest.daemon import TCP_LISTEN, features, free_port, sanitizer_env, tcp_fds, tcp_table
from test_process import LISTEN_FAILS, POLICY, wait_for

INFO = syslog.LOG_INFO
WARNING = syslog.LOG_WARNING
# the first getsockopt(IPV6_V6ONLY) and each getsockname() of a listening socket fail, as under a system call filter
QUERIES_FAIL = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

static int real_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    return ((int (*)(int, int, int, void *, socklen_t *)) dlsym(RTLD_NEXT, "getsockopt"))(fd, level, name, value, len);
}

int getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    static int v6only_calls;
    if (level == IPPROTO_IPV6 && name == IPV6_V6ONLY && !v6only_calls++) {   // a second query would answer
        errno = EPERM;
        return -1;
    }
    return real_getsockopt(fd, level, name, value, len);
}

int getsockname(int fd, struct sockaddr *sa, socklen_t *len)
{
    int listening = 0;
    socklen_t l = sizeof(listening);
    if (!real_getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &l) && listening) {
        errno = EPERM;
        return -1;
    }
    return ((int (*)(int, struct sockaddr *, socklen_t *)) dlsym(RTLD_NEXT, "getsockname"))(fd, sa, len);
}
"""
# getsockopt(SO_PROTOCOL) fails
PROTOCOL_FAILS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sys/socket.h>

int getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    if (level == SOL_SOCKET && name == SO_PROTOCOL) {
        errno = ENOPROTOOPT;
        return -1;
    }
    return ((int (*)(int, int, int, void *, socklen_t *)) dlsym(RTLD_NEXT, "getsockopt"))(fd, level, name, value, len);
}
"""
TLS = "openssl" in features()   # "configure --minimum" has no "tls" in "listen"


RESTART = " (kept across restart)"
INETD = " (via inetd)"


def bind_line(address, port, facts, how=""):
    """The line of main ("bind to [address]:port succeeded" and its suffix), then the new facts in parentheses."""
    return "bind to [%s]:%s succeeded%s (%s)" % (address, port, how, facts)


def no_address_warning(address, port, scope, protocol="tcp"):
    return 'listener [%s]:%s (%s) has no address and takes connections on %s; set "address" to the management address' % (
        address, port, protocol, scope)


def wildcard_scope():
    """What a listener without an address takes, as in its line: spawnd binds :: if it can make an IPv6 socket."""
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
    except OSError:
        return "0.0.0.0", "all IPv4 addresses"
    with open("/proc/sys/net/ipv6/bindv6only") as f:   # the IPV6_V6ONLY default of a new socket
        return "::", "all IPv6 addresses" if f.read().strip() == "1" else "all IPv6 and IPv4 addresses"


def sctp_socket():
    """A listening SCTP socket on 127.0.0.1, or a skip where the kernel has no SCTP."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
    except OSError as e:
        raise unittest.SkipTest("no SCTP: %s" % e) from None
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s


def need_compiler():
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise unittest.SkipTest("no C compiler for the wrapper")
    return cc


def start_wrapped(test, d, source, **env):
    """Start d with an LD_PRELOAD library made from source; stopped after the test, as start_daemon(check=False)."""
    lib = os.path.join(d.tmp, "wrapper.so")
    with open(lib[:-3] + ".c", "w") as f:
        f.write(source)
    subprocess.run([need_compiler(), "-shared", "-fPIC", "-o", lib, lib[:-3] + ".c", "-ldl"], check=True)
    # a gcc build: the wrapper comes before libasan
    d.env.update(env, LD_PRELOAD=lib, ASAN_OPTIONS=sanitizer_env(d.tmp)["ASAN_OPTIONS"] + ":verify_asan_link_order=0")
    test._scratch.append(d)
    test.addCleanup(test._finish_daemon, d, False)
    d.start()


class ListenerLog(DaemonTestCase):
    """Reads the syslog messages and the stderr file of a daemon."""

    CONFIG = None
    log = None

    def messages(self):
        """(priority, text) of each syslog message so far."""
        out = []
        for m in list(self.log.messages):
            found = re.match(rb"<(\d+)>.*?\[\d+\]: (.*)", m, re.S)
            if found:
                out.append((int(found.group(1)) & 7, found.group(2).decode(errors="replace").rstrip("\n")))
        return out

    def listener_lines(self):
        """The "bind to ... succeeded" syslog lines."""
        return [(p, t) for p, t in self.messages() if re.match(r"bind to \S+ succeeded", t)]

    def warnings(self):
        """(priority, text) of the syslog warnings about a listener without an address."""
        return [(p, t) for p, t in self.messages() if " has no address " in t]

    def wait_lines(self, count):
        wait_for(self, lambda: len(self.listener_lines()) >= count,
                 lambda: "fewer than %d listener lines: %r" % (count, self.messages()))
        self.flush_syslog()     # a line too many is in the list now
        return self.listener_lines()

    flushes = 0

    def flush_syslog(self):
        """Wait until the reader got all messages queued so far: the socket queue is in order."""
        self.flushes += 1
        marker = "flush %d" % self.flushes     # a new one each time: an old marker proves nothing
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(b"<14>tactest[1]: " + marker.encode(), self.log.sock.getsockname())
        wait_for(self, lambda: (INFO, marker) in self.messages(), "the syslog reader did not get the flush message")

    def stderr(self, d):
        with open(d.stderr_path, errors="replace") as f:
            return f.read()


@needs_syslog
@unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
class ListenerLines(ListenerLog):
    # three workers: each one starts after the bind, and a line for each would show three times
    TEMPLATE = config.BASE.replace("spawn { instances min = 1 instances max = 1 }",
                                   "spawn { instances min = 3 instances max = 3 }")
    # a realm with a line feed: the line stays one line
    LISTEN = {"realm": "realm = dev", "linefeed": 'realm = "a\\nb"', "delimiters": 'realm = "a, vrf b) (c"'}
    if TLS:
        LISTEN["tls"] = "tls = yes"
        LISTEN["dtls"] = "protocol = UDP tls = yes"

    def start(self):
        self.log = Syslog(self)
        self.wild = free_port(wildcard_scope()[0])
        self.explicit = free_port(wildcard_scope()[0])     # the wildcard written out: no warning
        # "port = 0": the line has the port that the kernel gave
        d = self.start_daemon(POLICY, check=False, udp=True, listen=self.LISTEN,
                              spawnd="\tlisten { port = %d }\n\tlisten { address = 127.0.0.1 port = 0 }\n"
                                     "\tlisten { address = %s port = %d }\n%s"
                              % (self.wild, wildcard_scope()[0], self.explicit, self.mapped_line()))
        wait_for(self, lambda: len(d.workers()) == 3, lambda: "not three workers: %s" % d.workers())
        known = {d.port, self.wild, self.explicit, self.mapped} | {p for name, p in d.ports.items() if name != "dtls"}
        (self.zero,) = {port for port, state in tcp_fds(d.pid) if state == TCP_LISTEN} - known
        self.count = len(self.expected(d))
        return d

    def mapped_line(self):
        """A listener on ::ffff:0.0.0.0 (all IPv4 addresses through an IPv6 socket), where spawnd has IPv6."""
        # with IPV6_V6ONLY, an IPv6 socket cannot bind it
        self.mapped = free_port("0.0.0.0") if wildcard_scope()[1] == "all IPv6 and IPv4 addresses" else None
        return "\tlisten { address = ::ffff:0.0.0.0 port = %d }\n" % self.mapped if self.mapped else ""

    def expected(self, d, how=""):
        """{name: line} for each listener of d."""
        address, scope = wildcard_scope()
        out = {
            "plain": bind_line("127.0.0.1", d.port, "tcp", how),
            "udp": bind_line("127.0.0.1", d.udp_port, "udp", how),
            "realm": bind_line("127.0.0.1", d.ports["realm"], "tcp, realm dev", how),
            "linefeed": bind_line("127.0.0.1", d.ports["linefeed"], "tcp, realm a?b", how),
            "delimiters": bind_line("127.0.0.1", d.ports["delimiters"], "tcp, realm a, vrf b) (c", how),
            "wildcard": bind_line(address, self.wild, "tcp, " + scope, how),
            "explicit wildcard": bind_line(address, self.explicit, "tcp, " + scope, how),
            "port 0": bind_line("127.0.0.1", self.zero, "tcp", how),
        }
        if self.mapped:
            out["mapped"] = bind_line("::ffff:0.0.0.0", self.mapped, "tcp", how)    # the address tells the scope
        if TLS:
            out["tls"] = bind_line("127.0.0.1", d.ports["tls"], "tcp, tls", how)
            out["dtls"] = bind_line("127.0.0.1", d.ports["dtls"], "udp, dtls", how)
        return out

    def assertOncePerListener(self, texts, expected, where):
        for name, line in expected.items():
            self.assertEqual(texts.count(line), 1, "%s: not one line %r of %s:\n%s" % (where, line, name, "\n".join(texts)))
        self.assertEqual(len(texts), len(expected), "%s: other listener lines:\n%s" % (where, "\n".join(texts)))

    def stderr_lines(self, d, offset=0):
        return [line for line in self.stderr(d)[offset:].splitlines() if re.match(r"bind to \S+ succeeded", line)]

    def test_one_info_line_per_listener(self):
        """Each listener: one line at LOG_INFO with address, port, protocol, scope, realm and TLS; also on stderr."""
        if syslog_outside(self):
            return
        d = self.start()
        lines = self.wait_lines(self.count)
        self.assertEqual({p for p, _ in lines}, {INFO}, lines)
        self.assertOncePerListener([t for _, t in lines], self.expected(d), "syslog")
        self.assertOncePerListener(self.stderr_lines(d), self.expected(d), "stderr")
        address, scope = wildcard_scope()
        warning = no_address_warning(address, self.wild, scope)
        self.assertEqual(self.warnings(), [(WARNING, warning)])
        self.assertEqual([line for line in self.stderr(d).splitlines() if " has no address " in line], [warning])
        # the warning comes first: a test that sees the bind line knows that a warning of the same bind is queued
        texts = [t for _, t in self.messages()]
        self.assertLess(texts.index(warning), texts.index(self.expected(d)["wildcard"]), texts)

    def test_no_line_for_a_new_worker(self):
        """A worker that spawnd starts after a kill gets its connections from spawnd: no bind, no line."""
        if syslog_outside(self):
            return
        d = self.start()
        self.wait_lines(self.count)
        old = set(d.workers())
        victim = min(old)
        os.kill(victim, signal.SIGKILL)
        wait_for(self, lambda: victim not in d.workers(), "the worker did not exit")

        def login():    # spawnd starts workers up to "instances min" at a new connection, once it saw the exit
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            return len(d.workers()) == 3
        wait_for(self, login, lambda: "spawnd did not start a new worker: %s" % d.workers(), timeout=20)
        (new,) = set(d.workers()) - old

        def new_worker_serves():    # past its start: a line of its start is in the queue of the syslog socket now
            with contextlib.ExitStack() as stack:   # three open connections: spawnd gives one to each idle worker
                for _ in range(3):
                    c = stack.enter_context(d.connect())
                    self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
                return any(state != TCP_LISTEN for _, state in tcp_fds(new))
        wait_for(self, new_worker_serves, "the new worker served no connection", timeout=20)
        self.flush_syslog()
        self.assertOncePerListener([t for _, t in self.listener_lines()], self.expected(d), "syslog")
        self.assertEqual(len(self.warnings()), 1, self.warnings())

    def test_sighup(self):
        """The new image takes over each listener (one "kept across restart" line) and binds new ones (one line each).

        A listener without an address warns at its first bind only: the one that the new image takes over does not warn again.
        """
        if syslog_outside(self):
            return
        d = self.start()
        first = len(self.wait_lines(self.count))
        warned = len(self.warnings())
        address, scope = wildcard_scope()
        new = free_port("127.0.0.1")
        new_wild = free_port(address)
        d.spawnd += "\tlisten { address = 127.0.0.1 port = %d }\n\tlisten { port = %d }\n" % (new, new_wild)
        before = len(self.stderr(d))
        d.reload()
        expected = self.expected(d, RESTART)
        expected["new"] = bind_line("127.0.0.1", new, "tcp")
        expected["new wildcard"] = bind_line(address, new_wild, "tcp, " + scope)
        wait_for(self, lambda: len(self.listener_lines()) >= first + len(expected),
                 lambda: "the new image did not log its listeners: %r" % self.messages())
        wait_for(self, lambda: len(d.workers()) == 3, lambda: "not three workers: %s" % d.workers())
        self.flush_syslog()
        # "port = 0" is not the address of the old socket: the new image closes it and binds a new port
        known = {d.port, self.wild, self.explicit, self.mapped, new, new_wild} | {p for name, p in d.ports.items() if name != "dtls"}
        (self.zero,) = {port for port, state in tcp_fds(d.pid) if state == TCP_LISTEN} - known
        expected["port 0"] = bind_line("127.0.0.1", self.zero, "tcp")
        self.assertOncePerListener([t for _, t in self.listener_lines()[first:]], expected, "syslog after SIGHUP")
        self.assertOncePerListener(self.stderr_lines(d, before), expected, "stderr after SIGHUP")
        warning = no_address_warning(address, new_wild, scope)
        self.assertEqual(self.warnings()[warned:], [(WARNING, warning)])
        self.assertEqual([line for line in self.stderr(d)[before:].splitlines() if " has no address " in line], [warning])


@needs_syslog
@unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
class ListenerLineWithWrapper(ListenerLog):
    """Tests with an LD_PRELOAD library that makes a call of spawnd fail."""

    def test_listen_fails_then_the_retry_binds(self):
        """A failed listen() logs no line; the retry of "bind retry delay" logs one, in syslog only."""
        need_compiler()     # before syslog_outside(): a skip in its namespace fails the test
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        port = free_port("127.0.0.1")
        d = Daemon(POLICY, name=self.id().split(".")[-1],
                   spawnd="\tlisten { address = 127.0.0.1 port = %d bind retry delay = 1 }\n" % port)
        # the second listen() of spawnd fails
        start_wrapped(self, d, LISTEN_FAILS, LISTEN_FAILS="2")
        line = bind_line("127.0.0.1", port, "tcp")
        wait_for(self, lambda: line in [t for _, t in self.listener_lines()],
                 lambda: "no line after the retry: %r" % self.messages())
        self.flush_syslog()
        texts = [t for _, t in self.messages()]
        failed = [i for i, t in enumerate(texts) if t.startswith("listen (")]
        self.assertTrue(failed, texts)
        self.assertEqual([i for i, t in enumerate(texts) if t.startswith("bind to [127.0.0.1]:%d succeeded" % port)],
                         [texts.index(line)], texts)
        self.assertGreater(texts.index(line), failed[0], texts)
        self.assertNotIn(line, self.stderr(d))

    def test_no_second_warning_after_a_rebind(self):
        """"overload = reset" closes the listeners and binds them again: a second bind line, but no second warning."""
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        address, scope = wildcard_scope()
        wild = free_port(address)
        d = Daemon(POLICY, name=self.id().split(".")[-1],
                   spawnd="\toverload = reset\n\tspawn { users max = 1 }\n\tlisten { port = %d }\n" % wild)
        self._scratch.append(d)
        self.addCleanup(self._finish_daemon, d, False)
        d.start()

        def listening(state):
            wait_for(self, lambda: ((wild, TCP_LISTEN) in tcp_fds(d.pid)) == state, "the listener did not change its state")
        listening(True)
        with d.connect() as c:     # "users max = 1": spawnd closes the listeners
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            listening(False)
        listening(True)
        line = bind_line(address, wild, "tcp, " + scope)
        wait_for(self, lambda: [t for _, t in self.listener_lines()].count(line) == 2, lambda: "no rebind: %r" % self.messages())
        self.flush_syslog()
        self.assertEqual(self.warnings(), [(WARNING, no_address_warning(address, wild, scope))])

    def test_no_second_warning_after_sighup_and_a_failed_listen(self):
        """The new image takes over the listener, but its listen() fails: the retry binds it again without a warning."""
        need_compiler()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        address, scope = wildcard_scope()
        wild = free_port(address)
        d = Daemon(POLICY, name=self.id().split(".")[-1], spawnd="\tlisten { port = %d bind retry delay = 1 }\n" % wild)
        # the second listen() of each image fails: the one of the listener without an address
        start_wrapped(self, d, LISTEN_FAILS, LISTEN_FAILS="2")
        line = bind_line(address, wild, "tcp, " + scope)
        wait_for(self, lambda: line in [t for _, t in self.listener_lines()], lambda: "no line after the retry: %r" % self.messages())
        d.reload()
        wait_for(self, lambda: [t for _, t in self.listener_lines()].count(line) == 2,
                 lambda: "no line after the retry of the new image: %r" % self.messages())
        self.flush_syslog()
        texts = [t for _, t in self.messages()]
        self.assertEqual(len([t for t in texts if t.startswith("listen (")]), 2, texts)
        self.assertEqual(self.warnings(), [(WARNING, no_address_warning(address, wild, scope))])

    def test_failed_queries(self):
        """getsockname() and getsockopt(IPV6_V6ONLY) fail: the line claims no port and no IPv4 that spawnd did not read."""
        need_compiler()
        if wildcard_scope()[0] != "::":
            self.skipTest("spawnd binds 0.0.0.0 here: no IPV6_V6ONLY query")
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        wild = free_port("::")
        d = Daemon(POLICY, name=self.id().split(".")[-1],
                   spawnd="\tlisten { port = %d }\n\tlisten { address = 127.0.0.1 port = 0 }\n" % wild)
        start_wrapped(self, d, QUERIES_FAIL)
        lines = self.wait_lines(3)
        self.assertEqual(sorted(t for _, t in lines), sorted([
            bind_line("127.0.0.1", d.port, "tcp"),
            bind_line("::", wild, "tcp, all IPv6 addresses and maybe IPv4"),
            bind_line("127.0.0.1", "unknown", "tcp"),
        ]))
        self.assertEqual(self.warnings(), [(WARNING, no_address_warning("::", wild, "all IPv6 addresses and maybe IPv4"))])

    def test_unknown_protocol_from_inetd(self):
        """getsockopt(SO_PROTOCOL) fails: the socket from inetd is a stream socket, nothing more is known."""
        need_compiler()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        inetd = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(inetd.close)
        d = Daemon(POLICY, name=self.id().split(".")[-1], stdin=inetd)
        start_wrapped(self, d, PROTOCOL_FAILS)
        line = bind_line("127.0.0.1", inetd.getsockname()[1], "stream", INETD)
        wait_for(self, lambda: line in [t for _, t in self.listener_lines()], lambda: "no line: %r" % self.messages())


@needs_syslog
@unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
class InetdListenerLine(ListenerLog):
    def start(self, inetd, **kw):
        self.log = Syslog(self)
        self.addCleanup(inetd.close)
        return self.start_daemon(POLICY, check=False, stdin=inetd, **kw)

    def test_from_inetd(self):
        """The socket from inetd: no bind, a "(via inetd)" line in syslog; nothing on stderr (inetd gives the socket there)."""
        if syslog_outside(self):
            return
        inetd = socket.create_server(("127.0.0.1", 0))
        d = self.start(inetd)
        lines = self.wait_lines(2)
        self.assertEqual(sorted(t for _, t in lines), sorted([
            bind_line("127.0.0.1", d.port, "tcp"),
            bind_line("127.0.0.1", inetd.getsockname()[1], "tcp", INETD),
        ]))
        self.assertEqual({p for p, _ in lines}, {INFO}, lines)
        self.assertNotIn("succeeded", self.stderr(d))
        self.assertEqual(self.warnings(), [], "a socket from inetd has no configuration to warn about")

    def test_sctp(self):
        """"protocol = SCTP": the socket type is SOCK_STREAM, the line says sctp; the SCTP socket from inetd too."""
        sctp_socket().close()   # before syslog_outside(): a skip in its namespace fails the test
        if syslog_outside(self):
            return
        inetd = sctp_socket()
        with sctp_socket() as probe:    # an SCTP port: a free TCP port can be in use for SCTP
            port = probe.getsockname()[1]
        d = self.start(inetd, spawnd="\tlisten { address = 127.0.0.1 port = %d protocol = SCTP }\n" % port)
        lines = self.wait_lines(3)
        self.assertEqual(sorted(t for _, t in lines), sorted([
            bind_line("127.0.0.1", d.port, "tcp"),
            bind_line("127.0.0.1", port, "sctp"),
            bind_line("127.0.0.1", inetd.getsockname()[1], "sctp", INETD),
        ]))

    def test_unix_socket_with_a_long_path(self):
        """A path longer than an IPv6 address, with a line feed: the whole path, on one line."""
        if syslog_outside(self):
            return
        directory = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, directory)
        path = os.path.join(directory, "line\nfeed-" + "x" * 50)
        inetd = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        inetd.bind(path)
        inetd.listen(1)
        d = self.start(inetd)
        lines = self.wait_lines(2)
        self.assertEqual(sorted(t for _, t in lines), sorted([
            bind_line("127.0.0.1", d.port, "tcp"),
            bind_line(path.replace("\n", "?"), 0, "unix", INETD),
        ]))

    def test_configured_listener_on_descriptor_0(self):
        """A configured listener that gets descriptor 0 is no socket from inetd: no "(via inetd)"."""
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        # an inherited socket that no listener takes: spawnd closes descriptor 0 before it binds the listeners
        unused = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(unused.close)
        d = Daemon(POLICY, name=self.id().split(".")[-1], stdin=unused)
        d.env["SPAWND_LISTEN_FDS"] = "0"
        self._scratch.append(d)
        self.addCleanup(self._finish_daemon, d, False)
        d.start()
        self.assertEqual([t for _, t in self.wait_lines(1)], [bind_line("127.0.0.1", d.port, "tcp")])
        inode = re.fullmatch(r"socket:\[(\d+)\]", os.readlink("/proc/%d/fd/0" % d.pid)).group(1)
        self.assertEqual(tcp_table(d.pid).get(inode), (d.port, TCP_LISTEN), "the listener did not get descriptor 0")
